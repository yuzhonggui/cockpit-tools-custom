use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    time::Duration,
};

use futures::StreamExt;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::models::codex::{CodexAccount, CodexTokens};

use super::{mfa_vault_store, secure_account_storage::LocalVaultCipher};

const CREDENTIAL_KIND: &str = "account-credential-vault-v1";
const WRITEBACK_KIND: &str = "account-credential-vault-pending-token-v1";
const DB_FILE: &str = "credential_vault.sqlite";
const RECORD_COLUMNS: &str = "id,platform,email_display,linked_account_id,has_password,has_totp,
    code_fetcher_configured,code_fetcher_type,remark,last_relogin_at,last_relogin_status,
    last_relogin_error,created_at,updated_at,target_group_name,last_check_status,
    last_check_error,last_checked_at,confirmed_check_status";

#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct CredentialSecretPayload {
    pub password: Option<String>,
    pub totp_secret: Option<String>,
    pub code_fetcher_config: Option<serde_json::Value>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialRecordSummary {
    pub id: String,
    pub platform: String,
    pub email: String,
    pub linked_account_id: Option<String>,
    pub has_password: bool,
    pub has_totp: bool,
    pub totp_source: &'static str,
    pub code_fetcher_configured: bool,
    pub code_fetcher_type: Option<String>,
    pub remark: Option<String>,
    pub target_group_name: Option<String>,
    pub last_relogin_at: Option<i64>,
    pub last_relogin_status: Option<String>,
    pub last_relogin_error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub account_status: Option<&'static str>,
    pub last_check_status: Option<String>,
    pub last_check_error: Option<String>,
    pub last_checked_at: Option<i64>,
    #[serde(skip_serializing)]
    pub confirmed_check_status: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialUpsertInput {
    pub id: Option<String>,
    pub platform: String,
    pub email: String,
    pub linked_account_id: Option<String>,
    pub target_group_name: Option<String>,
    pub password: Option<String>,
    pub totp_secret: Option<String>,
    pub remark: Option<String>,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialBatchImportResult {
    pub imported: usize,
    pub updated: usize,
    pub skipped: usize,
    pub credential_ids: Vec<String>,
    pub errors: Vec<CredentialImportError>,
}

#[derive(Serialize)]
pub struct CredentialImportError {
    pub line: usize,
    pub reason: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MfaSyncResult {
    pub matched: usize,
    pub already_configured: usize,
    pub unmatched: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpCodePreview {
    pub code: String,
    pub remaining_seconds: u64,
    pub period: u64,
}

#[derive(Clone)]
pub(crate) struct VaultSettings {
    pub daemon_enabled: bool,
    pub scan_interval_seconds: u64,
    pub failure_cooldown_seconds: u64,
    pub smsbower: super::smsbower::SmsBowerConfig,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct PendingTokens {
    pub credential_id: String,
    pub target_group_name: Option<String>,
    pub tokens: CodexTokens,
    pub proxy_url: Option<String>,
    pub expected_generation: Option<u64>,
    pub saved_account_id: Option<String>,
}

/// 仅用于本次重登窗口内的自动填充，不参与序列化。
#[derive(Clone, Default)]
pub(super) struct ReloginSecrets {
    pub email: String,
    pub password: Option<String>,
    pub totp_secret: Option<String>,
}

#[derive(Clone)]
pub(super) struct PendingWriteback {
    pub id: String,
    pub platform: String,
    pub account_id: Option<String>,
    pub email: String,
    pub payload: PendingTokens,
}

pub(crate) struct Vault {
    root: PathBuf,
    conn: Connection,
}

fn db_error(error: rusqlite::Error) -> String {
    format!("凭据库数据库操作失败: {error}")
}

fn timestamp() -> i64 {
    chrono::Utc::now().timestamp()
}

pub(super) fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

fn valid_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.split('.').count() >= 2
        && domain.split('.').all(|part| !part.is_empty())
        && !email
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || ",|｜<>".contains(ch))
        && !domain.contains('@')
}

fn platform_id(platform: &str) -> Result<String, String> {
    let normalized = platform.trim().to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 64
        || !normalized
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err("平台标识无效".into());
    }
    Ok(normalized)
}

fn read_summary(row: &rusqlite::Row<'_>) -> rusqlite::Result<CredentialRecordSummary> {
    let has_totp = row.get(5)?;
    Ok(CredentialRecordSummary {
        id: row.get(0)?,
        platform: row.get(1)?,
        email: row.get(2)?,
        linked_account_id: row.get(3)?,
        has_password: row.get(4)?,
        has_totp,
        totp_source: if has_totp { "vault" } else { "none" },
        code_fetcher_configured: row.get(6)?,
        code_fetcher_type: row.get(7)?,
        remark: row.get(8)?,
        last_relogin_at: row.get(9)?,
        last_relogin_status: row.get(10)?,
        last_relogin_error: row.get(11)?,
        created_at: row.get(12)?,
        updated_at: row.get(13)?,
        target_group_name: row.get(14)?,
        account_status: None,
        last_check_status: row.get(15)?,
        last_check_error: row.get(16)?,
        last_checked_at: row.get(17)?,
        confirmed_check_status: row.get(18)?,
    })
}

/// A confirmed banned/offline verdict survives list refreshes until another
/// successful probe replaces it. Unlinked stays authoritative when the local
/// account disappeared, and a failed probe never overrides a confirmed verdict.
pub(crate) fn combine_account_status(record: &CredentialRecordSummary, derived: &'static str) -> &'static str {
    if derived != "unlinked" {
        match record.confirmed_check_status.as_deref() {
            Some("banned") => return "banned",
            Some("offline") => return "offline",
            _ => {}
        }
    }
    derived
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialCheckItem {
    pub credential_id: String,
    pub account_id: Option<String>,
    pub status: String,
    pub message: Option<String>,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialCheckSummary {
    pub normal: usize,
    pub offline: usize,
    pub banned: usize,
    pub unlinked: usize,
    pub check_failed: usize,
    pub results: Vec<CredentialCheckItem>,
}

pub(crate) fn linked_codex_oauth<'a>(
    record: &CredentialRecordSummary,
    accounts: &'a [CodexAccount],
) -> Option<&'a CodexAccount> {
    let email = normalize_email(&record.email);
    let mut matches = accounts.iter().filter(|account| {
        normalize_email(&account.email) == email
            && !account.is_api_key_auth()
            && !account.is_agent_identity_auth()
            && !account.is_web_session_auth()
            && record.linked_account_id.as_ref().map_or(true, |id| id == &account.id)
    });
    match (matches.next(), matches.next()) {
        (Some(account), None) => Some(account),
        _ => None,
    }
}

fn brief_probe_message(message: &str) -> String {
    let compact = message.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut result: String = compact.chars().take(500).collect();
    if compact.chars().count() > 500 { result.push('…'); }
    result
}

/// Probe selected credentials (or every Codex credential when ids is None)
/// against the existing quota chain. At most four upstream checks run at once.
pub(crate) async fn check_credentials_status(
    ids: Option<Vec<String>>,
) -> Result<CredentialCheckSummary, String> {
    let selected = ids.map(|values| values.into_iter().collect::<HashSet<_>>());
    let records = {
        let selected = selected.clone();
        tauri::async_runtime::spawn_blocking(move || {
            let records = Vault::open_current()?.list(Some("codex"), None)?;
            Ok::<_, String>(records.into_iter()
                .filter(|record| selected.as_ref().map_or(true, |chosen| chosen.contains(&record.id)))
                .collect::<Vec<_>>())
        }).await.map_err(|_| "凭据库读取任务失败")??
    };
    let accounts = tauri::async_runtime::spawn_blocking(|| super::codex_account::list_accounts_checked())
        .await.map_err(|_| "Codex 账号读取任务失败")??;
    let targets = records.into_iter().map(|record| {
        let account = linked_codex_oauth(&record, &accounts).cloned();
        (record.id, account)
    }).collect::<Vec<_>>();
    let probed = futures::stream::iter(targets)
        .map(|(credential_id, account)| async move {
            let Some(account) = account else {
                return CredentialCheckItem {
                    credential_id, account_id: None, status: "unlinked".into(), message: None,
                };
            };
            let account_id = Some(account.id.clone());
            let result = super::codex_quota::probe_account_status(&account).await;
            let status = super::codex_quota::classify_account_probe(&result);
            let message = result.err().map(|error| brief_probe_message(&error));
            CredentialCheckItem { credential_id, account_id, status: status.into(), message }
        })
        .buffer_unordered(4)
        .collect::<Vec<_>>()
        .await;
    let mut summary = CredentialCheckSummary::default();
    let checked_at = timestamp();
    for item in &probed {
        match item.status.as_str() {
            "normal" => summary.normal += 1,
            "offline" => summary.offline += 1,
            "banned" => summary.banned += 1,
            "unlinked" => summary.unlinked += 1,
            _ => summary.check_failed += 1,
        }
    }
    let updates = probed.clone();
    with_vault(move |vault| {
        for item in &updates {
            vault.record_status_check(
                &item.credential_id, &item.status, item.message.as_deref(), checked_at,
            )?;
        }
        Ok(())
    }).await?;
    let banned_accounts = probed.iter()
        .filter(|item| item.status == "banned")
        .filter_map(|item| item.account_id.clone().map(|account_id| {
            (account_id, item.message.clone().unwrap_or_else(|| "account_deactivated".into()))
        }))
        .collect::<Vec<_>>();
    for (account_id, message) in banned_accounts {
        let saved = tauri::async_runtime::spawn_blocking(move || {
            let Some(mut account) = super::codex_account::load_account(&account_id) else { return Ok(()); };
            super::codex_quota::write_quota_error(&mut account, message);
            super::codex_account::save_account_preserving_egress_proxy(&account).map(|_| ())
        }).await.map_err(|_| "账号状态保存任务失败")?;
        if let Err(error) = saved {
            crate::modules::logger::log_warn(&format!("保存 Codex 封禁状态失败: {error}"));
        }
    }
    summary.results = probed;
    Ok(summary)
}

pub(crate) async fn with_vault<T: Send + 'static>(
    work: impl FnOnce(&mut Vault) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(move || work(&mut Vault::open_current()?))
        .await
        .map_err(|_| "凭据库后台任务失败")?
}

impl Vault {
    pub(crate) fn open_current() -> Result<Self, String> {
        Self::open(&super::account::get_data_dir()?)
    }

    pub(crate) fn open(root: &Path) -> Result<Self, String> {
        let mut conn = Connection::open(root.join(DB_FILE)).map_err(db_error)?;
        conn.busy_timeout(Duration::from_millis(500))
            .map_err(db_error)?;
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")
            .map_err(db_error)?;
        let version: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(db_error)?;
        match version {
            0 => {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(db_error)?;
                tx.execute_batch(
                    "CREATE TABLE IF NOT EXISTS credential_records (
                        id TEXT PRIMARY KEY, platform TEXT NOT NULL, email_normalized TEXT NOT NULL,
                        email_display TEXT NOT NULL, linked_account_id TEXT,
                        has_password INTEGER NOT NULL DEFAULT 0, has_totp INTEGER NOT NULL DEFAULT 0,
                        code_fetcher_configured INTEGER NOT NULL DEFAULT 0, code_fetcher_type TEXT,
                        remark TEXT, ciphertext TEXT NOT NULL, last_relogin_at INTEGER,
                        last_relogin_status TEXT, last_relogin_error TEXT,
                        created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
                        target_group_name TEXT,
                        last_check_status TEXT, last_check_error TEXT, last_checked_at INTEGER,
                        confirmed_check_status TEXT,
                        UNIQUE(platform, email_normalized)
                    );
                    CREATE TABLE IF NOT EXISTS credential_vault_settings (
                        key TEXT PRIMARY KEY, value TEXT NOT NULL
                    );
                    INSERT OR IGNORE INTO credential_vault_settings(key,value) VALUES
                        ('daemon_enabled','true'), ('scan_interval_seconds','60'),
                        ('failure_cooldown_seconds','900');
                    CREATE TABLE IF NOT EXISTS pending_token_writebacks (
                        id TEXT PRIMARY KEY, platform TEXT NOT NULL, account_id TEXT, email TEXT NOT NULL,
                        ciphertext TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT,
                        created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
                    );
                    PRAGMA user_version=3;",
                ).map_err(db_error)?;
                tx.commit().map_err(db_error)?;
            }
            3 => {}
            1..=2 => {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(db_error)?;
                for (column, definition) in [
                    ("target_group_name", "TEXT"),
                    ("last_check_status", "TEXT"),
                    ("last_check_error", "TEXT"),
                    ("last_checked_at", "INTEGER"),
                    ("confirmed_check_status", "TEXT"),
                ] {
                    let exists: u32 = tx.query_row(
                        "SELECT count(*) FROM pragma_table_info('credential_records') WHERE name=?1",
                        [column], |row| row.get(0),
                    ).map_err(db_error)?;
                    if exists == 0 {
                        tx.execute_batch(&format!("ALTER TABLE credential_records ADD COLUMN {column} {definition};"))
                            .map_err(db_error)?;
                    }
                }
                if version < 3 {
                    tx.execute_batch("PRAGMA user_version=3;").map_err(db_error)?;
                }
                tx.commit().map_err(db_error)?;
            }
            _ => return Err("凭据库数据库版本不受支持".into()),
        }
        Ok(Self {
            root: root.to_owned(),
            conn,
        })
    }

    pub(crate) fn list(
        &self,
        platform: Option<&str>,
        query: Option<&str>,
    ) -> Result<Vec<CredentialRecordSummary>, String> {
        let mut records = self.records(platform, query)?;
        if records.iter().any(|record| !record.has_totp) {
            if let Ok(mfa) = self.mfa_secrets() {
                for record in &mut records {
                    apply_mfa_source(record, &mfa);
                }
            }
        }
        Ok(records)
    }

    pub(super) fn records(
        &self,
        platform: Option<&str>,
        query: Option<&str>,
    ) -> Result<Vec<CredentialRecordSummary>, String> {
        let platform = platform.map(platform_id).transpose()?;
        let query = query.map(normalize_email);
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {RECORD_COLUMNS} FROM credential_records
             WHERE (?1 IS NULL OR platform=?1) AND (?2 IS NULL OR instr(email_normalized,?2)>0)
             ORDER BY email_normalized, platform"
            ))
            .map_err(db_error)?;
        let rows = stmt
            .query_map(params![platform, query], read_summary)
            .map_err(db_error)?;
        rows.collect::<Result<_, _>>().map_err(db_error)
    }

    pub(crate) fn record(&self, id: &str) -> Result<Option<CredentialRecordSummary>, String> {
        self.conn
            .query_row(
                &format!("SELECT {RECORD_COLUMNS} FROM credential_records WHERE id=?1"),
                [id],
                read_summary,
            )
            .optional()
            .map_err(db_error)
    }

    pub(crate) fn upsert(
        &mut self,
        input: CredentialUpsertInput,
    ) -> Result<CredentialRecordSummary, String> {
        self.upsert_with_group_sync(input, |_| Ok(()))
    }

    pub(crate) fn upsert_with_group_sync(
        &mut self,
        input: CredentialUpsertInput,
        sync_group: impl FnOnce(&CredentialRecordSummary) -> Result<(), String>,
    ) -> Result<CredentialRecordSummary, String> {
        let input = validate_input(input)?;
        let sync_requested = input.platform == "codex" && input.target_group_name.is_some();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_error)?;
        let (mut record, _) = upsert_validated(&self.root, &tx, input)?;
        if sync_requested {
            sync_group(&record)?;
        }
        tx.commit().map_err(db_error)?;
        // A missing or temporarily unavailable MFA store must not undo a saved edit.
        if !record.has_totp {
            if let Ok(mfa) = self.mfa_secrets() {
                apply_mfa_source(&mut record, &mfa);
            }
        }
        Ok(record)
    }

    pub(crate) fn batch_import(
        &mut self,
        platform: &str,
        raw: &str,
        target_group_name: Option<String>,
    ) -> Result<CredentialBatchImportResult, String> {
        let platform = platform_id(platform)?;
        let group = target_group_name.map(|name| name.trim().to_owned()).filter(|name| !name.is_empty());
        if group.as_ref().is_some_and(|name| name.chars().count() > 80 || name.chars().any(char::is_control)) {
            return Err("目标分组名称无效".into());
        }
        let mut result = CredentialBatchImportResult::default();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_error)?;
        for (index, line) in raw.lines().enumerate() {
            let line = line.trim_start_matches('\u{feff}');
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                result.skipped += 1;
                continue;
            }
            let mut input = match parse_import_line(&platform, line).and_then(validate_input) {
                Ok(input) => input,
                Err(reason) => {
                    result.skipped += 1;
                    result.errors.push(CredentialImportError {
                        line: index + 1,
                        reason,
                    });
                    continue;
                }
            };
            input.target_group_name = group.clone();
            let (record, existed) = upsert_validated(&self.root, &tx, input)?;
            result.credential_ids.push(record.id);
            if existed {
                result.updated += 1;
            } else {
                result.imported += 1;
            }
        }
        tx.commit().map_err(db_error)?;
        Ok(result)
    }

    pub(crate) fn delete(&mut self, ids: &[String]) -> Result<usize, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_error)?;
        let mut deleted = 0;
        for id in ids {
            deleted += tx
                .execute("DELETE FROM credential_records WHERE id=?1", [id])
                .map_err(db_error)?;
        }
        tx.commit().map_err(db_error)?;
        Ok(deleted)
    }

    pub(crate) fn export_text(&self, ids: Option<&[String]>, platform: Option<&str>, query: Option<&str>) -> Result<String, String> {
        let mut entries = Vec::new();
        let fallback = self.mfa_secrets().unwrap_or_default();
        let records = if ids.is_none() { self.records(platform, query)? } else { Vec::new() };
        let identifiers: Vec<String> = records.iter().map(|record| record.id.clone()).collect();
        let wanted: Vec<&String> = match ids {
            Some(ids) => ids.iter().collect(),
            None => identifiers.iter().collect(),
        };
        for id in wanted {
            let (email, payload) = self.stored_secrets(id)?;
            let totp = payload.totp_secret.as_ref().cloned().or_else(|| fallback.get(&normalize_email(&email)).cloned());
            entries.push((email, payload, totp));
        }
        Ok(entries.into_iter().map(|(email, payload, totp)| format!(
            "账户：{}\n密码：{}\n2FA：{}",
            email,
            payload.password.unwrap_or_default().replace(['\r', '\n'], ""),
            totp.unwrap_or_default().replace(['\r', '\n'], ""),
        )).collect::<Vec<_>>().join("\n\n"))
    }

    pub(crate) fn update_target_group(&self, id: &str, group: Option<&str>) -> Result<(), String> {
        let group = group.map(str::trim).filter(|name| !name.is_empty());
        self.conn.execute(
            "UPDATE credential_records SET target_group_name=?2,updated_at=?3 WHERE id=?1",
            params![id, group, timestamp()],
        ).map_err(db_error)?;
        Ok(())
    }

    /// A failed probe is not a new account verdict: record the failure for
    /// diagnostics while retaining the previously confirmed status.
    pub(crate) fn record_status_check(
        &self,
        id: &str,
        status: &str,
        error: Option<&str>,
        checked_at: i64,
    ) -> Result<(), String> {
        let changed = self.conn.execute(
            "UPDATE credential_records SET
                last_check_status=?2,
                confirmed_check_status=CASE WHEN ?2='check_failed' THEN COALESCE(confirmed_check_status,CASE WHEN last_check_status='check_failed' THEN NULL ELSE last_check_status END) ELSE ?2 END,
                last_check_error=?3,last_checked_at=?4 WHERE id=?1",
            params![id, status, error, checked_at],
        ).map_err(db_error)?;
        if changed == 0 { return Err("凭据不存在".into()); }
        Ok(())
    }

    fn mfa_secrets(&self) -> Result<HashMap<String, String>, String> {
        let mut by_email = HashMap::new();
        for (name, secret) in mfa_vault_store::saved_totp_secrets_at(&self.root)? {
            let name = normalize_email(&name);
            let email = name
                .split_once(':')
                .map_or(name.as_str(), |(_, label)| label.trim());
            if valid_email(email) && parse_totp(&secret).is_ok() {
                by_email.entry(email.to_owned()).or_insert(secret);
            }
        }
        Ok(by_email)
    }

    pub(crate) fn sync_totp_from_mfa_vault(
        &self,
        platform: Option<&str>,
    ) -> Result<MfaSyncResult, String> {
        let records = self.records(platform, None)?;
        let mfa = self.mfa_secrets()?;
        let mut result = MfaSyncResult {
            matched: 0,
            already_configured: 0,
            unmatched: 0,
        };
        for record in records {
            if record.has_totp {
                result.already_configured += 1;
            } else if mfa.contains_key(&normalize_email(&record.email)) {
                result.matched += 1;
            } else {
                result.unmatched += 1;
            }
        }
        Ok(result)
    }

    fn stored_secrets(&self, id: &str) -> Result<(String, CredentialSecretPayload), String> {
        let (email, ciphertext): (String, String) = self
            .conn
            .query_row(
                "SELECT email_normalized,ciphertext FROM credential_records WHERE id=?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(db_error)?
            .ok_or("凭据不存在")?;
        let payload =
            LocalVaultCipher::open(&self.root, false)?.unseal(CREDENTIAL_KIND, &ciphertext)?;
        Ok((email, payload))
    }

    fn totp_secret(&self, id: &str) -> Result<String, String> {
        let (email, payload) = self.stored_secrets(id)?;
        match payload.totp_secret {
            Some(secret) => Ok(secret),
            None => self
                .mfa_secrets()?
                .remove(&email)
                .ok_or_else(|| "尚未设置 2FA 密钥".into()),
        }
    }

    pub(crate) fn get_totp_code(&self, id: &str) -> Result<TotpCodePreview, String> {
        let secret = self.totp_secret(id)?;
        generate_totp_code(&secret, timestamp())
    }

    /// 取出一组仅供驱动进程内自动填充使用的重登凭据；不写日志、不落盘。
    pub(crate) fn relogin_secrets(&self, id: &str) -> Result<ReloginSecrets, String> {
        let (email, payload) = self.stored_secrets(id)?;
        Ok(ReloginSecrets {
            email,
            password: payload.password,
            totp_secret: payload.totp_secret,
        })
    }

    pub(crate) fn copy_secret(&self, id: &str, field: &str) -> Result<String, String> {
        match field {
            "password" => self
                .stored_secrets(id)?
                .1
                .password
                .ok_or_else(|| "尚未设置密码".into()),
            "totp" | "totpSecret" | "totp_secret" | "2fa" => self.totp_secret(id),
            _ => Err("凭据字段无效".into()),
        }
    }

    pub(crate) fn settings(&self) -> Result<VaultSettings, String> {
        let mut settings = VaultSettings {
            daemon_enabled: true,
            scan_interval_seconds: 60,
            failure_cooldown_seconds: 900,
            smsbower: super::smsbower::SmsBowerConfig::default(),
        };
        let mut stmt = self
            .conn
            .prepare("SELECT key,value FROM credential_vault_settings")
            .map_err(db_error)?;
        let mut rows = stmt.query([]).map_err(db_error)?;
        while let Some(row) = rows.next().map_err(db_error)? {
            let key: String = row.get(0).map_err(db_error)?;
            let value: String = row.get(1).map_err(db_error)?;
            match key.as_str() {
                "daemon_enabled" => settings.daemon_enabled = value == "true",
                "scan_interval_seconds" => {
                    settings.scan_interval_seconds =
                        value.parse::<u64>().unwrap_or(60).clamp(1, 86_400)
                }
                "failure_cooldown_seconds" => {
                    settings.failure_cooldown_seconds =
                        value.parse::<u64>().unwrap_or(900).clamp(1, 86_400)
                }
                "smsbower_enabled" => settings.smsbower.enabled = value == "true",
                "smsbower_service" if super::smsbower::valid_service(&value) => {
                    settings.smsbower.service = value.trim().to_owned()
                }
                "smsbower_country" if super::smsbower::valid_country(&value) => {
                    settings.smsbower.country = value.trim().to_owned()
                }
                "smsbower_max_price" => {
                    settings.smsbower.max_price = value.trim().parse::<f64>()
                        .ok().filter(|v| super::smsbower::valid_max_price(*v))
                        .ok_or("已保存的 SMSBower 最大限价无效")?;
                }
                "smsbower_base_url" if !value.trim().is_empty() => {
                    settings.smsbower.base_url = value
                }
                "smsbower_api_key" if !value.trim().is_empty() => {
                    let cipher = LocalVaultCipher::open(&self.root, false)?;
                    settings.smsbower.api_key = cipher
                        .unseal(CREDENTIAL_KIND, &value)
                        .unwrap_or_default();
                }
                _ => {}
            }
        }
        Ok(settings)
    }

    pub(super) fn set_daemon_enabled(&self, enabled: bool) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO credential_vault_settings(key,value) VALUES('daemon_enabled',?1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                [enabled.to_string()],
            )
            .map_err(db_error)?;
        Ok(())
    }

    pub(crate) fn save_smsbower(
        &self,
        enabled: bool,
        base_url: &str,
        api_key: Option<&str>,
        service: &str,
        country: &str,
        max_price: f64,
    ) -> Result<super::smsbower::PublicConfig, String> {
        let service = service.trim();
        let country = country.trim();
        if !super::smsbower::valid_service(service) {
            return Err("SMSBower 服务代码无效".into());
        }
        if !super::smsbower::valid_country(country) {
            return Err("SMSBower 国家配置无效".into());
        }
        if !super::smsbower::valid_max_price(max_price) {
            return Err("SMSBower 最大限价须为大于 0 的有限数字".into());
        }
        let base = base_url.trim().trim_end_matches('/');
        let base = if base.is_empty() { "https://smsbower.app" } else { base };
        let parsed = url::Url::parse(base).map_err(|_| "SMSBower API 域名无效")?;
        if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none() {
            return Err("SMSBower API 域名无效".into());
        }
        self.conn.execute(
            "INSERT INTO credential_vault_settings(key,value) VALUES('smsbower_enabled',?1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [enabled.to_string()],
        ).map_err(db_error)?;
        self.conn.execute(
            "INSERT INTO credential_vault_settings(key,value) VALUES('smsbower_base_url',?1)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [base],
        ).map_err(db_error)?;
        for (key, value) in [
            ("smsbower_service", service.to_owned()),
            ("smsbower_country", country.to_owned()),
            ("smsbower_max_price", format!("{max_price:.12}")),
        ] {
            let value = value.trim().trim_end_matches('0').trim_end_matches('.');
            self.conn.execute(
                "INSERT INTO credential_vault_settings(key,value) VALUES(?1,?2)
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![key, value],
            ).map_err(db_error)?;
        }
        if let Some(key) = api_key {
            let key = key.trim();
            if key.is_empty() {
                self.conn.execute(
                    "DELETE FROM credential_vault_settings WHERE key='smsbower_api_key'", [],
                ).map_err(db_error)?;
            } else {
                let cipher = vault_cipher(&self.root, &self.conn)?;
                let sealed = cipher.seal(CREDENTIAL_KIND, &key)?;
                self.conn.execute(
                    "INSERT INTO credential_vault_settings(key,value) VALUES('smsbower_api_key',?1)
                     ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    [sealed],
                ).map_err(db_error)?;
            }
        }
        let settings = self.settings()?;
        Ok(settings.smsbower.public())
    }

    pub(super) fn record_result(
        &self,
        id: &str,
        status: &str,
        error: Option<&str>,
    ) -> Result<(), String> {
        self.conn.execute(
            "UPDATE credential_records SET last_relogin_at=?2,last_relogin_status=?3,last_relogin_error=?4,updated_at=?2 WHERE id=?1",
            params![id, timestamp(), status, error],
        ).map_err(db_error)?;
        Ok(())
    }

    pub(super) fn insert_pending(
        &self,
        platform: &str,
        account_id: Option<&str>,
        email: &str,
        payload: &PendingTokens,
    ) -> Result<String, String> {
        let id = Uuid::new_v4().to_string();
        let encrypted = vault_cipher(&self.root, &self.conn)?.seal(WRITEBACK_KIND, payload)?;
        self.conn.execute(
            "INSERT INTO pending_token_writebacks(id,platform,account_id,email,ciphertext,created_at,updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?6)",
            params![id, platform, account_id, email, encrypted, timestamp()],
        ).map_err(db_error)?;
        Ok(id)
    }

    pub(super) fn pending_count(&self) -> Result<usize, String> {
        self.conn
            .query_row("SELECT count(*) FROM pending_token_writebacks", [], |row| {
                row.get(0)
            })
            .map_err(db_error)
    }

    pub(super) fn retryable_pending_ids(
        &self,
        force: bool,
        cutoff: i64,
    ) -> Result<Vec<String>, String> {
        let mut stmt = self.conn.prepare(
            "SELECT id FROM pending_token_writebacks WHERE ?1 OR attempts=0 OR updated_at<=?2 ORDER BY created_at,id",
        ).map_err(db_error)?;
        let rows = stmt
            .query_map(params![force, cutoff], |row| row.get(0))
            .map_err(db_error)?;
        rows.collect::<Result<_, _>>().map_err(db_error)
    }

    pub(super) fn pending_targets(&self) -> Result<HashSet<String>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT account_id,email FROM pending_token_writebacks WHERE platform='codex'")
            .map_err(db_error)?;
        let rows = stmt
            .query_map([], |row| {
                let id: Option<String> = row.get(0)?;
                let email: String = row.get(1)?;
                Ok(id.unwrap_or_else(|| format!("email:{}", normalize_email(&email))))
            })
            .map_err(db_error)?;
        rows.collect::<Result<_, _>>().map_err(db_error)
    }

    pub(super) fn pending(&self, id: String) -> Result<PendingWriteback, String> {
        let (platform, account_id, email, ciphertext): (String, Option<String>, String, String) = self.conn.query_row(
            "SELECT platform,account_id,email,ciphertext FROM pending_token_writebacks WHERE id=?1",
            [&id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).map_err(db_error)?;
        let payload =
            LocalVaultCipher::open(&self.root, false)?.unseal(WRITEBACK_KIND, &ciphertext)?;
        Ok(PendingWriteback {
            id,
            platform,
            account_id,
            email,
            payload,
        })
    }

    pub(super) fn save_pending_progress(&self, entry: &PendingWriteback) -> Result<(), String> {
        let encrypted =
            LocalVaultCipher::open(&self.root, false)?.seal(WRITEBACK_KIND, &entry.payload)?;
        self.conn
            .execute(
                "UPDATE pending_token_writebacks SET ciphertext=?2,updated_at=?3 WHERE id=?1",
                params![entry.id, encrypted, timestamp()],
            )
            .map_err(db_error)?;
        Ok(())
    }

    pub(super) fn fail_pending(&self, id: &str, error: &str) -> Result<(), String> {
        self.conn.execute(
            "UPDATE pending_token_writebacks SET attempts=attempts+1,last_error=?2,updated_at=?3 WHERE id=?1",
            params![id, error, timestamp()],
        ).map_err(db_error)?;
        Ok(())
    }

    pub(super) fn finish_pending(
        &mut self,
        entry: &PendingWriteback,
        account_id: &str,
    ) -> Result<(), String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_error)?;
        tx.execute(
            "UPDATE credential_records SET last_relogin_at=?2,last_relogin_status='succeeded',
             last_relogin_error=NULL,linked_account_id=?3,updated_at=?2
             WHERE id=?1 AND platform=?4 AND email_normalized=?5
             AND (linked_account_id IS NULL OR linked_account_id=?3)",
            params![
                entry.payload.credential_id,
                timestamp(),
                account_id,
                entry.platform,
                normalize_email(&entry.email)
            ],
        )
        .map_err(db_error)?;
        if let Some(group) = entry.payload.target_group_name.as_deref().map(str::trim).filter(|name| !name.is_empty()) {
            tx.execute("UPDATE credential_records SET target_group_name=?2 WHERE id=?1", params![entry.payload.credential_id, group]).map_err(db_error)?;
        }
        tx.execute(
            "DELETE FROM pending_token_writebacks WHERE id=?1",
            [&entry.id],
        )
        .map_err(db_error)?;
        tx.commit().map_err(db_error)
    }
}

fn apply_mfa_source(record: &mut CredentialRecordSummary, mfa: &HashMap<String, String>) {
    if !record.has_totp && mfa.contains_key(&normalize_email(&record.email)) {
        record.has_totp = true;
        record.totp_source = "mfa_vault";
    }
}

fn vault_cipher(root: &Path, conn: &Connection) -> Result<LocalVaultCipher, String> {
    let populated: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM credential_records) OR EXISTS(SELECT 1 FROM pending_token_writebacks)",
        [], |row| row.get(0),
    ).map_err(db_error)?;
    LocalVaultCipher::open(root, !populated)
}

fn validate_input(mut input: CredentialUpsertInput) -> Result<CredentialUpsertInput, String> {
    input.platform = platform_id(&input.platform)?;
    if let Some(group) = &mut input.target_group_name {
        *group = group.trim().to_owned();
        if group.chars().count() > 80 || group.chars().any(char::is_control) {
            return Err("目标分组名称无效".into());
        }
    }
    input.email = input.email.trim().to_string();
    if !valid_email(&input.email) {
        return Err("邮箱格式无效".into());
    }
    if let Some(secret) = &mut input.totp_secret {
        *secret = secret.trim().to_owned();
        if !secret.is_empty() {
            parse_totp(secret)?;
        }
    }
    Ok(input)
}

fn upsert_validated(
    root: &Path,
    conn: &Connection,
    input: CredentialUpsertInput,
) -> Result<(CredentialRecordSummary, bool), String> {
    let email = normalize_email(&input.email);
    let existing = if let Some(id) = input.id.as_deref() {
        Some(conn.query_row(
            "SELECT id,platform,email_normalized,linked_account_id,remark,ciphertext,target_group_name FROM credential_records WHERE id=?1",
            [id], read_existing,
        ).optional().map_err(db_error)?.ok_or("凭据不存在")?)
    } else {
        conn.query_row(
            "SELECT id,platform,email_normalized,linked_account_id,remark,ciphertext,target_group_name FROM credential_records
             WHERE platform=?1 AND email_normalized=?2",
            params![input.platform, email], read_existing,
        ).optional().map_err(db_error)?
    };
    let existed = existing.is_some();
    let cipher = vault_cipher(root, conn)?;
    let (id, mut linked, mut remark, mut target_group, mut secret) = if let Some(old) = existing {
        let linked = if old.platform == input.platform && old.email == email {
            old.linked
        } else {
            None
        };
        (
            old.id,
            linked,
            old.remark,
            old.target_group,
            cipher.unseal(CREDENTIAL_KIND, &old.ciphertext)?,
        )
    } else {
        (
            Uuid::new_v4().to_string(),
            None,
            None,
            None,
            CredentialSecretPayload::default(),
        )
    };
    replace_optional(&mut secret.password, input.password);
    replace_optional(&mut secret.totp_secret, input.totp_secret);
    replace_optional(&mut linked, input.linked_account_id);
    replace_optional(&mut remark, input.remark);
    replace_optional(&mut target_group, input.target_group_name);
    let ciphertext = cipher.seal(CREDENTIAL_KIND, &secret)?;
    conn.execute(
        "INSERT INTO credential_records(id,platform,email_normalized,email_display,linked_account_id,
         has_password,has_totp,remark,ciphertext,created_at,updated_at,target_group_name)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?10,?11)
         ON CONFLICT(id) DO UPDATE SET platform=excluded.platform,email_normalized=excluded.email_normalized,
         email_display=excluded.email_display, linked_account_id=excluded.linked_account_id,
         has_password=excluded.has_password,has_totp=excluded.has_totp,remark=excluded.remark,
         ciphertext=excluded.ciphertext,updated_at=excluded.updated_at,target_group_name=excluded.target_group_name",
        params![id,input.platform,email,input.email,linked,secret.password.is_some(),secret.totp_secret.is_some(),
                remark,ciphertext,timestamp(),target_group],
    ).map_err(|error| match error {
        rusqlite::Error::SqliteFailure(code, _) if code.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE => "该平台已存在同邮箱凭据".into(),
        other => db_error(other),
    })?;
    let record = conn
        .query_row(
            &format!("SELECT {RECORD_COLUMNS} FROM credential_records WHERE id=?1"),
            [&id],
            read_summary,
        )
        .map_err(db_error)?;
    Ok((record, existed))
}

struct ExistingRecord {
    id: String,
    platform: String,
    email: String,
    linked: Option<String>,
    remark: Option<String>,
    ciphertext: String,
    target_group: Option<String>,
}

fn read_existing(row: &rusqlite::Row<'_>) -> rusqlite::Result<ExistingRecord> {
    Ok(ExistingRecord {
        id: row.get(0)?,
        platform: row.get(1)?,
        email: row.get(2)?,
        linked: row.get(3)?,
        remark: row.get(4)?,
        ciphertext: row.get(5)?,
        target_group: row.get(6)?,
    })
}

fn replace_optional(target: &mut Option<String>, update: Option<String>) {
    if let Some(value) = update {
        *target = (!value.is_empty()).then_some(value);
    }
}

fn import_value(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn import_field<'a>(value: &'a str, delimiter: &str) -> Result<(String, Option<&'a str>), String> {
    if let Some(quoted) = value.trim_start().strip_prefix('"') {
        let mut decoded = String::new();
        let mut remaining = quoted;
        while let Some((part, tail)) = remaining.split_once('"') {
            decoded.push_str(part);
            if let Some(escaped) = tail.strip_prefix('"') {
                decoded.push('"');
                remaining = escaped;
                continue;
            }
            if tail.is_empty() {
                return Ok((decoded, None));
            }
            if let Some(rest) = tail
                .strip_prefix(delimiter)
                .or_else(|| tail.trim_start_matches(' ').strip_prefix(delimiter))
            {
                return Ok((decoded, Some(rest)));
            }
            break;
        }
        return Err("引号字段格式无效".into());
    }
    Ok(match value.split_once(delimiter) {
        Some((field, rest)) => (field.to_owned(), Some(rest)),
        None => (value.to_owned(), None),
    })
}

fn parse_import_line(platform: &str, line: &str) -> Result<CredentialUpsertInput, String> {
    let (email, rest, delimiter) = ["----", "|", "｜", "\t", ","]
        .into_iter()
        .filter_map(|delimiter| {
            let (email, rest) = import_field(line, delimiter).ok()?;
            let rest = rest?;
            valid_email(email.trim()).then_some((email, rest, delimiter))
        })
        .min_by_key(|(_, rest, _)| line.len() - rest.len())
        .ok_or("邮箱格式无效或缺少分隔符")?;
    let (password, rest) = import_field(rest, delimiter)?;
    let (totp, remark) = match rest {
        Some(rest)
            if rest
                .trim_start()
                .get(..10)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("otpauth://")) =>
        {
            // An unquoted URI can contain delimiters in the label or query.
            // Prefer the complete URI, then find a valid URI followed by a remark.
            if parse_totp(rest.trim()).is_ok() {
                (rest.to_owned(), None)
            } else {
                let split = rest.rmatch_indices(delimiter).find_map(|(offset, _)| {
                    let (candidate, suffix) = rest.split_at(offset);
                    parse_totp(candidate.trim())
                        .is_ok()
                        .then_some((candidate, &suffix[delimiter.len()..]))
                });
                split.map_or((rest.to_owned(), None), |(secret, remark)| {
                    (secret.to_owned(), Some(remark))
                })
            }
        }
        Some(rest) => import_field(rest, delimiter)?,
        None => (String::new(), None),
    };
    let password = (!password.trim().is_empty()).then_some(password);
    Ok(CredentialUpsertInput {
        platform: platform.to_owned(),
        email,
        password,
        totp_secret: import_value(&totp),
        remark: remark.and_then(import_value),
        ..Default::default()
    })
}

#[derive(Clone, Copy)]
enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

struct TotpParameters {
    key: Vec<u8>,
    algorithm: TotpAlgorithm,
    digits: u32,
    period: u64,
}

fn parse_totp(raw: &str) -> Result<TotpParameters, String> {
    let raw = raw.trim();
    let mut algorithm = TotpAlgorithm::Sha1;
    let mut digits = 6;
    let mut period = 30;
    let mut secret = None;
    if raw
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("otpauth:"))
    {
        let uri = Url::parse(raw).map_err(|_| "2FA URI 格式无效")?;
        if uri.host_str() != Some("totp")
            || uri.path().trim_matches('/').is_empty()
            || !uri.username().is_empty()
            || uri.password().is_some()
            || uri.port().is_some()
            || uri.fragment().is_some()
        {
            return Err("需要有效的 otpauth TOTP URI".into());
        }
        let mut seen = std::collections::HashSet::new();
        for (name, value) in uri.query_pairs() {
            if matches!(name.as_ref(), "secret" | "algorithm" | "digits" | "period")
                && !seen.insert(name.to_string())
            {
                return Err("2FA URI 包含重复参数".into());
            }
            match name.as_ref() {
                "secret" => secret = Some(value.into_owned()),
                "algorithm" => {
                    algorithm = match value.to_ascii_uppercase().as_str() {
                        "SHA1" => TotpAlgorithm::Sha1,
                        "SHA256" => TotpAlgorithm::Sha256,
                        "SHA512" => TotpAlgorithm::Sha512,
                        _ => return Err("2FA 算法不受支持".into()),
                    }
                }
                "digits" => {
                    digits = value
                        .parse()
                        .ok()
                        .filter(|digits| matches!(digits, 6..=8))
                        .ok_or("2FA 位数无效")?
                }
                "period" => {
                    period = value
                        .parse()
                        .ok()
                        .filter(|period| *period > 0)
                        .ok_or("2FA 周期无效")?
                }
                _ => {}
            }
        }
        if secret.is_none() {
            return Err("2FA URI 缺少密钥".into());
        }
    }
    let compact: String = secret
        .as_deref()
        .unwrap_or(raw)
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '-')
        .collect();
    let base32 = compact.trim_end_matches('=');
    let mut bits = 0;
    let mut buffer = 0u16;
    let mut key = Vec::with_capacity(base32.len() * 5 / 8);
    for byte in base32.bytes() {
        let value = match byte.to_ascii_uppercase() {
            letter @ b'A'..=b'Z' => letter - b'A',
            digit @ b'2'..=b'7' => digit - b'2' + 26,
            _ => return Err("2FA Base32 密钥无效".into()),
        };
        buffer = (buffer << 5) | u16::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            key.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if key.is_empty() || bits >= 5 || buffer != 0 {
        return Err("2FA Base32 密钥长度或填充无效".into());
    }
    Ok(TotpParameters {
        key,
        algorithm,
        digits,
        period,
    })
}

fn hotp_digest<D: sha2::Digest + sha2::digest::core_api::BlockSizeUser>(
    key: &[u8],
    counter: u64,
) -> Vec<u8> {
    use pbkdf2::hmac::{Mac, SimpleHmac};
    let mut mac = SimpleHmac::<D>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(&counter.to_be_bytes());
    mac.finalize().into_bytes().to_vec()
}

pub fn generate_totp_code(raw_secret: &str, now_unix: i64) -> Result<TotpCodePreview, String> {
    let now = u64::try_from(now_unix).map_err(|_| "2FA 时间不能早于 Unix 纪元")?;
    let TotpParameters {
        key,
        algorithm,
        digits,
        period,
    } = parse_totp(raw_secret)?;
    let counter = now / period;
    let digest = match algorithm {
        TotpAlgorithm::Sha1 => hotp_digest::<sha1::Sha1>(&key, counter),
        TotpAlgorithm::Sha256 => hotp_digest::<sha2::Sha256>(&key, counter),
        TotpAlgorithm::Sha512 => hotp_digest::<sha2::Sha512>(&key, counter),
    };
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let binary = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    let code = binary % 10u32.pow(digits);
    Ok(TotpCodePreview {
        code: format!("{code:0width$}", width = digits as usize),
        remaining_seconds: period - now % period,
        period,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_readers_can_open_during_a_write() {
        let root = tempfile::tempdir().unwrap();
        let writer = Vault::open(root.path()).unwrap();
        writer.conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        let reader = Vault::open(root.path()).unwrap();
        let pragma = |key| {
            reader
                .conn
                .pragma_query_value(None, key, |row| row.get::<_, i64>(0))
                .unwrap()
        };
        assert_eq!(pragma("busy_timeout"), 500);
        assert_eq!(pragma("synchronous"), 1);
        assert_eq!(
            reader
                .conn
                .pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))
                .unwrap(),
            "wal"
        );
        assert_eq!(reader.pending_count().unwrap(), 0);
    }

    const SECRET: &str = "JBSWY3DPEHPK3PXP";
    const PASSWORD: &str = "credential-test-password-12345";

    fn input(email: &str, password: Option<&str>, totp: Option<&str>) -> CredentialUpsertInput {
        CredentialUpsertInput {
            platform: "codex".into(),
            email: email.into(),
            password: password.map(str::to_owned),
            totp_secret: totp.map(str::to_owned),
            ..Default::default()
        }
    }

    fn assert_not_in_db(root: &Path, secrets: &[&str]) {
        for file in std::fs::read_dir(root).unwrap() {
            let file = file.unwrap();
            if !file.file_name().to_string_lossy().starts_with(DB_FILE) {
                continue;
            }
            let data = std::fs::read(file.path()).unwrap();
            for secret in secrets {
                assert!(!data
                    .windows(secret.len())
                    .any(|bytes| bytes == secret.as_bytes()));
            }
        }
    }

    #[test]
    fn encrypted_upsert_preserves_unspecified_fields_and_filters_summaries() {
        let root = tempfile::tempdir().unwrap();
        let mut vault = Vault::open(root.path()).unwrap();
        let first = vault
            .upsert(input("  Alice@Example.COM  ", Some(PASSWORD), Some(SECRET)))
            .unwrap();
        assert!(Uuid::parse_str(&first.id).is_ok());
        let mut update = input("alice@example.com", None, None);
        update.remark = Some("test".into());
        let second = vault.upsert(update).unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(first.created_at, second.created_at);
        assert_eq!(second.totp_source, "vault");

        drop(vault);
        let mut vault = Vault::open(root.path()).unwrap();
        let rows = vault.list(Some("CODEX"), Some("EXAMPLE")).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].email, "alice@example.com");
        assert_eq!(rows[0].remark.as_deref(), Some("test"));
        let summary = serde_json::to_string(&rows).unwrap();
        assert!(!summary.contains(PASSWORD));
        assert!(!summary.contains(SECRET));
        assert_eq!(vault.copy_secret(&first.id, "password").unwrap(), PASSWORD);
        assert_eq!(vault.copy_secret(&first.id, "totp").unwrap(), SECRET);
        assert_not_in_db(root.path(), &[PASSWORD, SECRET]);

        let mut other = input("alice@example.com", None, None);
        other.platform = "zed".into();
        let other_id = vault.upsert(other).unwrap().id;
        assert_ne!(other_id, first.id);
        let mut edit = input("alice@example.com", Some(""), Some(""));
        edit.id = Some(first.id.clone());
        let edited = vault.upsert(edit).unwrap();
        assert!(!edited.has_password && !edited.has_totp);
        assert_eq!(
            vault
                .delete(&[first.id, other_id.clone(), other_id])
                .unwrap(),
            2
        );
        assert!(vault.list(None, None).unwrap().is_empty());
    }

    #[test]
    fn failed_relogin_result_keeps_concrete_sms_reason() {
        let root = tempfile::tempdir().unwrap();
        let mut vault = Vault::open(root.path()).unwrap();
        let id = vault
            .upsert(input("sms-reason@example.com", None, None))
            .unwrap()
            .id;
        let reason = "SMSBower 暂无 <= $0.20 的可用号码（当前报价约 $0.25）";
        vault.record_result(&id, "failed", Some(reason)).unwrap();
        let record = vault.record(&id).unwrap().unwrap();
        assert_eq!(record.last_relogin_status.as_deref(), Some("failed"));
        assert_eq!(record.last_relogin_error.as_deref(), Some(reason));
    }

    #[test]
    fn batch_import_supports_delimiters_and_leaves_missing_fields_intact() {
        let root = tempfile::tempdir().unwrap();
        let mut vault = Vault::open(root.path()).unwrap();
        let raw = format!(
            "# comment\n\nALICE@example.com----{PASSWORD}----{SECRET}----first\n\
             alice@example.com| | |second\n\
             bob@example.com\tpass\totpauth://totp/Issuer%3Abob%40example.com?secret={SECRET}\twork\n\
             c@example.com,\"contains,comma\",\"otpauth://totp/Issuer,C?secret={SECRET}\",csv\n\
             d@example.com｜，密码｜{SECRET}\n\
             e@example.com----another\n\
             f@example.com|pass|otpauth://totp/Issuer|label?secret={SECRET}|remark\n\
             not-an-email,ignored\n\
             bad@example.com,ignored,INVALID!secret",
        );
        let result = vault.batch_import("codex", &raw, None).unwrap();
        assert_eq!(result.credential_ids.len(), 7);
        assert_eq!((result.imported, result.updated, result.skipped), (6, 1, 4));
        assert_eq!(
            result
                .errors
                .iter()
                .map(|entry| entry.line)
                .collect::<Vec<_>>(),
            [10, 11]
        );
        let rows = vault.list(Some("codex"), None).unwrap();
        assert_eq!(rows[0].remark.as_deref(), Some("second"));
        assert_eq!(
            vault.copy_secret(&rows[0].id, "password").unwrap(),
            PASSWORD
        );
        assert_eq!(vault.copy_secret(&rows[0].id, "totp").unwrap(), SECRET);
        assert_eq!(rows[1].remark.as_deref(), Some("work"));
        assert_eq!(
            vault.copy_secret(&rows[2].id, "password").unwrap(),
            "contains,comma"
        );
        assert_eq!(rows[2].remark.as_deref(), Some("csv"));
        assert_eq!(rows[5].remark.as_deref(), Some("remark"));
        assert!(vault
            .copy_secret(&rows[5].id, "totp")
            .unwrap()
            .contains("Issuer|label"));
        assert_not_in_db(root.path(), &[PASSWORD, SECRET, "contains,comma"]);
    }

    #[test]
    fn generates_all_rfc_6238_appendix_b_vectors() {
        let cases = [
            ("SHA1", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", ["94287082", "07081804", "14050471", "89005924", "69279037", "65353130"]),
            ("SHA256", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA", ["46119246", "68084774", "67062674", "91819424", "90698825", "77737706"]),
            ("SHA512", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA", ["90693936", "25091201", "99943326", "93441116", "38618901", "47863826"]),
        ];
        for (algorithm, secret, expected) in cases {
            let uri = format!("otpauth://totp/Test?secret={secret}&digits=8&algorithm={algorithm}");
            for (time, code) in [
                59,
                1_111_111_109,
                1_111_111_111,
                1_234_567_890,
                2_000_000_000,
                20_000_000_000,
            ]
            .into_iter()
            .zip(expected)
            {
                let preview = generate_totp_code(&uri, time).unwrap();
                assert_eq!(preview.code, code);
                assert_eq!(preview.period, 30);
                assert_eq!(preview.remaining_seconds, 30 - time as u64 % 30);
            }
        }
        assert_eq!(
            generate_totp_code("gezd-gnbv gy3tqojq gezdgnbvgy3tqojq====", 59)
                .unwrap()
                .code,
            "287082"
        );
        let preview = generate_totp_code(
            &format!("otpauth://totp/Test?secret={SECRET}&period=45"),
            45,
        )
        .unwrap();
        assert_eq!(preview.remaining_seconds, 45);
        for malformed in [
            "not base32!",
            "A",
            "MZ",
            "otpauth://hotp/User?secret=MY",
            "otpauth://totp/User?secret=MY&period=0",
            "otpauth://totp/User?secret=MY&secret=MZ",
        ] {
            assert!(generate_totp_code(malformed, 100).is_err());
        }
        assert!(generate_totp_code(SECRET, -1).is_err());
    }

    #[test]
    fn smsbower_key_is_encrypted_and_empty_updates_retain_it() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::open(root.path()).unwrap();
        let secret = "test-smsbower-secret-123456";
        let saved = vault.save_smsbower(true, "https://example.test/", Some(secret), "dr", "usa", 0.13).unwrap();
        assert!(saved.has_api_key);
        assert_not_in_db(root.path(), &[secret]);
        assert_eq!(vault.settings().unwrap().smsbower.api_key, secret);
        drop(vault);
        let vault = Vault::open(root.path()).unwrap();
        assert!(vault.save_smsbower(true, "", None, "dr", "usa", 0.13).unwrap().has_api_key);
        assert_eq!(vault.settings().unwrap().smsbower.api_key, secret);
        assert!(!vault.save_smsbower(false, "", Some(""), "dr", "usa", 0.13).unwrap().has_api_key);
        assert!(vault.settings().unwrap().smsbower.api_key.is_empty());
    }

    #[test]
    fn export_text_keeps_raw_totp_and_blank_missing_fields() {
        let root = tempfile::tempdir().unwrap();
        let mut vault = Vault::open(root.path()).unwrap();
        let existing = vault.upsert(CredentialUpsertInput {
            platform: "codex".into(), email: "first@example.com".into(),
            password: Some("p@ss:word".into()), totp_secret: Some("JBSWY3DPEHPK3PXP".into()), ..Default::default()
        }).unwrap();
        let second = vault.upsert(CredentialUpsertInput {
            platform: "codex".into(), email: "second@example.com".into(), ..Default::default()
        }).unwrap();
        let expected = "账户：first@example.com\n密码：p@ss:word\n2FA：JBSWY3DPEHPK3PXP\n\n账户：second@example.com\n密码：\n2FA：";
        assert_eq!(vault.export_text(Some(&[existing.id.clone(), second.id.clone()]), None, None).unwrap(), expected);
        let exported = vault.export_text(None, None, None).unwrap();
        assert!(exported.contains("账户：first@example.com\n密码：p@ss:word\n2FA：JBSWY3DPEHPK3PXP"));
        assert_eq!(vault.export_text(Some(&[existing.id.clone(), second.id.clone()]), Some("ignored"), Some("ignored")).unwrap(), expected);
        assert!(vault.export_text(Some(&[]), None, None).unwrap().is_empty());
        let filtered = vault.export_text(None, Some("codex"), Some("second@example.com")).unwrap();
        assert_eq!(filtered, "账户：second@example.com\n密码：\n2FA：");
        assert_eq!(vault.export_text(None, Some("zed"), None).unwrap(), "");
        assert!(vault.export_text(Some(&["missing-id".into()]), None, None).is_err());
        mfa_vault_store::seed_saved_totp_at(root.path(), "OpenAI: SECOND@example.com", "MZXW6YTBOI======").unwrap();
        let reopened = Vault::open(root.path()).unwrap();
        assert!(reopened.export_text(None, Some("codex"), Some("second@example.com")).unwrap().ends_with("2FA：MZXW6YTBOI======"));
        assert_not_in_db(root.path(), &["p@ss:word", "JBSWY3DPEHPK3PXP"]);
    }

    #[test]
    fn smsbower_options_validate_and_survive_reopen() {
        for (service, country, price) in [("", "usa", 0.13), ("dr", "", 0.13), ("dr", "france", 0.0), ("dr", "france", f64::NAN), ("dr", "france", f64::INFINITY)] {
            let root = tempfile::tempdir().unwrap();
            let vault = Vault::open(root.path()).unwrap();
            assert!(vault.save_smsbower(true, "", None, service, country, price).is_err());
        }
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::open(root.path()).unwrap();
        let saved = vault.save_smsbower(true, "", Some("secret-key"), "tg", "法国", 0.37).unwrap();
        assert_eq!((saved.service.as_str(), saved.country.as_str(), saved.max_price), ("tg", "法国", 0.37));
        drop(vault);
        let vault = Vault::open(root.path()).unwrap();
        let stored = vault.settings().unwrap().smsbower;
        assert_eq!((stored.service.as_str(), stored.country.as_str(), stored.max_price), ("tg", "法国", 0.37));
    }

    #[test]
    fn batch_import_preserves_group_and_returns_each_credential_id() {
        let root = tempfile::tempdir().unwrap();
        let mut vault = Vault::open(root.path()).unwrap();
        let imported = vault.batch_import("codex", "alice@example.com----a\nbob@example.com----b", Some(" Work ".into())).unwrap();
        assert_eq!(imported.credential_ids.len(), 2);
        assert_eq!(imported.imported, 2);
        for id in &imported.credential_ids {
            assert_eq!(vault.record(id).unwrap().unwrap().target_group_name.as_deref(), Some("Work"));
        }
        let update = vault.batch_import("codex", "alice@example.com----new", None).unwrap();
        assert_eq!(update.updated, 1);
        assert_eq!(update.credential_ids, vec![imported.credential_ids[0].clone()]);
        assert_eq!(
            vault.record(&update.credential_ids[0]).unwrap().unwrap().target_group_name.as_deref(),
            Some("Work")
        );
        let path = root.path().join(DB_FILE);
        drop(vault);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("
            ALTER TABLE credential_records RENAME TO records_v2;
            CREATE TABLE credential_records (
                id TEXT PRIMARY KEY, platform TEXT NOT NULL, email_normalized TEXT NOT NULL,
                email_display TEXT NOT NULL, linked_account_id TEXT,
                has_password INTEGER NOT NULL DEFAULT 0, has_totp INTEGER NOT NULL DEFAULT 0,
                code_fetcher_configured INTEGER NOT NULL DEFAULT 0, code_fetcher_type TEXT,
                remark TEXT, ciphertext TEXT NOT NULL, last_relogin_at INTEGER,
                last_relogin_status TEXT, last_relogin_error TEXT,
                created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
                UNIQUE(platform, email_normalized)
            );
            INSERT INTO credential_records SELECT id,platform,email_normalized,email_display,linked_account_id,has_password,has_totp,code_fetcher_configured,code_fetcher_type,remark,ciphertext,last_relogin_at,last_relogin_status,last_relogin_error,created_at,updated_at FROM records_v2;
            DROP TABLE records_v2;
            PRAGMA user_version=1;").unwrap();
        drop(conn);
        let vault = Vault::open(root.path()).unwrap();
        let version: u32 = vault.conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version, 3);
        let migrated = vault.record(&update.credential_ids[0]).unwrap().unwrap();
        assert_eq!(migrated.email, "alice@example.com");
        assert_eq!(migrated.target_group_name, None);
        assert_eq!(migrated.last_check_status, None);
        assert_eq!(migrated.last_check_error, None);
        assert_eq!(migrated.last_checked_at, None);
        assert_eq!(migrated.confirmed_check_status, None);
    }

    #[test]
    fn upsert_changes_preserves_and_clears_target_group() {
        let root = tempfile::tempdir().unwrap();
        let mut vault = Vault::open(root.path()).unwrap();
        let mut draft = input("alice@example.com", None, None);
        draft.target_group_name = Some("Old".into());
        let id = vault.upsert(draft).unwrap().id;
        for (group, expected) in [(Some(" Work "), Some("Work")), (None, Some("Work")), (Some(""), None)] {
            let mut edit = input("alice@example.com", None, None);
            edit.id = Some(id.clone());
            edit.target_group_name = group.map(str::to_owned);
            vault.upsert(edit).unwrap();
            assert_eq!(vault.record(&id).unwrap().unwrap().target_group_name.as_deref(), expected);
        }
    }

    #[test]
    fn group_updates_persist_and_clearing_removes_membership() {
        let root = tempfile::tempdir().unwrap();
        let mut vault = Vault::open(root.path()).unwrap();
        let record = vault.upsert(input("alice@example.com", None, None)).unwrap();
        vault.update_target_group(&record.id, Some("  Work  ")).unwrap();
        assert_eq!(vault.record(&record.id).unwrap().unwrap().target_group_name.as_deref(), Some("Work"));
        vault.update_target_group(&record.id, Some("   ")).unwrap();
        assert_eq!(vault.record(&record.id).unwrap().unwrap().target_group_name, None);
    }

    #[test]
    fn failed_probe_preserves_confirmed_status_and_records_error_time() {
        let root = tempfile::tempdir().unwrap();
        let mut vault = Vault::open(root.path()).unwrap();
        let record = vault.upsert(input("alice@example.com", None, None)).unwrap();
        vault.record_status_check(&record.id, "banned", Some("account_deactivated"), 100).unwrap();
        let banned = vault.record(&record.id).unwrap().unwrap();
        assert_eq!(banned.last_check_status.as_deref(), Some("banned"));
        assert_eq!(banned.confirmed_check_status.as_deref(), Some("banned"));
        assert_eq!(combine_account_status(&banned, "normal"), "banned");

        vault.record_status_check(&record.id, "check_failed", Some("proxy timeout"), 200).unwrap();
        let failed = vault.record(&record.id).unwrap().unwrap();
        assert_eq!(failed.last_check_status.as_deref(), Some("check_failed"));
        assert_eq!(failed.confirmed_check_status.as_deref(), Some("banned"));
        assert_eq!(failed.last_check_error.as_deref(), Some("proxy timeout"));
        assert_eq!(failed.last_checked_at, Some(200));
        assert_eq!(combine_account_status(&failed, "normal"), "banned");

        vault.record_status_check(&record.id, "normal", None, 300).unwrap();
        let normal = vault.record(&record.id).unwrap().unwrap();
        assert_eq!(normal.last_check_status.as_deref(), Some("normal"));
        assert_eq!(normal.confirmed_check_status.as_deref(), Some("normal"));
        assert_eq!(normal.last_check_error, None);
        assert_eq!(combine_account_status(&normal, "normal"), "normal");
        assert_eq!(combine_account_status(&normal, "offline"), "offline");
    }

    #[test]
    fn a_pending_writeback_is_encrypted_retried_and_removed_transactionally() {
        let root = tempfile::tempdir().unwrap();
        let mut vault = Vault::open(root.path()).unwrap();
        let record = vault
            .upsert(input("alice@example.com", None, None))
            .unwrap();
        let payload = PendingTokens {
            credential_id: record.id.clone(),
            target_group_name: Some("Test group".into()),
            tokens: CodexTokens {
                id_token: "example-id-token".into(),
                access_token: "example-access-token".into(),
                refresh_token: Some("example-refresh-token".into()),
            },
            expected_generation: Some(2),
            proxy_url: Some("http://proxy-user:proxy-password@localhost:1432".into()),
            saved_account_id: None,
        };
        let id = vault
            .insert_pending("codex", Some("codex-account"), &record.email, &payload)
            .unwrap();
        assert_eq!(vault.pending_count().unwrap(), 1);
        assert!(vault.pending_targets().unwrap().contains("codex-account"));
        assert_eq!(vault.retryable_pending_ids(false, 0).unwrap(), [id.clone()]);
        assert_not_in_db(
            root.path(),
            &[
                "example-id-token",
                "example-access-token",
                "example-refresh-token",
                "proxy-password",
            ],
        );
        vault.fail_pending(&id, "safe failure").unwrap();
        assert!(vault.retryable_pending_ids(false, 0).unwrap().is_empty());
        assert_eq!(vault.retryable_pending_ids(true, 0).unwrap(), [id.clone()]);
        drop(vault);
        let mut vault = Vault::open(root.path()).unwrap();
        let mut entry = vault.pending(id.clone()).unwrap();
        assert_eq!(
            entry.payload.tokens.access_token,
            payload.tokens.access_token
        );
        assert_eq!(entry.payload.expected_generation, Some(2));
        assert_eq!(vault.pending(id.clone()).unwrap().payload.target_group_name.as_deref(), Some("Test group"));
        entry.payload.saved_account_id = Some("codex-account".into());
        vault.save_pending_progress(&entry).unwrap();
        assert_eq!(
            vault.pending(id.clone()).unwrap().payload.saved_account_id,
            Some("codex-account".into())
        );
        vault.finish_pending(&entry, "codex-account").unwrap();
        assert_eq!(vault.pending_count().unwrap(), 0);
        assert!(vault.pending(id).is_err());
        let record = vault.record(&record.id).unwrap().unwrap();
        assert_eq!(record.linked_account_id.as_deref(), Some("codex-account"));
        assert_eq!(record.last_relogin_status.as_deref(), Some("succeeded"));
    }

    #[test]
    fn mfa_fallback_is_read_only_and_vault_secret_has_precedence() {
        let root = tempfile::tempdir().unwrap();
        let mut vault = Vault::open(root.path()).unwrap();
        let record = vault
            .upsert(input("alice@example.com", Some(PASSWORD), None))
            .unwrap();
        assert_eq!(vault.list(None, None).unwrap()[0].totp_source, "none");
        let path = root.path().join("mfa_vault.sqlite");
        assert!(!path.exists());
        mfa_vault_store::seed_saved_totp_at(root.path(), "OpenAI: ALICE@example.com", SECRET)
            .unwrap();
        let original_mfa = std::fs::read(&path).unwrap();
        let rows = vault.list(Some("codex"), None).unwrap();
        assert!(rows[0].has_totp);
        assert_eq!(rows[0].totp_source, "mfa_vault");
        assert_eq!(vault.copy_secret(&record.id, "totp").unwrap(), SECRET);
        assert_eq!(vault.get_totp_code(&record.id).unwrap().code.len(), 6);
        assert_eq!(
            vault
                .sync_totp_from_mfa_vault(Some("codex"))
                .unwrap()
                .matched,
            1
        );
        assert_eq!(
            vault.record(&record.id).unwrap().unwrap().totp_source,
            "none"
        );

        let override_secret = "MZXW6YTBOI";
        let updated = vault
            .upsert(input("alice@example.com", None, Some(override_secret)))
            .unwrap();
        assert_eq!(updated.totp_source, "vault");
        assert_eq!(
            vault.copy_secret(&record.id, "totp").unwrap(),
            override_secret
        );
        let sync = vault.sync_totp_from_mfa_vault(None).unwrap();
        assert_eq!(
            (sync.matched, sync.already_configured, sync.unmatched),
            (0, 1, 0)
        );
        assert_eq!(original_mfa, std::fs::read(path).unwrap());
        assert_not_in_db(root.path(), &[SECRET, override_secret, PASSWORD]);
    }

    #[test]
    fn daemon_settings_are_persisted() {
        let root = tempfile::tempdir().unwrap();
        let vault = Vault::open(root.path()).unwrap();
        let defaults = vault.settings().unwrap();
        assert!(defaults.daemon_enabled);
        assert_eq!(defaults.scan_interval_seconds, 60);
        assert_eq!(defaults.failure_cooldown_seconds, 900);
        vault.set_daemon_enabled(false).unwrap();
        drop(vault);
        assert!(
            !Vault::open(root.path())
                .unwrap()
                .settings()
                .unwrap()
                .daemon_enabled
        );
    }
}
