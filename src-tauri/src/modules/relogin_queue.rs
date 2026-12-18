use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, LazyLock, Mutex, MutexGuard,
    },
    time::Duration,
};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::{
    codex_account, codex_quota,
    credential_vault::{normalize_email, with_vault, CredentialRecordSummary, PendingWriteback},
    logger, relogin_driver_codex,
};
use crate::models::codex::CodexAccount;

const STATE_EVENT: &str = "credential-relogin:state-changed";
const MAX_ATTEMPTS: u32 = 1;
static DAEMON: LazyLock<ReloginDaemon> = LazyLock::new(ReloginDaemon::default);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloginQueueStatus {
    Queued,
    Running,
    WaitingLogoutAll,
    WaitingManual,
    PendingWriteback,
    Succeeded,
    Failed,
    PausedNoCredential,
}

use ReloginQueueStatus::*;

#[derive(Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ReloginQueueItem {
    pub id: String,
    pub platform: String,
    pub account_id: Option<String>,
    pub email: String,
    pub credential_id: Option<String>,
    pub reason: String,
    pub status: ReloginQueueStatus,
    pub logout_before_relogin: bool,
    pub manual_hint: Option<String>,
    pub attempts: u32,
    pub max_attempts: u32,
    pub next_retry_at: Option<i64>,
    pub enqueued_at: i64,
    pub updated_at: i64,
    pub last_error: Option<String>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ReloginDaemonSnapshot {
    pub daemon_enabled: bool,
    pub state_badge: &'static str,
    pub pending_writeback_count: usize,
    pub active_item_id: Option<String>,
    pub last_scan_at: Option<i64>,
    pub queue: Vec<ReloginQueueItem>,
}

#[derive(Default)]
struct ReloginDaemon {
    started: AtomicBool,
    notify: Notify,
    maintenance: tokio::sync::Mutex<()>,
    state: Mutex<QueueState>,
}

#[derive(Default)]
struct QueueState {
    daemon_enabled: bool,
    pending_writeback_count: usize,
    last_emitted: Option<ReloginDaemonSnapshot>,
    queue: Vec<QueueEntry>,
    active: Option<ActiveRelogin>,
    last_scan_at: Option<i64>,
    suppressed: HashMap<String, i64>,
}

struct QueueEntry {
    item: ReloginQueueItem,
    manual: bool,
}

struct ActiveRelogin {
    id: String,
    cancel: CancellationToken,
    logout_confirmed: Arc<Notify>,
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn signal(text: &str, codes: &[&str]) -> bool {
    text.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
        .any(|word| codes.iter().any(|code| word.eq_ignore_ascii_case(code)))
}

fn transient(text: &str) -> bool {
    const CODES: &[&str] = &[
        "429",
        "rate_limit_exceeded",
        "rate_limited",
        "rate_limit",
        "too_many_requests",
        "insufficient_quota",
        "quota_exceeded",
        "quota_exhausted",
        "usage_limit_reached",
        "usage_limit_exceeded",
        "unsupported_country_region_territory",
        "unsupported_country_region",
        "connection_timeout",
        "connection_reset",
        "network_error",
        "econnreset",
        "econnrefused",
        "etimedout",
        "enetunreach",
    ];
    let text = text.to_ascii_lowercase();
    signal(&text, CODES)
        || codex_quota::is_local_proxy_error(&text.to_ascii_uppercase())
        || [
            "rate limit",
            "too many requests",
            "quota exhausted",
            "quota exceeded",
            "usage limit",
            "timed out",
            "timeout",
            "network error",
            "connection error",
            "connection refused",
            "connection reset",
            "error sending request",
            "failed to connect",
            "network is unreachable",
            "proxy error",
            "unsupported country",
            "region is not supported",
            "当前网络地区不支持",
            "配额耗尽",
            "网络错误",
            "连接超时",
            "请求超时",
            "限流",
        ]
        .iter()
        .any(|pattern| text.contains(pattern))
}

pub(super) fn is_oauth_account(account: &CodexAccount) -> bool {
    !account.is_api_key_auth()
        && !account.is_agent_identity_auth()
        && !account.is_web_session_auth()
}

pub(crate) fn credential_account_status(
    record: &CredentialRecordSummary,
    accounts: &[CodexAccount],
) -> &'static str {
    let email = normalize_email(&record.email);
    let mut candidates = accounts.iter().filter(|account| {
        is_oauth_account(account)
            && normalize_email(&account.email) == email
            && record
                .linked_account_id
                .as_ref()
                .map_or(true, |id| id == &account.id)
    });
    match (candidates.next(), candidates.next()) {
        (Some(account), None) if offline_reason(account).is_some() => "offline",
        (Some(_), None) => "normal",
        _ => "unlinked",
    }
}

pub(crate) fn offline_reason(account: &CodexAccount) -> Option<&'static str> {
    if !is_oauth_account(account) || account.reauth_reason.as_deref().is_some_and(transient) {
        return None;
    }
    let error = account.quota_error.as_ref();
    if error.is_some_and(|error| {
        error.code.as_deref().is_some_and(transient) || transient(&error.message)
    }) {
        return None;
    }
    if codex_account::account_has_known_access_token_revocation(account)
        || error.is_some_and(codex_account::quota_error_indicates_expired_oauth)
    {
        return Some("oauth_token_invalid");
    }
    account.requires_reauth.then_some("requires_reauth")
}

fn credential_for_account<'a>(
    records: &'a [CredentialRecordSummary],
    account: &CodexAccount,
) -> Option<&'a CredentialRecordSummary> {
    let email = normalize_email(&account.email);
    records
        .iter()
        .find(|record| {
            record.linked_account_id.as_deref() == Some(account.id.as_str())
                && normalize_email(&record.email) == email
        })
        .or_else(|| {
            records.iter().find(|record| {
                record.linked_account_id.is_none() && normalize_email(&record.email) == email
            })
        })
}

impl QueueState {
    fn enqueue(&mut self, mut next: ReloginQueueItem, manual: bool) {
        let existing = self.queue.iter_mut().find(|entry| {
            let item = &entry.item;
            item.platform == next.platform
                && match (&item.account_id, &next.account_id) {
                    (Some(left), Some(right)) => left == right,
                    (None, None) => item.credential_id == next.credential_id,
                    _ => item.credential_id.is_some() && item.credential_id == next.credential_id,
                }
        });
        if let Some(existing) = existing {
            if self
                .active
                .as_ref()
                .is_some_and(|active| active.id == existing.item.id)
                || existing.item.status == PendingWriteback
            {
                return;
            }
            if manual || next.status == PendingWriteback {
                next.id.clone_from(&existing.item.id);
                *existing = QueueEntry { item: next, manual };
            } else if existing.item.status == PausedNoCredential && next.status == Queued {
                // Repairing a credential must never reactivate an earlier sign-in request.
                next.id.clone_from(&existing.item.id);
                *existing = QueueEntry {
                    item: next,
                    manual: false,
                };
            } else if !existing.manual {
                existing.item.credential_id = next.credential_id;
                if matches!(existing.item.status, Queued | Failed)
                    && next.status == PausedNoCredential
                {
                    existing.item.set_status(next.status, next.updated_at);
                }
            }
        } else {
            self.queue.push(QueueEntry { item: next, manual });
        }
    }

    fn reconcile(
        &mut self,
        accounts: &[CodexAccount],
        credentials: &[CredentialRecordSummary],
        pending_targets: &HashSet<String>,
        clock: i64,
    ) {
        self.last_scan_at = Some(clock);
        self.suppressed.retain(|_, until| *until > clock);
        let offline: HashSet<_> = accounts
            .iter()
            .filter(|account| offline_reason(account).is_some())
            .map(|account| account.id.as_str())
            .collect();
        self.queue.retain(|entry| {
            let item = &entry.item;
            if self
                .active
                .as_ref()
                .is_some_and(|active| active.id == item.id)
                || item.status == PendingWriteback
            {
                return true;
            }
            if item.status == Succeeded {
                return clock - item.updated_at < 8;
            }
            if entry.manual {
                return item.status != Failed
                    || item
                        .account_id
                        .as_deref()
                        .map_or(true, |id| offline.contains(id));
            }
            item.platform != "codex"
                || item
                    .account_id
                    .as_deref()
                    .is_some_and(|id| offline.contains(id))
        });
        for account in accounts {
            let Some(reason) = offline_reason(account) else {
                continue;
            };
            if self.suppressed.contains_key(&account.id) || pending_targets.contains(&account.id) {
                continue;
            }
            let credential = credential_for_account(credentials, account);
            let status = if credential.is_some() {
                Queued
            } else {
                PausedNoCredential
            };
            let item = ReloginQueueItem::new(
                "codex",
                Some(account.id.clone()),
                account.email.clone(),
                credential.map(|record| record.id.clone()),
                reason,
                status,
                clock,
            );
            self.enqueue(item, false);
        }
    }

    fn claim(
        &mut self,
        pending_targets: &HashSet<String>,
        clock: i64,
    ) -> Option<(ReloginQueueItem, CancellationToken)> {
        if self.active.is_some() {
            return None;
        }
        let index = self
            .queue
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                let item = &entry.item;
                item.platform == "codex"
                    && entry.manual
                    && item.status == Queued
                    && item.credential_id.is_some()
                    && item
                        .account_id
                        .as_ref()
                        .map_or(true, |id| !pending_targets.contains(id))
                    && !pending_targets.contains(&format!("email:{}", normalize_email(&item.email)))
            })
            .min_by_key(|(_, entry)| entry.item.enqueued_at)
            .map(|(index, _)| index)?;
        let item = &mut self.queue[index].item;
        item.attempts += 1;
        item.last_error = None;
        item.next_retry_at = None;
        item.set_status(Running, clock);
        let cancel = CancellationToken::new();
        self.active = Some(ActiveRelogin {
            id: item.id.clone(),
            cancel: cancel.clone(),
            logout_confirmed: Arc::new(Notify::new()),
        });
        Some((item.clone(), cancel))
    }

    fn wait_logout(&mut self, id: &str) -> Option<Arc<Notify>> {
        let active = self.active.as_ref().filter(|a| a.id == id && !a.cancel.is_cancelled())?;
        let item = &mut self.queue.iter_mut().find(|e| e.item.id == id)?.item;
        if !item.logout_before_relogin || item.status != Running {
            return None;
        }
        item.set_status(WaitingLogoutAll, now());
        item.manual_hint = Some("请在安全设置中手动注销所有设备，完成后点击继续。".into());
        Some(active.logout_confirmed.clone())
    }

    fn confirm_logout(&mut self) -> Result<(), String> {
        let active = self.active.as_ref().filter(|a| !a.cancel.is_cancelled())
            .ok_or("当前没有活跃的重登任务")?;
        let entry = self.queue.iter_mut()
            .find(|e| e.item.id == active.id && e.item.status == WaitingLogoutAll)
            .ok_or("当前未等待注销确认")?;
        entry.item.set_status(Running, now());
        active.logout_confirmed.notify_one();
        Ok(())
    }

    fn wait_manual(&mut self, id: &str, hint: &str, clock: i64) {
        if self.active.as_ref().is_some_and(|active| active.id == id) {
            if let Some(entry) = self.queue.iter_mut().find(|entry| entry.item.id == id) {
                if entry.item.status == Running {
                    entry.item.set_status(WaitingManual, clock);
                    entry.item.manual_hint = Some(hint.into());
                }
            }
        }
    }

    fn auto_processing(&mut self, id: &str, hint: &str, clock: i64) {
        if self.active.as_ref().is_some_and(|active| active.id == id) {
            if let Some(entry) = self.queue.iter_mut().find(|entry| entry.item.id == id) {
                if entry.item.status == Running {
                    entry.item.updated_at = clock;
                    entry.item.manual_hint = Some(hint.into());
                }
            }
        }
    }

    /// 人工在窗口完成处理后，把等待人工的重登项恢复为自动运行状态，
    /// 自动填充脚本会继续处理后续页面。
    fn resume_manual(&mut self, id: &str, clock: i64) {
        if self.active.as_ref().is_some_and(|active| active.id == id) {
            if let Some(entry) = self.queue.iter_mut().find(|entry| entry.item.id == id) {
                if entry.item.status == WaitingManual {
                    entry.item.set_status(Running, clock);
                    entry.item.manual_hint = None;
                }
            }
        }
    }

    fn finish(&mut self, id: &str, outcome: relogin_driver_codex::DriverResult, clock: i64) {
        if self.active.take_if(|active| active.id == id).is_none() {
            return;
        }
        if matches!(outcome, relogin_driver_codex::DriverResult::AlreadyHealthy) {
            self.queue.retain(|entry| entry.item.id != id);
            return;
        }
        if let Some(entry) = self.queue.iter_mut().find(|entry| entry.item.id == id) {
            let item = &mut entry.item;
            match outcome {
                relogin_driver_codex::DriverResult::Pending => {
                    item.set_status(PendingWriteback, clock)
                }
                relogin_driver_codex::DriverResult::NoCredential => {
                    item.set_status(PausedNoCredential, clock)
                }
                relogin_driver_codex::DriverResult::AlreadyHealthy => {}
                relogin_driver_codex::DriverResult::Failed(error) => {
                    item.last_error = Some(error);
                    item.set_status(Failed, clock);
                }
            }
        }
    }

    fn changed_snapshot(&mut self) -> Option<ReloginDaemonSnapshot> {
        let next = self.snapshot();
        if self.last_emitted.as_ref().is_some_and(|prev| {
            prev.queue == next.queue
                && prev.active_item_id == next.active_item_id
                && prev.daemon_enabled == next.daemon_enabled
                && prev.state_badge == next.state_badge
                && prev.pending_writeback_count == next.pending_writeback_count
        }) {
            return None;
        }
        self.last_emitted = Some(next.clone());
        Some(next)
    }

    fn snapshot(&self) -> ReloginDaemonSnapshot {
        let daemon_enabled = self.daemon_enabled;
        let pending_writeback_count = self.pending_writeback_count;
        let active_item_id = self.active.as_ref().map(|active| active.id.clone());
        let waiting_manual = self
            .queue
            .iter()
            .any(|entry| entry.item.status == WaitingManual);
        let state_badge = if let Some(id) = &active_item_id {
            match self.queue.iter().find(|e| &e.item.id == id).map(|e| e.item.status) {
                Some(WaitingLogoutAll) => "waiting_logout_all",
                Some(WaitingManual) => "waiting_manual",
                _ => "running",
            }
        } else if waiting_manual {
            "waiting_manual"
        } else if daemon_enabled {
            "idle"
        } else {
            "paused"
        };
        ReloginDaemonSnapshot {
            daemon_enabled,
            state_badge,
            pending_writeback_count,
            active_item_id,
            last_scan_at: self.last_scan_at,
            queue: self.queue.iter().map(|entry| entry.item.clone()).collect(),
        }
    }
}

impl ReloginQueueItem {
    fn new(
        platform: &str,
        account_id: Option<String>,
        email: String,
        credential_id: Option<String>,
        reason: &str,
        status: ReloginQueueStatus,
        clock: i64,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            platform: platform.into(),
            account_id,
            email,
            credential_id,
            reason: reason.into(),
            status,
            logout_before_relogin: false,
            manual_hint: None,
            attempts: 0,
            max_attempts: MAX_ATTEMPTS,
            next_retry_at: None,
            enqueued_at: clock,
            updated_at: clock,
            last_error: None,
        }
    }

    fn set_status(&mut self, status: ReloginQueueStatus, clock: i64) {
        self.status = status;
        self.updated_at = clock;
        self.manual_hint = None;
    }
}

fn state() -> MutexGuard<'static, QueueState> {
    DAEMON
        .state
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

pub(crate) fn get_state() -> Result<ReloginDaemonSnapshot, String> {
    Ok(state().snapshot())
}

fn emit_state(app: &AppHandle) {
    let changed = state().changed_snapshot();
    if let Some(snapshot) = changed {
        let _ = app.emit(STATE_EVENT, &snapshot);
    }
}

pub(crate) fn notify_changed(app: &AppHandle) {
    emit_state(app);
    DAEMON.notify.notify_one();
}

pub(crate) async fn set_daemon_enabled(
    app: &AppHandle,
    enabled: bool,
) -> Result<ReloginDaemonSnapshot, String> {
    let _guard = DAEMON.maintenance.lock().await;
    with_vault(move |v| v.set_daemon_enabled(enabled)).await?;
    state().daemon_enabled = enabled;
    notify_changed(app);
    get_state()
}

async fn scan_accounts() -> Result<Vec<CodexAccount>, String> {
    tauri::async_runtime::spawn_blocking(codex_account::list_accounts_checked)
        .await
        .map_err(|_| "无法扫描 Codex 账号")?
}

async fn flush_inner(app: &AppHandle, force: bool, interval: u64) -> Result<(), String> {
    let ids = with_vault(move |v| v.retryable_pending_ids(force, now() - interval as i64)).await?;
    for id in ids {
        let key = id.clone();
        let result = match with_vault(move |v| Ok(v.pending(key))).await? {
            Ok(mut entry) => {
                // The driver publishes PendingWriteback after inserting the row.
                // Let that transition finish before retrying this credential.
                let active = {
                    let state = state();
                    state.active.as_ref().is_some_and(|active| {
                        state.queue.iter().any(|queued| {
                            queued.item.id == active.id
                                && queued.item.credential_id.as_ref()
                                    == Some(&entry.payload.credential_id)
                        })
                    })
                };
                if active {
                    continue;
                }
                let result = relogin_driver_codex::writeback(app, &mut entry).await;
                if let Err(error) = result {
                    record_writeback_error(&entry, error);
                }
                result
            }
            Err(_) => Err("无法解密待回写令牌"),
        };
        if let Err(error) = result {
            with_vault(move |v| v.fail_pending(&id, error)).await?;
            emit_state(app);
        }
    }
    Ok(())
}

async fn refresh_settings(
    app: &AppHandle,
) -> Result<super::credential_vault::VaultSettings, String> {
    let (settings, count) = with_vault(|v| Ok((v.settings()?, v.pending_count()?))).await?;
    {
        let mut queue = state();
        queue.daemon_enabled = settings.daemon_enabled;
        queue.pending_writeback_count = count;
    }
    emit_state(app);
    Ok(settings)
}

const MIN_SCAN_SECONDS: u64 = 180;

async fn round(app: &AppHandle, scan: bool, force_writebacks: bool) -> Result<u64, String> {
    let _guard = DAEMON.maintenance.lock().await;
    let settings = refresh_settings(app).await?;
    flush_inner(app, force_writebacks, settings.scan_interval_seconds).await?;
    let pending_targets = with_vault(|v| v.pending_targets()).await?;
    if scan || settings.daemon_enabled {
        let accounts = scan_accounts().await?;
        let credentials = with_vault(|v| v.records(Some("codex"), None)).await?;
        state().reconcile(&accounts, &credentials, &pending_targets, now());
    }
    let next = state().claim(&pending_targets, now());
    emit_state(app);
    if let Some((item, cancel)) = next {
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            let outcome = relogin_driver_codex::run(&app, &item, cancel).await;
            let _guard = DAEMON.maintenance.lock().await;
            if let Some(credential_id) = item.credential_id {
                let result: Option<(&str, Option<String>)> = match &outcome {
                    relogin_driver_codex::DriverResult::Pending => {
                        Some(("pending_writeback", None))
                    }
                    relogin_driver_codex::DriverResult::NoCredential => {
                        Some(("paused_no_credential", None))
                    }
                    relogin_driver_codex::DriverResult::Failed(error) => {
                        Some(("failed", Some(error.clone())))
                    }
                    relogin_driver_codex::DriverResult::AlreadyHealthy => None,
                };
                if let Some((status, error)) = result {
                    if with_vault(move |v| v.record_result(&credential_id, status, error.as_deref()))
                        .await
                        .is_err()
                    {
                        logger::log_warn("凭据库无法保存重登状态");
                    }
                }
            }
            if matches!(outcome, relogin_driver_codex::DriverResult::Pending) {
                if let Ok(count) = with_vault(|v| v.pending_count()).await {
                    state().pending_writeback_count = count;
                }
            }
            state().finish(&item.id, outcome, now());
            notify_changed(&app);
        });
    }
    Ok(settings.scan_interval_seconds.max(MIN_SCAN_SECONDS))
}

pub(crate) fn ensure_started(app: AppHandle) {
    if DAEMON.started.swap(true, Ordering::AcqRel) {
        return;
    }
    tauri::async_runtime::spawn(async move {
        {
            let _guard = DAEMON.maintenance.lock().await;
            let _ = refresh_settings(&app).await;
        }
        tokio::time::sleep(Duration::from_secs(4)).await;
        loop {
            let interval = match round(&app, false, false).await {
                Ok(interval) => interval,
                Err(_) => {
                    logger::log_warn("凭据重登守护检查失败，将在下一轮重试");
                    MIN_SCAN_SECONDS
                }
            };
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(interval)) => {}
                _ = DAEMON.notify.notified() => {}
            }
        }
    });
}

pub(crate) async fn scan_now(app: &AppHandle) -> Result<ReloginDaemonSnapshot, String> {
    round(app, true, false).await?;
    get_state()
}

pub(crate) async fn flush_writebacks(app: &AppHandle) -> Result<ReloginDaemonSnapshot, String> {
    round(app, false, true).await?;
    get_state()
}

pub(crate) async fn trigger_now(
    app: &AppHandle,
    ids: Vec<String>,
) -> Result<ReloginDaemonSnapshot, String> {
    trigger(app, ids, false).await
}

pub(crate) async fn trigger_logout_then_relogin(
    app: &AppHandle,
    credential_id: String,
) -> Result<ReloginDaemonSnapshot, String> {
    trigger(app, vec![credential_id], true).await
}

async fn trigger(
    app: &AppHandle,
    ids: Vec<String>,
    logout_before_relogin: bool,
) -> Result<ReloginDaemonSnapshot, String> {
    let _guard = DAEMON.maintenance.lock().await;
    let (credentials, pending) = with_vault(move |vault| {
        let mut credentials = Vec::new();
        for id in ids {
            credentials.push(vault.record(&id)?.ok_or("凭据不存在")?);
        }
        Ok((credentials, vault.pending_targets()?))
    })
    .await?;
    let accounts = if credentials.iter().any(|record| record.platform == "codex") {
        scan_accounts().await?
    } else {
        Vec::new()
    };
    let mut items = Vec::new();
    for record in credentials {
        if logout_before_relogin && record.platform != "codex" {
            return Err("仅支持单个 Codex 凭据".into());
        }
        let mut item = ReloginQueueItem::new(
            &record.platform,
            record.linked_account_id.clone(),
            record.email.clone(),
            Some(record.id),
            "manual_trigger",
            Queued,
            now(),
        );
        item.logout_before_relogin = logout_before_relogin;
        if record.platform != "codex" {
            item.set_status(WaitingManual, now());
            item.manual_hint = Some(format!("请打开 {} 的授权入口完成登录。", record.platform));
        } else if let Some(id) = &record.linked_account_id {
            if !accounts.iter().any(|account| {
                &account.id == id
                    && is_oauth_account(account)
                    && normalize_email(&account.email) == normalize_email(&record.email)
            }) {
                item.set_status(PausedNoCredential, now());
                item.last_error = Some("关联的 Codex OAuth 账号不可用，请核对关联设置".into());
            }
        } else {
            let email = normalize_email(&record.email);
            let mut matches = accounts.iter().filter(|account| {
                is_oauth_account(account) && normalize_email(&account.email) == email
            });
            let first = matches.next();
            if matches.next().is_none() {
                item.account_id = first.map(|account| account.id.clone());
            } else {
                item.set_status(WaitingManual, now());
                item.manual_hint =
                    Some("该邮箱对应多个 Codex 工作区，请先关联需要重新授权的账号。".into());
            }
        }
        if item.platform == "codex"
            && (item
                .account_id
                .as_ref()
                .is_some_and(|id| pending.contains(id))
                || pending.contains(&format!("email:{}", normalize_email(&item.email))))
        {
            return Err("请先处理待回写令牌".into());
        }
        items.push(item);
    }
    {
        let mut queue = state();
        for item in items {
            if let Some(id) = &item.account_id {
                queue.suppressed.remove(id);
            }
            queue.enqueue(item, true);
        }
    }
    notify_changed(app);
    get_state()
}

pub(crate) async fn remove_item(
    app: &AppHandle,
    id: &str,
) -> Result<ReloginDaemonSnapshot, String> {
    let cooldown = with_vault(|v| Ok(v.settings()?.failure_cooldown_seconds)).await?;
    {
        let mut queue = state();
        if queue.active.as_ref().is_some_and(|active| active.id == id) {
            return Err("请先取消正在进行的重登".into());
        }
        if let Some(index) = queue.queue.iter().position(|entry| entry.item.id == id) {
            if queue.queue[index].item.status == PendingWriteback {
                return Err("请先处理待回写令牌".into());
            }
            if let Some(account_id) = queue.queue.remove(index).item.account_id {
                queue.suppressed.insert(account_id, now() + cooldown as i64);
            }
        }
    }
    notify_changed(app);
    get_state()
}

pub(crate) fn cancel_active(app: &AppHandle) -> Result<ReloginDaemonSnapshot, String> {
    if let Some(active) = &state().active {
        active.cancel.cancel();
    }
    emit_state(app);
    get_state()
}

pub(crate) async fn focus_window(app: &AppHandle) -> Result<(), String> {
    relogin_driver_codex::focus_window(app).await
}

pub(super) fn waiting_logout(app: &AppHandle, id: &str) -> Option<Arc<Notify>> {
    let signal = state().wait_logout(id)?;
    emit_state(app);
    Some(signal)
}

pub(crate) fn confirm_logout_complete(app: &AppHandle) -> Result<ReloginDaemonSnapshot, String> {
    state().confirm_logout()?;
    emit_state(app);
    get_state()
}

pub(super) fn waiting_manual(app: &AppHandle, id: &str, hint: &str) {
    state().wait_manual(id, hint, now());
    emit_state(app);
}

/// Used by unattended automation when the active item needs a human: marks the
/// currently running Codex item as WaitingManual with the given hint.
pub(super) fn owns_driver(id: &str) -> bool {
    state().active.as_ref().is_some_and(|active| active.id == id && !active.cancel.is_cancelled())
}

pub(super) fn waiting_manual_any(app: &AppHandle, hint: &str) {
    let cancel = if hint.starts_with("短信接码失败：") {
        let guard = state();
        guard.active.as_ref().map(|active| active.cancel.clone())
    } else { None };
    if let Some(cancel) = cancel {
        // Cancel the driver so the daemon finishes this account, refunds its
        // number, and claims the next eligible queue item.
        waiting_manual_any_with(app, hint, false);
        cancel.cancel();
    } else {
        waiting_manual_any_with(app, hint, true);
    }
}

pub(super) fn waiting_manual_any_with(app: &AppHandle, hint: &str, focus: bool) {
    {
        let mut queue = state();
        let active_id = queue.active.as_ref().map(|active| active.id.clone());
        if let Some(id) = active_id {
            queue.wait_manual(&id, hint, now());
        }
    }
    emit_state(app);
    if focus {
        let handle = app.clone();
        let _ = handle.clone().run_on_main_thread(move || {
            if let Some(window) = handle.get_webview_window("main") { let _ = window.set_focus(); }
        });
    }
}

pub(super) fn auto_processing(app: &AppHandle, id: &str, hint: &str) {
    state().auto_processing(id, hint, now());
    emit_state(app);
}

/// 人工处理完成后恢复自动流程（窗口内仍保留脚本，可继续操作后续页面）。
pub(super) fn resume_manual_any(app: &AppHandle) {
    {
        let mut queue = state();
        let active_id = queue.active.as_ref().map(|active| active.id.clone());
        if let Some(id) = active_id {
            queue.resume_manual(&id, now());
        }
    }
    emit_state(app);
}

fn record_writeback_error(entry: &PendingWriteback, error: &str) {
    let mut state = state();
    let clock = now();
    let credential_id = entry.payload.credential_id.as_str();
    let existing = state.queue.iter_mut().find(|queued| {
        let item = &queued.item;
        item.status == PendingWriteback
            && item.platform == entry.platform
            && item.account_id == entry.account_id
            && item.credential_id.as_deref() == Some(credential_id)
    });
    if let Some(existing) = existing {
        if existing.item.last_error.as_deref() == Some(error) {
            return;
        }
        existing.item.updated_at = clock;
        existing.item.last_error = Some(error.into());
    } else {
        let mut item = ReloginQueueItem::new(
            &entry.platform,
            entry.account_id.clone(),
            entry.email.clone(),
            Some(credential_id.into()),
            "writeback_retry",
            PendingWriteback,
            clock,
        );
        item.last_error = Some(error.into());
        state.enqueue(item, false);
    }
}

pub(super) fn writeback_succeeded(app: &AppHandle, credential_id: &str, account_id: &str) {
    {
        let mut state = state();
        state.pending_writeback_count = state.pending_writeback_count.saturating_sub(1);
        for entry in &mut state.queue {
            let item = &mut entry.item;
            if item.status == PendingWriteback
                && item.credential_id.as_deref() == Some(credential_id)
                && item
                    .account_id
                    .as_deref()
                    .map_or(true, |id| id == account_id)
            {
                item.account_id = Some(account_id.into());
                item.last_error = None;
                item.set_status(Succeeded, now());
            }
        }
    }
    emit_state(app);
}

pub(crate) fn credentials_deleted(app: &AppHandle, ids: &[String]) {
    {
        let mut state = state();
        let active_id = state.active.as_ref().map(|active| active.id.clone());
        let is_deleted = |item: &ReloginQueueItem| {
            item.credential_id
                .as_ref()
                .is_some_and(|id| ids.contains(id))
        };
        if let Some(active) = &state.active {
            if state
                .queue
                .iter()
                .any(|queued| queued.item.id == active.id && is_deleted(&queued.item))
            {
                active.cancel.cancel();
            }
        }
        state.queue.retain(|queued| {
            active_id.as_ref() == Some(&queued.item.id)
                || queued.item.status == PendingWriteback
                || !is_deleted(&queued.item)
        });
    }
    notify_changed(app);
}

#[cfg(test)]
mod tests {
    use super::super::credential_vault::{CredentialUpsertInput, Vault};

    #[test]
    fn scan_clock_does_not_publish_a_new_snapshot() {
        let mut q = QueueState::default();
        q.daemon_enabled = true;
        assert!(q.changed_snapshot().is_some());
        q.reconcile(&[], &[], &HashSet::new(), 42);
        assert!(q.changed_snapshot().is_none());
        assert_eq!(q.snapshot().last_scan_at, Some(42));
        q.pending_writeback_count = 1;
        assert_eq!(q.changed_snapshot().unwrap().pending_writeback_count, 1);
        q.enqueue(eligible("alice"), true);
        assert!(q.changed_snapshot().is_some());
        q.claim(&HashSet::new(), 43);
        assert!(q.changed_snapshot().unwrap().active_item_id.is_some());
        assert!(q.changed_snapshot().is_none());
        q.daemon_enabled = false;
        assert!(q.changed_snapshot().is_some());
    }
    use super::*;
    use crate::models::codex::{
        CodexAgentIdentity, CodexAuthMode, CodexQuotaErrorInfo, CodexTokens,
    };

    #[test]
    fn status_uses_only_unique_oauth_email_matches_or_explicit_links() {
        let root = tempfile::tempdir().unwrap();
        let mut vault = Vault::open(root.path()).unwrap();
        let mut record = vault
            .upsert(CredentialUpsertInput {
                platform: "codex".into(),
                email: "ALICE@EXAMPLE.COM".into(),
                ..Default::default()
            })
            .unwrap();
        let mut alice = account("alice");
        assert_eq!(
            credential_account_status(&record, &[alice.clone()]),
            "normal"
        );
        alice.requires_reauth = true;
        let mut second = alice.clone();
        second.id = "workspace-2".into();
        assert_eq!(
            credential_account_status(&record, &[alice.clone(), second.clone()]),
            "unlinked"
        );
        second.auth_mode = CodexAuthMode::Apikey;
        assert_eq!(
            credential_account_status(&record, &[alice.clone(), second]),
            "offline"
        );
        record.linked_account_id = Some("missing".into());
        assert_eq!(
            credential_account_status(&record, &[alice.clone()]),
            "unlinked"
        );
        record.linked_account_id = Some(alice.id.clone());
        assert_eq!(credential_account_status(&record, &[alice]), "offline");
    }

    fn account(id: &str) -> CodexAccount {
        CodexAccount::new(
            id.into(),
            format!("{id}@example.com"),
            CodexTokens {
                id_token: "sample-id-token".into(),
                access_token: "sample-access-token".into(),
                refresh_token: Some("sample-refresh-token".into()),
            },
        )
    }

    fn error(code: Option<&str>, message: &str) -> Option<CodexQuotaErrorInfo> {
        Some(CodexQuotaErrorInfo {
            code: code.map(str::to_owned),
            message: message.into(),
            timestamp: 1,
        })
    }

    #[test]
    fn detects_only_explicit_oauth_authentication_failures() {
        let mut account = account("alice");
        assert_eq!(offline_reason(&account), None);
        account.requires_reauth = true;
        assert_eq!(offline_reason(&account), Some("requires_reauth"));
        account.reauth_reason =
            Some("HTTP 400, error_code=unsupported_country_region_territory".into());
        assert_eq!(offline_reason(&account), None);
        account.requires_reauth = false;
        account.reauth_reason = None;
        for code in [
            "token_revoked",
            "token_invalidated",
            "refresh_token_invalidated",
            "refresh_token_expired",
            "invalid_grant",
            "invalid_refresh_token",
        ] {
            account.quota_error = error(Some(code), "OAuth failed");
            assert_eq!(
                offline_reason(&account),
                Some("oauth_token_invalid"),
                "{code}"
            );
            account.quota_error = error(None, &format!("OAuth failed: error_code={code}"));
            assert_eq!(
                offline_reason(&account),
                Some("oauth_token_invalid"),
                "{code}"
            );
        }
        for (code, message) in [
            (Some("429"), "invalid_grant in an old response"),
            (Some("insufficient_quota"), "quota exhausted"),
            (Some("unsupported_country_region_territory"), "login error"),
            (None, "proxy connection timed out"),
            (None, "PROXY_RUNTIME_READ_TIMEOUT"),
            (
                None,
                "local proxy error before invalid_grant could be determined",
            ),
            (Some("401"), "authorization failed"),
            (Some("not_invalid_grant"), "unconfirmed failure"),
            (Some("refresh_token_reused"), "a different refresh owner"),
        ] {
            account.quota_error = error(code, message);
            assert_eq!(offline_reason(&account), None, "{message}");
        }
        account.quota_error = error(Some("token_revoked"), "OAuth failed");
        account.auth_mode = CodexAuthMode::Apikey;
        assert_eq!(offline_reason(&account), None);
        account.auth_mode = CodexAuthMode::OAuth;
        account.token_source_mode = "chatgpt_web_session".into();
        assert_eq!(offline_reason(&account), None);
        account.token_source_mode.clear();
        account.agent_identity = Some(CodexAgentIdentity {
            agent_runtime_id: "agent".into(),
            agent_private_key: "sample-private-key".into(),
            task_id: None,
            account_id: "agent-account".into(),
            chatgpt_user_id: "agent-user".into(),
            email: None,
            plan_type: None,
            chatgpt_account_is_fedramp: false,
        });
        assert_eq!(offline_reason(&account), None);
    }

    #[test]
    fn scans_deduplicate_and_drop_healthy_items_and_match_added_credentials() {
        let root = tempfile::tempdir().unwrap();
        let mut vault = Vault::open(root.path()).unwrap();
        let mut accounts = [account("alice"), account("bob")];
        accounts[0].requires_reauth = true;
        let mut queue = QueueState::default();
        let pending = HashSet::new();
        for clock in [1, 2] {
            queue.reconcile(&accounts, &[], &pending, clock);
        }
        assert_eq!(queue.queue.len(), 1);
        assert_eq!(queue.queue[0].item.status, PausedNoCredential);
        let id = queue.queue[0].item.id.clone();
        let record = vault
            .upsert(CredentialUpsertInput {
                platform: "codex".into(),
                email: "  ALICE@Example.com ".into(),
                ..Default::default()
            })
            .unwrap();
        queue.reconcile(&accounts, &[record], &pending, 3);
        assert_eq!(queue.queue.len(), 1);
        assert_eq!(queue.queue[0].item.id, id);
        assert_eq!(queue.queue[0].item.status, Queued);
        assert!(queue.claim(&pending, 3).is_none());
        accounts[0].requires_reauth = false;
        queue.reconcile(&accounts, &[], &pending, 4);
        assert!(queue.queue.is_empty());
        assert_eq!(queue.last_scan_at, Some(4));
    }

    fn eligible(id: &str) -> ReloginQueueItem {
        ReloginQueueItem::new(
            "codex",
            Some(id.into()),
            format!("{id}@example.com"),
            Some(format!("cred-{id}")),
            "requires_reauth",
            Queued,
            10,
        )
    }

    #[tokio::test]
    async fn logout_requires_an_active_request_and_one_confirmation() {
        let mut queue = QueueState::default();
        assert!(queue.confirm_logout().is_err());
        let mut item = eligible("alice");
        assert!(!item.logout_before_relogin);
        item.logout_before_relogin = true;
        queue.enqueue(item, true);
        let (item, cancel) = queue.claim(&HashSet::new(), 11).unwrap();
        assert!(queue.confirm_logout().is_err());
        assert!(queue.wait_logout("other").is_none());
        let signal = queue.wait_logout(&item.id).unwrap();
        assert_eq!(queue.snapshot().state_badge, "waiting_logout_all");
        queue.confirm_logout().unwrap();
        tokio::time::timeout(Duration::from_secs(1), signal.notified()).await.unwrap();
        assert!(queue.confirm_logout().is_err());
        assert_eq!(queue.snapshot().state_badge, "running");
        queue.wait_manual(&item.id, "OAuth", 12);
        assert_eq!(queue.snapshot().state_badge, "waiting_manual");
        cancel.cancel();
        assert!(queue.confirm_logout().is_err());
    }

    #[test]
    fn scans_never_launch_windows_and_explicit_requests_run_once_in_series() {
        use relogin_driver_codex::DriverResult;
        let pending = HashSet::new();
        let mut queue = QueueState::default();
        queue.enqueue(eligible("alice"), false);
        queue.enqueue(eligible("bob"), false);
        assert!(queue.claim(&pending, 10).is_none());
        assert!(queue.snapshot().active_item_id.is_none());
        queue.enqueue(eligible("alice"), true);
        queue.enqueue(eligible("bob"), true);
        let (first, _) = queue.claim(&pending, 10).unwrap();
        assert_eq!(first.account_id.as_deref(), Some("alice"));
        assert_eq!(first.status, Running);
        assert_eq!(first.attempts, 1);
        assert!(queue.claim(&pending, 10).is_none());
        queue.wait_manual(&first.id, "manual login", 11);
        assert_eq!(queue.snapshot().state_badge, "waiting_manual");
        assert_eq!(
            queue.queue[0].item.manual_hint.as_deref(),
            Some("manual login")
        );
        queue.finish(&first.id, DriverResult::Failed("window closed".into()), 12);
        assert_eq!(queue.queue[0].item.status, Failed);
        assert_eq!(queue.queue[0].item.next_retry_at, None);
        let (second, cancel) = queue.claim(&pending, 13).unwrap();
        assert_eq!(second.account_id.as_deref(), Some("bob"));
        cancel.cancel();
        queue.finish(&second.id, DriverResult::Failed("cancelled".into()), 14);
        assert_eq!(queue.queue[1].item.next_retry_at, None);
        assert!(queue.claim(&pending, 10000).is_none());
        queue.enqueue(eligible("alice"), true);
        let (retry, _) = queue.claim(&pending, 10001).unwrap();
        assert_eq!(retry.id, first.id);
        queue.finish(&retry.id, DriverResult::Pending, 10002);
        assert_eq!(queue.queue[0].item.status, PendingWriteback);
        assert!(queue.claim(&pending, 10003).is_none());
    }

    #[test]
    fn sms_failure_records_reason_and_immediately_claims_next_account() {
        use relogin_driver_codex::DriverResult;
        let mut queue = QueueState::default();
        let pending = HashSet::new();
        queue.enqueue(eligible("alice"), true);
        queue.enqueue(eligible("bob"), true);
        let (first, _) = queue.claim(&pending, 10).unwrap();
        assert_eq!(first.account_id.as_deref(), Some("alice"));
        let message = "SMSBower 暂无 <= $0.20 的可用号码（当前报价约 $0.25）";
        queue.finish(&first.id, DriverResult::Failed(message.into()), 11);
        assert_eq!(queue.queue[0].item.status, Failed);
        assert_eq!(queue.queue[0].item.last_error.as_deref(), Some(message));
        let (second, _) = queue.claim(&pending, 11).unwrap();
        assert_eq!(second.account_id.as_deref(), Some("bob"));
        assert_eq!(second.status, Running);
        assert_eq!(queue.snapshot().state_badge, "running");
    }

    #[test]
    fn fixing_missing_credentials_requires_a_new_request() {
        let mut queue = QueueState::default();
        let mut invalid = eligible("alice");
        invalid.set_status(PausedNoCredential, 10);
        queue.enqueue(invalid, true);
        queue.enqueue(eligible("alice"), false);
        assert_eq!(queue.queue[0].item.status, Queued);
        assert!(queue.claim(&HashSet::new(), 11).is_none());
        queue.enqueue(eligible("alice"), true);
        assert!(queue.claim(&HashSet::new(), 12).is_some());
    }

    #[test]
    fn explicit_requests_run_while_paused_and_respect_persisted_pending_targets() {
        let mut queue = QueueState::default();
        queue.enqueue(eligible("alice"), false);
        assert!(queue.claim(&HashSet::new(), 10).is_none());
        queue.enqueue(eligible("alice"), true);
        assert_eq!(queue.queue.len(), 1);
        assert!(queue
            .claim(&HashSet::from(["alice".to_owned()]), 10)
            .is_none());
        let (item, _) = queue.claim(&HashSet::new(), 10).unwrap();
        assert_eq!(item.account_id.as_deref(), Some("alice"));
    }
}
