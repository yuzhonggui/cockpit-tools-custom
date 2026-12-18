use tauri::{AppHandle, Emitter, Manager, WebviewWindow};
use tauri_plugin_clipboard_manager::ClipboardExt;

use crate::modules::{
    account_groups_store,
    codex_account,
    credential_vault::{
        with_vault, CredentialBatchImportResult, CredentialRecordSummary, CredentialUpsertInput,
        MfaSyncResult, TotpCodePreview, Vault,
    },
    relogin_driver_codex::{self, HELPER_WINDOW_LABEL},
    relogin_queue::{self, ReloginDaemonSnapshot},
};

fn require_main(window: &WebviewWindow) -> Result<(), String> {
    if window.label() != "main" {
        return Err("该命令只能从应用主窗口调用".into());
    }
    require_local_origin(window)
}

fn require_relogin_helper_or_main(window: &WebviewWindow) -> Result<(), String> {
    if window.label() != HELPER_WINDOW_LABEL {
        return require_main(window);
    }
    require_local_origin(window)
}

fn active_credential_id() -> Result<String, String> {
    let state = relogin_queue::get_state()?;
    state
        .queue
        .into_iter()
        .find(|item| Some(&item.id) == state.active_item_id.as_ref() && item.platform == "codex")
        .and_then(|item| item.credential_id)
        .ok_or_else(|| "没有活跃的重登凭据".into())
}

fn require_local_origin(window: &WebviewWindow) -> Result<(), String> {
    let url = window.url().map_err(|_| "无法验证命令来源")?;
    let app_origin = (matches!(url.scheme(), "http" | "https")
        && url.host_str() == Some("tauri.localhost")
        && url.port().is_none())
        || (url.scheme() == "tauri" && url.host_str() == Some("localhost"));
    let dev_origin = tauri::is_dev()
        && window
            .app_handle()
            .config()
            .build
            .dev_url
            .as_ref()
            .is_some_and(|dev| url.origin() == dev.origin());
    if !app_origin && !dev_origin {
        return Err("该命令只能从应用本地页面调用".into());
    }
    Ok(())
}

#[tauri::command]
pub async fn credential_vault_list(
    window: WebviewWindow,
    platform: Option<String>,
    query: Option<String>,
) -> Result<Vec<CredentialRecordSummary>, String> {
    require_relogin_helper_or_main(&window)?;
    let helper = window.label() == HELPER_WINDOW_LABEL;
    tauri::async_runtime::spawn_blocking(move || {
        if helper {
            let id = active_credential_id()?;
            return Ok(Vault::open_current()?
                .list(Some("codex"), query.as_deref())?
                .into_iter()
                .filter(|r| r.id == id)
                .collect());
        }
        let mut records = Vault::open_current()?.list(platform.as_deref(), query.as_deref())?;
        let accounts = if records.iter().any(|record| record.platform == "codex") {
            codex_account::list_accounts_checked().ok()
        } else {
            None
        };
        for record in &mut records {
            let derived = if record.platform == "codex" {
                accounts
                    .as_ref()
                    .map(|accounts| relogin_queue::credential_account_status(record, accounts))
                    .unwrap_or("unlinked")
            } else {
                if record.linked_account_id.is_none() { "unlinked" } else { "normal" }
            };
            record.account_status = Some(crate::modules::credential_vault::combine_account_status(record, derived));
        }
        Ok(records)
    })
    .await
    .map_err(|_| "凭据库读取任务失败")?
}

#[tauri::command]
pub async fn credential_vault_upsert(
    window: WebviewWindow,
    app: AppHandle,
    input: CredentialUpsertInput,
) -> Result<CredentialRecordSummary, String> {
    require_main(&window)?;
    let (result, changed) = with_vault(move |v| {
        let mut changed = false;
        let record = v.upsert_with_group_sync(input, |record| {
            let accounts = codex_account::list_accounts_checked()?;
            if let Some(account) = crate::modules::credential_vault::linked_codex_oauth(record, &accounts) {
                sync_codex_group(&account.id, record.target_group_name.as_deref())?;
                changed = true;
            }
            Ok(())
        })?;
        Ok((record, changed))
    }).await?;
    if changed {
        notify_codex_groups_changed(&app);
    }
    relogin_queue::notify_changed(&app);
    Ok(result)
}

#[tauri::command]
pub async fn credential_vault_batch_import(
    window: WebviewWindow,
    app: AppHandle,
    platform: String,
    raw_text: String,
    target_group_name: Option<String>,
    auto_relogin: Option<bool>,
) -> Result<CredentialBatchImportResult, String> {
    require_main(&window)?;
    if target_group_name.is_some() && platform.trim().to_ascii_lowercase() != "codex" {
        return Err("仅 Codex 凭据支持目标分组".into());
    }
    if auto_relogin.unwrap_or(false)
        && platform.trim().to_ascii_lowercase() != "codex"
    {
        return Err("仅 Codex 凭据支持自动登录".into());
    }
    let result = with_vault(move |v| v.batch_import(&platform, &raw_text, target_group_name)).await?;
    if auto_relogin.unwrap_or(false) && !result.credential_ids.is_empty() {
        relogin_queue::trigger_now(&app, result.credential_ids.clone()).await?;
    } else {
        relogin_queue::notify_changed(&app);
    }
    Ok(result)
}

#[tauri::command]
pub async fn credential_vault_delete(
    window: WebviewWindow,
    app: AppHandle,
    ids: Vec<String>,
) -> Result<usize, String> {
    require_main(&window)?;
    let (deleted, ids) = with_vault(move |v| Ok((v.delete(&ids)?, ids))).await?;
    relogin_queue::credentials_deleted(&app, &ids);
    Ok(deleted)
}

#[tauri::command]
pub async fn credential_vault_sync_from_mfa(
    window: WebviewWindow,
    platform: Option<String>,
) -> Result<MfaSyncResult, String> {
    require_main(&window)?;
    with_vault(move |v| v.sync_totp_from_mfa_vault(platform.as_deref())).await
}

#[tauri::command]
pub async fn credential_vault_get_totp_code(
    window: WebviewWindow,
    id: String,
) -> Result<TotpCodePreview, String> {
    require_relogin_helper_or_main(&window)?;
    if window.label() != "main" && active_credential_id()? != id {
        return Err("重登任务已变更".into());
    }
    with_vault(move |v| v.get_totp_code(&id)).await
}

#[tauri::command]
pub async fn credential_vault_export_credentials(
    window: WebviewWindow,
    ids: Option<Vec<String>>,
    platform: Option<String>,
    query: Option<String>,
) -> Result<String, String> {
    require_main(&window)?;
    tauri::async_runtime::spawn_blocking(move || {
        Vault::open_current()?.export_text(ids.as_deref(), platform.as_deref(), query.as_deref())
    }).await.map_err(|_| "凭据导出任务失败".to_string())?
}

#[tauri::command]
pub async fn credential_vault_check_account_status(
    window: WebviewWindow,
    ids: Option<Vec<String>>,
) -> Result<crate::modules::credential_vault::CredentialCheckSummary, String> {
    require_main(&window)?;
    crate::modules::credential_vault::check_credentials_status(ids).await
}

fn sync_codex_group(account_id: &str, group: Option<&str>) -> Result<(), String> {
    let groups = account_groups_store::store(account_groups_store::CODEX)?;
    match group {
        Some(name) => groups.assign_member(account_id, name, |sort_order| {
            serde_json::json!({
                "id": format!("cgrp_{}", uuid::Uuid::new_v4().simple()),
                "name": name,
                "sortOrder": sort_order,
                "accountIds": [account_id],
                "createdAt": chrono::Utc::now().timestamp_millis(),
                "quotaAutoRefreshMinutes": serde_json::Value::Null,
            })
        }),
        None => groups.remove_member(account_id),
    }
}

fn notify_codex_groups_changed(app: &AppHandle) {
    let payload = serde_json::json!({"platformId": "codex", "reason": "credential-group"});
    let _ = app.emit("codex:account-groups-changed", ());
    let _ = app.emit("accounts-changed", &payload);
    let _ = app.emit("accounts:changed", &payload);
}

/// Move selected credentials to one named group. Linked local Codex OAuth
/// accounts are switched to the same group in the shared account-group store.
#[tauri::command]
pub async fn credential_vault_move_to_group(
    window: WebviewWindow,
    app: AppHandle,
    ids: Vec<String>,
    group_name: Option<String>,
) -> Result<usize, String> {
    require_main(&window)?;
    if ids.is_empty() { return Ok(0); }
    let group = group_name.map(|value| value.trim().to_owned()).filter(|value| !value.is_empty());
    if group.as_ref().is_some_and(|name| name.chars().count() > 80 || name.chars().any(char::is_control)) {
        return Err("分组名称无效".into());
    }
    let count = with_vault(move |vault| {
        let records = ids.iter().map(|id| vault.record(id)).collect::<Result<Vec<_>, _>>()?
            .into_iter().flatten().collect::<Vec<_>>();
        if records.is_empty() { return Ok(0); }
        let accounts = if records.iter().any(|record| record.platform == "codex") {
            codex_account::list_accounts_checked()?
        } else {
            Vec::new()
        };
        for record in &records {
            if record.platform == "codex" {
                if let Some(account) = crate::modules::credential_vault::linked_codex_oauth(record, &accounts) {
                    sync_codex_group(&account.id, group.as_deref())?;
                }
            }
            vault.update_target_group(&record.id, group.as_deref())?;
        }
        Ok(records.len())
    }).await?;
    if count > 0 {
        notify_codex_groups_changed(&app);
    }
    Ok(count)
}

#[tauri::command]
pub async fn credential_vault_copy_secret(
    window: WebviewWindow,
    id: String,
    field: String,
) -> Result<String, String> {
    require_relogin_helper_or_main(&window)?;
    if window.label() != "main" {
        if field != "password" || active_credential_id()? != id {
            return Err("无效的重登凭据请求".into());
        }
        let target = id.clone();
        let password = with_vault(move |v| v.copy_secret(&target, &field)).await?;
        return tauri::async_runtime::spawn_blocking(move || {
            if active_credential_id()? != id {
                return Err("重登任务已变更".into());
            }
            window
                .clipboard()
                .write_text(password)
                .map_err(|_| "无法写入剪贴板")?;
            Ok(String::new())
        })
        .await
        .map_err(|_| "剪贴板任务失败")?;
    }
    with_vault(move |v| v.copy_secret(&id, &field)).await
}

#[tauri::command]
pub async fn relogin_queue_get_state(
    window: WebviewWindow,
) -> Result<ReloginDaemonSnapshot, String> {
    require_relogin_helper_or_main(&window)?;
    relogin_queue::get_state()
}

#[tauri::command]
pub async fn relogin_queue_set_daemon_enabled(
    window: WebviewWindow,
    app: AppHandle,
    enabled: bool,
) -> Result<ReloginDaemonSnapshot, String> {
    require_main(&window)?;
    relogin_queue::set_daemon_enabled(&app, enabled).await
}

#[tauri::command]
pub async fn relogin_queue_scan_now(
    window: WebviewWindow,
    app: AppHandle,
) -> Result<ReloginDaemonSnapshot, String> {
    require_main(&window)?;
    relogin_queue::scan_now(&app).await
}

#[tauri::command]
pub async fn relogin_queue_trigger_now(
    window: WebviewWindow,
    app: AppHandle,
    credential_ids: Vec<String>,
) -> Result<ReloginDaemonSnapshot, String> {
    require_main(&window)?;
    relogin_queue::trigger_now(&app, credential_ids).await
}

#[tauri::command]
pub async fn relogin_queue_trigger_logout_then_relogin(
    window: WebviewWindow,
    app: AppHandle,
    credential_id: String,
) -> Result<ReloginDaemonSnapshot, String> {
    require_main(&window)?;
    relogin_queue::trigger_logout_then_relogin(&app, credential_id).await
}

#[tauri::command]
pub async fn relogin_queue_confirm_logout_complete(
    window: WebviewWindow,
    app: AppHandle,
) -> Result<ReloginDaemonSnapshot, String> {
    require_relogin_helper_or_main(&window)?;
    relogin_queue::confirm_logout_complete(&app)
}

#[tauri::command]
pub async fn relogin_queue_remove_item(
    window: WebviewWindow,
    app: AppHandle,
    item_id: String,
) -> Result<ReloginDaemonSnapshot, String> {
    require_main(&window)?;
    relogin_queue::remove_item(&app, &item_id).await
}

#[tauri::command]
pub async fn relogin_queue_focus_window(
    window: WebviewWindow,
    app: AppHandle,
) -> Result<(), String> {
    require_relogin_helper_or_main(&window)?;
    relogin_queue::focus_window(&app).await
}

#[tauri::command]
pub async fn relogin_queue_cancel_active(
    window: WebviewWindow,
    app: AppHandle,
) -> Result<ReloginDaemonSnapshot, String> {
    require_relogin_helper_or_main(&window)?;
    relogin_queue::cancel_active(&app)
}

#[tauri::command]
pub async fn relogin_queue_flush_writebacks(
    window: WebviewWindow,
    app: AppHandle,
) -> Result<ReloginDaemonSnapshot, String> {
    require_main(&window)?;
    relogin_queue::flush_writebacks(&app).await
}

/// 登录窗口内的自动填充脚本在遇到需要人工处理的页面时调用本命令。
#[tauri::command]
pub async fn codex_relogin_auto_event(
    window: WebviewWindow,
    app: AppHandle,
    kind: String,
    url: String,
    attempt: Option<u64>,
) -> Result<(), String> {
    if window.label() != "credential-relogin-codex" {
        return Err("当前窗口不允许上报重登事件".into());
    }
    relogin_driver_codex::record_auto_login_event_for_attempt(&app, &kind, &url, attempt);
    Ok(())
}

/// 人工接管完成后，恢复窗口内自动填充脚本并让队列回到运行中。
#[tauri::command]
pub async fn codex_relogin_resume_manual(
    window: WebviewWindow,
    app: AppHandle,
) -> Result<(), String> {
    require_relogin_helper_or_main(&window)?;
    relogin_driver_codex::resume_auto_login(&app);
    Ok(())
}
