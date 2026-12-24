use serde::{Deserialize, Serialize};
use std::sync::{atomic::{AtomicU64, Ordering}, Mutex};
use std::time::{Duration, Instant};

use tauri::{
    AppHandle, Emitter, Manager, PhysicalPosition, PhysicalSize, WebviewUrl, WebviewWindowBuilder,
};
use tokio_util::sync::CancellationToken;

use super::{
    account_groups_store, codex_account, codex_oauth, codex_quota,
    credential_vault::{
        generate_totp_code, normalize_email, with_vault, PendingTokens, PendingWriteback,
        ReloginSecrets,
    },
    relogin_queue::{self, ReloginQueueItem},
};

pub(crate) const WINDOW_LABEL: &str = "credential-relogin-codex";
pub(crate) const HELPER_WINDOW_LABEL: &str = "credential-relogin-helper";
const MANUAL_HINT: &str = "请在打开的登录窗口完成登录，授权后将自动回写新令牌。";
const AUTO_HINT: &str = "正在后台自动完成登录；遇到验证、选择工作区或未知页面时会自动弹出窗口交由人工处理。";
const SCRIPT_PUMP_MS: u64 = 900;
const MAX_SMS_ATTEMPTS: u8 = 10;
static GROUP_ID_COUNTER: AtomicU64 = AtomicU64::new(0);
const SCRIPT_POLL_JS: &str = r#"
(function () {
  if (!window.__cockpitAutoState) return JSON.stringify({ stage: 'inert' });
  var report = window.__cockpitAutoPoll ? window.__cockpitAutoPoll() : null;
  return JSON.stringify(report || { stage: 'waiting' });
})();
"#;

pub(super) enum DriverResult {
    Pending,
    NoCredential,
    Failed(String),
    AlreadyHealthy,
}

fn helper_position(
    login: PhysicalPosition<i32>,
    size: PhysicalSize<u32>,
    bar: PhysicalSize<u32>,
    work: &tauri::PhysicalRect<i32, u32>,
    gap: i32,
) -> PhysicalPosition<i32> {
    let left = work.position.x;
    let top = work.position.y;
    let right = left + work.size.width as i32 - bar.width as i32;
    let bottom = top + work.size.height as i32 - bar.height as i32;
    let x = login.x + (size.width as i32 - bar.width as i32) / 2;
    let above = login.y - gap - bar.height as i32;
    let below = login.y + size.height as i32 + gap;
    let y = if above >= top {
        above
    } else if below <= bottom {
        below
    } else {
        top + gap
    };
    PhysicalPosition::new(
        x.clamp(left, right.max(left)),
        y.clamp(top, bottom.max(top)),
    )
}

fn open_helper_window(app: &AppHandle, guided: bool, visible: bool) -> Result<(), tauri::Error> {
    let Some(login) = app.get_webview_window(WINDOW_LABEL) else {
        close_helper_window(app);
        return Ok(());
    };
    let width = if guided { 860.0 } else { 640.0 };
    let pos = login.outer_position()?;
    let size = login.outer_size()?;
    let scale = login.scale_factor()?;
    let monitor = login.current_monitor()?;
    let helper = match app.get_webview_window(HELPER_WINDOW_LABEL) {
        Some(window) => window,
        None => WebviewWindowBuilder::new(
            app,
            HELPER_WINDOW_LABEL,
            WebviewUrl::App("index.html".into()),
        )
        .title("Codex")
        .inner_size(width, 68.0)
        .decorations(false)
        .resizable(false)
        .always_on_top(true)
        .skip_taskbar(true)
        .visible(false)
        .focused(false)
        .shadow(true)
        .build()?,
    };
    if let Some(monitor) = monitor {
        let bar = tauri::LogicalSize::new(width, 68.0).to_physical(scale);
        let gap = (10.0 * scale).round() as i32;
        let work = monitor.work_area();
        let anchor = helper_position(pos, size, bar, work, gap);
        // On short displays reserve space above the form when neither side fits.
        if anchor.y < pos.y + size.height as i32 && anchor.y + bar.height as i32 > pos.y {
            let y = anchor.y + bar.height as i32 + gap;
            let available = work.position.y + work.size.height as i32 - y;
            if available >= (560.0 * scale) as i32 {
                if available < size.height as i32 {
                    login.set_size(PhysicalSize::new(size.width, available as u32))?;
                }
                login.set_position(PhysicalPosition::new(pos.x, y))?;
            }
        }
        helper.set_position(anchor)?;
        helper.set_size(bar)?;
    } else {
        helper.center()?;
    }
    if app.get_webview_window(WINDOW_LABEL).is_none() {
        close_helper_window(app);
        return Ok(());
    }
    if visible {
        helper.show()
    } else {
        Ok(())
    }
}

pub(crate) fn close_helper_window(app: &AppHandle) {
    if let Some(helper) = app.get_webview_window(HELPER_WINDOW_LABEL) {
        let _ = helper.hide();
        if helper.destroy().is_err() {
            crate::modules::logger::log_warn("Codex OAuth helper destroy failed");
        }
    }
}

/// 每次重登会话结束后，把页面内最后一次暂停标记清掉，避免影响下一次会话。
fn clear_auto_fill_state() {
    if let Ok(mut guard) = AUTO_FILL.lock() {
        *guard = None;
    }
}

fn clear_auto_fill_if_owner(login_id: &str) {
    if let Ok(mut guard) = AUTO_FILL.lock() {
        if guard.as_ref().is_some_and(|state| state.sms_owner.as_deref() == Some(login_id)) {
            *guard = None;
        }
    }
}

async fn on_ui(app: &AppHandle, work: fn(&AppHandle) -> Result<(), String>) -> Result<(), String> {
    let (send, receive) = tokio::sync::oneshot::channel();
    let handle = app.clone();
    app.run_on_main_thread(move || {
        let _ = send.send(work(&handle));
    })
    .map_err(|_| "无法调度重登窗口操作")?;
    receive.await.map_err(|_| "重登窗口操作已取消")?
}

pub(super) async fn focus_window(app: &AppHandle) -> Result<(), String> {
    on_ui(app, focus_on_ui).await
}

fn focus_on_ui(app: &AppHandle) -> Result<(), String> {
    let Some(window) = app.get_webview_window(WINDOW_LABEL) else {
        close_helper_window(app);
        return Err("当前没有重登窗口".into());
    };
    if let Some(helper) = app.get_webview_window(HELPER_WINDOW_LABEL) {
        if helper.is_minimized().unwrap_or(false) {
            let _ = helper.unminimize();
        }
        let _ = helper.show();
    }
    let _ = window.show();
    let _ = window.unminimize();
    let _ = window.set_focus();
    Ok(())
}

async fn wait_for_logout(
    confirmed: &tokio::sync::Notify,
    cancel: &CancellationToken,
    closed: &CancellationToken,
    timeout: Duration,
) -> Result<(), &'static str> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err("重登已取消"),
        _ = closed.cancelled() => Err("安全设置窗口已关闭"),
        _ = tokio::time::sleep(timeout) => Err("等待注销确认超时"),
        _ = confirmed.notified() => Ok(()),
    }
}

async fn logout_step(
    app: &AppHandle,
    item: &ReloginQueueItem,
    cancel: &CancellationToken,
) -> Result<(), &'static str> {
    let tunnel = codex_oauth::open_security_settings_window(
        app, item.account_id.as_deref(), WINDOW_LABEL, "ChatGPT / Security",
    ).await.map_err(|_| "无法打开安全设置窗口，请检查代理设置")?;
    // Show the security window: the user must confirm logout of all devices.
    if let Some(window) = app.get_webview_window(WINDOW_LABEL) {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
    let handle = app.clone();
    let _ = tauri::async_runtime::spawn_blocking(move || open_helper_window(&handle, true, true)).await;
    let _ = focus_window(app).await;
    let result = async {
        let window = app.get_webview_window(WINDOW_LABEL).ok_or("安全设置窗口已关闭")?;
        let closed = CancellationToken::new();
        let signal = closed.clone();
        window.on_window_event(move |event| {
            if matches!(event, tauri::WindowEvent::Destroyed | tauri::WindowEvent::CloseRequested { .. }) {
                signal.cancel();
            }
        });
        let confirmed = relogin_queue::waiting_logout(app, &item.id).ok_or("重登已取消")?;
        let _ = focus_window(app).await;
        wait_for_logout(&confirmed, cancel, &closed, Duration::from_secs(600)).await
    }.await;
    let cleanup = close_windows(app).await;
    drop(tunnel);
    result?;
    cleanup.map_err(|_| "无法关闭安全设置窗口")?;
    tokio::time::sleep(Duration::from_millis(150)).await;
    if cancel.is_cancelled() {
        return Err("重登已取消");
    }
    Ok(())
}

fn should_close_session_windows(current_login_id: Option<&str>, session_login_id: &str) -> bool {
    current_login_id.is_none() || current_login_id == Some(session_login_id)
}

async fn close_windows(app: &AppHandle) -> Result<(), String> {
    on_ui(app, |app| {
        close_helper_window(app);
        if let Some(window) = app.get_webview_window(WINDOW_LABEL) {
            window.destroy().map_err(|_| "无法关闭重登窗口")?;
        }
        Ok(())
    }).await
}

fn final_driver_failure(last_sms_error: Option<String>, fallback: &str) -> String {
    last_sms_error.unwrap_or_else(|| fallback.to_owned())
}

pub(super) async fn run(
    app: &AppHandle,
    item: &ReloginQueueItem,
    cancel: CancellationToken,
) -> DriverResult {
    let Some(credential_id) = &item.credential_id else {
        return DriverResult::NoCredential;
    };
    let id = credential_id.clone();
    let record = match with_vault(move |v| v.record(&id)).await {
        Ok(Some(record)) => record,
        Ok(None) => return DriverResult::NoCredential,
        Err(_) => return DriverResult::Failed("无法读取重登凭据".into()),
    };
    if record.platform != "codex"
        || normalize_email(&record.email) != normalize_email(&item.email)
        || record
            .linked_account_id
            .as_deref()
            .is_some_and(|id| Some(id) != item.account_id.as_deref())
    {
        return DriverResult::Failed("重登凭据关联已变更，请重新入队".into());
    }
    let expected_generation = if let Some(id) = item.account_id.as_deref() {
        let id = id.to_owned();
        let Ok(Some(account)) =
            tauri::async_runtime::spawn_blocking(move || codex_account::load_account(&id)).await
        else {
            return DriverResult::Failed("关联的 Codex OAuth 账号不存在".into());
        };
        if !relogin_queue::is_oauth_account(&account)
            || normalize_email(&account.email) != normalize_email(&item.email)
        {
            return DriverResult::Failed("关联的 Codex OAuth 账号与凭据邮箱不匹配".into());
        }
        if item.reason != "manual_trigger" && relogin_queue::offline_reason(&account).is_none() {
            return DriverResult::AlreadyHealthy;
        }
        Some(account.token_generation)
    } else {
        None
    };
    if cancel.is_cancelled() {
        return DriverResult::Failed("重登已取消".into());
    }
    // 每次登录前都先尝试撤销该账号的旧 OAuth 令牌；需要登出所有设备时再打开
    // 安全设置页面让用户确认。WebView2 数据目录按每次登录独立分配。
    let _ = codex_oauth::revoke_account_oauth_tokens(item.account_id.as_deref()).await;
    if cancel.is_cancelled() || !super::relogin_queue::owns_driver(&item.id) {
        return DriverResult::Failed("重登已取消".into());
    }
    if item.logout_before_relogin {
        if let Err(error) = logout_step(app, item, &cancel).await {
            return DriverResult::Failed(error.into());
        }
    }
    // A cancelled job can finish late; only its owning active item may release this rental or clear another login's state.
    if cancel.is_cancelled() || !relogin_queue::owns_driver(&item.id) {
        return DriverResult::Failed("重登已取消".into());
    }
    reset_auto_fill();
    relogin_queue::auto_processing(app, &item.id, AUTO_HINT);
    let login = match codex_oauth::start_relogin_oauth(app.clone(), item.account_id.clone()).await {
        Ok(login) => login,
        Err(error)
            if matches!(
                error.as_str(),
                "CODEX_OAUTH_SESSION_ACTIVE" | "CODEX_OAUTH_START_BUSY"
            ) =>
        {
            return DriverResult::Failed("已有 Codex OAuth 会话，请在结束后重试".into());
        }
        Err(_) => return DriverResult::Failed("无法启动 Codex OAuth，请检查回调端口及代理设置".into()),
    };
    let handle = app.clone();
    let session = login.clone();
    let (outcome, secrets) = if cancel.is_cancelled() {
        (Err("重登已取消"), ReloginSecrets { email: item.email.clone(), password: None, totp_secret: None })
    } else if !matches!(
        tauri::async_runtime::spawn_blocking(move || codex_oauth::open_relogin_window(
            &handle,
            &session,
            WINDOW_LABEL,
            "Codex OAuth"
        ))
        .await,
        Ok(Ok(()))
    ) {
        (Err("无法打开隔离登录窗口"), ReloginSecrets { email: item.email.clone(), password: None, totp_secret: None })
    } else {
        tokio::time::sleep(Duration::from_millis(120)).await;
        if !cancel.is_cancelled() {
            // WebView2 creation can synchronously wait for the Windows message pump.
            let handle = app.clone();
            let guided = item.logout_before_relogin;
            if !matches!(
                tauri::async_runtime::spawn_blocking(move || open_helper_window(&handle, guided, false)).await,
                Ok(Ok(()))
            ) {
                crate::modules::logger::log_warn("Codex OAuth helper open failed");
            }
            relogin_queue::auto_processing(app, &item.id, AUTO_HINT);
        }
        let secrets_id = credential_id.clone();
        let secrets = match with_vault(move |vault| vault.relogin_secrets(&secrets_id))
            .await
        {
            Ok(secrets) => secrets,
            Err(_) => ReloginSecrets {
                email: item.email.clone(),
                password: None,
                totp_secret: None,
            },
        };
        let remaining = codex_oauth::relogin_session_remaining(&login.login_id);
        let future = tokio::time::timeout(remaining, wait_for_authorization(
            app,
            &item.id,
            &item.email,
            &login.login_id,
            &secrets,
            &cancel,
        ));
        (future.await.unwrap_or(Err("等待登录回调超时")), secrets)
    };
    let login_id = login.login_id.clone();
    let current_login = codex_oauth::current_relogin_login_id();
    let owns_session = !cancel.is_cancelled() && relogin_queue::owns_driver(&item.id)
        && current_login.as_deref() == Some(login_id.as_str());
    // Cancellation can clear the login ID before SMS settlement starts.
    if should_close_session_windows(current_login.as_deref(), &login_id) {
        let _ = close_windows(app).await;
    }
    let rental = AUTO_FILL.lock().ok().and_then(|mut guard| {
        let state = guard.as_mut()?;
        if state.sms_owner.as_deref() != Some(login_id.as_str()) || state.sms_settled
            || state.sms_failed
            || !matches!(state.sms_phase, SmsPhase::Installed | SmsPhase::Polling) { return None; }
        state.sms_settled = true; state.sms_phase = SmsPhase::Finished; state.sms_polling = false;
        state.sms_activation.clone().map(|pair| (pair, state.sms_lease.unwrap_or(state.sms_epoch)))
    });
    // Capture the concrete SMS reason before the session state is cleared. A
    // failure can happen before a number was rented, so this must not depend on
    // the rental snapshot below.
    let last_sms_error = AUTO_FILL.lock().ok().and_then(|guard| {
        let state = guard.as_ref()?;
        (state.sms_owner.as_deref() == Some(login_id.as_str()))
            .then(|| state.last_sms_error.clone())
            .flatten()
    });
    let success = owns_session && matches!(outcome, Ok(_));
    if let Some((pair, lease)) = rental {
        match current_sms_config().await {
            Ok(config) => {
                let proxy = current_sms_proxy(&login_id).await;
                if success {
                    if claim_lease(&login_id, lease, &pair, true) {
                        let confirmed = super::smsbower::confirm_done(&config, proxy.as_deref(), &pair).await;
                        if !confirmed {
                            crate::modules::logger::log_warn(&format!("Codex relogin SMSBower 确认完成失败: activation={}", super::smsbower::clean_activation_value(&pair)));
                        }
                    }
                } else {
                    let _ = claimed_refund(&config, proxy.as_deref(), &login_id, lease, &pair).await;
                }
            }
            Err(error) => crate::modules::logger::log_warn(&format!("Codex relogin 无法读取 SMSBower 配置以结算号码: {error}")),
        }
    }
    clear_auto_fill_if_owner(&login_id);
    let _ = codex_oauth::cancel_oauth_flow_for(Some(&login_id));
    match outcome {
        Ok(completion) => {
            let tokens = PendingTokens {
                credential_id: credential_id.clone(),
                target_group_name: record.target_group_name.clone(),
                tokens: completion.tokens,
                proxy_url: completion.proxy_url,
                expected_generation,
                saved_account_id: None,
            };
            let account_id = item.account_id.clone();
            let email = item.email.clone();
            match with_vault(move |vault| {
                vault.insert_pending("codex", account_id.as_deref(), &email, &tokens)
            })
            .await
            {
                Ok(_) => DriverResult::Pending,
                Err(_) => DriverResult::Failed("新令牌未能加密落盘，请检查凭据库后重新授权".into()),
            }
        }
        Err(error) => {
            let _ = codex_oauth::cancel_oauth_flow_for(Some(&login.login_id));
            DriverResult::Failed(final_driver_failure(last_sms_error, error))
        }
    }
}

pub(super) async fn writeback(
    app: &AppHandle,
    entry: &mut PendingWriteback,
) -> Result<(), &'static str> {
    if entry.platform != "codex" {
        return Err("该平台的 OAuth 令牌暂不支持自动回写");
    }
    let account_id = if let Some(saved) = &entry.payload.saved_account_id {
        saved.clone()
    } else {
        let tokens = entry.payload.tokens.clone();
        let target = entry.account_id.clone();
        let email = entry.email.clone();
        let expected_generation = entry.payload.expected_generation;
        let proxy = entry.payload.proxy_url.clone();
        let saved = tauri::async_runtime::spawn_blocking(move || {
            codex_account::upsert_relogin_account(
                tokens,
                target.as_deref(),
                &email,
                expected_generation,
                proxy,
            )
        })
        .await
        .map_err(|_| "Codex OAuth 令牌回写任务失败")?
        .map_err(|error| match error.as_str() {
            "CODEX_RELOGIN_IDENTITY_MISMATCH" => "授权账号或工作区与目标凭据不匹配",
            "CODEX_RELOGIN_STALE_WRITEBACK" => {
                "账号授权已发生变化，已保留待回写令牌且未覆盖当前授权"
            }
            _ => "无法保存 Codex OAuth 账号",
        })?;
        entry.payload.saved_account_id = Some(saved.id.clone());
        let progress = entry.clone();
        with_vault(move |v| v.save_pending_progress(&progress))
            .await
            .map_err(|_| "无法保存令牌回写进度")?;
        saved.id
    };
    codex_account::sync_bound_oauth_consumers_after_reauth(&account_id)
        .await
        .map_err(|_| "当前令牌已保存，绑定消费者同步失败")?;
    if let Some(group_name) = entry.payload.target_group_name.as_deref().map(str::trim).filter(|name| !name.is_empty()) {
        let id = account_id.clone();
        let name = group_name.to_owned();
        tauri::async_runtime::spawn_blocking(move || {
            let counter = GROUP_ID_COUNTER.fetch_add(1, Ordering::SeqCst);
            let store = account_groups_store::store(account_groups_store::CODEX)?;
            store.assign_member(&id, &name, |sort_order| {
                serde_json::json!({
                    "id": format!("cgrp_{}_{}", chrono::Utc::now().timestamp_millis(), counter),
                    "name": name, "sortOrder": sort_order,
                    "accountIds": [id], "createdAt": chrono::Utc::now().timestamp(),
                    "quotaAutoRefreshMinutes": serde_json::Value::Null,
                })
            })?;
            Ok::<(), String>(())
        })
        .await
        .map_err(|_| "Codex 账号分组保存任务失败")?
        .map_err(|_| "Codex 账号分组保存失败")?;
    }
    let progress = entry.clone();
    let target = account_id.clone();
    with_vault(move |v| v.finish_pending(&progress, &target))
        .await
        .map_err(|_| "无法确认令牌回写完成")?;
    relogin_queue::writeback_succeeded(app, &entry.payload.credential_id, &account_id);
    emit_accounts_changed(app, &account_id, "oauth-relogin");
    let _ = app.emit("codex:account-groups-changed", ());
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let id = account_id.clone();
        if let Ok(Some(account)) =
            tauri::async_runtime::spawn_blocking(move || codex_account::load_account(&id)).await
        {
            let _ = codex_quota::refresh_freshly_authorized_account_quota(
                &account_id,
                account.token_generation,
            )
            .await;
            emit_accounts_changed(&app, &account_id, "oauth-quota-refresh");
        }
    });
    Ok(())
}

fn emit_accounts_changed(app: &AppHandle, account_id: &str, reason: &str) {
    let payload =
        serde_json::json!({"platformId": "codex", "accountId": account_id, "reason": reason});
    let _ = app.emit("accounts-changed", &payload);
    let _ = app.emit("accounts:changed", &payload);
}

// ─────────────────────────── 自动填充脚本（页面内状态机） ───────────────────────────

/// 注入到登录窗口页面中的自动填充状态机。所有凭据通过 replace 占位符内联，只存在于
/// 页面作用域内，不写入 window 持久存储。脚本只识别标准表单并对已知页面操作：
/// 邮箱页、密码页、TOTP 页、可选的工作区/初始化按钮。遇到人机验证、邮箱/短信
/// 验证码、多工作区选择、缺少凭据或未知页面时，停止操作并要求人工接管。
const AUTO_LOGIN_JS: &str = r#"
(function () {
  if (window.__cockpitAuto) {
    if (window.__cockpitUpdateAuth) window.__cockpitUpdateAuth(/*__CONFIG__*/);
    return;
  }
  const CFG = /*__CONFIG__*/;
  const state = { url: '', stage: '', busy: false, manual: null, paused: false, unknown: 0, attempts: 0, totpAt: 0, phoneInput: '', code: '', epoch: 0, version: 0, phoneAttempt: 0, fresh: true };
  window.__cockpitAuto = true;
  window.__cockpitAutoState = true;
  window.__cockpitAutoEvents = window.__cockpitAutoEvents || [];
  window.__cockpitAutoReport = function (kind, url) {
    var key = String(kind) + '|' + String(url || '') + '|' + String(state.stage || '') + '|' + String(CFG.attempt ?? '');
    for (var i = 0; i < window.__cockpitAutoEvents.length; i++) if (window.__cockpitAutoEvents[i].key === key) return;
    window.__cockpitAutoEvents.push({ key: key, kind: String(kind), url: String(url || ''), attempt: CFG.attempt ?? null });
    if (window.__cockpitAutoEvents.length > 32) window.__cockpitAutoEvents.shift();
  };
  window.__cockpitAutoPoll = function () {
    var kind = null, url = '', attempt = null;
    if (window.__cockpitAutoEvents.length) { var ev = window.__cockpitAutoEvents.shift(); kind = ev.kind; url = ev.url; attempt = ev.attempt; }
    return { kind: kind, url: url, attempt: attempt, stage: state.stage || '', manual: state.manual || '', paused: !!state.paused };
  };
  window.__cockpitUpdateAuth = function (next) {
    if (!next) return;
    if (typeof next.attempt === 'number' && next.attempt !== CFG.attempt) {
      CFG.attempt = next.attempt; CFG.phone = ''; CFG.code = ''; state.stage = ''; state.phoneInput = '';
      state.phoneAttempt = 0; state.epoch++; state.version++; state.manual = null; state.paused = false;
    }
    if (typeof next.totp === 'string') { CFG.totp = next.totp; state.totpAt = Date.now(); }
    if (typeof next.country === 'string') CFG.country = next.country;
    if (typeof next.callingCode === 'string') CFG.callingCode = next.callingCode;
    if (typeof next.phone === 'string' && next.phone !== CFG.phone) {
      CFG.phone = next.phone; CFG.code = ''; state.stage = ''; state.phoneInput = '';
      state.epoch++; state.version++; state.manual = null; state.paused = false;
    }
    if (typeof next.code === 'string') {
      if (next.code && next.code === state.code) return;
      CFG.code = next.code; state.version++;
    }
  };
  window.__cockpitAutoResume = function () {
    state.manual = null; state.paused = false; state.unknown = 0; state.attempts = 0; state.stage = '';
    state.version++;
    window.__cockpitAutoEvents.length = 0;
  };
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  // Hidden WebView2 windows may skip rendering; fall back to layout boxes and attributes.
  const vis = el => {
    if (!el || !el.isConnected || el.type === 'hidden') return false;
    const style = getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden') return false;
    if (el.getClientRects && el.getClientRects().length > 0) return true;
    const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
    return !!rect && (rect.width > 0 || rect.height > 0 || el.offsetWidth > 0 || el.offsetHeight > 0);
  };
  const txt = el => ((el && (el.innerText || el.value || '')) || '').replace(/\s+/g, ' ').trim();
  const low = el => txt(el).toLowerCase();
  const host = () => location.hostname.toLowerCase();
  const pathname = () => location.pathname.toLowerCase();
  const pageText = () => low(document.body || document.body);
  const isCloudflareChallenge = () => host() === 'challenges.cloudflare.com' || /(just a moment|attention required|checking your browser|verify you are human|ray id)/i.test(pageText());
  const pick = (root, sel) => {
    for (const s of sel) {
      const els = [...(root || document).querySelectorAll(s)];
      const order = [...els.filter(el => vis(el)), ...els.filter(el => !vis(el))];
      for (const el of order) if (vis(el) && !el.disabled && !el.readOnly) return el;
      for (const el of order) if (!el.disabled && !el.readOnly && el.name && /^(email|username|login|password|code|totp|otp|tel|phone)$/i.test(el.name)) return el;
    }
    return null;
  };
  const setVal = (el, value) => {
    if (!el) return false;
    const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, 'value');
    try { el.focus({ preventScroll: true }); } catch (_) { el.focus(); }
    if (desc && desc.set) desc.set.call(el, value); else el.value = value;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  };
  const thirdParty = b => {
    if (!b) return true;
    const blob = (low(b) + ' ' + (b.getAttribute('name') || '') + ' ' + (b.id || '')).toLowerCase();
    return /google|microsoft|apple|github|phone|电话号码|电话|手机|continue with|使用.*登录|sign in with|log in with|recovery|恢复|another way|其他方式|use (a )?different|passkey|security key/.test(blob) || b.getAttribute('type') === 'checkbox';
  };
  const primaryButtons = () => [...document.querySelectorAll('button,input[type=submit],[role=button]')].filter(vis);
  const findPrimary = () => {
    const all = primaryButtons();
    for (const b of all) if ((b.getAttribute('type') === 'submit') && /(_primary_|btn-primary|primary)/.test((b.className || '').toString()) && !thirdParty(b)) return b;
    for (const b of all) {
      const testid = (b.getAttribute('data-testid') || '').toLowerCase();
      if ((testid.includes('continue') || testid.includes('submit') || testid.includes('verify')) && !thirdParty(b)) return b;
    }
    const inForm = all.filter(b => b.closest('form') && !thirdParty(b) && (b.getAttribute('type') === 'submit' || b.getAttribute('type') == null));
    if (inForm.length === 1) return inForm[0];
    if (inForm.length > 1) return inForm.find(b => /(_primary_|btn-primary)/.test((b.className || '').toString())) || inForm[0];
    const single = all.filter(b => !thirdParty(b) && /^(continue|继续|next|下一步|log in|login|sign in|登录|verify|验证|send code|发送验证码)$/.test(low(b)));
    return single.length === 1 ? single[0] : null;
  };
  const waitEnabled = async (btn, timeout = 6000) => { const t0 = Date.now(); while (btn && btn.disabled && Date.now() - t0 < timeout) await sleep(200); return btn && !btn.disabled; };
  const clickPrimary = async () => { const b = findPrimary(); if (!b || !(await waitEnabled(b))) return false; b.click(); return true; };
  const submitFocused = () => { const el = document.activeElement; const form = (el && el.closest && el.closest('form')) || document.querySelector('form'); if (!form) return false; if (form.requestSubmit) form.requestSubmit(); else form.submit(); return true; };
  const codeInputs = () => [...document.querySelectorAll('input')].filter(el => !el.disabled && !el.readOnly && el.type !== 'hidden' && vis(el));
  const oneTimeFields = () => codeInputs().filter(el => {
    const meta = ((el.name || '') + ' ' + (el.id || '') + ' ' + (el.autocomplete || '') + ' ' + (el.getAttribute('inputmode') || '')).toLowerCase();
    return el.maxLength === 1 || el.maxLength === 6 || meta.includes('one-time-code') || meta.includes('totp') || (el.name || '').toLowerCase() === 'code' || (el.name || '').toLowerCase() === 'otp' || el.getAttribute('inputmode') === 'numeric';
  });
  const totpHint = t => /(authenticator|totp|two-factor|2fa|mfa|身份验证器|验证器|双重验证|两步验证|动态口令|验证码应用|authentication app|6-digit code from)/i.test(t);
  const phoneHint = t => /(phone number|phone verification|mobile number|手机号|手机号码|电话号码|绑定手机|验证手机|手机验证|send (a )?(verification )?code|发送验证码|sms)/i.test(t);
  const phoneError = () => { const t = pageText(); return (/(invalid|incorrect|expired|cannot|can't|unable|too many|unsupported|not supported).{0,45}(phone|number|mobile|code|verification)|(phone|number|mobile|code).{0,45}(invalid|incorrect|expired|cannot|too many|unusable|not supported)|手机号.*(无效|错误|过期|不可用|过多)|验证码.*(无效|错误|过期|失效|过多|不正确)/i.test(t)); };
  const smsHint = t => /(enter (the )?(verification |one-time )?code.*(text|sms|phone)|sms code|text message|短信验证码|手机验证码|check your (phone|text)|sent.*(phone|mobile|sms)|发送到.*手机)/i.test(t);
  const classify = () => {
    const h = host(), p = pathname(), t = pageText(), url = location.href.toLowerCase();
    if (isCloudflareChallenge()) return 'captcha';
    const captchaText = /(verify you are human|i'?m not a robot|确认您是真人|验证您是人类|人机验证|cloudflare|turnstile|hcaptcha|recaptcha|just a moment|attention required)/i;
    const captchaFrame = !!document.querySelector('iframe[src*="captcha"], iframe[src*="challenges.cloudflare.com"], iframe[src*="turnstile"], iframe[src*="hcaptcha"], iframe[src*="recaptcha"], iframe[title*="captcha" i], iframe[title*="challenge" i], [data-sitekey]');
    if (captchaFrame || [...document.querySelectorAll('iframe, div, span, button')].some(el => vis(el) && captchaText.test(txt(el))) || captchaText.test(t)) return 'captcha';
    const pwd = pick(document, ['input[type="password"]', 'input[name="password"]', 'input[autocomplete="current-password"]']);
    const email = pick(document, ['input[type="email"]', 'input[name="email"]', 'input#email', 'input[autocomplete="username"]:not([type=hidden])', 'input[placeholder*="email" i]', 'input[aria-label*="email" i]']);
    const phoneInput = pick(document, ['input[type="tel"]', 'input[name*="phone" i]', 'input[autocomplete="tel"]', 'input[placeholder*="phone" i]', 'input[aria-label*="phone" i]']);
    const otps = oneTimeFields(), hasCode = otps.length > 0;
    if (pwd && (!email || email.value.trim().toLowerCase() === CFG.email.trim().toLowerCase())) return 'password';
    if (phoneInput && !hasCode && (phoneHint(t) || h.endsWith('openai.com') || h.endsWith('chatgpt.com'))) return 'phone_number';
    // TOTP wins over generic verify-your-identity / verification-code wording.
    if (hasCode && (totpHint(t) || /(mfa|totp|authenticator|2fa)/.test(p + ' ' + url)) && !smsHint(t)) return 'totp';
    const phoneContext = phoneHint(t) || /(phone|sms|verify-phone)/.test(p + ' ' + url);
    if (hasCode && (smsHint(t) || (phoneContext && /sms|text message|手机|发送到.*手机|phone verification|verify-phone/i.test(t + ' ' + p)))) return 'phone_otp';
    if (hasCode && /(check your email|email address|email verification|邮件验证码|邮箱验证码|verify your email|确认您的邮箱)/i.test(t)) return 'otp';
    if (hasCode && /(one-time code|verification code|验证码|verify your identity|verify identity|输入验证码|验证您的身份)/i.test(t)) return 'otp';
    if (email && (h.endsWith('openai.com') || h.endsWith('chatgpt.com'))) return 'email';
    if (pwd) return 'password';
    const orgButtons = [...document.querySelectorAll('button,[role="option"],[role="radio"],a')].filter(vis).filter(el => /(work|personal|team|business|organisation|organization|workspace|个人|工作区|团队|组织|企业)/i.test(txt(el)));
    if (orgButtons.length > 1 && /(choose|select|选择|切换).*(account|workspace|organization|工作区|组织)/i.test(t)) return 'workspace';
    if ((h.endsWith('openai.com') || h.endsWith('chatgpt.com')) && (p.includes('choose') || /(choose (an )?account|select (a )?workspace|select (an )?organization|选择工作区|选择组织|选择帐户|选择账号)/i.test(t))) return 'workspace';
    if (/(log in to codex|sign in to codex|authorize|授权)/i.test(t) && !email && !pwd) {
      const b = primaryButtons().find(b => !thirdParty(b) && /(continue|allow|approve|authorize|继续|允许|授权|登录|sign in|log in)/i.test(low(b)));
      if (b) return 'consent';
    }
    return 'unknown';
  };
  const doEmail = async () => {
    const el = pick(document, ['input[type="email"]', 'input[name="email"]', 'input#email', 'input[autocomplete="username"]:not([type=hidden])']);
    if (!el) return 'manual:missing_email_input';
    if (el.value.trim().toLowerCase() === CFG.email.trim().toLowerCase() && state.stage === 'email_submitted') return 'wait';
    setVal(el, CFG.email); await sleep(350 + Math.random() * 400);
    if (!(await clickPrimary())) submitFocused(); state.stage = 'email_submitted'; return 'ok';
  };
  const doPassword = async () => {
    const el = pick(document, ['input[type="password"]', 'input[name="password"]', 'input[autocomplete="current-password"]']);
    if (!el) return 'manual:missing_password_input';
    if (!CFG.password) return 'manual:missing_password';
    setVal(el, CFG.password); await sleep(350 + Math.random() * 400);
    if (!(await clickPrimary())) submitFocused(); state.stage = 'password_submitted'; return 'ok';
  };
  const doTotp = async () => {
    if (!CFG.totp) return 'manual:missing_totp';
    if (!state.totpAt) state.totpAt = Date.now();
    if (state.stage === 'totp_submitted') return 'wait';
    const inputs = codeInputs(), cells = inputs.filter(el => el.maxLength === 1);
    const el = inputs.find(i => (i.autocomplete || '') === 'one-time-code') || inputs.find(i => /totp|otp|code/i.test((i.name || '') + ' ' + (i.id || ''))) || inputs.find(i => i.maxLength === 6) || inputs[0];
    if (cells.length) { const chars = CFG.totp.split(''); for (let i = 0; i < Math.min(cells.length, chars.length); i++) { setVal(cells[i], chars[i]); await sleep(70); } }
    else if (el) setVal(el, CFG.totp); else return 'manual:missing_totp_input';
    await sleep(250 + Math.random() * 250);
    if (!(await clickPrimary())) submitFocused(); state.attempts = 0; state.stage = 'totp_submitted'; return 'ok';
  };
  const doPhone = async () => {
    if (!CFG.phone) return 'wait';
    const epoch = state.epoch, version = state.version;
    const current = () => epoch === state.epoch && version === state.version && !state.manual;
    const el = pick(document, ['input[type="tel"]', 'input[name*="phone" i]', 'input[autocomplete="tel"]', 'input[placeholder*="phone" i]', 'input[aria-label*="phone" i]']);
    if (!el) return 'manual:missing_phone_input';
    const calling = (CFG.callingCode || '+1').replace(/\s+/g, '');
    const countryName = String(CFG.country || 'usa').trim();
    const countryLabel = /^(usa?|united states( of america)?|美国|\+?1|187)$/i.test(countryName) ? 'united states'
      : /^(uk|united kingdom|英国|\+?44)$/i.test(countryName) ? 'united kingdom'
      : /^(france|法国|\+?33)$/i.test(countryName) ? 'france'
      : /^(germany|德国|\+?49)$/i.test(countryName) ? 'germany' : countryName;
    // Dialing codes are shared by many countries; only US +1 is safe to infer.
    const matchCode = s => /^\d+$/.test(s.replace(/\s/g, '').replace(/^\+/, ''));
    const nameMatch = s => { const t = s.replace(/\s+/g, ' ').trim().toLowerCase();
      return t === countryLabel.toLowerCase() || countryLabel.toLowerCase() !== 'united states' && countryLabel.length > 2 && t.includes(countryLabel.toLowerCase());
    };
    const choose = (options) => {
      const labelMatch = options.find(o => nameMatch(o.text)) || options.find(o => nameMatch(o.value));
      if (labelMatch) return labelMatch;
      const byCalling = options.filter(o => o.text.replace(/\s/g, '').includes(calling) || o.value.replace(/\s/g, '') === calling);
      if (byCalling.length === 1) return byCalling[0];
      if (calling === '+1' && /united states/.test(countryLabel)) {
        return options.find(o => {
          const value = o.value.trim().replace(/^\+\d+/, '');
          return /^(usa?|united states( of america)?|美国)$/i.test(value) || matchCode(o.value);
        });
      }
      return undefined;
    };
    const selected = (sel, option) => {
      const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value');
      if (setter && setter.set) setter.set.call(sel, option.value); else sel.value = option.value;
      sel.dispatchEvent(new Event('input', { bubbles: true })); sel.dispatchEvent(new Event('change', { bubbles: true }));
    };
    for (const select of [...document.querySelectorAll('select')]) {
      const option = choose([...select.options].map(o => ({ text: o.text, value: o.value })));
      if (option) {
        const actual = [...select.options].find(o => o.value === option.value);
        selected(select, actual);
        await sleep(120); if (!current()) return 'wait';
        break;
      }
    }
    for (const button of [...document.querySelectorAll('[role="combobox"], button[aria-haspopup="listbox"], button[aria-haspopup="menu"]')].filter(vis)) {
      const label = txt(button);
      const bareLabel = label.replace(/[()]/g, ' ').replace(/\+\d{1,3}\b/g, ' ').replace(/\s+/g, ' ').trim();
      const labelCountry = /country|国家/i.test(label + ' ' + (button.getAttribute('aria-label') || ''));
      if (nameMatch(label) || nameMatch(bareLabel) || (labelCountry && calling && label.includes(calling))) break;
      const wrong = nameMatch(label) || matchCode(label) || /\+\d{1,3}\b/.test(label) || /\b(discord|telegram|service|country|国家|服务)\b/i.test(label);
      if (wrong && !/country|国家/i.test(label + ' ' + (button.getAttribute('aria-label') || ''))) continue;
      if (!button.getAttribute('aria-expanded')) button.click();
      await sleep(120); if (!current()) return 'wait';
      const options = [...document.querySelectorAll('[role="option"], [role="menuitem"]')].filter(vis).map(o => {
        const text = txt(o), value = (o.getAttribute('data-value') || o.getAttribute('data-country') || o.getAttribute('data-country-id') || text.split(/\s+/).pop() || '').trim();
        return { text, value, node: o };
      });
      const option = choose(options);
      if (option) {
        setVal(el, ''); // Two custom selects often share the phone field; never submit a stale number mid-selection.
        option.node.click();
        await sleep(120); if (!current()) return 'wait';
        break;
      }
      if (!wrong && button.getAttribute('aria-expanded') === 'true') { button.click(); await sleep(120); if (!current()) return 'wait'; }
    }
    if (!current()) return 'wait';
    const digits = CFG.phone.replace(/\D/g, '');
    if (state.phoneInput === digits && state.stage === 'phone_submitted') return 'wait';
    const local = calling === '+1' && /united states/.test(countryLabel) ? digits.slice(-10) : digits;
    const attempt = ++state.phoneAttempt;
    setVal(el, local); state.phoneInput = digits; state.code = ''; await sleep(350 + Math.random() * 300);
    if (!current() || attempt !== state.phoneAttempt) return 'wait';
    if (!(await clickPrimary())) submitFocused();
    if (current() && attempt === state.phoneAttempt) { state.stage = 'phone_submitted'; state.version++; }
    else if (current()) setVal(el, '');
    return 'ok';
  };
  const doPhoneOtp = async () => {
    if (!CFG.code) return 'wait';
    if (state.stage === 'phone_otp_submitted') return 'wait';
    const epoch = state.epoch, version = state.version, code = CFG.code;
    const current = () => epoch === state.epoch && version === state.version && code === CFG.code && !state.manual;
    const inputs = codeInputs(), cells = inputs.filter(el => el.maxLength === 1);
    const el = inputs.find(i => (i.autocomplete || '') === 'one-time-code') || inputs.find(i => /otp|code/i.test((i.name || '') + ' ' + (i.id || ''))) || inputs.find(i => i.maxLength === 6) || inputs[0];
    if (cells.length) { const chars = code.split(''); for (let i = 0; i < Math.min(cells.length, chars.length); i++) {
      if (!current()) return 'wait'; setVal(cells[i], chars[i]); await sleep(70);
    } }
    else if (el) { setVal(el, code); } else return 'manual:missing_phone_otp_input';
    if (!current()) return 'wait';
    await sleep(300 + Math.random() * 300);
    if (!current()) return 'wait';
    if (!(await clickPrimary())) submitFocused();
    if (!current()) return 'wait';
    state.stage = 'phone_otp_submitted'; state.version++; return 'ok';
  };
  const doConsent = async () => {
    state.attempts++; if (state.attempts > 4) return 'manual:consent_stalled';
    const b = primaryButtons().find(b => !thirdParty(b) && /(continue|allow|approve|authorize|继续|允许|授权|sign in|log in|登录)/i.test(low(b)));
    if (!b) return 'manual:missing_primary'; if (!(await waitEnabled(b))) return 'wait'; b.click(); return 'ok';
  };
  (async function pump() {
    for (;;) {
      await sleep(700); if (state.busy) continue;
      const kind = classify(), url = location.href;
      if (url !== state.url) { state.url = url; state.stage = ''; state.totpAt = 0; state.phoneInput = ''; state.fresh = true; state.version++; }
      const phoneStage = kind === 'phone_number' || kind === 'phone_otp';
      // Old error banners stay visible after navigation. Only a freshly reached
      // phone stage or a real field value can prove that this attempt was rejected.
      const submitted = state.stage === 'phone_submitted' || state.stage === 'phone_otp_submitted';
      if (CFG.phone && phoneStage && submitted && phoneError()) {
        if (state.manual !== 'sms_failed') {
          state.manual = 'sms_failed'; state.paused = true; state.version++;
          window.__cockpitAutoReport('sms_failed', url);
        }
        continue;
      }
      state.fresh = false;
      if (kind === 'captcha' || kind === 'otp' || kind === 'workspace') {
        if (state.manual !== kind) { state.manual = kind; state.paused = true; window.__cockpitAutoReport(kind, url); }
        continue;
      }
      if (state.manual) continue;
      state.busy = true;
      try {
        if (kind === 'totp') {
          if (!state.totpAt) state.totpAt = Date.now();
          const r = await doTotp();
          if (r.startsWith('manual:')) { state.manual = r; state.paused = true; window.__cockpitAutoReport(r, url); }
        } else if (kind === 'phone_number') {
          if (!CFG.phone) { if (state.stage !== 'telephone_required') { state.stage = 'telephone_required'; window.__cockpitAutoReport('telephone_required', url); } }
          else { const r = await doPhone(); if (r.startsWith('manual:')) { state.manual = r; state.paused = true; window.__cockpitAutoReport(r, url); } }
        } else if (kind === 'phone_otp') {
          if (!CFG.phone && state.stage !== 'telephone_required') { state.stage = 'telephone_required'; window.__cockpitAutoReport('telephone_required', url); }
          else if (CFG.code) { const r = await doPhoneOtp(); if (r.startsWith('manual:')) { state.manual = r; state.paused = true; window.__cockpitAutoReport(r, url); } if (r === 'ok') window.__cockpitAutoReport('sms_code_submitted', url); }
          else if (state.stage !== 'sms_waiting' && state.stage !== 'phone_otp_submitted') { state.stage = 'sms_waiting'; window.__cockpitAutoReport('sms_waiting', url); }
        } else if (kind === 'email') {
          const r = await doEmail(); if (r.startsWith('manual:')) { state.manual = r; state.paused = true; window.__cockpitAutoReport(r, url); }
        } else if (kind === 'password') {
          const r = await doPassword(); if (r.startsWith('manual:')) { state.manual = r; state.paused = true; window.__cockpitAutoReport(r, url); }
        } else if (kind === 'consent') {
          const r = await doConsent(); if (r.startsWith('manual:')) { state.manual = r; state.paused = true; window.__cockpitAutoReport(r, url); }
        } else if (kind === 'unknown') {
          state.unknown++; if (state.unknown >= 12 && state.manual !== 'unknown') { state.manual = 'unknown'; state.paused = true; window.__cockpitAutoReport('unknown', url); }
        } else state.unknown = 0;
      } finally { state.busy = false; }
    }
  })();
})();

"#;

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AutoLoginPayload {
    email: String,
    password: Option<String>,
    totp: Option<String>,
    phone: Option<String>,
    code: Option<String>,
    active: bool,
    country: Option<String>,
    callingCode: Option<String>,
}

fn auto_login_script(secrets: &ReloginSecrets) -> String {
    auto_login_script_at(secrets, chrono::Utc::now().timestamp())
}

fn auto_login_script_at(secrets: &ReloginSecrets, now_unix: i64) -> String {
    let now = now_unix;
    let totp = secrets.totp_secret.as_deref().and_then(|secret| {
        generate_totp_code(secret, now).ok().map(|preview| preview.code)
    });
    let mut sms_config = super::smsbower::SmsBowerConfig::default();
    if let Ok(vault) = super::credential_vault::Vault::open_current() {
        sms_config = vault.settings().map(|settings| settings.smsbower).unwrap_or_default();
    }
    let country = sms_config.country.trim().to_owned();
    let phone = AUTO_FILL.lock().ok()
        .and_then(|guard| guard.as_ref().and_then(|state| state.sms_phone.clone()));
    let calling_code = super::smsbower::calling_code_for(&country);
    let attempt = AUTO_FILL.lock().ok().and_then(|guard| guard.as_ref().map(|state| state.sms_epoch));
    let payload = serde_json::json!({
        "email": secrets.email, "password": secrets.password, "totp": totp,
        "phone": phone.map(|number| super::smsbower::clean_activation_value(&number)), "code": null, "active": false, "country": country, "callingCode": calling_code, "attempt": attempt,
    });
    format!("{}\n// issued={}\n", AUTO_LOGIN_JS.replace("/*__CONFIG__*/", &payload.to_string()), now)
}

#[derive(Default)]
struct AutoFillState {
    /// Queue item identity, distinct from the OAuth session's login_id.
    queue_item_id: Option<String>,
    last_kind: Option<String>,
    ticks: u32,
    telephone_needed: bool,
    /// Total number-acquisition attempts across the whole queue item.
    sms_attempts: u8,
    last_sms_error: Option<String>,
    sms_code: Option<String>,
    sms_activation: Option<String>,
    sms_failed: bool,
    sms_settled: bool,
    sms_phone: Option<String>,
    sms_epoch: u64,
    sms_polling: bool,
    pending_telephone: bool,
    sms_phase: SmsPhase,
    sms_owner: Option<String>,
    sms_lease: Option<u64>,
}

#[derive(Default, PartialEq, Eq, Debug)]
enum SmsPhase { #[default] Empty, Acquiring, Installed, Polling, Finished }

#[derive(Clone)]
struct SmsLease { login: String, epoch: u64, api_id: String, cancelled: bool, completed: bool, refunded: bool, polling: bool }
static SMS_LEASES: Mutex<Vec<SmsLease>> = Mutex::new(Vec::new());

static AUTO_FILL: Mutex<Option<AutoFillState>> = Mutex::new(None);

fn reset_auto_fill() {
    if let Ok(mut guard) = AUTO_FILL.lock() {
        *guard = Some(AutoFillState::default());
    }
}

fn active_login_id() -> String {
    codex_oauth::current_relogin_login_id().unwrap_or_default()
}

fn is_sms_flow_active() -> bool {
    AUTO_FILL.lock().ok().and_then(|guard| guard.as_ref().map(|state| state.telephone_needed)).unwrap_or(false)
}

fn auto_fill_already_handled(kind: &str) -> bool {
    if let Ok(guard) = AUTO_FILL.lock() {
        if let Some(state) = guard.as_ref() {
            if state.last_kind.as_deref() == Some(kind) {
                // Same manual reason reported again: keep the pause without re-raising.
                return true;
            }
        }
    }
    false
}

pub(crate) fn manual_pause_kind(kind: &str) -> bool {
    matches!(kind, "captcha" | "otp" | "workspace" | "unknown" | "missing_email_input"
        | "missing_password_input" | "missing_password" | "missing_totp" | "missing_totp_input")
}

pub(crate) fn record_auto_fill_kind(kind: &str) {
    if let Ok(mut guard) = AUTO_FILL.lock() {
        if let Some(state) = guard.as_mut() {
            state.last_kind = Some(kind.to_string());
        }
    }
}

fn bump_auto_fill_tick() -> u32 {
    if let Ok(mut guard) = AUTO_FILL.lock() {
        if let Some(state) = guard.as_mut() {
            state.ticks = state.ticks.saturating_add(1);
            return state.ticks;
        }
    }
    u32::MAX
}

fn update_auth_in_window(window: &tauri::WebviewWindow, totp: Option<&str>, phone: Option<&str>, code: Option<&str>) {
    let mut payload = serde_json::json!({});
    if let Some(totp) = totp {
        payload["totp"] = serde_json::json!(totp);
    }
    if let Some(phone) = phone {
        payload["phone"] = serde_json::json!(phone);
    }
    if let Some(code) = code {
        payload["code"] = serde_json::json!(code);
    }
    if payload.as_object().is_some_and(|object| object.is_empty()) {
        return;
    }
    let script = format!(
        "window.__cockpitUpdateAuth && window.__cockpitUpdateAuth({});",
        serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into())
    );
    let _ = window.eval(script);
}

fn take_sms_event(state: &AutoFillState) -> Option<String> {
    if state.sms_failed {
        return Some("sms_failed".into());
    }
    if state.sms_activation.is_some() {
        return state.sms_code.as_ref().map(|_| "sms_code_ready".into());
    }
    None
}

fn set_browser_phone(app: &AppHandle, phone: &str, attempt: Option<u64>) {
    if let Some(window) = app.get_webview_window(WINDOW_LABEL) {
        let mut sms_config = super::smsbower::SmsBowerConfig::default();
        if let Ok(vault) = super::credential_vault::Vault::open_current() {
            sms_config = vault.settings().map(|settings| settings.smsbower).unwrap_or_default();
        }
        let payload = serde_json::json!({
            "phone": phone, "country": sms_config.country.trim(), "attempt": attempt,
            "callingCode": super::smsbower::calling_code_for(&sms_config.country),
        });
        let _ = window.eval(format!("window.__cockpitUpdateAuth && window.__cockpitUpdateAuth({});", payload));
    }
}

fn reset_sms_state(stop_sessions: bool) {
    if let Ok(mut guard) = AUTO_FILL.lock() {
        if let Some(state) = guard.as_mut() {
            state.telephone_needed = false;
            state.sms_attempts = 0;
            state.last_sms_error = None;
            state.sms_code = None;
            state.sms_activation = None;
            state.sms_failed = false;
            state.sms_phone = None;
            state.sms_epoch = state.sms_epoch.wrapping_add(1);
            state.sms_polling = false;
            if stop_sessions {
                state.ticks = 0;
            }
        }
    }
}

fn sms_failure(app: &AppHandle, message: &str) {
    crate::modules::logger::log_warn(&format!("Codex relogin SMSBower 失败: {message}"));
    if let Ok(mut guard) = AUTO_FILL.lock() {
        if let Some(state) = guard.as_mut() {
            state.sms_failed = true;
            state.last_sms_error = Some(message.to_owned());
        }
    }
    let hint = format!("短信接码失败：{message}；正在切换下一个账号。");
    relogin_queue::waiting_manual_any(app, &hint);
}

async fn current_sms_config() -> Result<super::smsbower::SmsBowerConfig, String> {
    with_vault(|v| Ok(v.settings()?.smsbower)).await
}

async fn current_sms_proxy(login_id: &str) -> Option<String> {
    // Reuse the OAuth login session's request proxy, keeping SMSBower on the
    // same egress as the login window without adding a second proxy store.
    codex_oauth::request_proxy_for_login(login_id)
}

/// Validate both independent identities: the OAuth session owns the phone
/// flow, and the queue item (never the OAuth login_id) still owns the driver.
fn sms_target_matches(login_id: &str, current_login: Option<&str>, state_login: Option<&str>, queue_item_id: Option<&str>) -> Option<String> {
    if current_login != Some(login_id) || state_login != Some(login_id) { return None; }
    queue_item_id.filter(|id| !id.is_empty()).map(str::to_owned)
}

/// Locking owner check shared by send, rotate, ready and retry paths.
fn sms_is_current_epoch(epoch: u64) -> bool {
    let Some(login_id) = codex_oauth::current_relogin_login_id() else { return false; };
    let queue_item_id = AUTO_FILL.lock().ok().and_then(|guard| guard.as_ref().and_then(|s| {
        if s.sms_epoch != epoch || s.sms_failed
            || !matches!(s.sms_phase, SmsPhase::Acquiring | SmsPhase::Installed | SmsPhase::Polling) {
            return None;
        }
        sms_target_matches(&login_id, Some(&login_id), s.sms_owner.as_deref(), s.queue_item_id.as_deref())
    }));
    queue_item_id.is_some_and(|item_id| relogin_queue::owns_driver(&item_id))
}

fn sms_snapshot() -> Option<(u64, Option<String>, Option<String>, bool)> {
    let guard = AUTO_FILL.lock().ok()?;
    guard.as_ref().map(|s| (s.sms_epoch, s.sms_activation.clone(), s.sms_phone.clone(), s.sms_failed))
}

fn sms_is_current(epoch: u64, pair: &str) -> bool {
    if !sms_is_current_epoch(epoch) { return false; }
    AUTO_FILL.lock().ok().and_then(|guard| guard.as_ref().map(|s|
        s.sms_epoch == epoch && s.sms_activation.as_deref() == Some(pair))).unwrap_or(false)
}


fn sms_failure_for_epoch(app: &AppHandle, epoch: u64, message: &str) {
    if sms_is_current_epoch(epoch) { sms_failure(app, message); }
}

fn set_sms_attempt_progress(app: &AppHandle, login_id: &str, epoch: u64, attempt: u8) {
    let queue_item_id = {
        let Ok(mut guard) = AUTO_FILL.lock() else { return; };
        let Some(state) = guard.as_mut() else { return; };
        if state.sms_owner.as_deref() != Some(login_id)
            || state.sms_epoch != epoch
            || state.sms_phase != SmsPhase::Acquiring
            || state.sms_failed
            || state.sms_settled
        {
            return;
        }
        state.sms_attempts = attempt.min(MAX_SMS_ATTEMPTS);
        state.queue_item_id.clone()
    };
    let Some(queue_item_id) = queue_item_id else { return; };
    relogin_queue::auto_processing(app, &queue_item_id, &sms_attempt_hint(attempt));
}

fn sms_attempt_hint(attempt: u8) -> String {
    if attempt <= 1 {
        format!("SMSBower 正在取号 (第 {attempt}/{MAX_SMS_ATTEMPTS} 次)...")
    } else {
        format!("SMSBower 接码重试中 (第 {attempt}/{MAX_SMS_ATTEMPTS} 次)...")
    }
}

fn register_lease(login: &str, epoch: u64, pair: &str) {
    if let Ok(mut leases) = SMS_LEASES.lock() {
        leases.retain(|lease| !(lease.cancelled || lease.completed || lease.refunded) || lease.epoch + 256 > epoch);
        leases.push(SmsLease {
            login: login.to_owned(), epoch, api_id: super::smsbower::clean_activation_value(pair),
            cancelled: false, completed: false, refunded: false, polling: false,
        });
    }
}

/// Claim exactly one terminal action for a rental. A stale poll, cancellation
/// and OAuth completion can race; only the first caller sends setStatus.
fn claim_lease(login: &str, epoch: u64, pair: &str, confirm: bool) -> bool {
    let id = super::smsbower::clean_activation_value(pair);
    let Ok(mut leases) = SMS_LEASES.lock() else { return false; };
    let Some(lease) = leases.iter_mut().find(|lease| lease.login == login
        && lease.epoch == epoch && lease.api_id == id) else { return false; };
    if lease.cancelled || lease.completed || lease.refunded { return false; }
    if confirm { lease.completed = true; } else { lease.cancelled = true; }
    lease.polling = false;
    true
}

async fn claimed_refund(config: &super::smsbower::SmsBowerConfig, proxy: Option<&str>,
    login: &str, epoch: u64, pair: &str) -> Option<bool> {
    if !claim_lease(login, epoch, pair, false) { return None; }
    let ok = super::smsbower::refund(config, proxy, pair).await;
    if !ok {
        crate::modules::logger::log_warn(&format!("Codex relogin SMSBower 退号失败: activation={} login={login}", super::smsbower::clean_activation_value(pair)));
    }
    Some(ok)
}

async fn refund_rental(config: &super::smsbower::SmsBowerConfig, proxy: Option<&str>,
    login: &str, epoch: u64, pair: &str) -> bool {
    claimed_refund(config, proxy, login, epoch, pair).await == Some(true)
}

fn fail_sms_for_login(app: &AppHandle, login_id: &str, message: &str) { fail_sms_if_owner(app, login_id, message); }

fn fail_sms_if_owner(app: &AppHandle, login_id: &str, message: &str) {
    let own = AUTO_FILL.lock().ok().and_then(|guard| guard.as_ref().map(|state|
        state.sms_owner.as_deref() == Some(login_id) && !state.sms_settled && !state.sms_failed)).unwrap_or(false);
    if own { sms_failure(app, message); }
}

async fn acquire_sms_for_session(app: &AppHandle, login_id: &str, _retry: bool) -> Result<(u64, String, String), String> {
    let config = current_sms_config().await?;
    if !config.enabled || config.api_key.trim().is_empty() {
        return Err("SMSBower 未启用或 API Key 未配置".into());
    }
    let queue_item_id = codex_oauth::current_relogin_login_id().and_then(|current| {
        AUTO_FILL.lock().ok().and_then(|guard| guard.as_ref().and_then(|state|
            sms_target_matches(login_id, Some(&current), state.sms_owner.as_deref(), state.queue_item_id.as_deref())))
    });
    if !queue_item_id.is_some_and(|item_id| relogin_queue::owns_driver(&item_id)) {
        return Err("重登已取消".into());
    }
    let proxy = current_sms_proxy(login_id).await;
    let (epoch, base_attempts) = {
        let mut guard = AUTO_FILL.lock().map_err(|_| "SMS 状态不可用".to_string())?;
        let state = guard.as_mut().ok_or("SMS 状态不可用")?;
        if state.sms_owner.as_deref() != Some(login_id)
            || !matches!(state.sms_phase, SmsPhase::Empty | SmsPhase::Finished)
            || state.sms_failed
            || state.sms_settled
        {
            return Err("短信接码会话仍在结束中，请稍候重试".into());
        }
        if state.sms_attempts >= MAX_SMS_ATTEMPTS {
            return Err(format!("SMSBower 接码已重试 {MAX_SMS_ATTEMPTS} 次"));
        }
        let base_attempts = state.sms_attempts;
        state.sms_epoch = state.sms_epoch.wrapping_add(1);
        state.sms_phase = SmsPhase::Acquiring; state.sms_polling = false;
        state.sms_phone = None; state.sms_activation = None; state.sms_code = None;
        state.sms_failed = false; state.sms_settled = false; state.sms_lease = None;
        (state.sms_epoch, base_attempts)
    };
    let remaining = MAX_SMS_ATTEMPTS.saturating_sub(base_attempts);
    let acquisition = super::smsbower::acquire_with_progress(
        &config,
        proxy.as_deref(),
        remaining,
        |local_attempt| {
            set_sms_attempt_progress(
                app,
                login_id,
                epoch,
                base_attempts.saturating_add(local_attempt),
            );
        },
    )
    .await;
    match acquisition {
        Ok(activation) => {
            // Register before checking cancellation: a provider rental must be
            // refundable even if this OAuth session has already lost ownership.
            register_lease(login_id, epoch, &activation);
            if !sms_is_current_epoch(epoch) {
                let _ = refund_rental(&config, proxy.as_deref(), login_id, epoch, &activation).await;
                return Err("重登已取消".into());
            }
            let phone = match super::smsbower::phone_for_activation(&config, proxy.as_deref(), &activation).await {
                Ok(phone) => phone,
                Err(error) => {
                    let _ = refund_rental(&config, proxy.as_deref(), login_id, epoch, &activation).await;
                    if let Ok(mut guard) = AUTO_FILL.lock() {
                        if let Some(state) = guard.as_mut().filter(|s| s.sms_epoch == epoch) {
                            state.sms_phase = SmsPhase::Finished; state.sms_polling = false;
                        }
                    }
                    fail_sms_if_owner(app, login_id, &error);
                    return Err(error);
                }
            };
            let installed = if let Ok(mut guard) = AUTO_FILL.lock() {
                guard.as_mut().filter(|s| s.sms_epoch == epoch && s.sms_owner.as_deref() == Some(login_id)
                    && s.sms_phase == SmsPhase::Acquiring && !s.sms_failed)
                    .map(|s| {
                        s.sms_activation = Some(activation.clone()); s.sms_phone = Some(phone.clone());
                        s.sms_lease = Some(epoch); s.sms_phase = SmsPhase::Installed; s.sms_polling = false;
                    }).is_some()
            } else { false };
            if !installed || !sms_is_current_epoch(epoch) {
                let _ = refund_rental(&config, proxy.as_deref(), login_id, epoch, &activation).await;
                if let Ok(mut guard) = AUTO_FILL.lock() {
                    if let Some(state) = guard.as_mut().filter(|s| s.sms_epoch == epoch) {
                        state.sms_phase = SmsPhase::Finished; state.sms_polling = false;
                    }
                }
                return Err("重登已取消".into());
            }
            set_browser_phone(app, &phone, Some(epoch));
            Ok((epoch, activation, phone))
        }
        Err(error) => {
            if let Ok(mut guard) = AUTO_FILL.lock() {
                if let Some(state) = guard.as_mut().filter(|s| s.sms_epoch == epoch && s.sms_phase == SmsPhase::Acquiring) {
                    state.sms_phase = SmsPhase::Finished; state.sms_polling = false;
                }
            }
            fail_sms_if_owner(app, login_id, &error);
            Err(error)
        }
    }
}

async fn start_sms_for_session(app: &AppHandle, login_id: &str, retry: bool) {
    if let Err(error) = acquire_sms_for_session(app, login_id, retry).await {
        fail_sms_if_owner(app, login_id, &error);
        return;
    }
    begin_sms_poll(app, login_id).await;
}

async fn begin_sms_poll(app: &AppHandle, login_id: &str) {
    let Some((epoch, pair, lease_epoch)) = AUTO_FILL.lock().ok().and_then(|guard| {
        let state = guard.as_ref()?;
        state.sms_phone.as_ref()?;
        let pair = state.sms_activation.clone()?;
        (state.sms_owner.as_deref() == Some(login_id) && state.sms_phase == SmsPhase::Installed
            && !state.sms_settled && !state.sms_failed)
            .then_some((state.sms_epoch, pair, state.sms_lease?))
    }) else { return; };
    if !sms_is_current_epoch(epoch) { return; }
    let config = match current_sms_config().await {
        Ok(config) => config,
        Err(error) => { fail_sms_if_owner(app, login_id, &error); return; }
    };
    let proxy = current_sms_proxy(login_id).await;
    // Pair the ready request with the Installed -> Polling transition. Only the
    // last owner of this exact rental may start polling it.
    let polling = AUTO_FILL.lock().ok().and_then(|mut guard| guard.as_mut()
        .filter(|s| s.sms_epoch == epoch && s.sms_owner.as_deref() == Some(login_id)
            && s.sms_activation.as_deref() == Some(&pair) && s.sms_phase == SmsPhase::Installed)
        .map(|s| { s.sms_phase = SmsPhase::Polling; s.sms_polling = true; })).is_some();
    if !polling { return; }
    let id = super::smsbower::clean_activation_value(&pair);
    if let Err(error) = super::smsbower::ready(&config, proxy.as_deref(), &id).await {
        let _ = refund_rental(&config, proxy.as_deref(), login_id, lease_epoch, &pair).await;
        if let Ok(mut guard) = AUTO_FILL.lock() {
            if let Some(state) = guard.as_mut().filter(|s| s.sms_epoch == epoch && s.sms_owner.as_deref() == Some(login_id)) {
                state.sms_phase = SmsPhase::Finished; state.sms_polling = false;
            }
        }
        fail_sms_if_owner(app, login_id, &error);
        return;
    }
    SmsPollJob { app: app.clone(), config, proxy, id, login_id: login_id.to_owned(), epoch, pair, lease_epoch }.spawn();
}

struct SmsPollJob {
    app: AppHandle, config: super::smsbower::SmsBowerConfig, proxy: Option<String>, id: String, login_id: String,
    epoch: u64, pair: String, lease_epoch: u64,
}

impl SmsPollJob {
    fn spawn(self) {
        tauri::async_runtime::spawn(async move {
            let delivered = super::smsbower::wait_code(&self.config, self.proxy.as_deref(), &self.id).await;
            if !sms_is_current(self.epoch, &self.pair) { return; }
            match delivered {
                Ok(code) => {
                    let phone = sms_snapshot().and_then(|(_, _, phone, _)| phone);
                    let mut accepted = false;
                    if let Ok(mut guard) = AUTO_FILL.lock() {
                        if let Some(state) = guard.as_mut().filter(|s| s.sms_epoch == self.epoch
                            && s.sms_activation.as_deref() == Some(&self.pair) && !s.sms_failed && !s.sms_settled) {
                            state.sms_code = Some(code.clone()); accepted = true;
                        }
                    }
                    if accepted {
                        if let Some(window) = self.app.get_webview_window(WINDOW_LABEL) {
                            update_auth_in_window(&window, None, phone.as_deref(), Some(&code));
                        }
                    }
                }
                Err(error) => {
                    // The provider timeout/error no longer refunds internally. Claim
                    // this exact lease exactly once before the retry or account switch.
                    let settled = claimed_refund(&self.config, self.proxy.as_deref(), &self.login_id, self.lease_epoch, &self.pair).await;
                    if settled.is_none() { return; }
                    if settled == Some(false) {
                        fail_sms_for_login(&self.app, &self.login_id, &format!("{error}；SMSBower 退号失败"));
                        return;
                    }
                    let retry = AUTO_FILL.lock().ok().and_then(|mut guard| {
                        let state = guard.as_mut()?;
                        if state.sms_epoch != self.epoch || state.sms_owner.as_deref() != Some(&self.login_id)
                            || state.sms_activation.as_deref() != Some(&self.pair)
                            || state.sms_phase != SmsPhase::Polling || state.sms_failed || state.sms_settled {
                            return None;
                        }
                        let retry = state.sms_attempts > 0 && state.sms_attempts < MAX_SMS_ATTEMPTS;
                        state.sms_activation = None; state.sms_phone = None; state.sms_code = None;
                        state.sms_polling = false; state.sms_phase = SmsPhase::Finished;
                        Some(retry)
                    });
                    match retry {
                        Some(true) => start_sms_for_session(&self.app, &self.login_id, true).await,
                        Some(false) => fail_sms_if_owner(&self.app, &self.login_id, &error),
                        None => {}
                    }
                }
            }
        });
    }
}

/// Retry on a fresh number while the shared ten-attempt budget allows.
async fn retry_sms_for_session(app: &AppHandle, login_id: &str) {
    start_sms_for_session(app, login_id, true).await;
}

/// 人工在窗口完成验证/选择后调用：清除暂停标记并让页面内自动填充脚本继续，
/// 同时把队列项从 waiting_manual 恢复为 running。
pub(crate) fn resume_auto_login(app: &AppHandle) {
    if let Ok(mut guard) = AUTO_FILL.lock() {
        if let Some(state) = guard.as_mut() {
            state.last_kind = None;
        }
    }
    relogin_queue::resume_manual_any(app);
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        if let Some(window) = handle.get_webview_window(WINDOW_LABEL) {
            let _ = window.eval("window.__cockpitAutoResume && window.__cockpitAutoResume();");
        }
    });
}

/// Called by the login window script (through a Tauri command) when a page needs
/// human action: captcha, email/SMS code, multiple workspaces, missing credentials
/// or an unrecognised screen. Pauses automation, reveals and focuses the window,
/// and switches the queue item into `waiting_manual`.
pub(crate) fn handle_auto_login_event(app: Option<&AppHandle>, kind: &str) -> Option<()> {
    handle_auto_login_event_for_attempt(app, kind, None)
}

fn handle_auto_login_event_for_attempt(app: Option<&AppHandle>, kind: &str, attempt: Option<u64>) -> Option<()> {
    let login_id = active_login_id();
    match kind {
        "sms_failed" => {
            let handle = app.cloned()?;
            let attempt = attempt?;
            if login_id.is_empty() { return None; }
            let plan = AUTO_FILL.lock().ok().and_then(|mut guard| {
                let state = guard.as_mut()?;
                if state.sms_owner.as_deref() != Some(login_id.as_str()) || state.sms_epoch != attempt
                    || !matches!(state.sms_phase, SmsPhase::Installed | SmsPhase::Polling)
                    || state.sms_failed || state.sms_settled { return None; }
                let pair = state.sms_activation.clone()?;
                let lease_epoch = state.sms_lease.unwrap_or(attempt);
                let retry = state.sms_attempts > 0 && state.sms_attempts < MAX_SMS_ATTEMPTS;
                state.sms_activation = None; state.sms_phone = None; state.sms_code = None;
                state.sms_polling = false; state.sms_phase = SmsPhase::Finished;
                Some((pair, lease_epoch, retry))
            });
            let Some((pair, lease_epoch, retry)) = plan else { return None; };
            tauri::async_runtime::spawn(async move {
                let config = match current_sms_config().await {
                    Ok(config) => config,
                    Err(error) => { fail_sms_for_login(&handle, &login_id, &error); return; }
                };
                let proxy = current_sms_proxy(&login_id).await;
                let rejected = "OpenAI 拒收手机号或验证码";
                match claimed_refund(&config, proxy.as_deref(), &login_id, lease_epoch, &pair).await {
                    Some(true) if retry => start_sms_for_session(&handle, &login_id, true).await,
                    Some(true) => fail_sms_for_login(&handle, &login_id, rejected),
                    Some(false) => fail_sms_for_login(&handle, &login_id, &format!("{rejected}；SMSBower 退号失败")),
                    None => {}
                }
            });
            return None;
        }
        "sms_code_submitted" | "sms_waiting" => return None,
        "telephone_required" => {
            let handle = app.cloned()?;
            let attempt = attempt?;
            if login_id.is_empty() { return None; }
            let started = AUTO_FILL.lock().ok().and_then(|mut guard| {
                let state = guard.as_mut()?;
                if state.sms_epoch != attempt || !matches!(state.sms_phase, SmsPhase::Empty | SmsPhase::Finished)
                    || state.sms_failed || state.sms_settled
                    || state.sms_owner.as_deref().is_some_and(|owner| owner != login_id) { return None; }
                state.sms_owner = Some(login_id.clone()); state.telephone_needed = true;
                Some(())
            }).is_some();
            if !started { return None; }
            tauri::async_runtime::spawn(async move { start_sms_for_session(&handle, &login_id, false).await; });
            return None;
        }
        _ => {}
    }
    if !manual_pause_kind(kind) || auto_fill_already_handled(kind) {
        return None;
    }
    record_auto_fill_kind(kind);
    let reason = match kind {
        "captcha" => "人机验证",
        "otp" => "邮箱或短信验证码",
        "workspace" => "多工作区选择",
        "missing_email_input" | "missing_password_input" | "missing_password"
        | "missing_totp" | "missing_totp_input" => "缺少自动登录所需凭据或输入框",
        "unknown" => "未知页面",
        _ => "需要人工确认",
    };
    crate::modules::logger::log_warn(&format!(
        "Codex relogin 自动登录暂停: reason={}",
        kind
    ));
    let hint = format!("自动登录暂停：{reason}。请在登录窗口完成操作，完成后会自动继续。");
    if let Some(app) = app { relogin_queue::waiting_manual_any(app, &hint); }
    Some(())
}

pub(crate) fn record_auto_login_event(app: &AppHandle, kind: &str, _url: &str) {
    record_auto_login_event_for_attempt(app, kind, _url, None);
}

pub(crate) fn record_auto_login_event_for_attempt(app: &AppHandle, kind: &str, _url: &str, attempt: Option<u64>) {
    handle_auto_login_event_for_attempt(Some(app), kind, attempt);
    if manual_pause_kind(kind) {
        let app = app.clone();
        tauri::async_runtime::spawn(async move { let _ = focus_window(&app).await; });
    }
}

#[derive(Deserialize)]
struct AutoPollReport {
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    url: String,
    #[serde(default)]
    attempt: Option<u64>,
}

fn parse_auto_poll_report(raw: &str) -> Option<AutoPollReport> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" || trimmed == "undefined" {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let value = if let Some(text) = value.as_str() {
        serde_json::from_str(text).ok()?
    } else {
        value
    };
    serde_json::from_value(value).ok()
}

#[cfg(windows)]
fn poll_auto_login_state(app: &AppHandle, window: &tauri::WebviewWindow) -> bool {
    use webview2_com::{ExecuteScriptCompletedHandler, Microsoft::Web::WebView2::Win32::ICoreWebView2};
    use windows_core::HSTRING;

    let handle = app.clone();
    let result = window.clone().with_webview(move |webview| {
        // SAFETY: Wry invokes this callback on the WebView's owning UI thread and
        // the controller remains alive while the window exists. The bound is the
        // WebView2 COM ABI; the callback is retained by WebView2 until completion.
        let result = unsafe {
            let view = webview.controller().CoreWebView2();
            view.and_then(|view| {
                let handler = ExecuteScriptCompletedHandler::create(Box::new(move |_, json| {
                    if let Some(report) = parse_auto_poll_report(&json) {
                        if let Some(kind) = report.kind.filter(|kind| !kind.is_empty()) {
                            record_auto_login_event_for_attempt(&handle, &kind, &report.url, report.attempt);
                        }
                    }
                    Ok(())
                }));
                view.ExecuteScript(&HSTRING::from(SCRIPT_POLL_JS), &handler)
            })
        };
        if let Err(error) = result {
            crate::modules::logger::log_warn(&format!(
                "Codex relogin 自动填充状态回读失败: {error:?}"
            ));
        }
    });
    result.is_ok()
}

#[cfg(not(windows))]
fn poll_auto_login_state(_app: &AppHandle, _window: &tauri::WebviewWindow) -> bool {
    false
}

async fn wait_for_authorization(
    app: &AppHandle,
    item_id: &str,
    email: &str,
    login_id: &str,
    secrets: &ReloginSecrets,
    cancel: &CancellationToken,
) -> Result<codex_oauth::CodexOAuthCompletion, &'static str> {
    let _ = email;
    reset_auto_fill();
    if let Ok(mut guard) = AUTO_FILL.lock() {
        if let Some(state) = guard.as_mut() {
            state.queue_item_id = Some(item_id.to_owned());
        }
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
    let mut interval = tokio::time::interval(Duration::from_millis(400));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut injected = false;
    let mut last_inject = Instant::now();
    let mut last_url = String::new();
    let mut last_issued = i64::MIN;
    let mut last_poll = Instant::now() - Duration::from_millis(SCRIPT_PUMP_MS);
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err("重登已取消"),
            _ = tokio::time::sleep_until(deadline) => return Err("Codex OAuth 登录已超时"),
            _ = interval.tick() => {}
        }
        let window = app.get_webview_window(WINDOW_LABEL);
        let window_open = window.is_some();
        if codex_oauth::current_relogin_login_id().as_deref() != Some(login_id) { return Err("重登已取消"); }
        let callback_ready = codex_oauth::relogin_callback_ready(login_id)
            .map_err(|_| "Codex OAuth 会话已结束或超时")?;
        if authorization_ready(callback_ready, window_open)? {
            return codex_oauth::complete_relogin_oauth(login_id)
                .await
                .map_err(|_| "Codex OAuth 令牌交换失败");
        }
        if let Some(window) = window {
            // The hidden WebView may suspend rendering/timers. Mount once, then
            // use a lightweight updater; re-injecting the full script would reset
            // its single loop and discard queued readback events.
            let url_changed = window
                .url()
                .map(|u| u.to_string())
                .ok()
                .is_some_and(|u| u != last_url);
            let now_unix = chrono::Utc::now().timestamp();
            let totp_rollover = secrets.totp_secret.is_some()
                && last_issued >= 0
                && now_unix / 30 != last_issued / 30;
            if !injected || url_changed {
                let _ = window.eval(auto_login_script(secrets));
                if let Ok(u) = window.url() {
                    last_url = u.to_string();
                }
                last_issued = now_unix;
                injected = true;
            }
            if totp_rollover
                || (injected && last_inject.elapsed() >= Duration::from_millis(SCRIPT_PUMP_MS))
            {
                let fresh_totp = secrets.totp_secret.as_deref().and_then(|secret| {
                    generate_totp_code(secret, now_unix).ok().map(|preview| preview.code)
                });
                update_auth_in_window(&window, fresh_totp.as_deref(), None, None);
                last_issued = now_unix;
                last_inject = Instant::now();
            }
            if last_poll.elapsed() >= Duration::from_millis(SCRIPT_PUMP_MS) {
                let active = bump_auto_fill_tick();
                if active <= 6 || active % 3 == 0 {
                    if !poll_auto_login_state(app, &window) {
                        crate::modules::logger::log_warn(
                            "Codex relogin 自动填充状态回读不可用",
                        );
                    }
                }
                last_poll = Instant::now();
                if cancel.is_cancelled() {
                    return Err("重登已取消");
                }
            }
        }
    }
}

fn authorization_ready(callback_ready: bool, window_open: bool) -> Result<bool, &'static str> {
    // A validated callback may arrive just before the user closes the window.
    if !callback_ready && !window_open {
        return Err("重登窗口已关闭");
    }
    Ok(callback_ready)
}

#[cfg(test)]
#[tokio::test]
async fn only_confirmation_continues_logout() {
    let confirm = tokio::sync::Notify::new();
    let cancel = CancellationToken::new();
    let closed = CancellationToken::new();
    let wait = || wait_for_logout(&confirm, &cancel, &closed, Duration::from_secs(1));
    assert_eq!(wait_for_logout(&confirm, &cancel, &closed, Duration::ZERO).await, Err("等待注销确认超时"));
    confirm.notify_one();
    assert_eq!(wait().await, Ok(()));
    closed.cancel();
    confirm.notify_one();
    assert_eq!(wait().await, Err("安全设置窗口已关闭"));
    cancel.cancel();
    assert_eq!(wait().await, Err("重登已取消"));
}

#[test]
fn session_cleanup_closes_cancelled_or_current_windows_but_spares_successors() {
    assert!(should_close_session_windows(None, "current"));
    assert!(should_close_session_windows(Some("current"), "current"));
    assert!(!should_close_session_windows(Some("newer"), "current"));
}

#[test]
fn helper_stays_in_work_area_on_secondary_monitor() {
    let work = tauri::PhysicalRect {
        position: PhysicalPosition::new(-1920, 40),
        size: PhysicalSize::new(1920, 1040),
    };
    let at = |x, y| {
        helper_position(
            PhysicalPosition::new(x, y),
            PhysicalSize::new(920, 720),
            PhysicalSize::new(640, 68),
            &work,
            10,
        )
    };
    assert_eq!(at(-1400, 200), PhysicalPosition::new(-1260, 122));
    assert_eq!(at(-2100, 45), PhysicalPosition::new(-1920, 775));
    assert_eq!(at(-700, 200), PhysicalPosition::new(-640, 122));
}

#[test]
fn totp_classification_precedes_generic_otp() {
    let script = AUTO_LOGIN_JS;
    let totp_pos = script.find("if (hasCode && (totpHint(t)").expect("TOTP classifier");
    let generic_pos = script.find("if (hasCode && /(one-time code|verification code").expect("generic OTP classifier");
    assert!(totp_pos < generic_pos, "TOTP must be classified before generic OTP");
    assert!(script.contains("two-factor|2fa|mfa|身份验证器"));
}

#[test]
fn sms_failure_detail_survives_cancellation_and_progress_is_explicit() {
    let detail = "SMSBower 暂无 <= $0.20 的可用号码（当前报价约 $0.25）";
    assert_eq!(
        final_driver_failure(Some(detail.into()), "重登已取消"),
        detail
    );
    assert_eq!(final_driver_failure(None, "重登已取消"), "重登已取消");
    assert_eq!(
        sms_attempt_hint(3),
        "SMSBower 接码重试中 (第 3/10 次)..."
    );
}

#[test]
fn sms_ownership_uses_queue_item_not_oauth_login() {
    assert_eq!(sms_target_matches("oauth-login", Some("oauth-login"), Some("oauth-login"), Some("queue-item")), Some("queue-item".into()));
    // The OAuth login_id is not the driver identity and must never become the
    // fallback when the queue item is missing.
    assert_eq!(sms_target_matches("oauth-login", Some("oauth-login"), Some("oauth-login"), None), None);
    assert_eq!(sms_target_matches("oauth-login", Some("other-login"), Some("oauth-login"), Some("queue-item")), None);
    assert_eq!(sms_target_matches("oauth-login", Some("oauth-login"), Some("other-login"), Some("queue-item")), None);
}

#[test]
fn sms_lease_has_exactly_one_terminal_action() {
    let login = "lease-test-login";
    register_lease(login, 77, "12345:15551234567");
    assert!(claim_lease(login, 77, "12345:any-phone", false));
    assert!(!claim_lease(login, 77, "12345:15551234567", false));
    assert!(!claim_lease(login, 77, "12345:15551234567", true));
    assert!(!claim_lease("other-login", 77, "12345:15551234567", true));
    register_lease(login, 78, "54321:15557654321");
    assert!(claim_lease(login, 78, "54321:15557654321", true));
    assert!(!claim_lease(login, 78, "54321:15557654321", false));
    if let Ok(mut leases) = SMS_LEASES.lock() { leases.retain(|lease| lease.login != login); }
}

#[test]
fn auto_login_script_mounts_once_and_updates_without_resetting_state() {
    let secrets = ReloginSecrets {
        email: "tester@example.com".into(),
        password: None,
        totp_secret: None,
    };
    let script = auto_login_script_at(&secrets, 1_700_000_000);
    assert!(!script.contains("window.__cockpitAuto = false;"));
    assert!(!script.contains("window.__cockpitAutoEvents = [];"));
    assert!(script.contains("if (window.__cockpitAuto)"));
    assert!(script.contains("window.__cockpitUpdateAuth = function (next)"));
    assert!(script.contains("if (window.__cockpitUpdateAuth) window.__cockpitUpdateAuth("));
}

#[cfg(test)]
#[test]
fn auto_login_script_is_valid_javascript_and_resume_is_defined() {
    let secrets = ReloginSecrets {
        email: "tester@example.com".into(),
        password: Some("secret".into()),
        totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
    };
    let script = auto_login_script_at(&secrets, 1_700_000_000);
    assert!(script.contains("window.__cockpitAutoResume = function ()"));
    assert!(script.contains("window.__cockpitAutoState = true;"));
    assert!(script.contains("window.__cockpitAutoEvents = window.__cockpitAutoEvents || [];"));
    assert!(!script.contains("__TAURI_INTERNALS__"));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("auto-login.js");
    std::fs::write(&path, &script).unwrap();
    let output = std::process::Command::new("node")
        .arg("--check")
        .arg(&path)
        .output();
    match output {
        Ok(output) => {
            assert!(
                output.status.success(),
                "node --check failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Node is optional in Rust-only test environments; structural checks above
            // still catch the regression that previously produced invalid JS.
        }
        Err(error) => panic!("node --check could not be started: {error}"),
    }
}

#[cfg(test)]
#[test]
fn auto_login_payload_refreshes_totp_across_periods() {
    let secrets = ReloginSecrets {
        email: "tester@example.com".into(),
        password: Some("secret".into()),
        totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
    };
    let first = auto_login_script_at(&secrets, 60);
    let second = auto_login_script_at(&secrets, 120);
    assert_ne!(first, second);
    assert!(first.contains("\"totp\":\""));
}

#[cfg(test)]
#[test]
fn sms_receipt_never_consumes_oauth_and_callback_is_authoritative() {
    let secrets = ReloginSecrets { email: "tester@example.com".into(), password: None, totp_secret: None };
    assert!(!codex_oauth::test_present_relogin_callback(None));
    assert!(codex_oauth::test_present_relogin_callback(Some("+15551234567")));
    let after_receipt = codex_oauth::test_present_relogin_callback(None);
    assert!(!codex_oauth::test_present_relogin_callback(None));
    assert!(handle_auto_login_event(None, "sms_code_submitted").is_none());
    assert!(!codex_oauth::test_present_relogin_callback(None));
    assert_eq!(codex_oauth::test_present_relogin_callback(Some("oauth-accepted")), true);
    codex_oauth::test_clear_relogin_state();
    let script = auto_login_script_at(&secrets, 60);
    assert!(script.contains("\"country\":\""));
    assert!(script.contains("String(CFG.country || 'usa').trim()"));
    assert!(script.contains("calling === '+1' && /united states/.test(countryLabel) ? digits.slice(-10) : digits"));
    assert!(script.contains("matchCode"));
    assert!(script.contains("sms_failed"));
    assert!(script.contains("[role=\"option\"]"));
    codex_oauth::test_clear_relogin_state();
}
