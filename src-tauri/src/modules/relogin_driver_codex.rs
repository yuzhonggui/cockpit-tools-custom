use std::time::Duration;

use tauri::{
    AppHandle, Emitter, Manager, PhysicalPosition, PhysicalSize, WebviewUrl, WebviewWindowBuilder,
};
use tokio_util::sync::CancellationToken;

use super::{
    codex_account, codex_oauth, codex_quota,
    credential_vault::{normalize_email, with_vault, PendingTokens, PendingWriteback},
    relogin_queue::{self, ReloginQueueItem},
};

const WINDOW_LABEL: &str = "credential-relogin-codex";
pub(crate) const HELPER_WINDOW_LABEL: &str = "credential-relogin-helper";
const MANUAL_HINT: &str = "请在打开的登录窗口完成登录，授权后将自动回写新令牌。";

pub(super) enum DriverResult {
    Pending,
    NoCredential,
    Failed(&'static str),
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

fn open_helper_window(app: &AppHandle, guided: bool) -> Result<(), tauri::Error> {
    let Some(login) = app.get_webview_window(WINDOW_LABEL) else {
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
    helper.show()
}

fn close_helper_window(app: &AppHandle) {
    if let Some(helper) = app.get_webview_window(HELPER_WINDOW_LABEL) {
        if helper.destroy().is_err() {
            let _ = helper.hide();
            crate::modules::logger::log_warn("Codex OAuth helper destroy failed");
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
    let window = app
        .get_webview_window(WINDOW_LABEL)
        .ok_or("当前没有重登窗口")?;
    if let Some(helper) = app.get_webview_window(HELPER_WINDOW_LABEL) {
        if !helper.is_visible().unwrap_or(false) {
            let _ = helper.show();
        }
        if helper.is_minimized().unwrap_or(false) {
            let _ = helper.unminimize();
        }
    }
    window.show().map_err(|_| "无法显示重登窗口")?;
    window.unminimize().map_err(|_| "无法还原重登窗口")?;
    window.set_focus().map_err(|_| "无法聚焦重登窗口")?;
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
        let handle = app.clone();
        if !matches!(
            tauri::async_runtime::spawn_blocking(move || open_helper_window(&handle, true)).await,
            Ok(Ok(()))
        ) {
            crate::modules::logger::log_warn("Codex security helper open failed");
        }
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

async fn close_windows(app: &AppHandle) -> Result<(), String> {
    on_ui(app, |app| {
        close_helper_window(app);
        if let Some(window) = app.get_webview_window(WINDOW_LABEL) {
            window.destroy().map_err(|_| "无法关闭重登窗口")?;
        }
        Ok(())
    }).await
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
        Err(_) => return DriverResult::Failed("无法读取重登凭据"),
    };
    if record.platform != "codex"
        || normalize_email(&record.email) != normalize_email(&item.email)
        || record
            .linked_account_id
            .as_deref()
            .is_some_and(|id| Some(id) != item.account_id.as_deref())
    {
        return DriverResult::Failed("重登凭据关联已变更，请重新入队");
    }
    let expected_generation = if let Some(id) = item.account_id.as_deref() {
        let id = id.to_owned();
        let Ok(Some(account)) =
            tauri::async_runtime::spawn_blocking(move || codex_account::load_account(&id)).await
        else {
            return DriverResult::Failed("关联的 Codex OAuth 账号不存在");
        };
        if !relogin_queue::is_oauth_account(&account)
            || normalize_email(&account.email) != normalize_email(&item.email)
        {
            return DriverResult::Failed("关联的 Codex OAuth 账号与凭据邮箱不匹配");
        }
        if item.reason != "manual_trigger" && relogin_queue::offline_reason(&account).is_none() {
            return DriverResult::AlreadyHealthy;
        }
        Some(account.token_generation)
    } else {
        None
    };
    if cancel.is_cancelled() {
        return DriverResult::Failed("重登已取消");
    }
    if item.logout_before_relogin {
        if let Err(error) = logout_step(app, item, &cancel).await {
            return DriverResult::Failed(error);
        }
    }
    let login = match codex_oauth::start_relogin_oauth(app.clone(), item.account_id.clone()).await {
        Ok(login) => login,
        Err(error)
            if matches!(
                error.as_str(),
                "CODEX_OAUTH_SESSION_ACTIVE" | "CODEX_OAUTH_START_BUSY"
            ) =>
        {
            return DriverResult::Failed("已有 Codex OAuth 会话，请在结束后重试");
        }
        Err(_) => return DriverResult::Failed("无法启动 Codex OAuth，请检查回调端口及代理设置"),
    };
    let handle = app.clone();
    let session = login.clone();
    let outcome = if cancel.is_cancelled() {
        Err("重登已取消")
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
        Err("无法打开隔离登录窗口")
    } else {
        tokio::time::sleep(Duration::from_millis(120)).await;
        if !cancel.is_cancelled() {
            // WebView2 creation can synchronously wait for the Windows message pump.
            let handle = app.clone();
            let guided = item.logout_before_relogin;
            if !matches!(
                tauri::async_runtime::spawn_blocking(move || open_helper_window(&handle, guided)).await,
                Ok(Ok(()))
            ) {
                let _ = on_ui(app, |app| {
                    close_helper_window(app);
                    Ok(())
                })
                .await;
                crate::modules::logger::log_warn("Codex OAuth helper open failed");
            }
            if focus_window(app).await.is_err() {
                crate::modules::logger::log_warn(
                    "Codex OAuth step=manual reason=window_focus_failed",
                );
            }
            relogin_queue::waiting_manual(app, &item.id, MANUAL_HINT);
        }
        wait_for_authorization(app, &login.login_id, &cancel).await
    };
    let _ = close_windows(app).await;
    match outcome {
        Ok(completion) => {
            let tokens = PendingTokens {
                credential_id: credential_id.clone(),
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
                Err(_) => DriverResult::Failed("新令牌未能加密落盘，请检查凭据库后重新授权"),
            }
        }
        Err(error) => {
            let _ = codex_oauth::cancel_oauth_flow_for(Some(&login.login_id));
            DriverResult::Failed(error)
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
    let progress = entry.clone();
    let target = account_id.clone();
    with_vault(move |v| v.finish_pending(&progress, &target))
        .await
        .map_err(|_| "无法确认令牌回写完成")?;
    relogin_queue::writeback_succeeded(app, &entry.payload.credential_id, &account_id);
    emit_accounts_changed(app, &account_id, "oauth-relogin");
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

async fn wait_for_authorization(
    app: &AppHandle,
    login_id: &str,
    cancel: &CancellationToken,
) -> Result<codex_oauth::CodexOAuthCompletion, &'static str> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
    let mut interval = tokio::time::interval(Duration::from_millis(400));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err("重登已取消"),
            _ = tokio::time::sleep_until(deadline) => return Err("Codex OAuth 登录已超时"),
            _ = interval.tick() => {}
        }
        let window_open = app.get_webview_window(WINDOW_LABEL).is_some();
        let callback_ready = codex_oauth::relogin_callback_ready(login_id)
            .map_err(|_| "Codex OAuth 会话已结束或超时")?;
        if authorization_ready(callback_ready, window_open)? {
            return codex_oauth::complete_relogin_oauth(login_id)
                .await
                .map_err(|_| "Codex OAuth 令牌交换失败");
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

#[cfg(test)]
#[test]
fn only_a_validated_callback_completes_manual_login() {
    assert_eq!(authorization_ready(false, true), Ok(false));
    assert!(authorization_ready(false, false).is_err());
    assert_eq!(authorization_ready(true, false), Ok(true));
    assert_eq!(authorization_ready(true, true), Ok(true));
}
