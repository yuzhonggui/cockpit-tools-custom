use serde::Serialize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tauri::{
    AppHandle, Emitter, Manager, PhysicalPosition, PhysicalSize, WebviewUrl, WebviewWindowBuilder,
};
use tokio_util::sync::CancellationToken;

use super::{
    codex_account, codex_oauth, codex_quota,
    credential_vault::{
        generate_totp_code, normalize_email, with_vault, PendingTokens, PendingWriteback,
        ReloginSecrets,
    },
    relogin_queue::{self, ReloginQueueItem},
};

const WINDOW_LABEL: &str = "credential-relogin-codex";
pub(crate) const HELPER_WINDOW_LABEL: &str = "credential-relogin-helper";
const MANUAL_HINT: &str = "请在打开的登录窗口完成登录，授权后将自动回写新令牌。";
const AUTO_HINT: &str = "正在后台自动完成登录；遇到验证、选择工作区或未知页面时会自动弹出窗口交由人工处理。";
const SCRIPT_PUMP_MS: u64 = 900;
const SCRIPT_STALL_LIMIT: u32 = 25;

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

fn open_helper_window(app: &AppHandle, guided: bool, visible: bool) -> Result<(), tauri::Error> {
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
    if visible {
        helper.show()
    } else {
        Ok(())
    }
}

fn close_helper_window(app: &AppHandle) {
    if let Some(helper) = app.get_webview_window(HELPER_WINDOW_LABEL) {
        if helper.destroy().is_err() {
            let _ = helper.hide();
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
    // 每次登录前都先尝试撤销该账号的旧 OAuth 令牌；需要登出所有设备时再打开
    // 安全设置页面让用户确认。WebView2 数据目录按每次登录独立分配。
    let _ = codex_oauth::revoke_account_oauth_tokens(item.account_id.as_deref()).await;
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
        wait_for_authorization(
            app,
            &item.id,
            &item.email,
            &login.login_id,
            &secrets,
            &cancel,
        )
        .await
    };
    let _ = close_windows(app).await;
    clear_auto_fill_state();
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

// ─────────────────────────── 自动填充脚本（页面内状态机） ───────────────────────────

/// 注入到登录窗口页面中的自动填充状态机。所有凭据通过 replace 占位符内联，只存在于
/// 页面作用域内，不写入 window 持久存储。脚本只识别标准表单并对已知页面操作：
/// 邮箱页、密码页、TOTP 页、可选的工作区/初始化按钮。遇到人机验证、邮箱/短信
/// 验证码、多工作区选择、缺少凭据或未知页面时，停止操作并要求人工接管。
const AUTO_LOGIN_JS: &str = r#"
(function () {
  if (window.__cockpitAuto) return;
  const CFG = /*__CONFIG__*/;
  const state = { url: '', stage: '', at: 0, busy: false, manual: null, paused: false, unknown: 0 };
  window.__cockpitAuto = true;
  window.__cockpitAutoResume = function () {
    state.manual = null; state.paused = false; state.unknown = 0;
  };
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const vis = el => !!el && el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden' && getComputedStyle(el).display !== 'none';
  const txt = el => ((el && (el.innerText || el.value || '')) || '').replace(/\s+/g, ' ').trim();
  const low = el => txt(el).toLowerCase();
  const host = () => location.hostname.toLowerCase();
  const pathname = () => location.pathname.toLowerCase();
  const pick = (root, sel) => {
    for (const s of sel) {
      const els = (root || document).querySelectorAll(s);
      for (const el of els) if (vis(el) && !el.disabled && !el.readOnly) return el;
    }
    return null;
  };
  const setVal = (el, value) => {
    if (!el) return false;
    const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  };
  const pageText = () => low(document.body || document.body);
  const thirdParty = b => {
    if (!b) return true;
    const blob = (low(b) + ' ' + (b.getAttribute('name') || '') + ' ' + (b.id || '')).toLowerCase();
    return /google|microsoft|apple|github|phone|电话号码|电话|手机|continue with|使用.*登录|sign in with|log in with/.test(blob) || b.getAttribute('type') === 'checkbox';
  };
  const primaryButtons = () => [...document.querySelectorAll('button,input[type=submit],[role=button]')].filter(vis);
  const findPrimary = () => {
    const all = primaryButtons();
    // 明确的主提交按钮：type=submit 且 class 命中 primary / btn-primary
    for (const b of all) {
      const cls = (b.className || '').toString();
      if ((b.getAttribute('type') === 'submit') && /(_primary_|btn-primary|primary)/.test(cls) && !thirdParty(b)) return b;
    }
    for (const b of all) {
      const testid = (b.getAttribute('data-testid') || '').toLowerCase();
      if ((testid.includes('continue') || testid.includes('submit')) && !thirdParty(b)) return b;
    }
    const inForm = all.filter(b => b.closest('form') && !thirdParty(b) && (b.getAttribute('type') === 'submit' || b.getAttribute('type') == null));
    if (inForm.length === 1) return inForm[0];
    if (inForm.length > 1) {
      const main = inForm.find(b => { const cls = (b.className||'').toString(); return /(_primary_|btn-primary)/.test(cls); });
      if (main) return main;
      return inForm[0];
    }
    const single = all.filter(b => !thirdParty(b) && /^(continue|继续|next|下一步|log in|login|sign in|登录|verify|验证)$/.test(low(b)));
    if (single.length === 1) return single[0];
    return null;
  };
  const waitEnabled = async (btn, timeout = 6000) => {
    const t0 = Date.now();
    while (btn && btn.disabled && Date.now() - t0 < timeout) await sleep(200);
    return btn && !btn.disabled;
  };
  const clickPrimary = async () => {
    const b = findPrimary();
    if (!b) return false;
    if (!(await waitEnabled(b))) return false;
    b.click();
    return true;
  };
  const submitFocused = () => {
    const el = document.activeElement;
    const form = (el && el.closest && el.closest('form')) || document.querySelector('form');
    if (!form) return false;
    if (form.requestSubmit) form.requestSubmit(); else form.submit();
    return true;
  };

  // ── 页面分类 ────────────────────────────────────────────────
  const classify = () => {
    const h = host(), p = pathname(), t = pageText();
    if (h === 'challenges.cloudflare.com' || document.querySelector('iframe[src*="challenges.cloudflare.com"], iframe[src*="turnstile"], iframe[src*="hcaptcha"], iframe[src*="recaptcha"], [data-sitekey]')) return 'captcha';
    const visibleCaptcha = [...document.querySelectorAll('iframe, div, span, button')].some(el => vis(el) && /(verify you are human|i'?m not a robot|确认您是真人|验证您是人类|人机验证)/i.test(txt(el)));
    if (visibleCaptcha) return 'captcha';
    // 验证码输入（邮箱/短信/一次性验证码）：但独立的 TOTP 框走 totp 分支
    const codeInputs = [...document.querySelectorAll('input')].filter(vis);
    const hasOtp = codeInputs.some(el => {
      const meta = (el.name + ' ' + el.id + ' ' + (el.autocomplete||'') + ' ' + (el.getAttribute('inputmode')||'')).toLowerCase();
      return el.maxLength === 1 || el.maxLength === 6 || meta.includes('one-time-code') || el.autocomplete === 'one-time-code';
    });
    const otpPage = hasOtp && /(verify your identity|enter the code|enter your code|check your email|check your phone|verification code|one-time code|confirm your email|验证码|输入验证码|确认您的邮箱|验证您的身份)/i.test(t);
    const pwd = pick(document, ['input[type="password"]', 'input[name="password"]', 'input[autocomplete="current-password"]']);
    const email = pick(document, ['input[type="email"]', 'input[name="email"]', 'input#email', 'input[autocomplete="username"]:not([type=hidden])', 'input[placeholder*="email" i]', 'input[aria-label*="email" i]']);
    if (pwd && (!email || email.value.trim().toLowerCase() === CFG.email.trim().toLowerCase())) return 'password';
    if (hasOtp && otpPage) return 'otp';
    if (email && (h.endsWith('openai.com') || h.endsWith('chatgpt.com'))) return 'email';
    if (otpPage) return 'otp';
    if (/(enter the 6-digit|enter your 6-digit|6-digit code|two-factor|2fa|验证器|双重验证|两步验证|authentication code|验证码应用)/i.test(t)) {
      const totpInput = pick(document, ['input[name="code"]', 'input[name="totp"]', 'input[name="otp"]', 'input[autocomplete="one-time-code"]']);
      if (totpInput) return 'totp';
    }
    if (pwd) return 'password';
    // 工作区/组织选择
    const orgButtons = [...document.querySelectorAll('button,[role="option"],[role="radio"],a')].filter(vis).filter(el => /(work|personal|team|business|organisation|organization|workspace|个人|工作区|团队|组织|企业)/i.test(txt(el)));
    if (orgButtons.length > 1 && /(choose|select|选择|切换).*(account|workspace|organization|工作区|组织)/i.test(t)) return 'workspace';
    // 完成后的中转/确认页：没有输入框也没有主要按钮
    if (/(log in to codex|sign in to codex|authorize|授权)/i.test(t) && !email && !pwd) {
      const b = primaryButtons().find(b => !thirdParty(b) && /(continue|allow|approve|authorize|继续|允许|授权|登录|sign in|log in)/i.test(low(b)));
      if (b) return 'consent';
    }
    return 'unknown';
  };

  // ── 各步骤 ──────────────────────────────────────────────────
  const doEmail = async () => {
    const el = pick(document, ['input[type="email"]', 'input[name="email"]', 'input#email', 'input[autocomplete="username"]:not([type=hidden])']);
    if (!el) return 'manual:missing_email_input';
    if (el.value.trim().toLowerCase() === CFG.email.trim().toLowerCase() && state.stage === 'email_submitted') return 'wait';
    setVal(el, CFG.email);
    await sleep(350 + Math.random() * 400);
    if (!(await clickPrimary())) {
      submitFocused();
    }
    state.stage = 'email_submitted';
    return 'ok';
  };
  const doPassword = async () => {
    const el = pick(document, ['input[type="password"]', 'input[name="password"]', 'input[autocomplete="current-password"]']);
    if (!el) return 'manual:missing_password_input';
    if (!CFG.password) return 'manual:missing_password';
    setVal(el, CFG.password);
    await sleep(350 + Math.random() * 400);
    if (!(await clickPrimary())) submitFocused();
    state.stage = 'password_submitted';
    return 'ok';
  };
  const doTotp = async () => {
    if (!CFG.totp) return 'manual:missing_totp';
    if (state.stage === 'totp_submitted') return 'wait';
    const inputs = [...document.querySelectorAll('input')].filter(vis).filter(el => !el.disabled && !el.readOnly && el.type !== 'hidden');
    const single = inputs.find(el => el.maxLength === 1);
    let el = inputs.find(el => (el.autocomplete||'') === 'one-time-code') || inputs.find(el => /one-time-code/i.test(el.name + ' ' + el.id)) || inputs.find(el => el.maxLength === 6) || inputs[0];
    if (single) {
      const cells = inputs.filter(i => i.maxLength === 1);
      const chars = CFG.totp.split('');
      for (let i = 0; i < Math.min(cells.length, chars.length); i++) {
        setVal(cells[i], chars[i]);
        await sleep(80);
      }
    } else if (el) {
      setVal(el, CFG.totp);
    } else {
      return 'manual:missing_totp_input';
    }
    await sleep(300 + Math.random() * 300);
    if (!(await clickPrimary())) submitFocused();
    state.stage = 'totp_submitted';
    return 'ok';
  };
  const doConsent = async () => {
    const b = primaryButtons().find(b => !thirdParty(b) && /(continue|allow|approve|authorize|继续|允许|授权|sign in|log in|登录)/i.test(low(b)));
    if (!b) return 'manual:missing_primary';
    if (!(await waitEnabled(b))) return 'wait';
    b.click();
    return 'ok';
  };

  // ── 主泵：识别 → 动作 → 上报异常 ───────────────────────────
  (async function pump() {
    for (;;) {
      await sleep(700);
      if (state.busy) continue;
      if (state.paused) {
        if (state.manual) continue;
        const kind = classify();
        const urlKey = location.href;
        if (urlKey !== state.url) { state.url = urlKey; state.stage = ''; }
        continue;
      }
      let kind = classify();
      const urlKey = location.href;
      if (urlKey !== state.url) { state.url = urlKey; state.stage = ''; }
      state.busy = true;
      try {
        if (kind === 'captcha' || kind === 'otp' || kind === 'workspace') {
          if (state.manual !== kind) { state.manual = kind; state.paused = true; window.__cockpitAutoReport && window.__cockpitAutoReport(kind, urlKey); }
          continue;
        }
        if (state.manual) continue;
        if (kind === 'email') {
          const r = await doEmail();
          if (r.startsWith('manual:')) { state.manual = r; state.paused = true; window.__cockpitAutoReport && window.__cockpitAutoReport(r, urlKey); }
        } else if (kind === 'password') {
          const r = await doPassword();
          if (r.startsWith('manual:')) { state.manual = r; state.paused = true; window.__cockpitAutoReport && window.__cockpitAutoReport(r, urlKey); }
        } else if (kind === 'totp') {
          const r = await doTotp();
          if (r.startsWith('manual:')) { state.manual = r; state.paused = true; window.__cockpitAutoReport && window.__cockpitAutoReport(r, urlKey); }
          if (r === 'ok') state.stage = 'totp_submitted';
        } else if (kind === 'otp') {
          // 邮箱/短信验证码页面一律暂停，交由人工在悬浮条复制或输入。
          if (state.manual !== 'otp') {
            state.manual = 'otp';
            state.paused = true;
            window.__cockpitAutoReport && window.__cockpitAutoReport('otp', urlKey);
          }
        } else if (kind === 'consent') {
          await doConsent();
        } else if (kind === 'unknown') {
          // 未知页面可能是加载中；连续多次未知才上报
          state.unknown = (state.unknown || 0) + 1;
          if (state.unknown === 12 && state.manual !== 'unknown') {
            state.manual = 'unknown';
            state.paused = true;
            window.__cockpitAutoReport && window.__cockpitAutoReport('unknown', urlKey);
          }
        } else {
          state.unknown = 0;
        }
      } finally {
        state.busy = false;
      }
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
}

fn auto_login_script(secrets: &ReloginSecrets) -> String {
    let now = chrono::Utc::now().timestamp();
    let totp = secrets.totp_secret.as_deref().and_then(|secret| {
        generate_totp_code(secret, now).ok().map(|preview| preview.code)
    });
    let payload = AutoLoginPayload {
        email: secrets.email.clone(),
        password: secrets.password.clone(),
        totp,
    };
    let json = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into());
    let wrapped = format!(
        "window.__cockpitAutoReport = function(kind, url) {{ if (window.__TAURI_INTERNALS__) {{ window.__TAURI_INTERNALS__.invoke('codex_relogin_auto_event', {{ kind: String(kind), url: String(url) }}).catch(function(){{}}); }} }};\n(\n{}\n);",
        AUTO_LOGIN_JS.replace("/*__CONFIG__*/", &json)
    );
    wrapped
}

#[derive(Default)]
struct AutoFillState {
    last_kind: Option<String>,
    stall_ticks: u32,
}

static AUTO_FILL: Mutex<Option<AutoFillState>> = Mutex::new(None);

fn reset_auto_fill() {
    if let Ok(mut guard) = AUTO_FILL.lock() {
        *guard = Some(AutoFillState::default());
    }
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

fn record_auto_fill_kind(kind: &str) {
    if let Ok(mut guard) = AUTO_FILL.lock() {
        if let Some(state) = guard.as_mut() {
            state.last_kind = Some(kind.to_string());
        }
    }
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
pub(crate) fn record_auto_login_event(app: &AppHandle, kind: &str, _url: &str) {
    if auto_fill_already_handled(kind) {
        return;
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
    relogin_queue::waiting_manual_any(app, &hint);
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let _ = focus_window(&handle).await;
    });
}

async fn wait_for_authorization(
    app: &AppHandle,
    item_id: &str,
    email: &str,
    login_id: &str,
    secrets: &ReloginSecrets,
    cancel: &CancellationToken,
) -> Result<codex_oauth::CodexOAuthCompletion, &'static str> {
    let _ = (item_id, email);
    reset_auto_fill();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(600);
    let mut interval = tokio::time::interval(Duration::from_millis(400));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut injected = false;
    let mut last_inject = Instant::now();
    let mut last_url = String::new();
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err("重登已取消"),
            _ = tokio::time::sleep_until(deadline) => return Err("Codex OAuth 登录已超时"),
            _ = interval.tick() => {}
        }
        let window = app.get_webview_window(WINDOW_LABEL);
        let window_open = window.is_some();
        let callback_ready = codex_oauth::relogin_callback_ready(login_id)
            .map_err(|_| "Codex OAuth 会话已结束或超时")?;
        if authorization_ready(callback_ready, window_open)? {
            return codex_oauth::complete_relogin_oauth(login_id)
                .await
                .map_err(|_| "Codex OAuth 令牌交换失败");
        }
        if let Some(window) = window {
            // Re-inject on every navigation and periodically: a full page load wipes
            // the previous document context, while the in-page state machine is a
            // no-op when already active for the current document.
            let url_changed = window
                .url()
                .map(|u| u.to_string())
                .ok()
                .is_some_and(|u| u != last_url);
            if !injected || url_changed || last_inject.elapsed() >= Duration::from_millis(SCRIPT_PUMP_MS) {
                let _ = window.eval(auto_login_script(secrets));
                if let Ok(u) = window.url() {
                    last_url = u.to_string();
                }
                injected = true;
                last_inject = Instant::now();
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
