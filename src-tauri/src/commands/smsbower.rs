use tauri::WebviewWindow;

use crate::modules::{credential_vault::with_vault, smsbower};

#[tauri::command]
pub async fn credential_vault_get_smsbower(window: WebviewWindow) -> Result<smsbower::PublicConfig, String> {
    if window.label() != "main" { return Err("该命令只能从应用主窗口调用".into()); }
    with_vault(|v| Ok(v.settings()?.smsbower.public())).await
}

#[tauri::command]
pub async fn credential_vault_get_smsbower_options(window: WebviewWindow) -> Result<smsbower::Options, String> {
    if window.label() != "main" { return Err("该命令只能从应用主窗口调用".into()); }
    let config = with_vault(|v| Ok(v.settings()?.smsbower)).await?;
    smsbower::get_options(&config, None).await
}

#[tauri::command]
pub async fn credential_vault_set_smsbower(
    window: WebviewWindow,
    enabled: bool,
    base_url: Option<String>,
    api_key: Option<String>,
    clear_api_key: Option<bool>,
    service: Option<String>,
    country: Option<String>,
    max_price: Option<f64>,
) -> Result<smsbower::PublicConfig, String> {
    if window.label() != "main" { return Err("该命令只能从应用主窗口调用".into()); }
    let saved = with_vault(move |v| {
        let key = if clear_api_key.unwrap_or(false) { Some("") } else { api_key.as_deref() };
        let stored = v.settings()?.smsbower;
        let base_url = base_url.map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty()).unwrap_or_else(|| stored.base_url.trim().to_owned());
        let base_url = if base_url.is_empty() { "https://smsbower.app".into() } else { base_url };
        let service = service.map(|value| value.trim().to_owned()).filter(|v| !v.is_empty()).unwrap_or_else(|| stored.service.trim().to_owned());
        let country = country.map(|value| value.trim().to_owned()).filter(|v| !v.is_empty()).unwrap_or_else(|| stored.country.trim().to_owned());
        let max_price = max_price.unwrap_or(stored.max_price);
        if !max_price.is_finite() || max_price <= 0.0 { return Err("SMSBower 最大限价须为大于 0 的有限数字".into()); }
        let saved = v.save_smsbower(enabled, &base_url, key, &service, &country, max_price)?;
        Ok(saved)
    }).await?;
    invalidate_options_cache().await;
    Ok(saved)
}

pub(crate) async fn invalidate_options_cache() {
    smsbower::clear_cache().await;
}
