use std::time::{Duration, Instant};
use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use std::sync::OnceLock;

use crate::modules::logger;

pub(crate) const DEFAULT_PRICE_USD: f64 = 0.13;
pub(crate) const DEFAULT_SERVICE: &str = "dr";
pub(crate) const DEFAULT_COUNTRY: &str = "usa";
pub(crate) const MAX_SMS_ATTEMPTS: u8 = 10;
const POLL_INTERVAL: Duration = Duration::from_secs(3);
const POLL_TIMEOUT: Duration = Duration::from_secs(110);
const SMS_RETRY_DELAY_MS: u64 = 1_500;

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct SmsBowerConfig {
    pub enabled: bool,
    pub api_key: String,
    pub base_url: String,
    pub service: String,
    pub country: String,
    pub max_price: f64,
}
impl Default for SmsBowerConfig {
    fn default() -> Self {
        Self { enabled: false, api_key: String::new(), base_url: "https://smsbower.app".into(),
            service: DEFAULT_SERVICE.into(), country: DEFAULT_COUNTRY.into(), max_price: DEFAULT_PRICE_USD }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct Activation { pub id: String, pub number: String, pub cost: Option<f64> }

#[derive(Clone, Debug, PartialEq)]
enum Status { Waiting, CodeReady(String), Cancelled }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PublicConfig {
    pub enabled: bool, pub has_api_key: bool, pub base_url: String, pub max_price: f64,
    pub service: String, pub country: String, pub country_calling_code: String,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CatalogCountry { pub id: String, pub name: String, pub calling_code: String }
#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CatalogService { pub code: String, pub name: String }
#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Options { pub countries: Vec<CatalogCountry>, pub services: Vec<CatalogService> }

impl SmsBowerConfig {
    pub(crate) fn public(&self) -> PublicConfig {
        PublicConfig {
            enabled: self.enabled, has_api_key: !self.api_key.trim().is_empty(),
            base_url: self.normalized_base().unwrap_or_else(|_| "https://smsbower.app".into()),
            max_price: if valid_max_price(self.max_price) { self.max_price } else { DEFAULT_PRICE_USD },
            service: if valid_service(&self.service) { self.service.trim().to_owned() } else { DEFAULT_SERVICE.into() },
            country: if valid_country(&self.country) { self.country.trim().to_owned() } else { DEFAULT_COUNTRY.into() },
            country_calling_code: calling_code(&self.country).unwrap_or_default().into(),
        }
    }
    fn normalized_base(&self) -> Result<String, String> {
        let value = self.base_url.trim().trim_end_matches('/');
        let value = if value.is_empty() { "https://smsbower.app" } else { value };
        let url = reqwest::Url::parse(value).map_err(|_| "SMSBower API 域名无效")?;
        if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() { return Err("SMSBower API 域名无效".into()); }
        Ok(value.to_owned())
    }
    fn endpoint(&self) -> Result<String, String> { Ok(format!("{}/stubs/handler_api.php", self.normalized_base()?)) }
}

pub(crate) fn valid_max_price(value: f64) -> bool { value.is_finite() && value > 0.0 && value <= 1_000_000.0 }
pub(crate) fn valid_service(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty() && value.len() <= 64 && value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}
pub(crate) fn valid_country(value: &str) -> bool {
    if value.chars().any(char::is_control) { return false; }
    let value = value.trim();
    !value.is_empty() && value.chars().count() <= 96
}

#[derive(Clone, Debug, PartialEq)]
struct Country { id: String, name: String, calling_code: String }
#[derive(Clone, Debug)]
struct Service { code: String, name: String }
#[derive(Clone, Default)]
struct ClientState {
    countries: HashMap<String, Vec<Country>>,
    services: HashMap<String, Vec<Service>>,
    service_responses: HashMap<String, String>,
}
fn client_cache() -> &'static Mutex<Option<ClientState>> {
    static CACHE: OnceLock<Mutex<Option<ClientState>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}
fn provider_http() -> reqwest::Client {
    reqwest::Client::builder().connect_timeout(Duration::from_secs(3)).timeout(Duration::from_secs(6))
        .no_proxy().redirect(reqwest::redirect::Policy::none()).build().expect("fixture client")
}

fn parse_price(value: &serde_json::Value) -> Option<f64> {
    let price = value.as_f64().or_else(|| value.as_str()?.trim().parse::<f64>().ok())?;
    (price.is_finite() && price > 0.0).then_some(price)
}
pub(crate) fn price_allowed(price: f64, max_price: f64) -> bool {
    valid_max_price(max_price) && price.is_finite() && price > 0.0 && price <= max_price + 1e-9
}
fn normalize_country(value: &str) -> String { value.trim().to_lowercase() }
fn calling_code(country: &str) -> Option<&'static str> {
    match normalize_country(country).as_str() {
        "1" | "187" | "usa" | "us" | "united states" | "united states of america" | "美国" => Some("+1"),
        "uk" | "gb" | "gbr" | "united kingdom" | "england" | "英国" => Some("+44"),
        "de" | "deu" | "germany" | "德国" => Some("+49"),
        "fr" | "fra" | "france" | "法国" => Some("+33"),
        "ca" | "can" | "canada" | "加拿大" => Some("+1"),
        "au" | "aus" | "australia" | "澳大利亚" => Some("+61"),
        "nz" | "nzl" | "new zealand" | "新西兰" => Some("+64"),
        "in" | "ind" | "india" | "印度" => Some("+91"),
        "id" | "idn" | "indonesia" | "印度尼西亚" => Some("+62"),
        "ph" | "phl" | "philippines" | "菲律宾" => Some("+63"),
        "my" | "mys" | "malaysia" | "马来西亚" => Some("+60"),
        "sg" | "sgp" | "singapore" | "新加坡" => Some("+65"),
        "jp" | "jpn" | "japan" | "日本" => Some("+81"),
        "kr" | "kor" | "south korea" | "韩国" => Some("+82"),
        "es" | "esp" | "spain" | "西班牙" => Some("+34"),
        "it" | "ita" | "italy" | "意大利" => Some("+39"),
        "nl" | "nld" | "netherlands" | "荷兰" => Some("+31"),
        "pl" | "pol" | "poland" | "波兰" => Some("+48"),
        "ru" | "rus" | "russia" | "俄罗斯" => Some("+7"),
        "mx" | "mex" | "mexico" | "墨西哥" => Some("+52"),
        "br" | "bra" | "brazil" | "巴西" => Some("+55"),
        "ar" | "arg" | "argentina" | "阿根廷" => Some("+54"),
        "za" | "zaf" | "south africa" | "南非" => Some("+27"),
        _ => None,
    }
}
pub(crate) fn calling_code_for(country: &str) -> &'static str { calling_code(country).unwrap_or("") }

fn provider_error(body: &str) -> &'static str {
    let text = body.trim();
    if text.contains("NO_NUMBERS") { "SMSBower 暂无符合限价的号码" }
    else if text.contains("NO_BALANCE") { "SMSBower 余额不足" }
    else if text.contains("BAD_KEY") || text.contains("BAD_ACTION") { "SMSBower API 参数或 Key 无效" }
    else if text.contains("ERROR_SQL") || text.contains("LOOKUP_ERROR") { "SMSBower 服务暂时不可用" }
    else if text.contains("WRONG_MAX_PRICE") { "SMSBower 价格参数无效" }
    else { "SMSBower 请求失败" }
}

async fn request_get(client: &reqwest::Client, endpoint: &str, api_key: &str, params: &[(&str, &str)]) -> Result<String, String> {    let mut request = client.get(endpoint).query(&[("api_key", api_key)]);
    for (key, value) in params { request = request.query(&[(key, value)]); }
    let response = request.send().await.map_err(|_| "SMSBower 网络请求失败".to_string())?;
    let status = response.status();
    let body = response.text().await.map_err(|_| "SMSBower 响应读取失败".to_string())?;
    let body = redact_secret_text(&body, &api_key);
    if !status.is_success() { return Err(provider_error(&body).into()); }
    Ok(body)
}

fn redact_secret_text(body: &str, api_key: &str) -> String {
    let key = api_key.trim();
    if key.is_empty() { body.to_owned() } else { body.replace(key, "<redacted>") }
}

fn is_catalog_meta_key(key: &str) -> bool {
    matches!(key.trim().to_ascii_lowercase().as_str(), "status" | "success" | "message" | "error")
}

fn country_from_json(value: &serde_json::Value) -> Vec<Country> {
    let mut result = Vec::new();
    let root = value.get("countries").or_else(|| value.get("data")).unwrap_or(value);
    if let Some(source) = root.as_object() {
        for (id, entry) in source {
            if is_catalog_meta_key(id) { continue; }
            let name = entry.as_str().or_else(|| entry.get("chn").or_else(|| entry.get("eng"))
                .or_else(|| entry.get("name")).or_else(|| entry.get("name_eng")).and_then(|v| v.as_str())).unwrap_or_default();
            result.push(Country { id: id.trim().into(), name: name.trim().into(), calling_code: calling_code(name).unwrap_or("").into() });
        }
    } else if let Some(items) = root.as_array() {
        for entry in items {
            let id = entry.get("id").or_else(|| entry.get("code")).map(|v| v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string()));
            let name = entry.get("chn").or_else(|| entry.get("eng")).or_else(|| entry.get("name"))
                .or_else(|| entry.get("name_eng")).and_then(|v| v.as_str()).unwrap_or_default();
            if let Some(id) = id.filter(|id| !id.trim().is_empty()) {
                result.push(Country { id, name: name.trim().into(), calling_code: calling_code(name).unwrap_or("").into() });
            }
        }
    }
    result.sort_by(|a, b| a.id.cmp(&b.id));
    result
}

fn country_matches(country: &Country, requested: &str) -> bool {
    let req = normalize_country(requested);
    country.id.trim() == req
        || normalize_country(&country.name) == req

}
fn resolve_country<'a>(country: &'a Country, requested: &str) -> bool {
    let value = normalize_country(requested);
    let id = country.id.trim().to_lowercase();
    let name = normalize_country(&country.name);
    let candidate_code = calling_code(&name).or_else(|| country.calling_code.is_empty().then(|| calling_code(&id)).flatten());
    country_matches(country, requested)
        || candidate_code.is_some_and(|code| code == value && (value != "+1" || id == "1"))
        || {
    let english = match name.as_str() {
        "usa" | "united states" | "united states of america" | "美国" => "united states",
        "uk" | "united kingdom" | "英国" => "united kingdom",
        "germany" | "德国" => "germany", "france" | "法国" => "france",
        "canada" | "加拿大" => "canada", "india" | "印度" => "india",
        "indonesia" | "印度尼西亚" => "indonesia", "philippines" | "菲律宾" => "philippines",
        "malaysia" | "马来西亚" => "malaysia", "singapore" | "新加坡" => "singapore",
        "japan" | "日本" => "japan", "korea" | "south korea" | "韩国" => "south korea",
        "spain" | "西班牙" => "spain", "italy" | "意大利" => "italy",
        "netherlands" | "荷兰" => "netherlands", "poland" | "波兰" => "poland",
        "russia" | "俄罗斯" => "russia", "mexico" | "墨西哥" => "mexico",
        "brazil" | "巴西" => "brazil", "argentina" | "阿根廷" => "argentina",
        "south africa" | "南非" => "south africa", _ => "",
    };
    !id.is_empty() && (value == id || value == name || (!english.is_empty() && value == english)
        || calling_code(&name).is_some_and(|code| normalize_country(code) == value))
    }
}

fn find_country<'a>(countries: &'a [Country], requested: &str) -> Option<&'a Country> {
    let value = normalize_country(requested);
    countries.iter().find(|c| c.id.trim() == value)
        .or_else(|| countries.iter().find(|c| resolve_country(c, requested)))
        .or_else(|| countries.iter().find(|c| {
            let requested = value.strip_prefix('+').unwrap_or(&value);
            let (english_name, chinese_name) = match requested {
                "1" | "usa" | "us" | "united states" | "united states of america" | "美国" => ("united states", "美国"),
                "44" | "uk" | "gb" | "gbr" | "united kingdom" | "england" | "英国" => ("united kingdom", "英国"),
                "33" | "fr" | "fra" | "france" | "法国" => ("france", "法国"),
                "49" | "de" | "deu" | "germany" | "德国" => ("germany", "德国"),
                _ => ("", ""),
            };
            !english_name.is_empty() && (c.name.eq_ignore_ascii_case(english_name)
                || c.name.eq_ignore_ascii_case(chinese_name)
                || calling_code(&c.name).is_some_and(|code| code.trim_start_matches('+') == requested))
        }))
}

fn parse_services(value: &serde_json::Value) -> Vec<Service> {
    let mut services = Vec::new();
    let root = value.get("services").or_else(|| value.get("data")).unwrap_or(value);
    let mut add = |code: String, name: String| {
        if !code.trim().is_empty() { services.push(Service { code: code.trim().into(), name: name.trim().into() }); }
    };
    if let Some(source) = root.as_object() {
        for (code, entry) in source {
            if is_catalog_meta_key(code) { continue; }
            let name = entry.as_str().or_else(|| entry.get("name").and_then(|v| v.as_str()))
                .or_else(|| entry.get("eng").and_then(|v| v.as_str())).or_else(|| entry.get("title").and_then(|v| v.as_str())).unwrap_or("");
            if entry.is_string() || entry.is_object() { add(code.clone(), name.into()); }
        }
    } else if let Some(items) = root.as_array() {
        for entry in items {
            let code = entry.get("code").or_else(|| entry.get("service")).or_else(|| entry.get("id"))
                .map(|v| v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string()));
            let name = entry.get("name").or_else(|| entry.get("eng")).or_else(|| entry.get("title"))
                .and_then(|v| v.as_str()).unwrap_or("");
            if let Some(code) = code { add(code, name.into()); }
        }
    }
    services.sort_by(|a, b| a.code.cmp(&b.code));
    services
}

fn parse_quantity(entry: &serde_json::Value) -> Option<f64> {
    parse_price(entry)
        .or_else(|| entry.get("count").and_then(parse_price))
        .or_else(|| entry.get("quantity").and_then(parse_price))
}

fn min_price(value: &serde_json::Value, budget: f64) -> Option<f64> {
    let obj = value.as_object()?;
    if let Some(cost) = obj.get("cost") { return parse_price(cost).filter(|p| price_allowed(*p, budget)); }
    obj.iter().filter_map(|(key, entry)| {
        let price = parse_price(&serde_json::Value::String(key.clone()))?;
        let quantity = entry.as_f64().or_else(|| entry.get("count").and_then(|v| v.as_f64())
            .or_else(|| entry.get("quantity").and_then(|v| v.as_f64())))
            .or_else(|| entry.as_str().and_then(|v| v.trim().parse().ok())).unwrap_or(0.0);
        (quantity > 0.0 && price_allowed(price, budget)).then_some(price)
    }).min_by(|a, b| a.total_cmp(b))
}

enum QuoteResult { Unparseable, NoMatch, UnderBudget(f64), OverBudget(f64) }

fn min_quoted_price(value: &serde_json::Value) -> Option<f64> {
    let quote = value.as_object()?;
    if let Some(cost) = quote.get("cost") {
        return parse_price(cost);
    }
    quote.iter().filter_map(|(key, entry)| {
        let price = parse_price(&serde_json::Value::String(key.clone()))?;
        let quantity = parse_quantity(entry).unwrap_or(0.0);
        (quantity > 0.0).then_some(price)
    }).min_by(|a, b| a.total_cmp(b))
}

fn quote_from_json(body: &str, service: &str, country: &str, budget: f64) -> QuoteResult {
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body) else { return QuoteResult::Unparseable; };
    if parsed.as_object().is_some_and(|obj| obj.len() == 1 && obj.get("success").is_some_and(|value| value.is_boolean())) { return QuoteResult::Unparseable; }
    let value = &parsed;
    fn walk(value: &serde_json::Value, service: &str, country: &str) -> Option<f64> {
        let Some(obj) = value.as_object() else { return None; };
        if obj.get("cost").is_some() { return min_quoted_price(value); }
        if obj.len() == 1 && obj.get("success").is_some_and(|value| value.is_boolean()) {
            return None;
        }
        let find = |target: &str| obj.iter().find(|(key, _)| key.eq_ignore_ascii_case(target)).map(|(_, value)| value);
    let service_entry = find(service);
    let country_entry = find(country);
    let leaves = service_entry.and_then(|middle| middle.as_object()).and_then(|middle| {
        middle.iter().find(|(key, _)| key.eq_ignore_ascii_case(country))
            .and_then(|(_, leaf)| leaf.as_object())
    });
    if let Some(quote) = leaves {
        if quote.contains_key("cost") { return parse_price(&quote["cost"]); }
        let price = min_quoted_price(&serde_json::Value::Object(quote.clone()));
        if price.is_some() { return price; }
    }
    let country_specific = country_entry.and_then(|middle| middle.as_object())
        .and_then(|middle| middle.iter().find(|(key, _)| key.eq_ignore_ascii_case(service)).map(|(_, leaf)| leaf));
    if let Some(price) = country_specific.and_then(min_quoted_price) { return Some(price); }
    if let Some(quote) = leaves {
        if obj.len() == 1 && service_entry.is_some_and(|entry| entry.is_object()) {
            return quote.get("cost").and_then(parse_price);
        }
    }
    obj.iter().filter_map(|(key, value)| ["data", "prices", "services"].contains(&key.as_str()).then(|| walk(value, service, country)).flatten())
        .min_by(|a, b| a.total_cmp(b))
    }
    let Some(price) = walk(&value, service, country) else { return QuoteResult::NoMatch; };
    if price.is_finite() && price > 0.0 && price <= budget + 1e-9 { QuoteResult::UnderBudget(price) } else { QuoteResult::OverBudget(price) }
}

fn no_numbers_message(quote: Option<f64>, budget: f64) -> String {
    if let Some(price) = quote.filter(|price| price.is_finite() && *price > budget + 1e-9) {
        format!("SMSBower 暂无 <= ${budget:.2} 的可用号码（当前报价约 ${price:.2}）")
    } else {
        format!("SMSBower 暂无 <= ${budget:.2} 的可用号码")
    }
}

fn normalize_number_error(message: String, quote: Option<f64>, budget: f64) -> String {
    if message.contains("NO_NUMBERS") || message.contains("暂无符合限价") || message.contains("暂无 <= ") {
        no_numbers_message(quote, budget)
    } else {
        message
    }
}

/// 网络抖动、无号码、实际价格超限可以继续尝试；余额、Key 与配置错误立即终止。
fn number_error_is_retryable(message: &str) -> bool {
    let fatal = [
        "余额不足",
        "API 参数或 Key 无效",
        "API 参数",
        "Key 无效",
        "价格参数无效",
        "未启用",
        "未配置",
        "最大限价无效",
        "API 域名无效",
        "代理配置无效",
        "HTTP 客户端初始化失败",
        "服务不存在",
        "服务不支持",
        "国家不存在",
        "国家不支持",
    ];
    !fatal.iter().any(|marker| message.contains(marker))
}

fn sms_retry_delay() -> Duration {
    Duration::from_millis(if cfg!(test) { 5 } else { SMS_RETRY_DELAY_MS })
}

/// Quotes may index by country or service, include `data`, and contain a price tier
/// map. Choose the lowest buyable price within the configured budget.
#[cfg(test)]
pub(crate) fn parse_quota_price(body: &str, service: &str, country: &str, budget: f64) -> Option<f64> {
    match quote_from_json(body, service, country, budget) {
        QuoteResult::UnderBudget(price) => Some(price),
        _ => None,
    }
}

fn scrub_diagnostic_secrets(mut text: String) -> String {
    // Only retain adjacent query parameters when the key has an unambiguous boundary.
    static API_KEY: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let key = API_KEY.get_or_init(|| regex::Regex::new(r"(?i)api(?:[_ -]|%5f|%2d)?key").unwrap());
    if key.is_match(&text) {
        let mut output = String::new();
        let mut rest = text.as_str();
        while let Some(found) = key.find(rest) {
            let Some(value) = rest[found.end()..].strip_prefix('=') else {
                return "<redacted>".into();
            };
            if value.starts_with(['"', '\'']) || value.starts_with(char::is_whitespace) {
                return "<redacted>".into();
            }
            output.push_str(&rest[..found.end()]);
            output.push_str("=<redacted>");
            rest = &value[value.find('&').unwrap_or(value.len())..];
        }
        output.push_str(rest);
        text = output;
    }
    for marker in ["authorization: bearer ", "access_token=", "token=", "secret=", "password=", "bearer "] {
        let mut output = String::new();
        let mut rest = text.as_str();
        while let Some(index) = rest.to_ascii_lowercase().find(marker) {
            let start = index + marker.len();
            output.push_str(&rest[..start]);
            output.push_str("<redacted>");
            let tail = &rest[start..];
            let end = tail.find(|c: char| c.is_whitespace() || matches!(c, '"' | ',' | '}' | ']' | '&')).unwrap_or(tail.len());
            rest = &tail[end..];
        }
        output.push_str(rest);
        text = output;
    }
    text
}

fn redact_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, entry) in map.iter_mut() {
                let lower = key.to_ascii_lowercase();
                if lower.contains("api_key") || lower.contains("apikey") || lower.contains("api-key") || lower.contains("api key")
                    || lower.contains("token") || lower.contains("secret") || lower.contains("password")
                    || lower.contains("authorization") || lower.contains("cookie") {
                    *entry = serde_json::Value::String("<redacted>".into());
                } else { redact_json(entry); }
            }
        }
        serde_json::Value::Array(items) => for item in items { redact_json(item); },
        serde_json::Value::String(text) => *text = scrub_diagnostic_secrets(text.clone()),
        _ => {}
    }
}

fn redacted_snippet(body: &str) -> String {
    // Keep useful provider diagnostics while removing echoed credentials and bounding log size.
    let mut text = match serde_json::from_str::<serde_json::Value>(body.trim()) {
        Ok(mut value) => {
            redact_json(&mut value);
            value.to_string()
        }
        Err(_) => scrub_diagnostic_secrets(body.trim().to_owned()),
    };
    if text.chars().count() > 220 {
        text = text.chars().take(217).collect::<String>() + "...";
    }
    text
}

fn json_text(value: &serde_json::Value) -> Option<String> {
    value.as_str().map(|text| text.trim().to_owned()).or_else(|| value.as_number().map(|number| number.to_string()))
}

fn parse_number(body: &str) -> Result<Activation, String> {
    let text = body.trim();
    if let Some(rest) = text.strip_prefix("ACCESS_NUMBER:") {
        let (id, number) = rest.split_once(':').ok_or("SMSBower 号码响应格式异常")?;
        if id.trim().is_empty() || number.trim().is_empty() { return Err("SMSBower 号码响应为空".into()); }
        return Ok(Activation { id: id.trim().into(), number: number.trim().into(), cost: None });
    }
    // getNumberV2（以及部分兼容实现）返回 JSON；同时保留
    // activationCost，供调用方在服务端未严格按 maxPrice 匹配时退号。
    if let Ok(mut value) = serde_json::from_str::<serde_json::Value>(text) {
        redact_json(&mut value);
        let root = value.get("data").filter(|entry| entry.is_object()).unwrap_or(&value);
        if let Some(object) = root.as_object() {
            let id = object.get("activationId").or_else(|| object.get("id")).and_then(json_text);
            let number = object.get("phoneNumber").or_else(|| object.get("number"))
                .or_else(|| object.get("phone")).and_then(json_text);
            if let (Some(id), Some(number)) = (id.filter(|id| !id.is_empty()), number.filter(|number| !number.is_empty())) {
                let cost = object.get("activationCost").or_else(|| object.get("cost")).and_then(parse_price);
                return Ok(Activation { id, number, cost });
            }
        }
    }
    logger::log_warn(&format!("SMSBower 号码响应无法解析: response={}", redacted_snippet(body)));
    Err(provider_error(body).into())
}

fn parse_status(body: &str) -> Result<Status, String> {
    let text = body.trim();
    if ["STATUS_WAIT_CODE", "STATUS_WAIT_RETRY", "STATUS_WAIT_RESEND"].contains(&text) { Ok(Status::Waiting) }
    else if ["STATUS_CANCEL", "STATUS_CANCELED"].contains(&text) { Ok(Status::Cancelled) }
    else if let Some(code) = text.strip_prefix("STATUS_OK:") {
        let code = code.trim();
        if code.is_empty() { Err("SMSBower 验证码为空".into()) } else { Ok(Status::CodeReady(code.into())) }
    } else { Err(provider_error(text).into()) }
}

pub(crate) fn clean_activation_value(id: &str) -> String {
    clean_activation(id).to_owned()
}
fn clean_activation(id: &str) -> &str { id.trim().split_once(':').map_or(id.trim(), |(left, _)| left.trim()) }

async fn catalog(config: &SmsBowerConfig, client: &reqwest::Client) -> Result<ClientState, String> {
    let cache_key = format!("{}\n{}", config.normalized_base()?, config.api_key.trim());
    let endpoint = config.endpoint()?;
    {
        let cache = client_cache().lock().await;
        if let Some(state) = cache.as_ref() {
            if state.countries.contains_key(&cache_key) && state.services.contains_key(&cache_key) { return Ok(state.clone()); }
        }
    }
    let countries_body = request_get(client, &endpoint, &config.api_key, &[("action", "getCountries")]).await?;
    let countries = serde_json::from_str(&countries_body).ok().map(|value| country_from_json(&value)).unwrap_or_default();
    let services_body = request_get(client, &endpoint, &config.api_key, &[("action", "getServicesList")]).await?;
    let services = serde_json::from_str(&services_body).ok().map(|value| parse_services(&value)).unwrap_or_default();
    if countries.is_empty() {
        logger::log_warn(&format!("SMSBower 国家列表为空或格式异常: response={}", redacted_snippet(&countries_body)));
    }
    if services.is_empty() {
        logger::log_warn(&format!("SMSBower 服务列表为空或格式异常: response={}", redacted_snippet(&services_body)));
    }
    let mut cache = client_cache().lock().await;
    if countries.is_empty() || services.is_empty() {
        if let Some(state) = cache.as_mut() {
            state.countries.remove(&cache_key);
            state.services.remove(&cache_key);
            state.service_responses.remove(&cache_key);
        }
        return Ok(ClientState::default());
    }
    let state = cache.get_or_insert_with(ClientState::default);
    state.countries.insert(cache_key.clone(), countries);
    state.services.insert(cache_key.clone(), services);
    state.service_responses.insert(cache_key, redacted_snippet(&services_body));
    Ok(state.clone())
}

pub(crate) async fn clear_cache() { *client_cache().lock().await = None; }

async fn resolve_target(config: &SmsBowerConfig, client: &reqwest::Client) -> Result<(String, String), String> {
    let cached = catalog(config, client).await.map_err(|error| format!("SMSBower 选项读取失败: {error}"))?;
    validate_cached_target(config, &cached)
}

fn validate_cached_target(config: &SmsBowerConfig, cached: &ClientState) -> Result<(String, String), String> {
    if !valid_max_price(config.max_price) { return Err("SMSBower 最大限价无效".into()); }
    let key = format!("{}\n{}", config.normalized_base()?, config.api_key.trim());
    let countries = cached.countries.get(&key).map(Vec::as_slice).unwrap_or(&[]);
    let services = cached.services.get(&key).map(Vec::as_slice).unwrap_or(&[]);
    if !valid_service(config.service.trim()) { return Err("SMSBower 服务代码无效".into()); }
    let service_response = cached.service_responses.get(&key).map(String::as_str).unwrap_or("");
    if !matches!(cached.services.get(&key), Some(services) if !services.is_empty()) {
        logger::log_warn(&format!("SMSBower 服务列表为空或格式异常: response={}", redacted_snippet(service_response)));
        return Err("SMSBower 服务列表为空或格式异常".into());
    }
    let Some(resolved_service) = services.iter().find(|item| item.code.eq_ignore_ascii_case(config.service.trim())) else {
        logger::log_warn(&format!("SMSBower 服务 {} 不在可用列表中: response={}", config.service, redacted_snippet(service_response)));
        return Err(format!("SMSBower 服务 {} 不在可用列表中", config.service));
    };
    let countries_error = if countries.is_empty() { Some("SMSBower 国家列表为空或格式异常") } else { None };
    let preferred = find_country(countries, &config.country);
    let known_id = countries.iter().any(|c| normalize_country(&c.id) == normalize_country(&config.country));
    let country_id = preferred.map(|c| c.id.trim().to_owned());
    let service = resolved_service.code.clone();
    if let Some(id) = country_id {
        logger::log_info(&format!("SMSBower 目标: service={service} country={id} maxPrice={:.2}", config.max_price));
        return Ok((id, service));
    }
    if known_id { return Err("SMSBower 国家配置无效".into()); }
    Err(countries_error.unwrap_or("SMSBower 国家列表中没有匹配项，请填写国家 ID 或英文名").into())
}

pub(crate) async fn get_options(config: &SmsBowerConfig, proxy: Option<&str>) -> Result<Options, String> {
    let mut options = Options::default();
    if !config.enabled && config.api_key.trim().is_empty() { return Ok(options); }
    if config.api_key.trim().is_empty() { return Ok(options); }
    let client = build_client(proxy)?;
    let state = catalog(config, &client).await?;
    let key = format!("{}\n{}", config.normalized_base()?, config.api_key.trim());
    if let Some(countries) = state.countries.get(&key) {
        options.countries = countries.iter().map(|c| CatalogCountry { id: c.id.clone(), name: c.name.clone(), calling_code: c.calling_code.clone() }).collect();
    }
    if let Some(services) = state.services.get(&key) {
        options.services = services.iter().map(|s| CatalogService { code: s.code.clone(), name: s.name.clone() }).collect();
    }
    Ok(options)
}

async fn check_price(config: &SmsBowerConfig, client: &reqwest::Client, country: &str, service: &str) -> Result<Option<f64>, String> {
    let endpoint = config.endpoint()?;
    let body = request_get(client, &endpoint, &config.api_key, &[
        ("action", "getPrices"), ("service", service), ("country", country),
    ]).await?;
    let quote = match quote_from_json(&body, service, country, config.max_price) {
        QuoteResult::UnderBudget(price) | QuoteResult::OverBudget(price) => Some(price),
        QuoteResult::Unparseable | QuoteResult::NoMatch => None,
    };
    if let Some(price) = quote.filter(|price| price.is_finite() && *price > 0.0) {
        if price > config.max_price + 1e-9 {
            logger::log_warn(&format!(
                "SMSBower 参考报价 ${:.2} 超过 ${:.2} 限价，继续带 maxPrice 取号: service={service} country={country}",
                price, config.max_price
            ));
        } else {
            logger::log_info(&format!(
                "SMSBower 参考报价 ${:.2}，限价 ${:.2}: service={service} country={country}",
                price, config.max_price
            ));
        }
    } else if redacted_snippet(&body) != "<redacted>" {
        logger::log_warn(&format!("SMSBower 报价结构无法解析，稍后直接带 maxPrice 尝试取号: service={service} country={country} response={}", redacted_snippet(&body)));
    }
    Ok(quote)
}

async fn set_status(config: &SmsBowerConfig, client: &reqwest::Client, id: &str, status: &str) -> bool {
    let Ok(endpoint) = config.endpoint() else { return false; };
    let id = clean_activation(id);
    if id.is_empty() { return false; }
    match request_get(client, &endpoint, &config.api_key, &[("action", "setStatus"), ("id", id), ("status", status)]).await {
        Ok(body) if body.trim().starts_with("ACCESS_") => true,
        Ok(_) => { logger::log_warn(&format!("SMSBower setStatus 响应异常: activation={id} status={status}")); false }
        Err(_) => { logger::log_warn(&format!("SMSBower setStatus 请求失败: activation={id} status={status}")); false }
    }
}

async fn close_activation(config: &SmsBowerConfig, client: &reqwest::Client, id: &str) -> bool {
    let ok = set_status(config, client, id, "8").await;
    if ok { logger::log_info(&format!("SMSBower 已退号退款: activation={}", clean_activation(id))); }
    ok
}

pub(crate) async fn confirm_done(config: &SmsBowerConfig, proxy: Option<&str>, id: &str) -> bool {
    let Ok(client) = build_client(proxy) else { return false; };
    set_status(config, &client, id, "6").await
}

pub(crate) async fn phone_for_activation(_config: &SmsBowerConfig, _proxy: Option<&str>, id: &str) -> Result<String, String> {
    id.split_once(':').map(|(_, number)| number.to_owned()).filter(|number| !number.is_empty()).ok_or_else(|| "SMSBower 未返回手机号".into())
}

pub(crate) async fn acquire(config: &SmsBowerConfig, proxy: Option<&str>) -> Result<String, String> {
    acquire_with_progress(config, proxy, MAX_SMS_ATTEMPTS, |_| {}).await
}

/// Obtain a number, retrying only transient conditions. `on_attempt` is called
/// before each provider acquisition so the relogin driver can surface live
/// progress while keeping the total across acquisition and use at ten.
pub(crate) async fn acquire_with_progress<F>(
    config: &SmsBowerConfig,
    proxy: Option<&str>,
    max_attempts: u8,
    mut on_attempt: F,
) -> Result<String, String>
where
    F: FnMut(u8) + Send,
{
    if !config.enabled { return Err("SMSBower 自动接码未启用".into()); }
    if config.api_key.trim().is_empty() { return Err("SMSBower API Key 未配置".into()); }
    if !valid_max_price(config.max_price) { return Err("SMSBower 最大限价无效".into()); }
    if max_attempts == 0 { return Err("SMSBower 接码次数已用完".into()); }
    // Loopback fixtures run alongside system proxy settings. Production calls
    // retain their configured egress; the timeout also bounds fixture failures.
    let client = build_client(proxy)?;
    let (country, service) = resolve_target(config, &client).await?;
    // A single getPrices entry can be the highest multi-provider tier. Treat it
    // as advisory and let getNumber's maxPrice do the server-side matching.
    let quote = match check_price(config, &client, &country, &service).await {
        Ok(quote) => quote,
        Err(error) => {
            logger::log_warn(&format!(
                "SMSBower 查询参考报价失败，继续带 maxPrice 尝试取号: service={service} country={country} error={error}"
            ));
            None
        }
    };
    let endpoint = config.endpoint()?;
    let max_price = format!("{:.2}", config.max_price);
    let mut last_error = String::from("SMSBower 未取得号码");
    for attempt in 1..=max_attempts {
        on_attempt(attempt);
        let body = match request_get(&client, &endpoint, &config.api_key, &[
            ("action", "getNumber"), ("service", &service), ("country", &country), ("maxPrice", &max_price),
        ]).await {
            Ok(body) => body,
            Err(error) => {
                let error = normalize_number_error(error, quote, config.max_price);
                logger::log_warn(&format!("SMSBower 取号失败（第 {attempt}/{max_attempts} 次）: {error}"));
                if !number_error_is_retryable(&error) { return Err(error); }
                last_error = error;
                if attempt < max_attempts { tokio::time::sleep(sms_retry_delay()).await; }
                continue;
            }
        };
        match parse_number(&body) {
            Ok(activation) => {
                if let Some(cost) = activation.cost.filter(|cost| *cost > config.max_price + 1e-9) {
                    // The provider occasionally returns a number above the maxPrice
                    // requested. Release it immediately before considering another.
                    let refunded = close_activation(config, &client, &activation.id).await;
                    last_error = if refunded {
                        format!(
                            "SMSBower 号码实际报价 ${:.2} 超过 ${:.2} 限价，已退号",
                            cost, config.max_price
                        )
                    } else {
                        format!(
                            "SMSBower 号码实际报价 ${:.2} 超过 ${:.2} 限价；退号失败",
                            cost, config.max_price
                        )
                    };
                    logger::log_warn(&format!(
                        "SMSBower 取号结果超限（第 {attempt}/{max_attempts} 次）: {last_error}"
                    ));
                    if attempt < max_attempts { tokio::time::sleep(sms_retry_delay()).await; }
                    continue;
                }
                if let Some(cost) = activation.cost {
                    logger::log_info(&format!(
                        "SMSBower 已取号: activation={} 实际报价 ${:.2}",
                        activation.id, cost
                    ));
                } else {
                    logger::log_info(&format!("SMSBower 已取号: activation={}", activation.id));
                }
                return Ok(format!("{}:{}", activation.id, activation.number));
            }
            Err(error) => {
                let error = normalize_number_error(error, quote, config.max_price);
                logger::log_warn(&format!("SMSBower 取号失败（第 {attempt}/{max_attempts} 次）: {error}"));
                if !number_error_is_retryable(&error) { return Err(error); }
                last_error = error;
                if attempt < max_attempts { tokio::time::sleep(sms_retry_delay()).await; }
            }
        }
    }
    Err(last_error)
}

pub(crate) async fn ready(config: &SmsBowerConfig, proxy: Option<&str>, id: &str) -> Result<(), String> {
    let client = build_client(proxy)?;
    set_status(config, &client, id, "1").await.then_some(()).ok_or_else(|| "SMSBower 无法开始等待短信".into())
}

/// Only a confirmed OAuth completes activation. Receiving the SMS is not completion.
pub(crate) async fn wait_code(config: &SmsBowerConfig, proxy: Option<&str>, id: &str) -> Result<String, String> {
    let client = build_client(proxy)?;
    let endpoint = config.endpoint()?;
    let id = clean_activation(id);
    let deadline = Instant::now() + POLL_TIMEOUT;
    loop {
        if Instant::now() >= deadline {
            return Err("SMSBower 等待短信超时".into());
        }
        let body = match request_get(&client, &endpoint, &config.api_key, &[("action", "getStatus"), ("id", id)]).await {
            Ok(body) => body,
            Err(error) => return Err(error),
        };
        match parse_status(&body) {
            Ok(Status::Waiting) => {}
            Ok(Status::CodeReady(code)) => return Ok(code),
            Ok(Status::Cancelled) => return Err("SMSBower 已取消该号码".into()),
            Err(error) => return Err(error),
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

pub(crate) async fn refund(config: &SmsBowerConfig, proxy: Option<&str>, id: &str) -> bool {
    let Ok(client) = build_client(proxy) else { return false; };
    close_activation(config, &client, id).await
}
pub(crate) async fn finish(config: &SmsBowerConfig, proxy: Option<&str>, id: &str) -> bool {
    confirm_done(config, proxy, id).await
}

fn build_client(proxy: Option<&str>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(25)).connect_timeout(Duration::from_secs(3)).redirect(reqwest::redirect::Policy::none());
    if cfg!(test) && proxy.is_none() { builder = builder.no_proxy(); }
    if let Some(proxy) = proxy.filter(|value| !value.trim().is_empty()) {
        builder = builder.proxy(reqwest::Proxy::all(proxy).map_err(|_| "SMSBower 代理配置无效")?);
    }
    builder.build().map_err(|_| "SMSBower HTTP 客户端初始化失败".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config() -> SmsBowerConfig {
        SmsBowerConfig { enabled: true, api_key: "test-secret-smsbower-key".into(), base_url: "https://example.test".into(),
            service: "tg".into(), country: "france".into(), max_price: 0.21 }
    }
    #[test]
    fn price_cap_is_strict_and_config_validates_and_serializes() {
        assert!(valid_max_price(0.13) && valid_max_price(0.01) && !valid_max_price(0.0) && !valid_max_price(-1.0) && !valid_max_price(f64::NAN) && !valid_max_price(f64::INFINITY));
        assert!(valid_service("tg") && !valid_service(" ") && !valid_service("bad\nservice"));
        assert!(valid_country("usa") && valid_country("法国") && !valid_country("france\n"));
        let public = config().public();
        let json = serde_json::to_value(&public).unwrap();
        assert_eq!(json["service"], "tg"); assert_eq!(json["country"], "france");
        assert_eq!(json["countryCallingCode"], "+33"); assert_eq!(json["maxPrice"], 0.21);
        assert!(json.get("apiKey").is_none() && !json.to_string().contains("test-secret"));
        assert_eq!(calling_code_for("187"), "+1");
    }
    #[test]
    fn parses_quota_orientation_numbers_strings_and_buyable_tiers() {
        for body in [
            r#"{"usa":{"dr":{"cost":0.12}}}"#, r#"{"dr":{"usa":{"cost":"0.12"}}}"#,
            r#"{"data":{"dr":{"usa":{"0.20":2,"0.12":3,"0.05":0}}}}"#,
            r#"{"usa":{"dr":{"0.20":2,"0.12":3,"0.05":0}}}"#,
        ] { assert_eq!(parse_quota_price(body, "dr", "usa", 0.13), Some(0.12), "{body}"); }
        let tiers = r#"{"usa":{"dr":{"0.12":5,"0.13":12,"0.14":20}}}"#;
        assert_eq!(parse_quota_price(tiers, "dr", "usa", 0.21), Some(0.12));
        assert_eq!(parse_quota_price(tiers, "dr", "usa", 0.125), Some(0.12));
        assert_eq!(parse_quota_price(tiers, "dr", "usa", 0.115), None);
        assert_eq!(parse_quota_price(r#"{"dr":{"usa":{"cost":"0.14"}}}"#, "dr", "usa", 0.13), None);
        assert_eq!(parse_quota_price("not-json", "dr", "usa", 0.13), None);
    }
    #[test]
    fn parses_country_array_and_selects_custom_country_and_service() {
        let countries = country_from_json(&serde_json::json!([{"id":"187","eng":"USA"}, {"id":"86","eng":"United Kingdom"}]));
        assert_eq!(find_country(&countries, "usa").map(|c| c.id.as_str()), Some("187"));
        assert_eq!(find_country(&countries, "187").map(|c| c.id.as_str()), Some("187"));
        let key = format!("{}\n{}", config().normalized_base().unwrap(), config().api_key.trim());
        let cached_for_country = ClientState {
            countries: HashMap::from([(key.clone(), countries.clone())]), ..Default::default()
        };
        assert_eq!(find_country(cached_for_country.countries.get(&key).unwrap(), "英国").map(|c| c.id.as_str()), Some("86"));
        assert_eq!(find_country(cached_for_country.countries.get(&key).unwrap(), "+44").map(|c| c.id.as_str()), Some("86"));
        assert!(parse_services(&serde_json::json!({"data":{"tg":{"name":"Telegram"},"f":{"title":"Facebook"}}})).iter().any(|s| s.code == "tg"));
        let public = super::SmsBowerConfig::default().public();
        assert_eq!(public.country, "usa"); assert_eq!(public.service, "dr");
        let key = format!("{}\n{}", config().normalized_base().unwrap(), config().api_key.trim());
        let cached = ClientState {
            countries: HashMap::from([(key.clone(), vec![
                Country { id: "187".into(), name: "United States".into(), calling_code: "+1".into() },
                Country { id: "6".into(), name: "United Kingdom".into(), calling_code: "+44".into() },
            ])]),
            services: HashMap::from([(key.clone(), vec![Service { code: "dr".into(), name: "Discord".into() }])]),
            ..Default::default()
        };
        let mut wrong_service = config();
        wrong_service.service = "tg".into();
        assert!(validate_cached_target(&mut wrong_service, &cached).is_err());
        let mut wrong_price = config();
        wrong_price.max_price = f64::NAN;
        assert!(validate_cached_target(&mut wrong_price, &cached).is_err());
        let mut selected = config();
        selected.country = "187".into();
        selected.service = "dr".into();
        assert!(validate_cached_target(&mut selected, &cached).is_ok());
        let resolved = find_country(&cached.countries.get(&key).unwrap(), &selected.country).unwrap();
        assert_eq!(resolved.calling_code, "+1");
        assert_eq!(resolved.id, "187");
        let expected_uk = find_country(&cached.countries.get(&key).unwrap(), "英国").unwrap();
        assert_eq!(expected_uk.calling_code, "+44");
        assert_eq!(calling_code_for("法国"), "+33");
        assert_ne!(calling_code_for("cannot-resolve-country"), "+1");

    }
    #[test]
    fn parses_envelope_catalogs_and_skips_metadata() {
        let services = parse_services(&serde_json::json!({
            "status":"success",
            "services":[{"code":"kt","name":"KakaoTalk"},{"code":"dr","name":"OpenAI"}]
        }));
        assert_eq!(services.iter().map(|item| item.code.as_str()).collect::<Vec<_>>(), vec!["dr", "kt"]);
        assert_eq!(services.iter().find(|item| item.code == "dr").unwrap().name, "OpenAI");
        let aliases = parse_services(&serde_json::json!({
            "success":true,
            "services":[{"service":"tg","eng":"Telegram"},{"id":"wa","title":"WhatsApp"}]
        }));
        assert!(aliases.iter().any(|item| item.code == "tg" && item.name == "Telegram"));
        assert!(aliases.iter().any(|item| item.code == "wa" && item.name == "WhatsApp"));
        let object = parse_services(&serde_json::json!({
            "status":"success","message":"ok",
            "data":{"status":"ok","message":"meta","dr":{"title":"OpenAI"}}
        }));
        assert_eq!(object.iter().map(|item| item.code.as_str()).collect::<Vec<_>>(), vec!["dr"]);

        let countries = country_from_json(&serde_json::json!({
            "status":"success",
            "countries":[{"id":187,"eng":"USA","chn":"美国"}]
        }));
        assert_eq!(countries.len(), 1);
        assert_eq!(countries[0].id, "187");
        assert_eq!(countries[0].name, "美国");
        assert_eq!(find_country(&countries, "美国").map(|item| item.id.as_str()), Some("187"));
        assert_eq!(find_country(&countries, "usa").map(|item| item.id.as_str()), Some("187"));
        let object = country_from_json(&serde_json::json!({
            "status":"success","message":"ok",
            "data":{"status":"ok","error":"meta","187":"USA"}
        }));
        assert_eq!(object.len(), 1);
        assert_eq!(object[0].id, "187");
        assert_eq!(object[0].name, "USA");
    }

    #[tokio::test]
    async fn acquire_accepts_enveloped_catalog_responses() {
        use axum::{extract::{Query, State}, routing::get, Router};
        use std::sync::{Arc, Mutex};
        type Calls = Arc<Mutex<Vec<(String, Vec<(String, String)>)>>>;
        async fn provider_fixture(State(calls): State<Calls>, Query(query): Query<Vec<(String, String)>>) -> String {
            let action = query.iter().find(|(key, _)| key == "action").map(|(_, value)| value.clone()).unwrap_or_default();
            calls.lock().unwrap().push((action.clone(), query));
            match action.as_str() {
                "getCountries" => r#"{"status":"success","countries":[{"id":187,"eng":"USA","chn":"美国"}]}"#,
                "getServicesList" => r#"{"status":"success","services":[{"code":"kt","name":"KakaoTalk"},{"code":"dr","name":"OpenAI"}]}"#,
                "getPrices" => r#"{"dr":{"187":{"cost":"0.12"}}}"#,
                "getNumber" => "ACCESS_NUMBER:88:14155551234",
                _ => "UNEXPECTED",
            }.to_owned()
        }
        let calls = Calls::default();
        let app = Router::new().route("/stubs/handler_api.php", get(provider_fixture)).with_state(calls.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { let _ = axum::serve(listener, app.into_make_service()).await; });
        let mut config = config();
        config.base_url = format!("http://{address}");
        config.country = "美国".into();
        config.service = "dr".into();
        config.max_price = 0.21;
        let result = tokio::time::timeout(Duration::from_secs(5), acquire(&config, None)).await.unwrap();
        assert_eq!(result.unwrap(), "88:14155551234");
        let observed = calls.lock().unwrap().clone();
        let action = |name: &str| observed.iter().find(|(action, _)| action == name).expect("missing provider action");
        assert!(action("getServicesList").1.iter().all(|(key, value)| key != "service" || value != "tg"));
        assert!(action("getPrices").1.iter().any(|(key, value)| key == "service" && value == "dr"));
        assert!(action("getPrices").1.iter().any(|(key, value)| key == "country" && value == "187"));
        assert!(action("getNumber").1.iter().any(|(key, value)| key == "service" && value == "dr"));
        assert!(action("getNumber").1.iter().any(|(key, value)| key == "country" && value == "187"));
        let options = get_options(&config, None).await.unwrap();
        assert!(options.services.iter().any(|item| item.code == "dr" && item.name == "OpenAI"));
        assert!(options.countries.iter().any(|item| item.id == "187" && item.name == "美国"));
        server.abort();
    }

    #[test]
    fn redacted_snippet_hides_ambiguous_key_boundaries() {
        for body in [
            r#"{"api_key":"private-value"#,
            r#"API_KEY="private-value"&detail=bad"#,
            "api-key : private-value",
            "api%5Fkey%3Dprivate-value",
            r#"{"detail":"apiKey: private-value"}"#,
            r#"{"nested":[{"API Key":"private-value"}]}"#,
        ] {
            assert!(!redacted_snippet(body).contains("private-value"));
        }
    }

    #[test]
    fn redacted_snippet_preserves_diagnostics_and_hides_secrets() {
        let json = redacted_snippet("{\"error\":\"Authorization: Bearer super-secret\",\"api_key\":\"key-123\",\"detail\":\"tier missing\"}");
        assert!(json.contains("tier missing"), "{json}");
        assert!(json.contains("Authorization: Bearer <redacted>"), "{json}");
        assert!(!json.contains("super-secret") && !json.contains("key-123"), "{json}");
        let plain = redacted_snippet(&format!("api_key=key-456&token=tok-789&detail={}", "x".repeat(300)));
        assert!(plain.contains("detail=") && !plain.contains("key-456") && !plain.contains("tok-789"));
        assert!(plain.chars().count() <= 220);
    }

    #[test]
    fn tier_counts_accept_numbers_and_numeric_strings() {
        assert!(matches!(
            quote_from_json(r#"{"services":{"dr":{"usa":{"0.12":5,"0.09":"2","0.07":0}}}}"#, "dr", "usa", 0.13),
            QuoteResult::UnderBudget(price) if (price - 0.09).abs() < 1e-9
        ));
        assert!(matches!(
            quote_from_json(r#"{"dr":{"usa":{"cost":"0.18"}}}"#, "dr", "usa", 0.13),
            QuoteResult::OverBudget(price) if (price - 0.18).abs() < 1e-9
        ));
    }

    #[test]
    fn parses_provider_responses_and_clean_activation_id() {
        assert!(matches!(parse_number("ACCESS_NUMBER:12345:15551234567"), Ok(ref a) if a.id == "12345"));
        assert!(matches!(parse_number("ACCESS_NUMBER:12345:15551234567"), Ok(ref a) if a.number == "15551234567"));
        assert!(matches!(
            parse_number(r#"{"activationId":"77","phoneNumber":"15557654321","activationCost":"0.35"}"#),
            Ok(ref a) if a.id == "77" && a.number == "15557654321" && a.cost == Some(0.35)
        ));
        assert!(parse_number("NO_NUMBERS").is_err());
        assert_eq!(parse_status("STATUS_OK:654321"), Ok(Status::CodeReady("654321".into())));
        assert_eq!(parse_status("STATUS_CANCEL"), Ok(Status::Cancelled));
        assert_eq!(clean_activation("12345:15551234567"), "12345");
        assert_eq!(clean_activation(" 12345 "), "12345");
        assert_eq!(clean_activation("12345:a:b"), "12345");
    }
    #[tokio::test]
    async fn acquire_falls_back_on_malformed_quote() {
        use axum::{extract::{Query, State}, routing::get, Router};
        use std::sync::{Arc, Mutex};
        type Calls = Arc<Mutex<Vec<(String, Vec<(String, String)>)>>>;
        async fn provider_fixture(State(calls): State<Calls>, Query(query): Query<Vec<(String, String)>>) -> String {
        let action = query.iter().find(|(key, _)| key == "action").map(|(_, value)| value.as_str()).unwrap_or("");
        let response = match action {
            "getCountries" => r#"[{"id":"2","eng":"UK"},{"id":"187","eng":"USA"}]"#,
            "getServicesList" => r#"{"data":{"dr":"Discord","tg":"Telegram"}}"#,
            "getPrices" => r#"{"dr":{"2":{"cost":"oops"}}}"#,
            "getNumber" => "ACCESS_NUMBER:42:447911123456",
            _ => "UNEXPECTED",
        };
        calls.lock().unwrap().push((action.to_owned(), query));
        response.to_owned()
    }
        let calls = Calls::default();
        let app = Router::new().route("/stubs/handler_api.php", get(provider_fixture)).with_state(calls.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let _spawn = tokio::spawn(async move { let _ = axum::serve(listener, app.into_make_service()).await; });
        let _ = &_spawn;
        let mut config = config();
        config.base_url = format!("http://{address}");
        config.country = "2".into();
        config.service = "dr".into();
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), acquire(&config, None)).await;
        let observed = calls.lock().unwrap().clone();
        assert!(observed.iter().any(|(action, _)| action == "getNumber"), "local request timeout/mismatch: {:?}", result.as_ref().map(|r| r.as_ref().map(|s| s.as_str())));
        assert_eq!(result.unwrap().unwrap(), "42:447911123456");
        let observed = calls.lock().unwrap().clone();
        let action = |name: &str| observed.iter().find(|(action, _)| action == name).unwrap();
        assert!(action("getCountries").1.iter().any(|(key, value)| key == "api_key" && value == &config.api_key));
        assert!(action("getPrices").1.iter().any(|(key, value)| key == "service" && value == "dr"), "quote params: {:?}", action("getPrices").1);
        assert!(action("getPrices").1.iter().any(|(key, value)| key == "country" && value == "2"));
        assert!(action("getNumber").1.iter().any(|(key, value)| key == "maxPrice" && value == "0.21"));
        assert_eq!(redact_secret_text(&format!("provider echoed {}", config.api_key), &config.api_key), "provider echoed <redacted>");
        get_options(&config, None).await.unwrap();
        let observed = calls.lock().unwrap().clone();
        assert!(observed.iter().all(|(action, q)| action != "getServicesList"
            || q.iter().all(|(key, value)| key != "service" || value != "tg")));
        assert_eq!(redacted_snippet("{\"error\":\"Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345\"}"), "{\"error\":\"Authorization: Bearer <redacted>\"}");
    }
    #[tokio::test]
    async fn acquire_warns_above_cap_quote_and_still_tries_max_price_number() {
        use axum::{extract::{Query, State}, routing::get, Router};
        use std::sync::{Arc, Mutex};
        type Calls = Arc<Mutex<Vec<(String, Vec<(String, String)>)>>>;
        async fn provider_fixture(State(calls): State<Calls>, Query(query): Query<Vec<(String, String)>>) -> String {
            let action = query.iter().find(|(key, _)| key == "action").map(|(_, value)| value.as_str()).unwrap_or("").to_owned();
            calls.lock().unwrap().push((action.clone(), query));
            match action.as_str() {
                "getCountries" => r#"[{"id":"187","eng":"USA"}]"#.to_owned(),
                "getServicesList" => r#"{"data":{"dr":"Discord"}}"#.to_owned(),
                "getPrices" => r#"{"dr":{"187":{"cost":"0.50"}}}"#.to_owned(),
                "getNumber" => "ACCESS_NUMBER:42:14155551234".to_owned(),
                _ => "UNEXPECTED".to_owned(),
            }
        }
        let calls = Calls::default();
        let app = Router::new().route("/stubs/handler_api.php", get(provider_fixture)).with_state(calls.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { let _ = axum::serve(listener, app.into_make_service()).await; });
        let mut config = config();
        config.base_url = format!("http://{address}");
        config.country = "usa".into();
        config.service = "dr".into();
        config.max_price = 0.13;
        let result = tokio::time::timeout(Duration::from_secs(5), acquire(&config, None)).await.unwrap();
        assert_eq!(result.unwrap(), "42:14155551234");
        let calls = calls.lock().unwrap();
        let (_, query) = calls.iter().find(|(action, _)| action == "getNumber").expect("getNumber must run despite high quote");
        assert!(query.iter().any(|(key, value)| key == "maxPrice" && value == "0.13"));
        server.abort();
    }

    #[tokio::test]
    async fn acquire_refunds_actual_price_above_cap_then_retries() {
        use axum::{extract::{Query, State}, routing::get, Router};
        use std::sync::{Arc, Mutex};
        type Calls = Arc<Mutex<(usize, Vec<(String, Vec<(String, String)>)>)>>;
        async fn provider_fixture(State(calls): State<Calls>, Query(query): Query<Vec<(String, String)>>) -> String {
            let action = query.iter().find(|(key, _)| key == "action").map(|(_, value)| value.as_str()).unwrap_or("").to_owned();
            let mut state = calls.lock().unwrap();
            state.1.push((action.clone(), query));
            match action.as_str() {
                "getCountries" => r#"[{"id":"187","eng":"USA"}]"#.to_owned(),
                "getServicesList" => r#"{"data":{"dr":"Discord"}}"#.to_owned(),
                "getPrices" => r#"{"dr":{"187":{"cost":"0.12"}}}"#.to_owned(),
                "getNumber" => {
                    state.0 += 1;
                    if state.0 == 1 {
                        r#"{"activationId":"41","phoneNumber":"14155550000","activationCost":"0.35"}"#.to_owned()
                    } else {
                        "ACCESS_NUMBER:42:14155551234".to_owned()
                    }
                }
                "setStatus" => "ACCESS_CANCEL".to_owned(),
                _ => "UNEXPECTED".to_owned(),
            }
        }
        let calls = Calls::default();
        let app = Router::new().route("/stubs/handler_api.php", get(provider_fixture)).with_state(calls.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { let _ = axum::serve(listener, app.into_make_service()).await; });
        let mut config = config();
        config.base_url = format!("http://{address}");
        config.country = "usa".into();
        config.service = "dr".into();
        config.max_price = 0.20;
        let result = tokio::time::timeout(Duration::from_secs(5), acquire(&config, None)).await.unwrap();
        assert_eq!(result.unwrap(), "42:14155551234");
        let observed = calls.lock().unwrap();
        assert_eq!(observed.0, 2);
        let status = observed.1.iter().find(|(action, _)| action == "setStatus").expect("over-cap number must be refunded");
        assert!(status.1.iter().any(|(key, value)| key == "id" && value == "41"));
        assert!(status.1.iter().any(|(key, value)| key == "status" && value == "8"));
        server.abort();
    }

    #[tokio::test]
    async fn acquire_retries_no_numbers_and_combines_high_quote() {
        use axum::{extract::{Query, State}, routing::get, Router};
        use std::sync::{Arc, Mutex};
        type Calls = Arc<Mutex<usize>>;
        async fn provider_fixture(State(calls): State<Calls>, Query(query): Query<Vec<(String, String)>>) -> String {
            let action = query.iter().find(|(key, _)| key == "action").map(|(_, value)| value.as_str()).unwrap_or("");
            match action {
                "getCountries" => r#"[{"id":"187","eng":"USA"}]"#.to_owned(),
                "getServicesList" => r#"{"data":{"dr":"Discord"}}"#.to_owned(),
                "getPrices" => r#"{"dr":{"187":{"cost":"0.25"}}}"#.to_owned(),
                "getNumber" => {
                    *calls.lock().unwrap() += 1;
                    "NO_NUMBERS".to_owned()
                }
                _ => "UNEXPECTED".to_owned(),
            }
        }
        let calls = Calls::default();
        let app = Router::new().route("/stubs/handler_api.php", get(provider_fixture)).with_state(calls.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { let _ = axum::serve(listener, app.into_make_service()).await; });
        let mut config = config();
        config.base_url = format!("http://{address}");
        config.country = "usa".into();
        config.service = "dr".into();
        config.max_price = 0.20;
        let result = tokio::time::timeout(Duration::from_secs(5), acquire(&config, None)).await.unwrap();
        assert_eq!(
            result.unwrap_err(),
            "SMSBower 暂无 <= $0.20 的可用号码（当前报价约 $0.25）"
        );
        assert_eq!(*calls.lock().unwrap(), usize::from(super::MAX_SMS_ATTEMPTS));
        server.abort();
    }

    #[tokio::test]
    async fn acquire_stops_immediately_on_fatal_balance_error() {
        use axum::{extract::{Query, State}, routing::get, Router};
        use std::sync::{Arc, Mutex};
        type Calls = Arc<Mutex<usize>>;
        async fn provider_fixture(State(calls): State<Calls>, Query(query): Query<Vec<(String, String)>>) -> String {
            let action = query.iter().find(|(key, _)| key == "action").map(|(_, value)| value.as_str()).unwrap_or("");
            match action {
                "getCountries" => r#"[{"id":"187","eng":"USA"}]"#.to_owned(),
                "getServicesList" => r#"{"data":{"dr":"Discord"}}"#.to_owned(),
                "getPrices" => r#"{"dr":{"187":{"cost":"0.12"}}}"#.to_owned(),
                "getNumber" => {
                    *calls.lock().unwrap() += 1;
                    "NO_BALANCE".to_owned()
                }
                _ => "UNEXPECTED".to_owned(),
            }
        }
        let calls = Calls::default();
        let app = Router::new().route("/stubs/handler_api.php", get(provider_fixture)).with_state(calls.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { let _ = axum::serve(listener, app.into_make_service()).await; });
        let mut config = config();
        config.base_url = format!("http://{address}");
        config.country = "usa".into();
        config.service = "dr".into();
        config.max_price = 0.20;
        let result = tokio::time::timeout(Duration::from_secs(5), acquire(&config, None)).await.unwrap();
        assert!(result.unwrap_err().contains("余额不足"));
        assert_eq!(*calls.lock().unwrap(), 1);
        server.abort();
    }

}
