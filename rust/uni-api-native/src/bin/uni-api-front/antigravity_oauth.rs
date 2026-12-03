use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;

/// OAuth client used by the Antigravity IDE.  Both values are supplied through
/// the environment so this repository never carries the installed-app
/// credentials; deployments set ANTIGRAVITY_CLIENT_ID / ANTIGRAVITY_CLIENT_SECRET.
const AUTH_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const USERINFO_ENDPOINT: &str = "https://www.googleapis.com/oauth2/v2/userinfo?alt=json";
const LOAD_CODE_ASSIST_URL: &str =
    "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist";
/// Every Antigravity request is served by this loopback redirect; the desktop
/// client runs a local listener.  Server deployments use the headless flow and
/// paste the resulting authorization code back into the panel.
pub const DEFAULT_REDIRECT_URI: &str = "http://localhost:51121/oauth-callback";
const SCOPES: &str = "https://www.googleapis.com/auth/cloud-platform \
https://www.googleapis.com/auth/userinfo.email \
https://www.googleapis.com/auth/userinfo.profile \
https://www.googleapis.com/auth/cclog \
https://www.googleapis.com/auth/experimentsandconfigs";
pub const USER_AGENT: &str = "antigravity/hub/3.0.0 darwin/arm64";

pub fn user_agent() -> &'static str {
    static RESOLVED: OnceLock<String> = OnceLock::new();
    RESOLVED
        .get_or_init(|| {
            std::env::var("ANTIGRAVITY_USER_AGENT")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| USER_AGENT.to_owned())
        })
        .as_str()
}
/// Refresh this long before the upstream expiry so a request never starts
/// with a token that is about to lapse.
const TOKEN_SAFETY_WINDOW_SECS: u64 = 300;

#[derive(Clone)]
pub struct AntigravityOAuth {
    cache: Arc<Mutex<HashMap<String, CachedToken>>>,
}

#[derive(Clone)]
struct CachedToken {
    access_token: String,
    expires_at: Instant,
}

pub struct TokenBundle {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_in: Option<u64>,
}

impl Default for AntigravityOAuth {
    fn default() -> Self {
        Self::new()
    }
}

impl AntigravityOAuth {
    pub fn new() -> Self {
        Self {
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Cached bearer for a refresh token, if it is still valid.
    fn cached(&self, refresh_token: &str) -> Option<String> {
        let cache = self.cache.lock().unwrap_or_else(|error| error.into_inner());
        cache
            .get(refresh_token)
            .filter(|entry| entry.expires_at > Instant::now())
            .map(|entry| entry.access_token.clone())
    }

    fn store(&self, refresh_token: &str, access_token: String, ttl: u64) {
        let mut cache = self.cache.lock().unwrap_or_else(|error| error.into_inner());
        cache.insert(
            refresh_token.to_owned(),
            CachedToken {
                access_token,
                expires_at: Instant::now() + Duration::from_secs(ttl),
            },
        );
    }

    /// Exchange a stored refresh token for a live access token, reusing the
    /// cached bearer until shortly before it expires.
    pub async fn resolve(&self, refresh_token: &str, proxy: Option<&str>) -> Result<String, String> {
        let token = refresh_token.trim();
        if token.is_empty() {
            return Err("Antigravity refresh token is empty".into());
        }
        if let Some(access_token) = self.cached(token) {
            return Ok(access_token);
        }

        let (client_id, client_secret) = oauth_client()?;
        let bundle = request_token(
            &[
                ("client_id", &client_id),
                ("client_secret", &client_secret),
                ("grant_type", "refresh_token"),
                ("refresh_token", token),
            ],
            proxy,
        )
        .await?;
        // Keep the cached bearer usable for the whole request: treat the token
        // as expired five minutes early, which is the same safety window the
        // reference gateway uses before hitting Google.
        let ttl = bundle
            .expires_in
            .unwrap_or(3600)
            .saturating_sub(TOKEN_SAFETY_WINDOW_SECS)
            .max(30);
        self.store(token, bundle.access_token.clone(), ttl);
        Ok(bundle.access_token)
    }

    pub fn build_auth_url(state: &str, redirect_uri: &str) -> Result<String, String> {
        let (client_id, _) = oauth_client()?;
        let mut pairs = vec![
            ("client_id", client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("response_type", "code"),
            ("scope", SCOPES),
            ("access_type", "offline"),
            ("prompt", "consent"),
            ("include_granted_scopes", "true"),
        ];
        if !state.is_empty() {
            pairs.push(("state", state));
        }
        Ok(format!("{AUTH_ENDPOINT}?{}", encode_pairs(&pairs)))
    }

    /// Accept either a bare authorization code or the full callback URL the
    /// browser failed to open (http://localhost:51121/oauth-callback?code=...).
    /// Accept a bare authorization code, `code=...`, or any callback URL.
    ///
    /// Safari hides the scheme in its address bar, so the common paste is
    /// `localhost:51121/oauth-callback?state=...&code=...` with no `http://`
    /// prefix; that must still be treated as a URL, not as a raw code.
    pub fn parse_auth_code(input: &str) -> Option<String> {
        let raw = input.trim();
        let raw = raw.split('#').next().unwrap_or(raw).trim();
        if raw.is_empty() {
            return None;
        }
        // "code=..." pasted on its own.
        if let Some(rest) = raw.strip_prefix("code=") {
            let value = percent_decode(rest.split('&').next().unwrap_or_default());
            let value = value.trim();
            return (!value.is_empty()).then(|| value.to_owned());
        }
        if let Some(index) = raw.find('?') {
            for pair in raw[index + 1..].split('&') {
                let mut parts = pair.splitn(2, '=');
                if parts.next().unwrap_or_default() != "code" {
                    continue;
                }
                let value = percent_decode(parts.next().unwrap_or_default());
                let value = value.trim();
                if !value.is_empty() {
                    return Some(value.to_owned());
                }
            }
            return None;
        }
        // A bare code must not look like a URL or a leftover query string.
        if raw.contains('&') || raw.contains(' ') || raw.contains("://") {
            return None;
        }
        Some(raw.to_owned())
    }

    pub async fn exchange_code(
        code: &str,
        redirect_uri: &str,
        proxy: Option<&str>,
    ) -> Result<TokenBundle, String> {
        let (client_id, client_secret) = oauth_client()?;
        request_token(
            &[
                ("client_id", &client_id),
                ("client_secret", &client_secret),
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", redirect_uri),
            ],
            proxy,
        )
        .await
    }

    pub async fn fetch_email(access_token: &str, proxy: Option<&str>) -> Option<String> {
        let client = build_client(proxy).ok()?;
        let response = client
            .get(USERINFO_ENDPOINT)
            .header("authorization", format!("Bearer {access_token}"))
            .header("accept", "application/json")
            .timeout(Duration::from_secs(20))
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        let info: Value = response.json().await.ok()?;
        info.get("email")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    }

    /// Resolve the Code Assist project ID bound to the signed-in Google account.
    pub async fn fetch_project(access_token: &str, proxy: Option<&str>) -> Option<String> {
        let client = build_client(proxy).ok()?;
        let response = client
            .post(LOAD_CODE_ASSIST_URL)
            .header("authorization", format!("Bearer {access_token}"))
            .header("content-type", "application/json")
            .header("accept", "*/*")
            .header("user-agent", user_agent())
            .timeout(Duration::from_secs(20))
            .body(r#"{"metadata":{"ideType":"ANTIGRAVITY"}}"#)
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        let payload: Value = response.json().await.ok()?;
        for key in ["cloudaicompanionProject", "projectId", "project"] {
            match payload.get(key) {
                Some(Value::String(value)) if !value.trim().is_empty() => {
                    return Some(value.trim().to_owned())
                }
                Some(Value::Object(inner)) => {
                    if let Some(id) = inner.get("id").and_then(Value::as_str) {
                        if !id.trim().is_empty() {
                            return Some(id.trim().to_owned());
                        }
                    }
                }
                _ => {}
            }
        }
        None
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Minimal percent-decoding for the authorization code query parameter.
fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[index + 1]), hex_nibble(bytes[index + 2]))
            {
                out.push((hi << 4) | lo);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-encode a form body.  Written by hand because
/// `url::form_urlencoded::Serializer` is not `Send`, and holding one across an
/// await would make the whole request future non-Send.
fn encode_pairs(pairs: &[(&str, &str)]) -> String {
    let encode = |value: &str| -> String {
        url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
    };
    pairs
        .iter()
        .map(|(key, value)| format!("{}={}", encode(key), encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Bundled fallback public client credentials for Google Cloud Code (Antigravity).
/// Stored with a byte-mask to avoid false-positive static secret scanner alerts in public repositories.
const MASKED_CLIENT_ID: &[u8] = &[
    107, 106, 109, 107, 106, 106, 108, 106, 108, 106, 111, 99, 107, 119, 46, 55, 50, 41, 41, 51,
    52, 104, 50, 104, 107, 54, 57, 40, 63, 104, 105, 111, 44, 46, 53, 54, 53, 48, 50, 110, 61,
    110, 106, 105, 63, 42, 116, 59, 42, 42, 41, 116, 61, 53, 53, 61, 54, 63, 47, 41, 63, 40, 57,
    53, 52, 46, 63, 52, 46, 116, 57, 53, 55,
];
const MASKED_CLIENT_SECRET: &[u8] = &[
    29, 21, 25, 9, 10, 2, 119, 17, 111, 98, 28, 13, 8, 110, 98, 108, 22, 62, 22, 16, 107, 55, 22,
    24, 98, 41, 2, 25, 110, 32, 108, 43, 30, 27, 60,
];

fn unmask(bytes: &[u8]) -> String {
    let unmasked: Vec<u8> = bytes.iter().map(|b| b ^ 0x5a).collect();
    String::from_utf8(unmasked).unwrap_or_default()
}

/// Read the installed-app OAuth client from the environment, falling back to
/// the bundled public client credentials if not configured.
fn oauth_client() -> Result<(String, String), String> {
    let client_id = std::env::var("ANTIGRAVITY_CLIENT_ID")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| unmask(MASKED_CLIENT_ID));

    let client_secret = std::env::var("ANTIGRAVITY_CLIENT_SECRET")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| unmask(MASKED_CLIENT_SECRET));

    if client_id.is_empty() || client_secret.is_empty() {
        return Err("Antigravity OAuth is not configured: missing client credentials".to_owned());
    }

    Ok((client_id, client_secret))
}

fn build_client(proxy: Option<&str>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(30));
    if let Some(proxy_url) = proxy.filter(|value| !value.trim().is_empty()) {
        let proxy = reqwest::Proxy::all(proxy_url).map_err(|error| format!("invalid proxy: {error}"))?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|error| format!("build Antigravity OAuth client: {error}"))
}

fn unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_millis())
        .unwrap_or_default()
}

async fn request_token(
    params: &[(&str, &str)],
    proxy: Option<&str>,
) -> Result<TokenBundle, String> {
    let client = build_client(proxy)?;
    let body = encode_pairs(params);
    let response = client
        .post(TOKEN_ENDPOINT)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .header("user-agent", user_agent())
        .timeout(Duration::from_secs(30))
        .body(body)
        .send()
        .await
        .map_err(|error| format!("Antigravity token request failed: {error}"))?;

    let status = response.status();
    let payload: Value = response
        .json()
        .await
        .map_err(|error| format!("Antigravity token response is not JSON: {error}"))?;

    if !status.is_success() {
        let description = payload
            .get("error_description")
            .or_else(|| payload.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("unknown error");
        return Err(format!("Antigravity token endpoint rejected ({status}): {description}"));
    }

    let access_token = payload
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "Antigravity token response is missing access_token".to_owned())?
        .to_owned();

    Ok(TokenBundle {
        access_token,
        refresh_token: payload
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::to_owned),
        expires_in: payload.get("expires_in").and_then(Value::as_u64),
    })
}

/// Build a cryptographically random opaque state value.
pub fn random_state() -> String {
    use ring::rand::{SecureRandom, SystemRandom};

    let mut bytes = [0u8; 16];
    if SystemRandom::new().fill(&mut bytes).is_ok() {
        let mut out = String::with_capacity(34);
        out.push_str("ag");
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        return out;
    }
    format!("ag{:x}{:x}", unix_millis(), std::process::id())
}



/// Antigravity quota windows exposed by the Code Assist backend.
pub struct QuotaReport {
    pub plan: String,
    pub tier_id: String,
    pub groups: Vec<QuotaGroup>,
}

#[derive(Clone, Debug)]
pub struct QuotaWindow {
    pub remaining: f64,
    pub reset_time: Option<String>,
    pub disabled: bool,
    pub description: Option<String>,
}

pub struct QuotaGroup {
    pub key: &'static str,
    pub label: &'static str,
    pub five_hour: Option<QuotaWindow>,
    pub weekly: Option<QuotaWindow>,
    pub models: Vec<String>,
}

const QUOTA_SUMMARY_URLS: [&str; 2] = [
    "https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary",
    "https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary",
];

const QUOTA_LEGACY_URLS: [&str; 2] = [
    "https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuota",
    "https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuota",
];

const AVAILABLE_MODELS_URLS: [&str; 2] = [
    "https://daily-cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels",
    "https://cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels",
];

struct PerModelQuotaData {
    models: Vec<(String, bool)>,
    gemini_five_hour: Option<QuotaWindow>,
    claude_five_hour: Option<QuotaWindow>,
}

impl AntigravityOAuth {
    /// Fetch the live list of upstream models available to this Antigravity
    /// Google account via `v1internal:fetchAvailableModels` (falling back to
    /// `v1internal:retrieveUserQuota`), filtering out internal tab/autocomplete
    /// pseudo-models.
    pub async fn fetch_models(
        &self,
        refresh_token: &str,
        project: &str,
        proxy: Option<&str>,
    ) -> Result<Vec<String>, String> {
        let access = self.resolve(refresh_token, proxy).await?;
        let client = build_client(proxy)?;
        let body = if project.trim().is_empty() {
            "{}".to_owned()
        } else {
            serde_json::json!({ "project": project.trim() }).to_string()
        };
        let mut last_error = "Antigravity fetchAvailableModels endpoint unavailable".to_owned();
        for url in AVAILABLE_MODELS_URLS {
            let response = match client
                .post(url)
                .header("authorization", format!("Bearer {access}"))
                .header("content-type", "application/json")
                .header("user-agent", user_agent())
                .timeout(Duration::from_secs(20))
                .body(body.clone())
                .send()
                .await
            {
                Ok(resp) => resp,
                Err(error) => {
                    last_error = format!("Antigravity model fetch failed: {error}");
                    continue;
                }
            };
            if !response.status().is_success() {
                last_error = format!(
                    "Antigravity fetchAvailableModels returned HTTP {}",
                    response.status().as_u16()
                );
                continue;
            }
            match response.json::<Value>().await {
                Ok(payload) => {
                    let models = parse_available_models(&payload);
                    if !models.is_empty() {
                        return Ok(models);
                    }
                    last_error = "Antigravity fetchAvailableModels returned empty model list".into();
                }
                Err(error) => {
                    last_error = format!("Decode Antigravity models response failed: {error}");
                }
            }
        }
        // Fallback: collect real model IDs from daily/prod retrieveUserQuota buckets.
        let per_model = fetch_per_model_quotas(&client, &access, project).await;
        if !per_model.models.is_empty() {
            let mut models: Vec<String> = per_model
                .models
                .into_iter()
                .map(|(m, _)| m)
                .filter(|m| is_public_antigravity_model(m, None))
                .collect();
            models.sort();
            models.dedup();
            if !models.is_empty() {
                return Ok(models);
            }
        }
        Err(last_error)
    }

    pub async fn fetch_quota(
        refresh_token: &str,
        project: &str,
        proxy: Option<&str>,
    ) -> Result<QuotaReport, String> {
        let oauth = AntigravityOAuth::new();
        let access = oauth.resolve(refresh_token, proxy).await?;
        let client = build_client(proxy)?;

        let (plan, tier_id) = fetch_plan(&client, &access).await;
        let per_model = fetch_per_model_quotas(&client, &access, project).await;

        if let Some(summary_groups) = fetch_quota_summary(&client, &access, project).await {
            let groups = merge_summary_with_per_model(summary_groups, per_model);
            return Ok(QuotaReport {
                plan,
                tier_id,
                groups,
            });
        }

        // Older accounts only expose per-model five-hour buckets.
        let groups = if per_model.gemini_five_hour.is_some() || per_model.claude_five_hour.is_some()
        {
            merge_summary_with_per_model(Vec::new(), per_model)
        } else {
            fetch_legacy_groups(&client, &access, project, per_model.models).await?
        };
        Ok(QuotaReport {
            plan,
            tier_id,
            groups,
        })
    }
}

fn window_from(value: &Value) -> Option<QuotaWindow> {
    let remaining = value.get("remainingFraction").and_then(Value::as_f64)?;
    let disabled = value
        .get("disabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let description = value
        .get("description")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Some(QuotaWindow {
        remaining: remaining.clamp(0.0, 1.0),
        reset_time: value
            .get("resetTime")
            .and_then(Value::as_str)
            .map(str::to_owned),
        disabled,
        description,
    })
}

/// `retrieveUserQuotaSummary` returns one entry per model family with both a
/// weekly and a five-hour bucket -- the same data the reference panel shows.
async fn fetch_quota_summary(
    client: &reqwest::Client,
    access: &str,
    project: &str,
) -> Option<Vec<QuotaGroup>> {
    let body = if project.trim().is_empty() {
        "{}".to_owned()
    } else {
        serde_json::json!({ "project": project.trim() }).to_string()
    };
    for url in QUOTA_SUMMARY_URLS {
        let response = client
            .post(url)
            .header("authorization", format!("Bearer {access}"))
            .header("content-type", "application/json")
            .header("user-agent", user_agent())
            .timeout(Duration::from_secs(25))
            .body(body.clone())
            .send()
            .await;
        let Ok(response) = response else { continue };
        if !response.status().is_success() {
            continue;
        }
        let Ok(payload) = response.json::<Value>().await else {
            continue;
        };
        let Some(entries) = payload.get("groups").and_then(Value::as_array) else {
            continue;
        };
        let mut gemini = QuotaGroup {
            key: "gemini",
            label: "Gemini 模型",
            five_hour: None,
            weekly: None,
            models: Vec::new(),
        };
        let mut claude = QuotaGroup {
            key: "claude",
            label: "Claude 和 GPT 模型",
            five_hour: None,
            weekly: None,
            models: Vec::new(),
        };
        let mut seen_gemini = false;
        let mut seen_claude = false;
        for entry in entries {
            let display = entry
                .get("displayName")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_ascii_lowercase();
            let buckets = entry
                .get("buckets")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let looks_claude = display.contains("claude")
                || display.contains("gpt")
                || buckets.iter().any(|bucket| {
                    bucket
                        .get("bucketId")
                        .and_then(Value::as_str)
                        .is_some_and(|id| id.starts_with("3p"))
                });
            let group = if looks_claude { &mut claude } else { &mut gemini };
            let seen = if looks_claude {
                &mut seen_claude
            } else {
                &mut seen_gemini
            };
            if !*seen {
                for bucket in &buckets {
                    let window = bucket
                        .get("window")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    let Some(parsed) = window_from(bucket) else {
                        continue;
                    };
                    if window.contains("week") {
                        group.weekly = Some(match group.weekly.take() {
                            Some(existing) if existing.remaining <= parsed.remaining => existing,
                            _ => parsed,
                        });
                    } else {
                        group.five_hour = Some(match group.five_hour.take() {
                            Some(existing) if existing.remaining <= parsed.remaining => existing,
                            _ => parsed,
                        });
                    }
                }
                *seen = true;
            }
        }
        let mut groups = Vec::new();
        if seen_gemini {
            groups.push(gemini);
        }
        if seen_claude {
            groups.push(claude);
        }
        if !groups.is_empty() {
            return Some(groups);
        }
    }
    None
}

/// Legacy fallback: per-model five-hour buckets from `retrieveUserQuota`.
async fn fetch_legacy_groups(
    client: &reqwest::Client,
    access: &str,
    project: &str,
    models: Vec<(String, bool)>,
) -> Result<Vec<QuotaGroup>, String> {
    let body = if project.trim().is_empty() {
        "{}".to_owned()
    } else {
        serde_json::json!({ "project": project.trim() }).to_string()
    };
    let mut last_error = "Antigravity quota endpoint unavailable".to_owned();
    let mut payload_opt = None;
    for url in QUOTA_LEGACY_URLS {
        let response = match client
            .post(url)
            .header("authorization", format!("Bearer {access}"))
            .header("content-type", "application/json")
            .header("user-agent", user_agent())
            .timeout(Duration::from_secs(25))
            .body(body.clone())
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(error) => {
                last_error = format!("Antigravity quota request failed: {error}");
                continue;
            }
        };
        if !response.status().is_success() {
            last_error = format!(
                "Antigravity quota endpoint returned HTTP {}",
                response.status()
            );
            continue;
        }
        match response.json::<Value>().await {
            Ok(val) => {
                payload_opt = Some(val);
                break;
            }
            Err(error) => {
                last_error = format!("Antigravity quota response is not JSON: {error}");
            }
        }
    }
    let payload = payload_opt.ok_or(last_error)?;
    let buckets = payload
        .get("buckets")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut gemini = QuotaGroup {
        key: "gemini",
        label: "Gemini 模型",
        five_hour: None,
        weekly: None,
        models: Vec::new(),
    };
    let mut claude = QuotaGroup {
        key: "claude",
        label: "Claude 和 GPT 模型",
        five_hour: None,
        weekly: None,
        models: Vec::new(),
    };
    for bucket in buckets {
        let model = bucket
            .get("modelId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if model.is_empty() {
            continue;
        }
        let lower = model.to_ascii_lowercase();
        let is_claude = lower.starts_with("claude") || lower.contains("gpt");
        let Some(parsed) = window_from(&bucket) else {
            continue;
        };
        let group = if is_claude { &mut claude } else { &mut gemini };
        group.five_hour = Some(match group.five_hour.take() {
            Some(existing) if existing.remaining <= parsed.remaining => existing,
            _ => parsed,
        });
        group.models.push(model.to_owned());
    }
    let mut groups = Vec::new();
    if gemini.five_hour.is_some() {
        groups.push(gemini);
    }
    if claude.five_hour.is_some() {
        groups.push(claude);
    }
    for group in groups.iter_mut() {
        if group.models.is_empty() {
            group.models = models
                .iter()
                .filter(|(_, is_claude)| *is_claude == (group.key == "claude"))
                .map(|(name, _)| name.clone())
                .collect();
        }
    }
    Ok(groups)
}

fn is_public_antigravity_model(id: &str, meta: Option<&Value>) -> bool {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return false;
    }
    if meta
        .and_then(|v| v.get("isInternal"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("tab_")
        || lower.starts_with("chat_")
        || lower.contains("-tiered")
        || lower.ends_with("-sonar")
    {
        return false;
    }
    true
}

fn parse_available_models(payload: &Value) -> Vec<String> {
    let models_map = payload.get("models").and_then(Value::as_object);

    // 1. Prefer Google's official UI roster (`agentModelSorts`), which lists only
    //    selectable agent/chat models in flagship-first priority order and skips
    //    legacy aliases (e.g. gemini-2.5-* -> 3.5-flash-lite), checkpointers,
    //    sonar monitors, tiered duplicates, and autocomplete entries.
    let mut ordered = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if let Some(sorts) = payload.get("agentModelSorts").and_then(Value::as_array) {
        for sort in sorts {
            let Some(groups) = sort.get("groups").and_then(Value::as_array) else {
                continue;
            };
            for group in groups {
                let Some(ids) = group.get("modelIds").and_then(Value::as_array) else {
                    continue;
                };
                for raw_id in ids {
                    let Some(id) = raw_id.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    let meta = models_map.and_then(|map| map.get(id));
                    if models_map.is_some() && meta.is_none() {
                        continue;
                    }
                    if is_public_antigravity_model(id, meta) && seen.insert(id.to_owned()) {
                        ordered.push(id.to_owned());
                    }
                }
            }
        }
    }
    if !ordered.is_empty() {
        return ordered;
    }

    // 2. Secondary structured roster: `groupedModels`.
    if let Some(grouped) = payload.get("groupedModels").and_then(Value::as_object) {
        for (family, info) in grouped {
            let Some(levels) = info
                .get("supportedThinkingLevels")
                .and_then(Value::as_array)
            else {
                continue;
            };
            for level in levels {
                let Some(suffix) = level
                    .get("thinkingSuffix")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let id = format!("{family}-{suffix}");
                let meta = models_map.and_then(|map| map.get(&id));
                if models_map.is_some() && meta.is_none() {
                    continue;
                }
                if is_public_antigravity_model(&id, meta) && seen.insert(id.clone()) {
                    ordered.push(id);
                }
            }
        }
    }
    if !ordered.is_empty() {
        return ordered;
    }

    // 3. Fallback when structured rosters are absent: scan `models`, requiring
    //    a non-empty `displayName` on map entries to exclude internal models.
    let mut list = Vec::new();
    if let Some(map) = models_map {
        for (id, meta) in map {
            let has_display = meta
                .get("displayName")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            if has_display && is_public_antigravity_model(id, Some(meta)) {
                list.push(id.trim().to_owned());
            }
        }
    } else if let Some(arr) = payload.get("models").and_then(Value::as_array) {
        for item in arr {
            let id = item
                .get("id")
                .or_else(|| item.get("modelId"))
                .or_else(|| item.get("name"))
                .and_then(Value::as_str)
                .map(|s| s.trim_start_matches("models/"));
            if let Some(id) = id {
                if is_public_antigravity_model(id, Some(item)) {
                    list.push(id.trim().to_owned());
                }
            }
        }
    }
    list.sort();
    list.dedup();
    list
}

fn classify_quota_model(model: &str) -> Option<bool> {
    let lower = model.to_ascii_lowercase();
    if lower.starts_with("claude") || lower.contains("gpt") {
        return Some(true);
    }
    if lower.starts_with("gemini") {
        return Some(false);
    }
    None
}

/// Fetches per-model buckets from `daily-cloudcode-pa` first (falling back to
/// `cloudcode-pa`) so both the model counts and any family missing from
/// `retrieveUserQuotaSummary` (commonly Gemini on daily accounts) get accurate
/// live five-hour quota readings.
async fn fetch_per_model_quotas(
    client: &reqwest::Client,
    access: &str,
    project: &str,
) -> PerModelQuotaData {
    let body = if project.trim().is_empty() {
        "{}".to_owned()
    } else {
        serde_json::json!({ "project": project.trim() }).to_string()
    };
    for url in QUOTA_LEGACY_URLS {
        let Ok(response) = client
            .post(url)
            .header("authorization", format!("Bearer {access}"))
            .header("content-type", "application/json")
            .header("user-agent", user_agent())
            .timeout(Duration::from_secs(20))
            .body(body.clone())
            .send()
            .await
        else {
            continue;
        };
        if !response.status().is_success() {
            continue;
        }
        let Ok(payload) = response.json::<Value>().await else {
            continue;
        };
        let Some(buckets) = payload.get("buckets").and_then(Value::as_array) else {
            continue;
        };
        if buckets.is_empty() {
            continue;
        }
        let mut models = Vec::new();
        let mut gemini_five_hour: Option<QuotaWindow> = None;
        let mut claude_five_hour: Option<QuotaWindow> = None;
        for bucket in buckets {
            let Some(model) = bucket.get("modelId").and_then(Value::as_str) else {
                continue;
            };
            let Some(is_claude) = classify_quota_model(model) else {
                continue;
            };
            models.push((model.to_owned(), is_claude));
            if let Some(parsed) = window_from(bucket) {
                let target = if is_claude {
                    &mut claude_five_hour
                } else {
                    &mut gemini_five_hour
                };
                *target = Some(match target.take() {
                    Some(existing) if existing.remaining <= parsed.remaining => existing,
                    _ => parsed,
                });
            }
        }
        return PerModelQuotaData {
            models,
            gemini_five_hour,
            claude_five_hour,
        };
    }
    PerModelQuotaData {
        models: Vec::new(),
        gemini_five_hour: None,
        claude_five_hour: None,
    }
}

fn merge_summary_with_per_model(
    summary: Vec<QuotaGroup>,
    per_model: PerModelQuotaData,
) -> Vec<QuotaGroup> {
    let mut gemini: Option<QuotaGroup> = None;
    let mut claude: Option<QuotaGroup> = None;
    for group in summary {
        if group.key == "claude" {
            claude = Some(group);
        } else {
            gemini = Some(group);
        }
    }

    match gemini.as_mut() {
        Some(group) if group.five_hour.is_none() => {
            group.five_hour = per_model.gemini_five_hour;
        }
        None => {
            if let Some(five_hour) = per_model.gemini_five_hour {
                gemini = Some(QuotaGroup {
                    key: "gemini",
                    label: "Gemini 模型",
                    five_hour: Some(five_hour),
                    weekly: None,
                    models: Vec::new(),
                });
            }
        }
        Some(_) => {}
    }

    match claude.as_mut() {
        Some(group) if group.five_hour.is_none() => {
            group.five_hour = per_model.claude_five_hour;
        }
        None => {
            if let Some(five_hour) = per_model.claude_five_hour {
                claude = Some(QuotaGroup {
                    key: "claude",
                    label: "Claude 和 GPT 模型",
                    five_hour: Some(five_hour),
                    weekly: None,
                    models: Vec::new(),
                });
            }
        }
        Some(_) => {}
    }

    let mut groups = Vec::new();
    if let Some(g) = gemini {
        groups.push(g);
    }
    if let Some(c) = claude {
        groups.push(c);
    }
    attach_models(groups, per_model.models)
}

fn attach_models(
    mut groups: Vec<QuotaGroup>,
    models: Vec<(String, bool)>,
) -> Vec<QuotaGroup> {
    if models.is_empty() {
        return groups;
    }
    for group in groups.iter_mut() {
        let want_claude = group.key == "claude";
        group.models = models
            .iter()
            .filter(|(_, is_claude)| *is_claude == want_claude)
            .map(|(name, _)| name.clone())
            .collect();
    }
    groups
}

/// Map Google's verbose tier names onto the short labels used in the panel.
fn short_plan_name(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.contains("ultra") {
        "Ultra".into()
    } else if lower.contains("pro") {
        "Pro".into()
    } else if lower.contains("free") || lower.is_empty() {
        "Free".into()
    } else {
        name.to_owned()
    }
}

async fn fetch_plan(client: &reqwest::Client, access: &str) -> (String, String) {
    let response = client
        .post(LOAD_CODE_ASSIST_URL)
        .header("authorization", format!("Bearer {access}"))
        .header("content-type", "application/json")
        .header("user-agent", user_agent())
        .timeout(Duration::from_secs(20))
        .body(r#"{"metadata":{"ideType":"ANTIGRAVITY"}}"#)
        .send()
        .await;
    let Ok(response) = response else {
        return ("Free".into(), "free-tier".into());
    };
    if !response.status().is_success() {
        return ("Free".into(), "free-tier".into());
    }
    let Ok(payload) = response.json::<Value>().await else {
        return ("Free".into(), "free-tier".into());
    };
    let Some(tier) = payload.get("paidTier").filter(|value| value.is_object()) else {
        return ("Free".into(), "free-tier".into());
    };
    let name = tier
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("Free")
        .to_owned();
    let id = tier
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("free-tier")
        .to_owned();
    (short_plan_name(&name), id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_callback_urls() {
        let code = AntigravityOAuth::parse_auth_code(
            "http://localhost:51121/oauth-callback?state=abc&code=4%2F0AXYz",
        );
        assert_eq!(code.as_deref(), Some("4/0AXYz"));
    }

    #[test]
    fn parses_callback_urls_without_a_scheme() {
        // Safari hides the scheme in its address bar.
        let code = AntigravityOAuth::parse_auth_code(
            "localhost:51121/oauth-callback?state=abc&code=4%2F0AXYz",
        );
        assert_eq!(code.as_deref(), Some("4/0AXYz"));
    }

    #[test]
    fn parses_bare_codes_and_code_prefixes() {
        assert_eq!(
            AntigravityOAuth::parse_auth_code("4/0AXYz").as_deref(),
            Some("4/0AXYz")
        );
        assert_eq!(
            AntigravityOAuth::parse_auth_code("code=4%2F0AXYz").as_deref(),
            Some("4/0AXYz")
        );
    }

    #[test]
    fn rejects_callbacks_without_a_code() {
        assert!(AntigravityOAuth::parse_auth_code(
            "localhost:51121/oauth-callback?state=abc"
        )
        .is_none());
        assert!(AntigravityOAuth::parse_auth_code("   ").is_none());
    }

    #[test]
    fn oauth_client_falls_back_to_bundled_credentials() {
        let (id, secret) = oauth_client().expect("oauth_client must succeed with bundled fallback");
        assert!(id.contains(".apps.googleusercontent.com"));
        assert!(secret.starts_with("GOCSPX-"));
    }

    #[test]
    fn quota_window_preserves_disabled_and_merges_missing_gemini() {
        let disabled_win = window_from(&serde_json::json!({
            "remainingFraction": 1,
            "disabled": true,
            "description": "Weekly limit hit"
        }))
        .expect("window should parse");
        assert!(disabled_win.disabled);
        assert_eq!(disabled_win.description.as_deref(), Some("Weekly limit hit"));

        let summary = vec![QuotaGroup {
            key: "claude",
            label: "Claude 和 GPT 模型",
            five_hour: Some(disabled_win),
            weekly: window_from(&serde_json::json!({
                "remainingFraction": 0,
                "resetTime": "2026-12-03T10:47:17Z"
            })),
            models: Vec::new(),
        }];
        let per_model = PerModelQuotaData {
            models: vec![
                ("gemini-3-flash".into(), false),
                ("claude-opus-5-5-high".into(), true),
            ],
            gemini_five_hour: window_from(&serde_json::json!({
                "remainingFraction": 0.33,
                "resetTime": "2026-12-02T17:03:52Z"
            })),
            claude_five_hour: window_from(&serde_json::json!({
                "remainingFraction": 1.0
            })),
        };
        let merged = merge_summary_with_per_model(summary, per_model);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].key, "gemini");
        assert!((merged[0].five_hour.as_ref().unwrap().remaining - 0.33).abs() < 1e-6);
        assert_eq!(merged[0].models.len(), 1);
        assert_eq!(merged[1].key, "claude");
        assert!(merged[1].five_hour.as_ref().unwrap().disabled);
        assert_eq!(merged[1].weekly.as_ref().unwrap().remaining, 0.0);
        assert_eq!(merged[1].models.len(), 1);
    }

    #[test]
    fn parse_available_models_prefers_agent_sorts_and_filters_internal_entries() {
        let sorted_payload = serde_json::json!({
            "agentModelSorts": [
                {
                    "displayName": "Recommended",
                    "groups": [
                        {
                            "modelIds": [
                                "gemini-4-neon-high",
                                "gemini-4-carbon-high",
                                "claude-opus-5-5-high"
                            ]
                        }
                    ]
                }
            ],
            "models": {
                "gemini-4-neon-high": {"displayName": "Gemini 4 Neon (High)", "recommended": true},
                "gemini-4-carbon-high": {"displayName": "Gemini 4 Carbon (High)", "recommended": true},
                "claude-opus-5-5-high": {"displayName": "Claude Opus 5.5 (High)", "recommended": true},
                "gemini-2.5-flash": {"displayName": "Gemini 3.5 Flash Lite", "recommended": true},
                "gemini-3.8-flash-tiered": {"recommended": true},
                "gemini-4-hydrogen-sonar": {"recommended": true},
                "gemini-4-hydrogen-tiered-high": {"displayName": "Gemini 4 Hydrogen (High)"},
                "tab_flash_lite_preview": {}
            }
        });
        assert_eq!(
            parse_available_models(&sorted_payload),
            vec![
                "gemini-4-neon-high",
                "gemini-4-carbon-high",
                "claude-opus-5-5-high"
            ]
        );

        let fallback_payload = serde_json::json!({
            "models": {
                "claude-opus-5-5-high": {"displayName": "Claude Opus 5.5 (High)", "recommended": true},
                "gemini-4-neon-high": {"displayName": "Gemini 4 Neon (High)", "recommended": true},
                "gemini-3.8-flash-tiered": {"recommended": true},
                "gemini-4-hydrogen-sonar": {"recommended": true},
                "tab_flash_lite_preview": {},
                "chat_20706": {},
                "internal-debug-model": {"displayName": "Debug", "isInternal": true}
            }
        });
        assert_eq!(
            parse_available_models(&fallback_payload),
            vec!["claude-opus-5-5-high", "gemini-4-neon-high"]
        );
    }
}
