use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

pub const DEFAULT_AUTH_URL: &str = "https://auth.openai.com/oauth/authorize";
pub const DEFAULT_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
pub const DEFAULT_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const DEFAULT_REDIRECT_URI: &str = "http://localhost:1455/auth/callback";
pub const CODEX_MODELS_URL: &str = "https://chatgpt.com/backend-api/codex/models";
pub const CODEX_CLIENT_VERSION: &str = "0.144.0";

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct CodexTokenBundle {
    pub email: String,
    pub account_id: String,
    pub refresh_token: String,
    pub plan: String,
}

#[derive(Clone)]
struct PendingCodexSession {
    code_verifier: String,
    created_at: u64,
}

#[derive(Clone)]
pub struct CodexOAuthManager {
    cache: Arc<Mutex<HashMap<String, CachedToken>>>,
    locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    persisted: Arc<Mutex<Option<HashMap<String, String>>>>,
    sessions: Arc<Mutex<HashMap<String, PendingCodexSession>>>,
    store_path: Arc<PathBuf>,
    token_url: Arc<str>,
    client_id: Arc<str>,
    refresh_skew: Duration,
}

#[derive(Clone)]
struct CachedToken {
    access_token: String,
    refresh_token: String,
    expires_at: Option<u64>,
}

pub struct CodexAuth {
    pub bearer: String,
    pub account_id: Option<String>,
}

impl CodexOAuthManager {
    pub fn new() -> Self {
        Self {
            cache: Arc::new(Mutex::new(HashMap::new())),
            locks: Arc::new(Mutex::new(HashMap::new())),
            persisted: Arc::new(Mutex::new(None)),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            store_path: Arc::new(PathBuf::from(
                std::env::var("CODEX_REFRESH_TOKEN_STORE_PATH")
                    .unwrap_or_else(|_| "./data/codex_refresh_tokens.json".into()),
            )),
            token_url: std::env::var("CODEX_OAUTH_TOKEN_URL")
                .unwrap_or_else(|_| DEFAULT_TOKEN_URL.into())
                .into(),
            client_id: std::env::var("CODEX_OAUTH_CLIENT_ID")
                .unwrap_or_else(|_| DEFAULT_CLIENT_ID.into())
                .into(),
            refresh_skew: Duration::from_secs(30),
        }
    }

    /// Generate a PKCE-protected authorization URL for logging into Codex/OpenAI.
    pub async fn start_oauth(&self) -> (String, String) {
        let (verifier, challenge) = generate_pkce();
        let state = generate_codex_state();
        {
            let mut sessions = self.sessions.lock().await;
            let now = unix_seconds();
            // Prune sessions older than 15 minutes
            sessions.retain(|_, s| now.saturating_sub(s.created_at) < 900);
            sessions.insert(
                state.clone(),
                PendingCodexSession {
                    code_verifier: verifier,
                    created_at: now,
                },
            );
        }
        let params = [
            ("client_id", self.client_id.as_ref()),
            ("response_type", "code"),
            ("redirect_uri", DEFAULT_REDIRECT_URI),
            ("scope", "openid email profile offline_access"),
            ("state", &state),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("prompt", "login"),
            ("id_token_add_organizations", "true"),
            ("codex_cli_simplified_flow", "true"),
        ];
        let auth_url = format!(
            "{DEFAULT_AUTH_URL}?{}",
            params
                .iter()
                .map(|(k, v)| format!(
                    "{}={}",
                    urlencoding_encode(k),
                    urlencoding_encode(v)
                ))
                .collect::<Vec<_>>()
                .join("&")
        );
        (auth_url, state)
    }

    /// Exchange an authorization code for access and refresh tokens.
    pub async fn exchange_code(
        &self,
        code: &str,
        state: Option<&str>,
        proxy: Option<&str>,
    ) -> Result<CodexTokenBundle, String> {
        let verifier = {
            let mut sessions = self.sessions.lock().await;
            if let Some(state_key) = state {
                sessions
                    .remove(state_key)
                    .map(|s| s.code_verifier)
            } else {
                // If state not supplied, pick the latest session
                sessions
                    .iter()
                    .max_by_key(|(_, s)| s.created_at)
                    .map(|(k, _)| k.clone())
                    .and_then(|k| sessions.remove(&k))
                    .map(|s| s.code_verifier)
            }
        }
        .ok_or_else(|| "OAuth 会话已过期或不存在，请重新生成授权链接".to_owned())?;

        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", self.client_id.as_ref())
            .append_pair("code", code.trim())
            .append_pair("redirect_uri", DEFAULT_REDIRECT_URI)
            .append_pair("code_verifier", &verifier)
            .finish();

        let mut builder = reqwest::Client::builder().http1_only();
        if let Some(proxy) = proxy.filter(|p| !p.trim().is_empty()) {
            builder = builder.proxy(
                reqwest::Proxy::all(proxy)
                    .map_err(|error| format!("invalid Codex OAuth proxy: {error}"))?,
            );
        }
        let client = builder
            .build()
            .map_err(|error| format!("build Codex OAuth client: {error}"))?;

        let response = client
            .post(self.token_url.as_ref())
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .timeout(Duration::from_secs(30))
            .body(body)
            .send()
            .await
            .map_err(|error| format!("Codex token exchange request failed: {error}"))?;

        let status = response.status();
        let body_bytes = response
            .bytes()
            .await
            .map_err(|error| format!("Read Codex token exchange response failed: {error}"))?;

        if !status.is_success() {
            return Err(format!(
                "Codex token exchange failed: status {}: {}",
                status.as_u16(),
                String::from_utf8_lossy(&body_bytes)
            ));
        }

        let payload: Value = serde_json::from_slice(&body_bytes)
            .map_err(|error| format!("Decode Codex token exchange response failed: {error}"))?;

        let refresh_token = payload
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .ok_or_else(|| "Codex token exchange returned empty refresh_token".to_owned())?
            .to_owned();

        let id_token = payload.get("id_token").and_then(Value::as_str).unwrap_or_default();
        let (email, account_id, plan) = parse_jwt_claims(id_token);

        Ok(CodexTokenBundle {
            email,
            account_id,
            refresh_token,
            plan,
        })
    }

    /// Import an existing Codex refresh_token, validating it by refreshing once
    /// and extracting user email and account_id from the returned ID token.
    pub async fn import_refresh_token(
        &self,
        refresh_token: &str,
        proxy: Option<&str>,
    ) -> Result<CodexTokenBundle, String> {
        let mut builder = reqwest::Client::builder().http1_only();
        if let Some(proxy) = proxy.filter(|p| !p.trim().is_empty()) {
            builder = builder.proxy(
                reqwest::Proxy::all(proxy)
                    .map_err(|error| format!("invalid Codex OAuth proxy: {error}"))?,
            );
        }
        let client = builder
            .build()
            .map_err(|error| format!("build Codex OAuth client: {error}"))?;

        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", self.client_id.as_ref())
            .append_pair("grant_type", "refresh_token")
            .append_pair("refresh_token", refresh_token.trim())
            .append_pair("scope", "openid profile email")
            .finish();

        let response = client
            .post(self.token_url.as_ref())
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .timeout(Duration::from_secs(30))
            .body(body)
            .send()
            .await
            .map_err(|error| format!("Codex token import request failed: {error}"))?;

        let status = response.status();
        let body_bytes = response
            .bytes()
            .await
            .map_err(|error| format!("Read Codex token import response failed: {error}"))?;

        if !status.is_success() {
            return Err(format!(
                "Codex token import failed: status {}: {}",
                status.as_u16(),
                String::from_utf8_lossy(&body_bytes)
            ));
        }

        let payload: Value = serde_json::from_slice(&body_bytes)
            .map_err(|error| format!("Decode Codex token import response failed: {error}"))?;

        let returned_refresh = payload
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .unwrap_or(refresh_token)
            .to_owned();

        let id_token = payload.get("id_token").and_then(Value::as_str).unwrap_or_default();
        let (email, account_id, plan) = parse_jwt_claims(id_token);

        Ok(CodexTokenBundle {
            email,
            account_id,
            refresh_token: returned_refresh,
            plan,
        })
    }

    pub async fn resolve(&self, raw_key: &str, proxy: Option<&str>) -> Result<CodexAuth, String> {
        let raw = raw_key.trim();
        let Some((account_id, configured_refresh)) = split_refresh_key(raw)? else {
            return Ok(CodexAuth {
                bearer: raw.to_owned(),
                account_id: None,
            });
        };
        let lock = {
            let mut locks = self.locks.lock().await;
            locks
                .entry(raw.to_owned())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let _guard = lock.lock().await;
        if let Some(token) = self.cache.lock().await.get(raw).cloned() {
            if token_is_valid(&token, self.refresh_skew) {
                return Ok(CodexAuth {
                    bearer: token.access_token,
                    account_id,
                });
            }
        }
        let persisted = self.persisted_refresh_token(raw).await;
        let refresh_token = self
            .cache
            .lock()
            .await
            .get(raw)
            .map(|token| token.refresh_token.clone())
            .or(persisted)
            .unwrap_or(configured_refresh);
        let mut builder = reqwest::Client::builder().http1_only();
        if let Some(proxy) = proxy.filter(|value| !value.trim().is_empty()) {
            builder = builder.proxy(
                reqwest::Proxy::all(proxy)
                    .map_err(|error| format!("invalid Codex OAuth proxy: {error}"))?,
            );
        }
        let client = builder
            .build()
            .map_err(|error| format!("build Codex OAuth client: {error}"))?;
        let refreshed = self.refresh(&client, &refresh_token).await?;
        self.persist_refresh_token(raw, &refreshed.refresh_token)
            .await;
        self.cache
            .lock()
            .await
            .insert(raw.to_owned(), refreshed.clone());
        Ok(CodexAuth {
            bearer: refreshed.access_token,
            account_id,
        })
    }

    pub async fn clear(&self, raw_key: &str) {
        self.cache.lock().await.remove(raw_key);
    }

    /// Fetch the live list of upstream models available to this Codex OAuth
    /// session via `GET https://chatgpt.com/backend-api/codex/models?client_version=...`.
    /// Falls back to the bundled Codex snapshot only on non-auth upstream errors.
    pub async fn fetch_models(
        &self,
        raw_key: &str,
        proxy: Option<&str>,
    ) -> Result<(Vec<String>, &'static str), String> {
        let auth = self.resolve(raw_key, proxy).await?;
        let mut builder = reqwest::Client::builder()
            .http1_only()
            .timeout(Duration::from_secs(20));
        if let Some(proxy_url) = proxy.filter(|value| !value.trim().is_empty()) {
            builder = builder.proxy(
                reqwest::Proxy::all(proxy_url)
                    .map_err(|error| format!("invalid Codex OAuth proxy: {error}"))?,
            );
        }
        let client = builder
            .build()
            .map_err(|error| format!("build Codex models client: {error}"))?;

        let url = format!("{CODEX_MODELS_URL}?client_version={CODEX_CLIENT_VERSION}");
        let mut req = client
            .get(&url)
            .header("authorization", format!("Bearer {}", auth.bearer))
            .header("originator", "codex_cli_rs")
            .header("openai-beta", "responses=experimental")
            .header("user-agent", crate::responses_native::CODEX_USER_AGENT)
            .header("accept", "application/json");
        if let Some(account_id) = auth
            .account_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            req = req.header("chatgpt-account-id", account_id);
        }

        if let Ok(response) = req.send().await {
            let status = response.status();
            if status == reqwest::StatusCode::UNAUTHORIZED
                || status == reqwest::StatusCode::FORBIDDEN
            {
                return Err(format!(
                    "Codex models endpoint rejected credentials (HTTP {})",
                    status.as_u16()
                ));
            }
            if status.is_success() {
                if let Ok(payload) = response.json::<Value>().await {
                    let models = extract_codex_models(&payload);
                    if !models.is_empty() {
                        return Ok((models, "codex_upstream"));
                    }
                }
            }
        }

        let fallback = bundled_codex_models();
        if !fallback.is_empty() {
            Ok((fallback, "codex_snapshot"))
        } else {
            Err("Codex upstream models endpoint returned no models".into())
        }
    }

    async fn refresh(
        &self,
        client: &reqwest::Client,
        refresh_token: &str,
    ) -> Result<CachedToken, String> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", self.client_id.as_ref())
            .append_pair("grant_type", "refresh_token")
            .append_pair("refresh_token", refresh_token)
            .append_pair("scope", "openid profile email")
            .finish();
        let response = client
            .post(self.token_url.as_ref())
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .timeout(Duration::from_secs(30))
            .body(body)
            .send()
            .await
            .map_err(|error| format!("Codex token refresh request failed: {error}"))?;
        let status = response.status();
        let body = response
            .bytes()
            .await
            .map_err(|error| format!("Read Codex token refresh response failed: {error}"))?;
        if !status.is_success() {
            return Err(format!(
                "Codex token refresh failed: status {}: {}",
                status.as_u16(),
                String::from_utf8_lossy(&body)
            ));
        }
        let payload: Value = serde_json::from_slice(&body)
            .map_err(|error| format!("Decode Codex token refresh response failed: {error}"))?;
        let access_token = payload
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .ok_or_else(|| "Codex token refresh returned empty access_token".to_owned())?
            .to_owned();
        let refreshed = payload
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .unwrap_or(refresh_token)
            .to_owned();
        let expires_at = payload
            .get("expires_in")
            .and_then(|value| {
                value
                    .as_u64()
                    .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
            })
            .filter(|seconds| *seconds > 0)
            .map(|seconds| unix_seconds().saturating_add(seconds));
        Ok(CachedToken {
            access_token,
            refresh_token: refreshed,
            expires_at,
        })
    }

    async fn persisted_refresh_token(&self, raw_key: &str) -> Option<String> {
        self.ensure_store_loaded().await;
        self.persisted
            .lock()
            .await
            .as_ref()
            .and_then(|tokens| tokens.get(raw_key).cloned())
    }

    async fn persist_refresh_token(&self, raw_key: &str, refresh_token: &str) {
        self.ensure_store_loaded().await;
        let encoded = {
            let mut persisted = self.persisted.lock().await;
            let values = persisted.get_or_insert_with(HashMap::new);
            if values
                .get(raw_key)
                .is_some_and(|value| value == refresh_token)
            {
                return;
            }
            values.insert(raw_key.to_owned(), refresh_token.to_owned());
            match serde_json::to_vec_pretty(values) {
                Ok(encoded) => encoded,
                Err(_) => return,
            }
        };
        if let Some(parent) = self.store_path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let seq = {
            use std::sync::atomic::{AtomicU64, Ordering};
            static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        };
        let temporary = self
            .store_path
            .with_extension(format!("tmp.{}.{seq}", std::process::id()));
        if tokio::fs::write(&temporary, encoded).await.is_err() {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tokio::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600))
                .await;
        }
        let _ = tokio::fs::rename(&temporary, self.store_path.as_ref()).await;
    }

    async fn ensure_store_loaded(&self) {
        let mut persisted = self.persisted.lock().await;
        if persisted.is_some() {
            return;
        }
        let values = tokio::fs::read(self.store_path.as_ref())
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice::<HashMap<String, String>>(&bytes).ok())
            .unwrap_or_default();
        *persisted = Some(values);
    }
}

fn split_refresh_key(raw: &str) -> Result<Option<(Option<String>, String)>, String> {
    let Some((account_id, refresh_token)) = raw.split_once(',') else {
        return Ok(None);
    };
    let refresh_token = refresh_token.trim();
    if refresh_token.is_empty() {
        return Err("Invalid Codex API key format: expected 'account_id,refresh_token'".into());
    }
    Ok(Some((
        (!account_id.trim().is_empty()).then(|| account_id.trim().to_owned()),
        refresh_token.to_owned(),
    )))
}

fn token_is_valid(token: &CachedToken, skew: Duration) -> bool {
    token
        .expires_at
        .is_none_or(|expires_at| unix_seconds() < expires_at.saturating_sub(skew.as_secs()))
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn urlencoding_encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn generate_codex_state() -> String {
    use ring::rand::{SecureRandom, SystemRandom};

    let mut bytes = [0u8; 16];
    if SystemRandom::new().fill(&mut bytes).is_ok() {
        let mut out = String::with_capacity(34);
        out.push_str("cx");
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        return out;
    }
    format!("cx{:x}{:x}", unix_millis(), std::process::id())
}

fn generate_pkce() -> (String, String) {
    use ring::rand::{SecureRandom, SystemRandom};
    use std::sync::atomic::{AtomicU64, Ordering};

    static PKCE_COUNTER: AtomicU64 = AtomicU64::new(1);

    let mut random_bytes = [0u8; 32];
    let verifier = if SystemRandom::new().fill(&mut random_bytes).is_ok() {
        URL_SAFE_NO_PAD.encode(random_bytes)
    } else {
        let seed = format!(
            "{:x}-{:x}-{:x}-codex-pkce-oauth",
            unix_millis(),
            std::process::id(),
            PKCE_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        URL_SAFE_NO_PAD.encode(Sha256::digest(seed.as_bytes()))
    };
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

fn parse_jwt_claims(token: &str) -> (String, String, String) {
    let mut parts = token.split('.');
    let _header = parts.next();
    let Some(payload_b64) = parts.next() else {
        return (String::new(), String::new(), "free".into());
    };
    let padded = format!("{payload_b64}{}", "=".repeat((4 - payload_b64.len() % 4) % 4));
    let Ok(decoded) = base64::engine::general_purpose::URL_SAFE.decode(padded.as_bytes())
        .or_else(|_| URL_SAFE_NO_PAD.decode(payload_b64.as_bytes()))
    else {
        return (String::new(), String::new(), "free".into());
    };
    let Ok(val) = serde_json::from_slice::<Value>(&decoded) else {
        return (String::new(), String::new(), "free".into());
    };
    let email = val.get("email").and_then(Value::as_str).unwrap_or_default().to_owned();
    let auth = val.get("https://api.openai.com/auth");
    let account_id = auth
        .and_then(|a| a.get("chatgpt_account_id"))
        .and_then(Value::as_str)
        .or_else(|| {
            auth.and_then(|a| a.get("organizations"))
                .and_then(Value::as_array)
                .and_then(|orgs| orgs.first())
                .and_then(|org| org.get("id"))
                .and_then(Value::as_str)
        })
        .unwrap_or_default()
        .to_owned();
    let plan = auth
        .and_then(|a| a.get("chatgpt_plan_type"))
        .and_then(Value::as_str)
        .unwrap_or("free")
        .to_owned();
    (email, account_id, plan)
}

pub fn extract_codex_models(payload: &Value) -> Vec<String> {
    let Some(items) = payload
        .get("models")
        .or_else(|| payload.get("data"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let mut entries: Vec<(i64, usize, String)> = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        if let Some(raw) = item.as_str() {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                entries.push((i64::MAX, idx, trimmed.to_owned()));
            }
            continue;
        }
        if item
            .get("visibility")
            .and_then(Value::as_str)
            .is_some_and(|v| v.eq_ignore_ascii_case("hide"))
        {
            continue;
        }
        if item
            .get("supported_in_api")
            .and_then(Value::as_bool)
            == Some(false)
        {
            continue;
        }
        let slug = item
            .get("slug")
            .or_else(|| item.get("id"))
            .or_else(|| item.get("name"))
            .and_then(Value::as_str)
            .map(|s| s.trim().trim_start_matches("models/"))
            .unwrap_or_default();
        if slug.is_empty() {
            continue;
        }
        let priority = item
            .get("priority")
            .and_then(Value::as_i64)
            .unwrap_or(i64::MAX);
        entries.push((priority, idx, slug.to_owned()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for (_, _, slug) in entries {
        if seen.insert(slug.clone()) {
            out.push(slug);
        }
    }
    out
}

pub fn bundled_codex_models() -> Vec<String> {
    let Ok(payload) = serde_json::from_str::<Value>(include_str!(
        "../../../../../uni_api/api/codex_models_pro_0_144_0.json"
    )) else {
        return Vec::new();
    };
    extract_codex_models(&payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_static_and_refresh_credentials() {
        assert!(split_refresh_key("token").unwrap().is_none());
        let (account, token) = split_refresh_key("acct, refresh").unwrap().unwrap();
        assert_eq!(account.as_deref(), Some("acct"));
        assert_eq!(token, "refresh");
        assert!(split_refresh_key("acct,").is_err());
    }

    #[tokio::test]
    async fn codex_oauth_starts_and_generates_valid_auth_url() {
        let manager = CodexOAuthManager::new();
        let (auth_url, state) = manager.start_oauth().await;
        assert!(auth_url.starts_with("https://auth.openai.com/oauth/authorize?"));
        assert!(auth_url.contains("client_id=app_EMoamEEZ73f0CkXaXp7hrann"));
        assert!(auth_url.contains("redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback"));
        assert!(auth_url.contains(&format!("state={state}")));
        assert!(auth_url.contains("code_challenge="));
        assert!(auth_url.contains("code_challenge_method=S256"));
    }

    #[test]
    fn parses_jwt_claims_safely() {
        let payload = serde_json::json!({
            "email": "test@example.com",
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "org-9999",
                "chatgpt_plan_type": "pro"
            }
        });
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
        let dummy_jwt = format!("eyJhbGciOiJSUzI1NiJ9.{payload_b64}.sig");
        let (email, account_id, plan) = parse_jwt_claims(&dummy_jwt);
        assert_eq!(email, "test@example.com");
        assert_eq!(account_id, "org-9999");
        assert_eq!(plan, "pro");
    }

    #[test]
    fn extracts_and_orders_codex_models() {
        let payload = serde_json::json!({
            "models": [
                {"slug": "gpt-5.4", "priority": 20, "visibility": "list", "supported_in_api": true},
                {"slug": "gpt-5.6-sol", "priority": 1, "visibility": "list", "supported_in_api": true},
                {"slug": "hidden-model", "priority": 0, "visibility": "hide", "supported_in_api": true},
                {"slug": "web-only", "priority": 2, "visibility": "list", "supported_in_api": false},
                {"slug": "gpt-5.6-sol", "priority": 99, "visibility": "list", "supported_in_api": true}
            ]
        });
        assert_eq!(
            extract_codex_models(&payload),
            vec!["gpt-5.6-sol", "gpt-5.4"]
        );
        let bundled = bundled_codex_models();
        assert!(!bundled.is_empty());
        assert!(bundled.iter().any(|m| m == "gpt-5.6-sol"));
    }
}
