use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::{to_bytes, Body};
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, Uri};
use axum::response::IntoResponse;
use serde_json::{json, Value};

use crate::persistence::RequestLogFilter;
use crate::proxy::{json_error, AppState};

const MODEL_CREATED: u64 = 1_720_524_448_858;
const FETCH_MODELS_TIMEOUT: Duration = Duration::from_secs(15);
const FETCH_MODELS_MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_BATCH_QUOTA_ACCOUNTS: usize = 50;

pub fn known_path(path: &str) -> bool {
    matches!(
        path,
        "/" | "/healthz"
            | "/health"
            | "/v1/auth/verify"
            | "/v1/observability/runtime"
            | "/v1/models"
            | "/v1/generate-api-key"
            | "/v1/stats"
            | "/v1/stats/timeseries"
            | "/v1/request_logs"
            | "/v1/token_usage"
            | "/v1/channel_key_rankings"
            | "/v1/api_keys_states"
            | "/v1/api_config"
            | "/v1/api_config/update"
            | "/v1/add_credits"
            | "/v1/channels/fetch_models"
            | "/v1/channels/test"
            | "/v1/oauth/agy_cli/status"
            | "/v1/oauth/agy_cli/start"
            | "/v1/oauth/agy_cli/submit"
            | "/v1/oauth/agy_cli/quota"
            | "/v1/oauth/antigravity/start"
            | "/v1/oauth/antigravity/exchange"
            | "/v1/oauth/antigravity/import"
            | "/v1/oauth/antigravity/quota"
            | "/v1/oauth/codex/start"
            | "/v1/oauth/codex/exchange"
            | "/v1/oauth/codex/import"
            | "/openapi.json"
            | "/favicon.ico"
            | "/manifest.json"
            | "/icon-512.png"
            | "/apple-touch-icon.png"
            | "/apple-touch-icon-precomposed.png"
            | "/docs"
            | "/redoc"
            | "/docs/markdown"
    )
}

pub async fn handle(
    state: &AppState,
    method: &Method,
    uri: &Uri,
    request_path: &str,
    headers: &HeaderMap,
) -> Option<Response<Body>> {
    let path = request_path.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };
    let is_head = *method == Method::HEAD;
    let effective_method = if is_head
        && matches!(
            path,
            "/" | "/healthz"
                | "/health"
                | "/favicon.ico"
                | "/manifest.json"
                | "/icon-512.png"
                | "/apple-touch-icon.png"
                | "/apple-touch-icon-precomposed.png"
        ) {
        &Method::GET
    } else {
        method
    };
    let mut response = match (effective_method, path) {
        (&Method::GET, "/healthz") | (&Method::GET, "/health") => Some(json_response(
            StatusCode::OK,
            json!({"status":"ok","version": app_version()}),
        )),
        (&Method::GET, "/v1/auth/verify") => Some(auth_verify_response(state, headers).await),
        (&Method::GET, "/v1/observability/runtime") => {
            if let Err(error_resp) = require_admin(state, headers).await {
                Some(error_resp)
            } else {
                let (api_keys, providers, models) =
                    state.native_responses_config.runtime_counts().await;
                let details = state.runtime_observability().await;
                let uptime_seconds = unix_seconds().saturating_sub(state.started_unix).max(0);
                let mut resp = json_response(
                    StatusCode::OK,
                    json!({
                        "version": app_version(),
                        "uptime_seconds": uptime_seconds,
                        "runtime": "rust",
                        "python_compat_enabled": state.python_compat_enabled,
                        "configuration_ready": state.native_responses_config.is_ready().await,
                        "database_disabled": state.persistence.disabled(),
                        "persistence": if state.persistence.disabled() { "disabled" } else { "rust" },
                        "api_key_count": api_keys,
                        "provider_count": providers,
                        "model_count": models,
                        "resource_governor": details.get("resource_governor").cloned().unwrap_or(Value::Null),
                        "idempotency": details.get("idempotency").cloned().unwrap_or(Value::Null),
                        "upstream_http_clients": details.get("upstream_http_clients").cloned().unwrap_or(Value::Null),
                    }),
                );
                resp.headers_mut()
                    .insert("cache-control", HeaderValue::from_static("no-store"));
                Some(resp)
            }
        }
        (&Method::GET, "/v1/models") => Some(models_response(state, uri, headers).await),
        (&Method::GET, "/v1/generate-api-key") => {
            if let Err(error_resp) = require_admin(state, headers).await {
                Some(error_resp)
            } else {
                let mut resp = json_response(
                    StatusCode::OK,
                    json!({"api_key": generate_api_key()}),
                );
                resp.headers_mut()
                    .insert("cache-control", HeaderValue::from_static("no-store"));
                Some(resp)
            }
        }
        (&Method::GET, "/v1/stats") => Some(stats_response(state, uri, headers).await),
        (&Method::GET, "/v1/stats/timeseries") => {
            Some(stats_timeseries_response(state, uri, headers).await)
        }
        (&Method::GET, "/v1/request_logs") => Some(request_logs_response(state, uri, headers).await),
        (&Method::GET, "/v1/token_usage") => Some(token_usage_response(state, uri, headers).await),
        (&Method::GET, "/v1/channel_key_rankings") => {
            Some(channel_rankings_response(state, uri, headers).await)
        }
        (&Method::GET, "/v1/api_keys_states") => {
            Some(api_key_states_response(state, headers).await)
        }
        (&Method::GET, "/v1/api_config") => Some(api_config_response(state, headers).await),
        (&Method::GET, "/v1/oauth/agy_cli/status") => {
            if let Err(error_resp) = require_admin(state, headers).await {
                Some(error_resp)
            } else {
                let mut resp = json_response(StatusCode::OK, state.agy_cli.status().await);
                resp.headers_mut()
                    .insert("cache-control", HeaderValue::from_static("no-store"));
                Some(resp)
            }
        }
        (&Method::GET, "/openapi.json") => Some(json_response(StatusCode::OK, openapi_document())),
        (&Method::GET, "/favicon.ico") => Some(cached_binary_response(
            "image/png",
            include_bytes!("../../../../../static/favicon.ico"),
        )),
        (&Method::GET, "/manifest.json") => Some(cached_text_response(
            "application/manifest+json; charset=utf-8",
            include_str!("../../../../../static/manifest.json"),
        )),
        (&Method::GET, "/icon-512.png") => Some(cached_binary_response(
            "image/png",
            include_bytes!("../../../../../static/icon-512.png"),
        )),
        (&Method::GET, "/apple-touch-icon.png") => Some(cached_binary_response(
            "image/png",
            include_bytes!("../../../../../static/apple-touch-icon.png"),
        )),
        (&Method::GET, "/apple-touch-icon-precomposed.png") => Some(cached_binary_response(
            "image/png",
            include_bytes!("../../../../../static/apple-touch-icon-precomposed.png"),
        )),
        (&Method::GET, "/docs/markdown") => Some(text_response(
            StatusCode::OK,
            "text/markdown; charset=utf-8",
            include_str!("../../../../../README.md"),
        )),
        (&Method::GET, "/docs") | (&Method::GET, "/redoc") => Some(text_response(
            StatusCode::OK,
            "text/html; charset=utf-8",
            r#"<!doctype html><meta charset="utf-8"><title>uni-api</title><script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script><link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css"><div id="swagger"></div><script>SwaggerUIBundle({url:'/openapi.json',dom_id:'#swagger'})</script>"#,
        )),
        (&Method::GET, "/") => {
            let mut resp = text_response(
                StatusCode::OK,
                "text/html; charset=utf-8",
                include_str!("../../../../../static/index.html"),
            );
            resp.headers_mut()
                .insert("x-frame-options", HeaderValue::from_static("DENY"));
            resp.headers_mut()
                .insert("cache-control", HeaderValue::from_static("no-cache"));
            Some(resp)
        }
        _ => None,
    };
    if let Some(response) = response.as_mut() {
        if is_head {
            *response.body_mut() = Body::empty();
        }
        insert_request_id(response.headers_mut(), headers);
        response
            .headers_mut()
            .insert("x-uni-api-runtime", HeaderValue::from_static("rust"));
    }
    response
}

pub fn supports_mutation(method: &Method, path: &str) -> bool {
    *method == Method::POST
        && matches!(
            path,
            "/v1/api_config/update"
                | "/v1/add_credits"
                | "/v1/channels/fetch_models"
                | "/v1/channels/test"
                | "/v1/oauth/agy_cli/start"
                | "/v1/oauth/agy_cli/submit"
                | "/v1/oauth/agy_cli/quota"
                | "/v1/oauth/antigravity/start"
                | "/v1/oauth/antigravity/exchange"
                | "/v1/oauth/antigravity/import"
                | "/v1/oauth/antigravity/quota"
                | "/v1/oauth/codex/start"
                | "/v1/oauth/codex/exchange"
                | "/v1/oauth/codex/import"
        )
}

pub async fn handle_mutation(state: &AppState, request: Request) -> Response<Body> {
    let headers = request.headers().clone();
    let mut response = handle_mutation_inner(state, request).await;
    insert_request_id(response.headers_mut(), &headers);
    response
        .headers_mut()
        .insert("x-uni-api-runtime", HeaderValue::from_static("rust"));
    response
        .headers_mut()
        .entry("cache-control")
        .or_insert(HeaderValue::from_static("no-store"));
    response
}

async fn handle_mutation_inner(state: &AppState, request: Request) -> Response<Body> {
    let path = request.uri().path().trim_end_matches('/').to_owned();
    let headers = request.headers().clone();
    if let Err(response) = require_admin(state, &headers).await {
        return response;
    }
    match path.as_str() {
        "/v1/api_config/update" => {
            let limit = std::env::var("RUST_ADMIN_CONFIG_MAX_BYTES")
                .ok()
                .and_then(|value| value.parse::<usize>().ok())
                .filter(|value| *value > 0)
                .unwrap_or(16 * 1024 * 1024);
            let body = match to_bytes(request.into_body(), limit).await {
                Ok(body) => body,
                Err(error) => {
                    return json_error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        &format!("Configuration update body is too large: {error}"),
                    )
                }
            };
            let patch = match serde_json::from_slice::<Value>(&body) {
                Ok(Value::Object(patch)) => Value::Object(patch),
                Ok(_) => {
                    return json_error(
                        StatusCode::BAD_REQUEST,
                        "Configuration patch must be an object",
                    )
                }
                Err(error) => {
                    return json_error(
                        StatusCode::BAD_REQUEST,
                        &format!("Invalid configuration patch: {error}"),
                    )
                }
            };
            match state.config_publisher.apply_patch(&patch).await {
                Ok(()) => {
                    let _ = state.native_responses_config.refresh().await;
                    if let Some((from, to)) = channel_rename(&patch) {
                        if let Err(error) = state.persistence.rename_channel(&from, &to).await {
                            eprintln!("rename channel statistics {from} -> {to} failed: {error}");
                        }
                    }
                    json_response(StatusCode::OK, json!({"message":"API config updated"}))
                }
                Err(error) => json_error(StatusCode::CONFLICT, &error),
            }
        }
        "/v1/add_credits" => {
            let mut paid_key = query_value(request.uri(), "paid_key").unwrap_or_default();
            let mut amount = query_value(request.uri(), "amount")
                .and_then(|value| value.parse::<f64>().ok());
            if paid_key.is_empty() || amount.is_none() {
                if let Ok(body) = to_bytes(request.into_body(), 64 * 1024).await {
                    if let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&body) {
                        if paid_key.is_empty() {
                            if let Some(k) = obj.get("paid_key").and_then(Value::as_str) {
                                paid_key = k.trim().to_owned();
                            }
                        }
                        if amount.is_none() {
                            amount = obj
                                .get("amount")
                                .and_then(Value::as_f64)
                                .or_else(|| {
                                    obj.get("amount")
                                        .and_then(Value::as_str)
                                        .and_then(|s| s.parse::<f64>().ok())
                                });
                        }
                    }
                }
            }
            let amount = amount.unwrap_or(0.0);
            if paid_key.is_empty() {
                return json_error(StatusCode::BAD_REQUEST, "paid_key is required");
            }
            if !amount.is_finite() || amount.abs() > 1_000_000.0 {
                return json_error(StatusCode::BAD_REQUEST, "amount is out of valid range");
            }
            match state.config_publisher.add_credits(&paid_key, amount).await {
                Ok(credits) => {
                    let _ = state.native_responses_config.refresh().await;
                    json_response(
                        StatusCode::OK,
                        json!({"paid_key":paid_key,"credits":credits}),
                    )
                }
                Err(error) if error == "Paid API key not found" => {
                    json_error(StatusCode::NOT_FOUND, &error)
                }
                Err(error) => json_error(StatusCode::BAD_REQUEST, &error),
            }
        }
        "/v1/channels/fetch_models" => {
            let params = match read_json_object(request, 1024 * 1024).await {
                Ok(o) => o,
                Err(resp) => return resp,
            };
            fetch_models_response(state, &params).await
        }
        "/v1/channels/test" => {
            let params = match read_json_object(request, 1024 * 1024).await {
                Ok(o) => o,
                Err(resp) => return resp,
            };
            channel_test_response(state, &params).await
        }
        "/v1/oauth/agy_cli/start" => {
            let params = match read_json_object(request, 256 * 1024).await {
                Ok(params) => params,
                Err(response) => return response,
            };
            let proxy = params
                .get("proxy")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty());
            match state.agy_cli.start_login(proxy).await {
                Ok(payload) => json_response(StatusCode::OK, payload),
                Err(error) => json_error(StatusCode::BAD_GATEWAY, &error),
            }
        }
        "/v1/oauth/agy_cli/submit" => {
            let params = match read_json_object(request, 256 * 1024).await {
                Ok(params) => params,
                Err(response) => return response,
            };
            let state_val = params
                .get("state")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_default();
            let raw_input = params
                .get("callback_url")
                .or_else(|| params.get("code"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_default();
            if state_val.is_empty() || raw_input.is_empty() {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "state 和回调 URL（或授权码）均不能为空",
                );
            }
            match state.agy_cli.submit_login(state_val, raw_input).await {
                Ok(payload) => json_response(StatusCode::OK, payload),
                Err(error) => json_error(StatusCode::BAD_GATEWAY, &error),
            }
        }
        "/v1/oauth/agy_cli/quota" => {
            let params = match read_json_object(request, 1024 * 1024).await {
                Ok(params) => params,
                Err(response) => return response,
            };
            let proxy = params
                .get("proxy")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned);
            let force = params
                .get("force")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if let Some(list) = params.get("accounts").and_then(Value::as_array) {
                let accounts = crate::agy_cli::accounts_from_json_array(list);
                let mut tasks = Vec::new();
                for acc in accounts.into_iter().take(MAX_BATCH_QUOTA_ACCOUNTS) {
                    let mgr = state.agy_cli.clone();
                    let default_proxy = proxy.clone();
                    tasks.push(async move {
                        let email = if acc.email.is_empty() {
                            acc.account_id.clone()
                        } else {
                            acc.email.clone()
                        };
                        match mgr.fetch_quota(&acc, default_proxy.as_deref(), force).await {
                            Ok(report) => {
                                let mut value = agy_cli_quota_report_json(&report);
                                value["email"] = json!(email);
                                value["account_id"] = json!(acc.account_id);
                                value["ok"] = json!(true);
                                value
                            }
                            Err(error) => json!({
                                "email": email,
                                "account_id": acc.account_id,
                                "ok": false,
                                "error": error,
                            }),
                        }
                    });
                }
                let reports = futures_util::future::join_all(tasks).await;
                return json_response(StatusCode::OK, json!({ "accounts": reports }));
            }
            let single_list = [Value::Object(params.clone())];
            let accounts = crate::agy_cli::accounts_from_json_array(&single_list);
            let Some(acc) = accounts.first() else {
                return json_error(StatusCode::BAD_REQUEST, "account_id or home is required");
            };
            match state.agy_cli.fetch_quota(acc, proxy.as_deref(), force).await {
                Ok(report) => json_response(StatusCode::OK, agy_cli_quota_report_json(&report)),
                Err(error) => json_error(StatusCode::BAD_GATEWAY, &error),
            }
        }
        "/v1/oauth/antigravity/start" => {
            let state_value = crate::antigravity_oauth::random_state();
            match crate::antigravity_oauth::AntigravityOAuth::build_auth_url(
                &state_value,
                crate::antigravity_oauth::DEFAULT_REDIRECT_URI,
            ) {
                Ok(auth_url) => json_response(
                    StatusCode::OK,
                    json!({
                        "auth_url": auth_url,
                        "state": state_value,
                        "redirect_uri": crate::antigravity_oauth::DEFAULT_REDIRECT_URI,
                    }),
                ),
                Err(error) => json_error(StatusCode::SERVICE_UNAVAILABLE, &error),
            }
        }
        "/v1/oauth/antigravity/exchange" => {
            let params = match read_json_object(request, 1024 * 1024).await {
                Ok(params) => params,
                Err(response) => return response,
            };
            let raw_code = params
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let Some(code) = crate::antigravity_oauth::AntigravityOAuth::parse_auth_code(raw_code)
            else {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "No authorization code found. Paste the full callback URL, e.g. http://localhost:51121/oauth-callback?code=...",
                );
            };
            let proxy = params
                .get("proxy")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty());
            match crate::antigravity_oauth::AntigravityOAuth::exchange_code(
                &code,
                crate::antigravity_oauth::DEFAULT_REDIRECT_URI,
                proxy,
            )
            .await
            {
                Ok(bundle) => {
                    let email = crate::antigravity_oauth::AntigravityOAuth::fetch_email(
                        &bundle.access_token,
                        proxy,
                    )
                    .await;
                    let project = crate::antigravity_oauth::AntigravityOAuth::fetch_project(
                        &bundle.access_token,
                        proxy,
                    )
                    .await;
                    match bundle.refresh_token.filter(|value| !value.trim().is_empty()) {
                        Some(refresh_token) => json_response(
                            StatusCode::OK,
                            json!({
                                "refresh_token": refresh_token,
                                "access_token": bundle.access_token,
                                "expires_in": bundle.expires_in,
                                "email": email,
                                "project_id": project,
                            }),
                        ),
                        None => json_error(
                            StatusCode::BAD_GATEWAY,
                            "Google did not return a refresh token; re-run the consent flow",
                        ),
                    }
                }
                Err(error) => json_error(StatusCode::BAD_GATEWAY, &error),
            }
        }
        "/v1/oauth/antigravity/import" => {
            let params = match read_json_object(request, 1024 * 1024).await {
                Ok(params) => params,
                Err(response) => return response,
            };
            let refresh_token = params
                .get("refresh_token")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_owned();
            if refresh_token.is_empty() {
                return json_error(StatusCode::BAD_REQUEST, "refresh_token is required");
            }
            let proxy = params
                .get("proxy")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty());
            match state.antigravity_oauth.resolve(&refresh_token, proxy).await {
                Ok(access_token) => {
                    let email = crate::antigravity_oauth::AntigravityOAuth::fetch_email(
                        &access_token,
                        proxy,
                    )
                    .await;
                    let project = match params
                        .get("project_id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                    {
                        Some(value) => Some(value.to_owned()),
                        None => {
                            crate::antigravity_oauth::AntigravityOAuth::fetch_project(
                                &access_token,
                                proxy,
                            )
                            .await
                        }
                    };
                    json_response(
                        StatusCode::OK,
                        json!({
                            "refresh_token": refresh_token,
                            "email": email,
                            "project_id": project,
                        }),
                    )
                }
                Err(error) => json_error(StatusCode::UNAUTHORIZED, &error),
            }
        }
        "/v1/oauth/antigravity/quota" => {
            let params = match read_json_object(request, 1024 * 1024).await {
                Ok(params) => params,
                Err(response) => return response,
            };
            let proxy = params
                .get("proxy")
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty());

            // Multi-account channels ask for every account concurrently.
            if let Some(list) = params.get("accounts").and_then(Value::as_array) {
                let mut tasks = Vec::new();
                for entry in list.iter().take(MAX_BATCH_QUOTA_ACCOUNTS) {
                    let email = entry
                        .get("email")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let refresh_token = entry
                        .get("refresh_token")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .trim()
                        .to_owned();
                    let project = entry
                        .get("project_id")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .trim()
                        .to_owned();
                    let account_proxy = entry
                        .get("proxy")
                        .and_then(Value::as_str)
                        .filter(|value| !value.trim().is_empty())
                        .or(proxy)
                        .map(str::to_owned);
                    if refresh_token.is_empty() {
                        continue;
                    }
                    tasks.push(async move {
                        match crate::antigravity_oauth::AntigravityOAuth::fetch_quota(
                            &refresh_token,
                            &project,
                            account_proxy.as_deref(),
                        )
                        .await
                        {
                            Ok(report) => {
                                let mut value = quota_report_json(&report);
                                value["email"] = json!(email);
                                value["ok"] = json!(true);
                                value
                            }
                            Err(error) => json!({
                                "email": email,
                                "ok": false,
                                "error": error,
                            }),
                        }
                    });
                }
                let reports = futures_util::future::join_all(tasks).await;
                return json_response(StatusCode::OK, json!({ "accounts": reports }));
            }

            let refresh_token = params
                .get("refresh_token")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_owned();
            if refresh_token.is_empty() {
                return json_error(StatusCode::BAD_REQUEST, "refresh_token is required");
            }
            let project = params
                .get("project_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim()
                .to_owned();
            match crate::antigravity_oauth::AntigravityOAuth::fetch_quota(
                &refresh_token,
                &project,
                proxy,
            )
            .await
            {
                Ok(report) => json_response(StatusCode::OK, quota_report_json(&report)),
                Err(error) => json_error(StatusCode::BAD_GATEWAY, &error),
            }
        }
        "/v1/oauth/codex/start" => {
            let (auth_url, state_val) = state.codex_oauth.start_oauth().await;
            json_response(StatusCode::OK, json!({ "auth_url": auth_url, "state": state_val }))
        }
        "/v1/oauth/codex/exchange" => {
            let params = match read_json_object(request, 1024 * 1024).await {
                Ok(params) => params,
                Err(response) => return response,
            };
            let proxy = params.get("proxy").and_then(Value::as_str);
            let state_val = params.get("state").and_then(Value::as_str);
            let callback_url = params.get("callback_url").and_then(Value::as_str);
            let raw_code = params.get("code").and_then(Value::as_str);

            let (code, parsed_state) = if let Some(url_str) = callback_url {
                let trimmed = url_str.trim();
                let normalized = if trimmed.contains("://") {
                    trimmed.to_owned()
                } else {
                    format!("http://{trimmed}")
                };
                let parsed = url::Url::parse(&normalized).ok();
                let c = parsed.as_ref().and_then(|u| {
                    u.query_pairs().find(|(k, _)| k == "code").map(|(_, v)| v.into_owned())
                });
                let s = parsed.as_ref().and_then(|u| {
                    u.query_pairs().find(|(k, _)| k == "state").map(|(_, v)| v.into_owned())
                });
                (c.or_else(|| raw_code.map(str::to_owned)), s.or_else(|| state_val.map(str::to_owned)))
            } else {
                (raw_code.map(str::to_owned), state_val.map(str::to_owned))
            };

            let Some(code) = code.filter(|c| !c.trim().is_empty()) else {
                return json_error(StatusCode::BAD_REQUEST, "缺少授权 code 或回调 URL 中未包含 code");
            };

            match state.codex_oauth.exchange_code(&code, parsed_state.as_deref(), proxy).await {
                Ok(bundle) => json_response(StatusCode::OK, json!(bundle)),
                Err(error) => json_error(StatusCode::BAD_GATEWAY, &error),
            }
        }
        "/v1/oauth/codex/import" => {
            let params = match read_json_object(request, 1024 * 1024).await {
                Ok(params) => params,
                Err(response) => return response,
            };
            let refresh_token = params
                .get("refresh_token")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_default();
            if refresh_token.is_empty() {
                return json_error(StatusCode::BAD_REQUEST, "refresh_token is required");
            }
            let proxy = params.get("proxy").and_then(Value::as_str);
            match state.codex_oauth.import_refresh_token(refresh_token, proxy).await {
                Ok(bundle) => json_response(StatusCode::OK, json!(bundle)),
                Err(error) => json_error(StatusCode::BAD_GATEWAY, &error),
            }
        }
        _ => json_error(StatusCode::NOT_FOUND, "Not found"),
    }
}

fn agy_cli_quota_report_json(report: &crate::agy_cli::AgyQuotaReport) -> Value {
    json!({
        "plan": report.plan,
        "tier_id": report.tier_id,
        "groups": report.groups.iter().map(|group| json!({
            "key": group.key,
            "label": group.label,
            "model_count": group.model_count,
            "five_hour": group.five_hour.as_ref().map(|window| json!({
                "remaining": window.remaining,
                "reset_time": window.reset_time,
                "disabled": window.disabled,
                "description": window.description,
            })),
            "weekly": group.weekly.as_ref().map(|window| json!({
                "remaining": window.remaining,
                "reset_time": window.reset_time,
                "disabled": window.disabled,
                "description": window.description,
            })),
        })).collect::<Vec<_>>(),
    })
}

fn quota_report_json(report: &crate::antigravity_oauth::QuotaReport) -> Value {
    json!({
        "plan": report.plan,
        "tier_id": report.tier_id,
        "groups": report.groups.iter().map(|group| json!({
            "key": group.key,
            "label": group.label,
            "model_count": group.models.len(),
            "five_hour": group.five_hour.as_ref().map(|window| json!({
                "remaining": window.remaining,
                "reset_time": window.reset_time,
                "disabled": window.disabled,
                "description": window.description,
            })),
            "weekly": group.weekly.as_ref().map(|window| json!({
                "remaining": window.remaining,
                "reset_time": window.reset_time,
                "disabled": window.disabled,
                "description": window.description,
            })),
        })).collect::<Vec<_>>(),
    })
}

async fn read_json_object(
    request: Request,
    limit: usize,
) -> Result<serde_json::Map<String, Value>, Response<Body>> {
    let body = to_bytes(request.into_body(), limit)
        .await
        .map_err(|error| {
            json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                &format!("Request body is too large: {error}"),
            )
        })?;
    match serde_json::from_slice::<Value>(&body) {
        Ok(Value::Object(object)) => Ok(object),
        Ok(_) => Err(json_error(StatusCode::BAD_REQUEST, "Body must be a JSON object")),
        Err(error) => Err(json_error(
            StatusCode::BAD_REQUEST,
            &format!("Invalid JSON: {error}"),
        )),
    }
}

async fn models_response(state: &AppState, uri: &Uri, headers: &HeaderMap) -> Response<Body> {
    let models = match state
        .native_responses_config
        .models_for_headers(headers)
        .await
    {
        Ok(models) => models,
        Err(403) => return json_error(StatusCode::FORBIDDEN, "Invalid or missing API Key"),
        Err(_) => {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Runtime configuration is not ready",
            )
        }
    };
    if query_value(uri, "client_version").is_some() {
        let catalog: Value = serde_json::from_str(include_str!(
            "../../../../../uni_api/api/codex_models_pro_0_144_0.json"
        ))
        .unwrap_or_else(|_| json!({"models":[]}));
        let catalog_models = catalog
            .get("models")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let by_slug = catalog_models
            .iter()
            .filter_map(|model| {
                Some((
                    model.get("slug")?.as_str()?.to_ascii_lowercase(),
                    model.clone(),
                ))
            })
            .collect::<HashMap<_, _>>();
        let mut filtered = Vec::with_capacity(models.len());
        let mut included = HashSet::new();
        for (index, model) in models.iter().enumerate() {
            if !is_codex_catalog_model(model) || !included.insert(model.clone()) {
                continue;
            }
            // Clients sort this catalog by descending priority. Keep the saved
            // list order by assigning the first model the highest priority.
            filtered.push(codex_compatible_model(
                model,
                models.len().saturating_sub(index),
                &by_slug,
            ));
        }
        let mut response = json_response(StatusCode::OK, json!({"models":filtered}));
        response.headers_mut().insert(
            "x-uni-api-models-source",
            HeaderValue::from_static("codex-pro-snapshot"),
        );
        return response;
    }
    json_response(
        StatusCode::OK,
        json!({
            "object": "list",
            "data": models.iter().enumerate().map(|(index, model)| json!({
                "id": model,
                "object": "model",
                "created": MODEL_CREATED.saturating_sub(index as u64),
                "owned_by": "uni-api",
            })).collect::<Vec<_>>(),
        }),
    )
}

fn is_codex_catalog_model(model: &str) -> bool {
    let lower = model.trim().to_ascii_lowercase();
    !lower.is_empty()
        && ![
            "audio",
            "dall-e",
            "embedding",
            "image",
            "moderation",
            "rerank",
            "seedance",
            "sora",
            "speech",
            "tts",
            "video",
            "whisper",
        ]
        .into_iter()
        .any(|token| lower.contains(token))
}

fn codex_compatible_model(model: &str, priority: usize, catalog: &HashMap<String, Value>) -> Value {
    let lower = model.to_ascii_lowercase();
    if let Some(mut template) = catalog
        .iter()
        .filter(|(family, _)| lower == **family || lower.starts_with(&format!("{family}-")))
        .max_by_key(|(family, _)| family.len())
        .map(|(_, value)| value.clone())
    {
        template["slug"] = Value::String(model.to_owned());
        template["display_name"] = Value::String(model.to_owned());
        template["description"] = Value::String("Available through uni-api.".into());
        template["priority"] = json!(priority);
        return template;
    }
    let supports_reasoning = lower.contains("codex")
        || ["gpt-5", "o1", "o3", "o4"]
            .into_iter()
            .any(|prefix| lower.starts_with(prefix));
    let supports_images = !lower.contains("deepseek");
    let mut fallback = json!({
        "slug":model,
        "display_name":model,
        "description":"Available through uni-api.",
        "supported_reasoning_levels":if supports_reasoning { json!([
            {"effort":"low","description":"Fast responses with lighter reasoning"},
            {"effort":"medium","description":"Balances speed and reasoning depth for everyday tasks"},
            {"effort":"high","description":"Greater reasoning depth for complex problems"},
            {"effort":"xhigh","description":"Extra high reasoning depth for complex problems"}
        ]) } else { json!([]) },
        "shell_type":"shell_command",
        "visibility":"list",
        "supported_in_api":true,
        "priority":priority,
        "additional_speed_tiers":["fast"],
        "service_tiers":[{"id":"priority","name":"Fast","description":"1.5x speed, increased usage"}],
        "availability_nux":Value::Null,
        "upgrade":Value::Null,
        "base_instructions":"You are Codex, a coding agent. Read the codebase before making focused changes, preserve unrelated work, validate the result, and communicate concise progress.",
        "supports_reasoning_summaries":supports_reasoning,
        "default_reasoning_summary":"auto",
        "support_verbosity":false,
        "default_verbosity":Value::Null,
        "apply_patch_tool_type":"freeform",
        "web_search_tool_type":"text",
        "truncation_policy":{"mode":"tokens","limit":10000},
        "supports_parallel_tool_calls":true,
        "supports_image_detail_original":supports_images,
        "context_window":272000,
        "max_context_window":272000,
        "auto_compact_token_limit":Value::Null,
        "effective_context_window_percent":95,
        "experimental_supported_tools":[],
        "input_modalities":if supports_images { json!(["text","image"]) } else { json!(["text"]) },
        "supports_search_tool":false,
        "use_responses_lite":false,
    });
    if supports_reasoning {
        fallback["default_reasoning_level"] = Value::String("medium".into());
    }
    fallback
}

async fn stats_response(state: &AppState, uri: &Uri, headers: &HeaderMap) -> Response<Body> {
    if let Err(response) = require_admin(state, headers).await {
        return response;
    }
    let hours = query_value(uri, "hours")
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(24)
        .clamp(1, 720);
    // Only annotate when the live configuration is actually loaded; otherwise
    // every channel would look deleted.
    let live_channels: Option<HashSet<String>> =
        state
            .native_responses_config
            .snapshot()
            .await
            .map(|snapshot| {
                snapshot
                    .providers
                    .iter()
                    .map(|provider| provider.name.to_string())
                    .collect()
            });
    match state.persistence.stats_summary(hours).await {
        Ok(mut value) => {
            if let Some(live) = live_channels.as_ref() {
                annotate_channel_stats(&mut value, live);
            } else if let Some(object) = value.as_object_mut() {
                object.insert(
                    "stats_retention_days".into(),
                    json!(crate::persistence::retention_days()),
                );
            }
            json_response(StatusCode::OK, value)
        }
        Err(error) => json_error(StatusCode::SERVICE_UNAVAILABLE, &error),
    }
}

/// Marks every channel row with `active` so the monitor page can tell live
/// channels apart from channels that were deleted (their history survives until
/// the retention window expires).
fn annotate_channel_stats(value: &mut Value, live: &HashSet<String>) {
    for key in ["channel_success_rates", "channel_model_success_rates"] {
        let Some(rows) = value.get_mut(key).and_then(Value::as_array_mut) else {
            continue;
        };
        for row in rows.iter_mut() {
            let active = row
                .get("provider")
                .and_then(Value::as_str)
                .map(|name| live.contains(name))
                .unwrap_or(false);
            if let Some(object) = row.as_object_mut() {
                object.insert("active".into(), Value::Bool(active));
            }
        }
    }
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "stats_retention_days".into(),
            json!(crate::persistence::retention_days()),
        );
    }
}

/// Optional `channel_rename: {from, to}` hint sent by the dashboard when a
/// channel is renamed; the historical statistics are moved onto the new name.
fn channel_rename(patch: &Value) -> Option<(String, String)> {
    let object = patch.get("channel_rename")?.as_object()?;
    let from = object.get("from")?.as_str()?.trim().to_owned();
    let to = object.get("to")?.as_str()?.trim().to_owned();
    (!from.is_empty() && !to.is_empty() && from != to).then_some((from, to))
}

async fn auth_verify_response(state: &AppState, headers: &HeaderMap) -> Response<Body> {
    let auth = match state.native_responses_config.authorize(headers).await {
        Ok(auth) => auth,
        Err(error) => return json_error(error.status, &error.message),
    };
    let is_admin = is_admin_auth(&auth.api_key.role, auth.api_key_count);
    let display_role = if auth.api_key.role.trim().is_empty() {
        if is_admin { "admin" } else { "user" }
    } else {
        auth.api_key.role.as_ref()
    };
    let mut resp = json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "role": display_role,
            "is_admin": is_admin,
            "version": app_version(),
            "database_disabled": state.persistence.disabled(),
        }),
    );
    resp.headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    resp
}

async fn stats_timeseries_response(
    state: &AppState,
    uri: &Uri,
    headers: &HeaderMap,
) -> Response<Body> {
    if let Err(response) = require_admin(state, headers).await {
        return response;
    }
    let hours = query_value(uri, "hours")
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(168)
        .clamp(1, 720);
    match state.persistence.timeseries(hours).await {
        Ok(value) => json_response(StatusCode::OK, value),
        Err(error) => json_error(StatusCode::SERVICE_UNAVAILABLE, &error),
    }
}

async fn request_logs_response(
    state: &AppState,
    uri: &Uri,
    headers: &HeaderMap,
) -> Response<Body> {
    if let Err(response) = require_admin(state, headers).await {
        return response;
    }
    let filter = RequestLogFilter {
        hours: query_value(uri, "hours")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(168),
        limit: query_value(uri, "limit")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(50),
        offset: query_value(uri, "offset")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0),
        provider: query_value(uri, "provider"),
        model: query_value(uri, "model"),
        endpoint: query_value(uri, "endpoint"),
        search: query_value(uri, "search"),
    };
    match state.persistence.request_logs(filter).await {
        Ok(value) => json_response(StatusCode::OK, value),
        Err(error) => json_error(StatusCode::SERVICE_UNAVAILABLE, &error),
    }
}

fn normalize_models_url(base_url: &str) -> Result<String, String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let mut parsed = url::Url::parse(trimmed).map_err(|e| format!("Invalid base_url: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("base_url must use http or https".into());
    }
    let mut path = parsed.path().trim_end_matches('/').to_owned();
    for suffix in [
        "/chat/completions",
        "/completions",
        "/responses/compact",
        "/responses",
        "/messages",
        "/models",
    ] {
        if let Some(stripped) = path.strip_suffix(suffix) {
            path = stripped.trim_end_matches('/').to_owned();
            break;
        }
    }
    let next_path = if path.ends_with("/v1")
        || path.ends_with("/v1beta")
        || path.ends_with("/v1alpha")
        || path.contains("/v1beta/")
    {
        format!("{path}/models")
    } else if path.is_empty() {
        "/v1/models".to_owned()
    } else {
        format!("{path}/v1/models")
    };
    parsed.set_path(&next_path);
    Ok(parsed.to_string())
}

fn extract_models_from_payload(parsed: &Value) -> Vec<String> {
    let mut list: Vec<String> = Vec::new();
    let items = parsed
        .get("data")
        .or_else(|| parsed.get("models"))
        .and_then(Value::as_array);
    if let Some(items) = items {
        for item in items {
            if let Some(id) = item
                .get("id")
                .or_else(|| item.get("slug"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                list.push(id.to_owned());
            } else if let Some(name) = item
                .get("name")
                .and_then(Value::as_str)
                .map(|s| s.trim().trim_start_matches("models/"))
                .filter(|s| !s.is_empty())
            {
                list.push(name.to_owned());
            } else if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                list.push(s.to_owned());
            }
        }
    }
    list.sort();
    list.dedup();
    list
}

async fn probe_upstream_models(
    state: &AppState,
    base_url: &str,
    key: &str,
    proxy: Option<&str>,
    custom_headers: Option<&serde_json::Map<String, Value>>,
) -> Result<(Vec<String>, u64), (StatusCode, String)> {
    let models_url = normalize_models_url(base_url).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let client = state
        .upstream_client(proxy, false, Some(Duration::from_secs(10)))
        .await
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, format!("Client build failed: {e}")))?;
    let lower_url = models_url.to_ascii_lowercase();
    let is_gemini = lower_url.contains("generativelanguage.googleapis.com");
    let is_anthropic = lower_url.contains("api.anthropic.com");
    let request_url = if is_gemini && !key.is_empty() && !models_url.contains("key=") {
        let sep = if models_url.contains('?') { '&' } else { '?' };
        format!(
            "{models_url}{sep}key={}",
            url::form_urlencoded::byte_serialize(key.as_bytes()).collect::<String>()
        )
    } else {
        models_url
    };
    let mut req_builder = client.get(&request_url).timeout(FETCH_MODELS_TIMEOUT);
    if !key.is_empty() {
        if is_anthropic {
            req_builder = req_builder
                .header("x-api-key", key)
                .header("anthropic-version", "2023-06-01");
        } else if !is_gemini {
            req_builder = req_builder.header("Authorization", format!("Bearer {key}"));
        }
    }
    if let Some(hdrs) = custom_headers {
        for (name, value) in hdrs {
            if let (Ok(hn), Some(val_str)) = (
                HeaderName::from_bytes(name.as_bytes()),
                value.as_str(),
            ) {
                if let Ok(hv) = HeaderValue::from_str(val_str) {
                    req_builder = req_builder.header(hn, hv);
                }
            }
        }
    }
    let started = Instant::now();
    let mut resp = req_builder
        .send()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("Upstream request failed: {e}")))?;
    let latency_ms = started.elapsed().as_millis() as u64;
    let status = resp.status();
    if !status.is_success() {
        return Err((
            StatusCode::BAD_GATEWAY,
            format!("Upstream returned HTTP {status}"),
        ));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("Failed to read upstream response: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > FETCH_MODELS_MAX_BYTES {
            return Err((
                StatusCode::BAD_GATEWAY,
                "Upstream response exceeded 4 MiB limit".into(),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    let parsed: Value = serde_json::from_slice(&buf)
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("Invalid JSON from upstream: {e}")))?;
    Ok((extract_models_from_payload(&parsed), latency_ms))
}

struct ResolvedProviderTarget {
    base_url: String,
    engine: String,
    api_keys: Vec<String>,
    project_id: String,
    preferences: serde_json::Map<String, Value>,
}

async fn resolve_saved_provider(state: &AppState, name: &str) -> Option<ResolvedProviderTarget> {
    let snapshot = state.native_responses_config.snapshot().await?;
    if let Some(provider) = snapshot.providers_by_name.get(name) {
        return Some(ResolvedProviderTarget {
            base_url: provider.base_url.to_string(),
            engine: provider.engine.to_string(),
            api_keys: (*provider.api_keys).clone(),
            project_id: provider
                .project_id
                .as_deref()
                .unwrap_or_default()
                .to_owned(),
            preferences: (*provider.preferences).clone(),
        });
    }
    let raw_providers = snapshot
        .api_config
        .get("providers")
        .and_then(Value::as_array)?;
    let item = raw_providers.iter().find(|entry| {
        entry
            .get("provider")
            .and_then(Value::as_str)
            .is_some_and(|p| p.trim() == name)
    })?;
    let base_url = item
        .get("base_url")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_owned();
    let engine = item
        .get("engine")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let api_keys = match item.get("api") {
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_owned()],
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };
    let project_id = item
        .get("project_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_owned();
    let preferences = item
        .get("preferences")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    Some(ResolvedProviderTarget {
        base_url,
        engine,
        api_keys,
        project_id,
        preferences,
    })
}

fn detect_target_auth_mode(target: &ResolvedProviderTarget) -> &'static str {
    let engine = target.engine.trim().to_ascii_lowercase();
    let auth_mode = target
        .preferences
        .get("auth_mode")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let lower_url = target.base_url.trim().to_ascii_lowercase();
    let has_agy_cli = target
        .preferences
        .get("agy_accounts")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    if engine == "agy-cli"
        || auth_mode == "agy_cli"
        || lower_url.starts_with("agy://")
        || has_agy_cli
    {
        return "agy_cli";
    }
    let has_ag_oauth = target
        .preferences
        .get("oauth_accounts")
        .or_else(|| target.preferences.get("antigravity_accounts"))
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
        || target
            .preferences
            .get("oauth")
            .and_then(|o| o.get("project_id"))
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
    if engine == "antigravity"
        || auth_mode == "antigravity_oauth"
        || lower_url.contains("cloudcode-pa.googleapis.com")
        || has_ag_oauth
    {
        return "antigravity_oauth";
    }
    let has_codex_oauth = target
        .preferences
        .get("codex_accounts")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
        || target
            .preferences
            .get("oauth")
            .and_then(|o| o.get("account_id").or_else(|| o.get("chatgpt_account_id")))
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
    if engine == "codex"
        || auth_mode == "codex_oauth"
        || lower_url.contains("chatgpt.com/backend-api")
        || has_codex_oauth
    {
        return "codex_oauth";
    }
    "apikey"
}

fn collect_antigravity_candidates_from_array(
    accounts: &[Value],
) -> Vec<(String, String, Option<String>)> {
    let mut enabled_list = Vec::new();
    let mut fallback_list = Vec::new();
    for acct in accounts {
        let rt = acct
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        if rt.is_empty() || rt == "oauth" {
            continue;
        }
        let project = acct
            .get("project_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default()
            .to_owned();
        let acct_proxy = acct
            .get("proxy")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let entry = (rt.to_owned(), project, acct_proxy);
        if acct.get("enabled").and_then(Value::as_bool).unwrap_or(true) {
            enabled_list.push(entry);
        } else {
            fallback_list.push(entry);
        }
    }
    if enabled_list.is_empty() {
        fallback_list
    } else {
        enabled_list
    }
}

fn collect_antigravity_candidates_from_target(
    target: &ResolvedProviderTarget,
) -> Vec<(String, String, Option<String>)> {
    if let Some(accounts) = target
        .preferences
        .get("oauth_accounts")
        .or_else(|| target.preferences.get("antigravity_accounts"))
        .and_then(Value::as_array)
    {
        let collected = collect_antigravity_candidates_from_array(accounts);
        if !collected.is_empty() {
            return collected;
        }
    }
    if let Some(oauth) = target.preferences.get("oauth") {
        let rt = oauth
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        if !rt.is_empty() && rt != "oauth" {
            let project = oauth
                .get("project_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(target.project_id.as_str())
                .to_owned();
            return vec![(rt.to_owned(), project, None)];
        }
    }
    if let Some(key) = target
        .api_keys
        .first()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "oauth")
    {
        return vec![(key.to_owned(), target.project_id.clone(), None)];
    }
    Vec::new()
}

fn extract_codex_raw_key_from_target(target: &ResolvedProviderTarget) -> Option<String> {
    if let Some(acct) = target
        .preferences
        .get("codex_accounts")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .or_else(|| target.preferences.get("oauth"))
    {
        if let Some(rt) = acct
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let account_id = acct
                .get("account_id")
                .or_else(|| acct.get("chatgpt_account_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_default();
            return Some(format!("{account_id},{rt}"));
        }
    }
    target
        .api_keys
        .first()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "oauth")
        .map(str::to_owned)
}

async fn fetch_antigravity_models_candidates(
    state: &AppState,
    candidates: Vec<(String, String, Option<String>)>,
    default_proxy: Option<&str>,
) -> Result<(Vec<String>, u64), String> {
    let started = Instant::now();
    let mut last_error = "Antigravity 模型拉取失败".to_owned();
    for (rt, project, acct_proxy) in candidates {
        match state
            .antigravity_oauth
            .fetch_models(&rt, &project, acct_proxy.as_deref().or(default_proxy))
            .await
        {
            Ok(models) if !models.is_empty() => {
                return Ok((models, started.elapsed().as_millis() as u64));
            }
            Ok(_) => {
                last_error = "Antigravity 上游返回空模型列表".into();
            }
            Err(err) => {
                last_error = err;
            }
        }
    }
    Err(last_error)
}

fn resolve_request_auth_mode(
    params: &serde_json::Map<String, Value>,
    saved: Option<&ResolvedProviderTarget>,
) -> &'static str {
    let explicit = params
        .get("auth_mode")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if explicit == "agy_cli" {
        return "agy_cli";
    }
    if explicit == "antigravity_oauth" {
        return "antigravity_oauth";
    }
    if explicit == "codex_oauth" {
        return "codex_oauth";
    }
    if explicit == "apikey" {
        return "apikey";
    }
    if params
        .get("agy_accounts")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
    {
        return "agy_cli";
    }
    if params
        .get("accounts")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
    {
        return "antigravity_oauth";
    }
    if let Some(url) = params.get("base_url").and_then(Value::as_str) {
        let lower = url.trim().to_ascii_lowercase();
        if lower.starts_with("agy://") {
            return "agy_cli";
        }
        if lower.contains("cloudcode-pa.googleapis.com") {
            return "antigravity_oauth";
        }
        if lower.contains("chatgpt.com/backend-api") {
            return "codex_oauth";
        }
    }
    if let Some(target) = saved {
        return detect_target_auth_mode(target);
    }
    "apikey"
}

fn collect_request_antigravity_candidates(
    params: &serde_json::Map<String, Value>,
    saved: Option<&ResolvedProviderTarget>,
) -> Vec<(String, String, Option<String>)> {
    if let Some(accounts) = params.get("accounts").and_then(Value::as_array) {
        let collected = collect_antigravity_candidates_from_array(accounts);
        if !collected.is_empty() {
            return collected;
        }
    }
    if let Some(rt) = params
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "oauth")
    {
        let project = params
            .get("project_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default()
            .to_owned();
        return vec![(rt.to_owned(), project, None)];
    }
    if let Some(target) = saved {
        return collect_antigravity_candidates_from_target(target);
    }
    Vec::new()
}

fn resolve_request_codex_key(
    params: &serde_json::Map<String, Value>,
    saved: Option<&ResolvedProviderTarget>,
) -> Option<String> {
    if let Some(rt) = params
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "oauth")
    {
        let account_id = params
            .get("account_id")
            .or_else(|| params.get("chatgpt_account_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        return Some(format!("{account_id},{rt}"));
    }
    if let Some(key) = params
        .get("key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "oauth")
    {
        return Some(key.to_owned());
    }
    saved.and_then(extract_codex_raw_key_from_target)
}

async fn fetch_models_response(
    state: &AppState,
    params: &serde_json::Map<String, Value>,
) -> Response<Body> {
    let provider_name = params
        .get("provider")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let saved = match provider_name {
        Some(name) => resolve_saved_provider(state, name).await,
        None => None,
    };
    let has_direct_input = params
        .get("base_url")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
        || params
            .get("agy_accounts")
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
        || params
            .get("accounts")
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
        || params
            .get("refresh_token")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
        || params
            .get("key")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty() && s.trim() != "oauth");
    if provider_name.is_some() && saved.is_none() && !has_direct_input {
        return json_error(StatusCode::NOT_FOUND, "Provider not found");
    }

    let proxy = params
        .get("proxy")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            saved.as_ref().and_then(|t| {
                t.preferences
                    .get("proxy")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
        });

    match resolve_request_auth_mode(params, saved.as_ref()) {
        "agy_cli" => {
            let accounts = params
                .get("agy_accounts")
                .or_else(|| params.get("accounts"))
                .and_then(Value::as_array)
                .map(|arr| crate::agy_cli::accounts_from_json_array(arr.as_slice()))
                .filter(|v| !v.is_empty())
                .or_else(|| {
                    saved
                        .as_ref()
                        .map(|t| crate::agy_cli::accounts_from_preferences(&t.preferences))
                })
                .unwrap_or_default();
            if accounts.is_empty() {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "请先通过官方 agy CLI 完成至少一个账号登录",
                );
            }
            let started = Instant::now();
            match state.agy_cli.fetch_models(&accounts, proxy).await {
                Ok(models) => json_response(
                    StatusCode::OK,
                    json!({
                        "models": models,
                        "latency_ms": started.elapsed().as_millis() as u64,
                        "source": "agy_cli_native",
                    }),
                ),
                Err(msg) => json_error(StatusCode::BAD_GATEWAY, &msg),
            }
        }
        "antigravity_oauth" => {
            let candidates = collect_request_antigravity_candidates(params, saved.as_ref());
            if candidates.is_empty() {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "请先完成 Antigravity OAuth 授权或导入 Refresh Token",
                );
            }
            match fetch_antigravity_models_candidates(state, candidates, proxy).await {
                Ok((models, latency_ms)) => json_response(
                    StatusCode::OK,
                    json!({
                        "models": models,
                        "latency_ms": latency_ms,
                        "source": "antigravity_upstream",
                    }),
                ),
                Err(msg) => json_error(StatusCode::BAD_GATEWAY, &msg),
            }
        }
        "codex_oauth" => {
            let Some(raw_key) = resolve_request_codex_key(params, saved.as_ref()) else {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "请先完成 Codex OAuth 授权或填入有效凭据",
                );
            };
            let started = Instant::now();
            match state.codex_oauth.fetch_models(&raw_key, proxy).await {
                Ok((models, source)) => json_response(
                    StatusCode::OK,
                    json!({
                        "models": models,
                        "latency_ms": started.elapsed().as_millis() as u64,
                        "source": source,
                    }),
                ),
                Err(msg) => json_error(StatusCode::BAD_GATEWAY, &msg),
            }
        }
        _ => {
            let base_url = params
                .get("base_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    saved
                        .as_ref()
                        .map(|t| t.base_url.trim())
                        .filter(|s| !s.is_empty())
                });
            let Some(base_url) = base_url else {
                return json_error(StatusCode::BAD_REQUEST, "base_url is required");
            };
            let key = params
                .get("key")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    saved
                        .as_ref()
                        .and_then(|t| t.api_keys.first().map(|k| k.trim()))
                })
                .unwrap_or_default();
            let custom_headers = params.get("headers").and_then(Value::as_object).or_else(|| {
                saved
                    .as_ref()
                    .and_then(|t| t.preferences.get("headers").and_then(Value::as_object))
            });
            match probe_upstream_models(state, base_url, key, proxy, custom_headers).await {
                Ok((models, latency_ms)) => json_response(
                    StatusCode::OK,
                    json!({
                        "models": models,
                        "latency_ms": latency_ms,
                        "source": "upstream",
                    }),
                ),
                Err((status, msg)) => json_error(status, &msg),
            }
        }
    }
}

async fn channel_test_response(
    state: &AppState,
    params: &serde_json::Map<String, Value>,
) -> Response<Body> {
    let provider_name = params
        .get("provider")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(name) = provider_name {
        if state.native_responses_config.snapshot().await.is_none() {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Runtime configuration is not ready",
            );
        }
        let Some(target) = resolve_saved_provider(state, name).await else {
            return json_error(StatusCode::NOT_FOUND, "Provider not found");
        };
        let proxy = target
            .preferences
            .get("proxy")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match detect_target_auth_mode(&target) {
            "agy_cli" => {
                let started = Instant::now();
                let accounts = crate::agy_cli::accounts_from_preferences(&target.preferences);
                if accounts.is_empty() {
                    return json_response(
                        StatusCode::OK,
                        json!({"ok": false, "latency_ms": 0, "error": "未配置原生 agy 账号"}),
                    );
                }
                return match state.agy_cli.fetch_models(&accounts, proxy).await {
                    Ok(models) => json_response(
                        StatusCode::OK,
                        json!({
                            "ok": true,
                            "status": 200,
                            "latency_ms": started.elapsed().as_millis() as u64,
                            "model_count": models.len(),
                            "source": "agy_cli_native",
                            "sample_models": models.into_iter().take(5).collect::<Vec<_>>(),
                            "message": "原生 agy CLI 连通正常，已拉取官方可用模型"
                        }),
                    ),
                    Err(err) => json_response(
                        StatusCode::OK,
                        json!({
                            "ok": false,
                            "latency_ms": started.elapsed().as_millis() as u64,
                            "error": err,
                        }),
                    ),
                };
            }
            "antigravity_oauth" => {
                let candidates = collect_antigravity_candidates_from_target(&target);
                if candidates.is_empty() {
                    return json_response(
                        StatusCode::OK,
                        json!({"ok": false, "latency_ms": 0, "error": "未配置 OAuth 凭据"}),
                    );
                }
                return match fetch_antigravity_models_candidates(state, candidates, proxy).await {
                    Ok((models, latency_ms)) => json_response(
                        StatusCode::OK,
                        json!({
                            "ok": true,
                            "status": 200,
                            "latency_ms": latency_ms,
                            "model_count": models.len(),
                            "source": "antigravity_upstream",
                            "sample_models": models.into_iter().take(5).collect::<Vec<_>>(),
                            "message": "Antigravity OAuth 连通正常，已拉取上游可用模型"
                        }),
                    ),
                    Err(err) => json_response(
                        StatusCode::OK,
                        json!({
                            "ok": false,
                            "latency_ms": 0,
                            "error": err,
                        }),
                    ),
                };
            }
            "codex_oauth" => {
                let started = Instant::now();
                let Some(raw_key) = extract_codex_raw_key_from_target(&target) else {
                    return json_response(
                        StatusCode::OK,
                        json!({"ok": false, "latency_ms": 0, "error": "未配置 Codex OAuth 凭据"}),
                    );
                };
                return match state.codex_oauth.fetch_models(&raw_key, proxy).await {
                    Ok((models, source)) => json_response(
                        StatusCode::OK,
                        json!({
                            "ok": true,
                            "status": 200,
                            "latency_ms": started.elapsed().as_millis() as u64,
                            "model_count": models.len(),
                            "source": source,
                            "sample_models": models.into_iter().take(5).collect::<Vec<_>>(),
                            "message": if source == "codex_upstream" {
                                "Codex OAuth 连通正常，已拉取上游可用模型"
                            } else {
                                "Codex OAuth 令牌有效（模型列表使用内置快照）"
                            }
                        }),
                    ),
                    Err(err) => json_response(
                        StatusCode::OK,
                        json!({
                            "ok": false,
                            "latency_ms": started.elapsed().as_millis() as u64,
                            "error": err,
                        }),
                    ),
                };
            }
            _ => {
                let key = target.api_keys.first().map(String::as_str).unwrap_or_default();
                let custom_headers = target.preferences.get("headers").and_then(Value::as_object);
                return match probe_upstream_models(
                    state,
                    &target.base_url,
                    key,
                    proxy,
                    custom_headers,
                )
                .await
                {
                    Ok((models, latency_ms)) => json_response(
                        StatusCode::OK,
                        json!({
                            "ok": true,
                            "status": 200,
                            "latency_ms": latency_ms,
                            "model_count": models.len(),
                            "sample_models": models.into_iter().take(5).collect::<Vec<_>>(),
                        }),
                    ),
                    Err((status, error)) => json_response(
                        StatusCode::OK,
                        json!({
                            "ok": false,
                            "status": status.as_u16(),
                            "error": error,
                        }),
                    ),
                };
            }
        }
    }

    let proxy = params
        .get("proxy")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match resolve_request_auth_mode(params, None) {
        "agy_cli" => {
            let started = Instant::now();
            let accounts = params
                .get("agy_accounts")
                .or_else(|| params.get("accounts"))
                .and_then(Value::as_array)
                .map(|arr| crate::agy_cli::accounts_from_json_array(arr.as_slice()))
                .unwrap_or_default();
            if accounts.is_empty() {
                return json_response(
                    StatusCode::OK,
                    json!({"ok": false, "latency_ms": 0, "error": "请先通过官方 agy CLI 完成登录"}),
                );
            }
            return match state.agy_cli.fetch_models(&accounts, proxy).await {
                Ok(models) => json_response(
                    StatusCode::OK,
                    json!({
                        "ok": true,
                        "status": 200,
                        "latency_ms": started.elapsed().as_millis() as u64,
                        "model_count": models.len(),
                        "source": "agy_cli_native",
                        "sample_models": models.into_iter().take(5).collect::<Vec<_>>(),
                    }),
                ),
                Err(error) => json_response(
                    StatusCode::OK,
                    json!({
                        "ok": false,
                        "latency_ms": started.elapsed().as_millis() as u64,
                        "error": error,
                    }),
                ),
            };
        }
        "antigravity_oauth" => {
            let candidates = collect_request_antigravity_candidates(params, None);
            if candidates.is_empty() {
                return json_response(
                    StatusCode::OK,
                    json!({"ok": false, "latency_ms": 0, "error": "请先完成 Antigravity OAuth 授权"}),
                );
            }
            return match fetch_antigravity_models_candidates(state, candidates, proxy).await {
                Ok((models, latency_ms)) => json_response(
                    StatusCode::OK,
                    json!({
                        "ok": true,
                        "status": 200,
                        "latency_ms": latency_ms,
                        "model_count": models.len(),
                        "source": "antigravity_upstream",
                        "sample_models": models.into_iter().take(5).collect::<Vec<_>>(),
                    }),
                ),
                Err(error) => json_response(
                    StatusCode::OK,
                    json!({"ok": false, "latency_ms": 0, "error": error}),
                ),
            };
        }
        "codex_oauth" => {
            let started = Instant::now();
            let Some(raw_key) = resolve_request_codex_key(params, None) else {
                return json_response(
                    StatusCode::OK,
                    json!({"ok": false, "latency_ms": 0, "error": "请先完成 Codex OAuth 授权"}),
                );
            };
            return match state.codex_oauth.fetch_models(&raw_key, proxy).await {
                Ok((models, source)) => json_response(
                    StatusCode::OK,
                    json!({
                        "ok": true,
                        "status": 200,
                        "latency_ms": started.elapsed().as_millis() as u64,
                        "model_count": models.len(),
                        "source": source,
                        "sample_models": models.into_iter().take(5).collect::<Vec<_>>(),
                    }),
                ),
                Err(error) => json_response(
                    StatusCode::OK,
                    json!({
                        "ok": false,
                        "latency_ms": started.elapsed().as_millis() as u64,
                        "error": error,
                    }),
                ),
            };
        }
        _ => {}
    }

    let base_url = match params.get("base_url").and_then(Value::as_str) {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => return json_error(StatusCode::BAD_REQUEST, "provider or base_url is required"),
    };
    let key = params.get("key").and_then(Value::as_str).unwrap_or("");
    let custom_headers = params.get("headers").and_then(Value::as_object);
    match probe_upstream_models(state, base_url, key, proxy, custom_headers).await {
        Ok((models, latency_ms)) => json_response(
            StatusCode::OK,
            json!({
                "ok": true,
                "status": 200,
                "latency_ms": latency_ms,
                "model_count": models.len(),
                "sample_models": models.into_iter().take(5).collect::<Vec<_>>(),
            }),
        ),
        Err((status, error)) => json_response(
            StatusCode::OK,
            json!({
                "ok": false,
                "status": status.as_u16(),
                "error": error,
            }),
        ),
    }
}

async fn token_usage_response(state: &AppState, uri: &Uri, headers: &HeaderMap) -> Response<Body> {
    let auth = match state.native_responses_config.authorize(headers).await {
        Ok(auth) => auth,
        Err(error) => return json_error(error.status, &error.message),
    };
    let is_admin = is_admin_auth(&auth.api_key.role, auth.api_key_count);
    let requested_key = query_value(uri, "api_key_param");
    let filter_key = if is_admin {
        requested_key.as_deref()
    } else {
        Some(auth.api_key.token.as_ref())
    };
    let model = query_value(uri, "model");
    let (start, end) = time_range(uri, 30);
    match state
        .persistence
        .token_usage(filter_key, model.as_deref(), start, end)
        .await
    {
        Ok(value) => json_response(StatusCode::OK, value),
        Err(error) => json_error(StatusCode::SERVICE_UNAVAILABLE, &error),
    }
}

async fn channel_rankings_response(
    state: &AppState,
    uri: &Uri,
    headers: &HeaderMap,
) -> Response<Body> {
    if let Err(response) = require_admin(state, headers).await {
        return response;
    }
    let provider = query_value(uri, "provider_name").unwrap_or_default();
    if provider.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "provider_name is required");
    }
    let (start, end) = time_range(uri, 1);
    match state
        .persistence
        .channel_key_rankings(&provider, start, end)
        .await
    {
        Ok(value) => json_response(StatusCode::OK, value),
        Err(error) => json_error(StatusCode::SERVICE_UNAVAILABLE, &error),
    }
}

async fn api_key_states_response(state: &AppState, headers: &HeaderMap) -> Response<Body> {
    if let Err(response) = require_admin(state, headers).await {
        return response;
    }
    json_response(
        StatusCode::OK,
        json!({"api_keys_states":state.native_responses_config.paid_api_key_states(&state.persistence).await}),
    )
}

async fn api_config_response(state: &AppState, headers: &HeaderMap) -> Response<Body> {
    if let Err(response) = require_admin(state, headers).await {
        return response;
    }
    match state.native_responses_config.api_config().await {
        Some(config) => {
            let mut resp = json_response(StatusCode::OK, json!({"api_config":config}));
            resp.headers_mut()
                .insert("cache-control", HeaderValue::from_static("no-store"));
            resp
        }
        None => json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Runtime configuration is not ready",
        ),
    }
}

fn is_admin_auth(role: &str, api_key_count: usize) -> bool {
    let normalized = role.trim().to_ascii_lowercase();
    if normalized == "admin" {
        return true;
    }
    api_key_count == 1 && normalized != "user"
}

async fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<(), Response<Body>> {
    let auth = state
        .native_responses_config
        .authorize(headers)
        .await
        .map_err(|error| json_error(error.status, &error.message))?;
    if !is_admin_auth(&auth.api_key.role, auth.api_key_count) {
        return Err(json_error(StatusCode::FORBIDDEN, "Permission denied"));
    }
    Ok(())
}

fn time_range(uri: &Uri, default_days: i64) -> (Option<i64>, Option<i64>) {
    if let Some(days) = query_value(uri, "last_n_days").and_then(|value| value.parse::<i64>().ok())
    {
        let end = unix_seconds();
        return (
            Some(end.saturating_sub(days.max(1).saturating_mul(86_400))),
            Some(end),
        );
    }
    let start = query_value(uri, "start_datetime").and_then(|value| parse_datetime(&value));
    let end = query_value(uri, "end_datetime").and_then(|value| parse_datetime(&value));
    if start.is_some() || end.is_some() {
        (start, end)
    } else {
        let end = unix_seconds();
        (
            Some(end.saturating_sub(default_days.saturating_mul(86_400))),
            Some(end),
        )
    }
}

fn parse_datetime(value: &str) -> Option<i64> {
    if let Ok(value) = value.parse::<f64>() {
        return value.is_finite().then_some(value as i64);
    }
    let trimmed = value.trim();
    let trimmed = trimmed.strip_suffix('Z').or_else(|| trimmed.strip_suffix('z')).unwrap_or(trimmed);
    let (date, raw_time) = trimmed.split_once('T').or_else(|| trimmed.split_once(' '))?;
    let (time_part, offset_secs) = if let Some((t, off)) = raw_time.split_once('+') {
        (t, parse_tz_offset(off)?)
    } else if let Some(index) = raw_time.rfind('-').filter(|index| *index > 2) {
        (&raw_time[..index], -parse_tz_offset(&raw_time[index + 1..])?)
    } else {
        (raw_time, 0)
    };
    let mut date = date
        .split('-')
        .filter_map(|value| value.parse::<i64>().ok());
    let (year, month, day) = (date.next()?, date.next()?, date.next()?);
    let mut time = time_part.split(':');
    let hour = time.next()?.parse::<i64>().ok()?;
    let minute = time.next()?.parse::<i64>().ok()?;
    let second = time
        .next()
        .unwrap_or("0")
        .split('.')
        .next()?
        .parse::<i64>()
        .ok()?;
    Some(
        days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second
            - offset_secs,
    )
}

fn parse_tz_offset(raw: &str) -> Option<i64> {
    let clean = raw.trim();
    let (h, m) = if let Some((h, m)) = clean.split_once(':') {
        (h.parse::<i64>().ok()?, m.parse::<i64>().ok()?)
    } else if clean.len() == 4 {
        (clean[..2].parse::<i64>().ok()?, clean[2..].parse::<i64>().ok()?)
    } else if clean.len() == 2 {
        (clean.parse::<i64>().ok()?, 0)
    } else {
        return None;
    };
    Some(h * 3600 + m * 60)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let month_prime = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * month_prime + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn query_value(uri: &Uri, name: &str) -> Option<String> {
    url::form_urlencoded::parse(uri.query()?.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

fn openapi_document() -> Value {
    let mut paths = serde_json::Map::new();
    for (method, path) in [
        ("post", "/v1/chat/completions"),
        ("post", "/v1/responses"),
        ("post", "/v1/responses/compact"),
        ("post", "/v1/messages"),
        ("get", "/v1/models"),
        ("post", "/v1/images/generations"),
        ("post", "/v1/images/edits"),
        ("post", "/v1/embeddings"),
        ("post", "/v1/audio/speech"),
        ("post", "/v1/audio/transcriptions"),
        ("post", "/v1/moderations"),
        ("post", "/v1/video/tasks"),
        ("get", "/v1/video/tasks/{task_id}"),
        ("post", "/v1/asset-groups"),
        ("get", "/v1/asset-groups/{group_id}"),
        ("post", "/v1/assets"),
        ("get", "/v1/assets/{asset_id}"),
        ("get", "/v1/stats"),
        ("get", "/v1/token_usage"),
    ] {
        paths.entry(path).or_insert_with(|| json!({}))[method] =
            json!({"responses":{"200":{"description":"OK"}}});
    }
    json!({"openapi":"3.1.0","info":{"title":"uni-api","version":app_version()},"paths":paths})
}

fn json_response(status: StatusCode, value: Value) -> Response<Body> {
    (
        status,
        [("content-type", "application/json")],
        value.to_string(),
    )
        .into_response()
}

fn text_response(
    status: StatusCode,
    content_type: &'static str,
    value: &'static str,
) -> Response<Body> {
    (status, [("content-type", content_type)], value).into_response()
}

fn cached_text_response(content_type: &'static str, value: &'static str) -> Response<Body> {
    (
        StatusCode::OK,
        [
            ("content-type", content_type),
            ("cache-control", "public, max-age=86400"),
        ],
        value,
    )
        .into_response()
}

fn cached_binary_response(content_type: &'static str, value: &'static [u8]) -> Response<Body> {
    (
        StatusCode::OK,
        [
            ("content-type", content_type),
            ("cache-control", "public, max-age=86400"),
        ],
        value,
    )
        .into_response()
}

#[allow(dead_code)]
fn redirect_response(location: &str) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::FOUND;
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert("location", value);
    }
    response
}

fn insert_request_id(output: &mut HeaderMap, input: &HeaderMap) {
    let request_id = input
        .get("traceparent")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split('-').nth(1))
        .filter(|value| value.len() == 32)
        .or_else(|| {
            input
                .get("x-request-id")
                .and_then(|value| value.to_str().ok())
        });
    if let Some(request_id) = request_id.and_then(|value| HeaderValue::from_str(value).ok()) {
        output.insert("x-request-id", request_id);
    }
}

fn generate_api_key() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    use sha2::{Digest, Sha256};

    let mut bytes = [0u8; 24];
    if SystemRandom::new().fill(&mut bytes).is_ok() {
        let mut out = String::with_capacity(51);
        out.push_str("sk-");
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        return out;
    }
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .to_le_bytes(),
    );
    let digest = format!("{:x}", hasher.finalize());
    format!("sk-{}", &digest[..48])
}

fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(i64::MAX as u64) as i64
}

fn app_version() -> &'static str {
    static VERSION: OnceLock<String> = OnceLock::new();
    VERSION
        .get_or_init(|| {
            let project = include_str!("../../../../../pyproject.toml");
            project
                .lines()
                .find_map(|line| line.trim().strip_prefix("version = \"")?.strip_suffix('"'))
                .unwrap_or("unknown")
                .to_owned()
        })
        .as_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_version_is_embedded() {
        assert!(app_version().starts_with("1.7."));
    }

    #[test]
    fn generated_keys_match_public_shape() {
        let key = generate_api_key();
        assert!(key.starts_with("sk-"));
        assert_eq!(key.len(), 51);
    }

    #[test]
    fn parses_unix_and_iso_time_ranges() {
        assert_eq!(parse_datetime("1700000000"), Some(1_700_000_000));
        assert_eq!(parse_datetime("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_datetime("1970-01-01T08:00:00+08:00"), Some(0));
        assert_eq!(parse_datetime("1970-01-01T00:00:00-05:00"), Some(18_000));
    }

    #[test]
    fn strict_admin_role_matching() {
        assert!(is_admin_auth("admin", 3));
        assert!(is_admin_auth("ADMIN", 3));
        assert!(!is_admin_auth("non-admin", 3));
        assert!(!is_admin_auth("user", 1));
        assert!(is_admin_auth("", 1));
    }

    #[test]
    fn normalizes_urls_and_extracts_all_model_formats() {
        assert_eq!(
            normalize_models_url("https://api.example.com/v1/chat/completions").unwrap(),
            "https://api.example.com/v1/models"
        );
        assert_eq!(
            normalize_models_url("https://api.example.com/v1/responses").unwrap(),
            "https://api.example.com/v1/models"
        );
        assert_eq!(
            extract_models_from_payload(&json!({
                "models": [
                    {"name": "models/gemini-2.5-pro"},
                    {"id": "gpt-5.4"},
                    {"slug": "gpt-5.6-sol"},
                    "custom-model"
                ]
            })),
            vec!["custom-model", "gemini-2.5-pro", "gpt-5.4", "gpt-5.6-sol"]
        );
    }

    #[test]
    fn codex_catalog_generates_safe_fallback_models() {
        let fallback = codex_compatible_model("gpt-5-custom", 101, &HashMap::new());
        assert_eq!(fallback["slug"], "gpt-5-custom");
        assert_eq!(fallback["default_reasoning_level"], "medium");
        assert_eq!(fallback["input_modalities"], json!(["text", "image"]));
        assert!(is_codex_catalog_model("deepseek-chat"));
        assert!(!is_codex_catalog_model("text-embedding-3-large"));
    }
}
