use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, Mutex, Semaphore};

const ACP_INIT_TIMEOUT: Duration = Duration::from_secs(30);
const ACP_SESSION_TIMEOUT: Duration = Duration::from_secs(60);
const ACP_PROMPT_TIMEOUT: Duration = Duration::from_secs(300);
const ACP_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MAX_RESIDENTS: usize = 2;
const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 600;
const DEFAULT_MAX_CONCURRENT_PER_ACCOUNT: usize = 1;
const DEFAULT_MIN_TURN_INTERVAL_MS: u64 = 2500;
const DEFAULT_MAX_TURN_JITTER_MS: u64 = 1000;
const DEFAULT_MAX_RPM_PER_ACCOUNT: usize = 4;
const DEFAULT_MAX_RPH_PER_ACCOUNT: usize = 40;
const QUOTA_CACHE_OK_TTL: Duration = Duration::from_secs(300);
const QUOTA_CACHE_ERR_TTL: Duration = Duration::from_secs(180);
const QUOTA_FORCE_DEBOUNCE: Duration = Duration::from_secs(10);
const MODELS_CACHE_TTL: Duration = Duration::from_secs(600);
const LOGIN_START_TIMEOUT: Duration = Duration::from_secs(45);
const LOGIN_SUBMIT_TIMEOUT: Duration = Duration::from_secs(45);
const LOGIN_SESSION_TTL: Duration = Duration::from_secs(5 * 60);
const STDERR_TAIL_LIMIT: usize = 4096;

#[derive(Clone, Debug)]
pub struct AgyCliAccount {
    pub account_id: String,
    pub home: PathBuf,
    pub email: String,
    pub proxy: Option<String>,
    pub enabled: bool,
}

#[derive(Clone, Debug)]
pub struct AgyUsage {
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub total_tokens: i64,
    pub cached_tokens: i64,
}

#[derive(Clone, Debug)]
pub struct AgyToolCall {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

#[derive(Clone, Debug)]
pub struct AgyChatResult {
    pub text: String,
    pub tool_calls: Vec<AgyToolCall>,
    pub usage: AgyUsage,
}

#[derive(Clone, Debug)]
pub struct AgyQuotaWindow {
    pub remaining: f64,
    pub reset_time: Option<String>,
    pub disabled: bool,
    pub description: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AgyQuotaGroup {
    pub key: &'static str,
    pub label: &'static str,
    pub five_hour: Option<AgyQuotaWindow>,
    pub weekly: Option<AgyQuotaWindow>,
    pub model_count: usize,
}

#[derive(Clone, Debug)]
pub struct AgyQuotaReport {
    pub plan: String,
    pub tier_id: String,
    pub groups: Vec<AgyQuotaGroup>,
}

#[derive(Clone, Debug)]
pub struct AgyTurnRequest {
    pub model: String,
    pub reasoning_effort: Option<String>,
    pub prompt_blocks: Vec<Value>,
    pub has_tools: bool,
    pub declared_tools: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct AgyExecError {
    pub status: u16,
    pub message: String,
}

#[derive(Debug)]
struct AcpRpcError {
    code: i64,
    message: String,
}

#[derive(Debug)]
struct AcpUpdate {
    kind: String,
    text: String,
}

#[derive(Clone, Debug, Default)]
struct AcpModelSet {
    bases: Vec<String>,
    variants: Vec<String>,
}

impl AcpModelSet {
    fn is_empty(&self) -> bool {
        self.bases.is_empty() && self.variants.is_empty()
    }

    fn has(&self, id: &str) -> bool {
        self.variants.iter().any(|v| v == id) || self.bases.iter().any(|b| b == id)
    }

    fn ordered_models(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for id in self.variants.iter().chain(self.bases.iter()) {
            let trimmed = id.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
                out.push(trimmed.to_owned());
            }
        }
        out
    }
}

type PendingRpcMap = StdMutex<HashMap<i64, oneshot::Sender<Result<Value, AcpRpcError>>>>;

struct AcpClient {
    pid: Option<u32>,
    write_tx: mpsc::Sender<String>,
    next_id: AtomicI64,
    in_flight: AtomicUsize,
    alive: AtomicBool,
    last_used: StdMutex<Instant>,
    pending: PendingRpcMap,
    sessions: StdMutex<HashMap<String, mpsc::UnboundedSender<AcpUpdate>>>,
    models: StdMutex<AcpModelSet>,
    stderr_tail: Arc<StdMutex<String>>,
}

impl AcpClient {
    async fn start(
        binary: &Path,
        home: &Path,
        workdir: &Path,
        proxy: Option<&str>,
    ) -> Result<Arc<Self>, AgyExecError> {
        let _ = tokio::fs::create_dir_all(workdir).await;
        let mut cmd = Command::new(binary);
        cmd.arg("acp")
            .current_dir(workdir)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        apply_account_env(&mut cmd, home, proxy);
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        let mut child = cmd.spawn().map_err(|err| AgyExecError {
            status: 503,
            message: format!("启动官方 agy acp 失败: {err}"),
        })?;
        let pid = child.id();
        let stdin = child.stdin.take().ok_or_else(|| AgyExecError {
            status: 503,
            message: "agy acp 缺少 stdin 管道".into(),
        })?;
        let stdout = child.stdout.take().ok_or_else(|| AgyExecError {
            status: 503,
            message: "agy acp 缺少 stdout 管道".into(),
        })?;
        let stderr = child.stderr.take();

        let (write_tx, mut write_rx) = mpsc::channel::<String>(64);
        let stderr_tail = Arc::new(StdMutex::new(String::new()));
        let client = Arc::new(Self {
            pid,
            write_tx,
            next_id: AtomicI64::new(1),
            in_flight: AtomicUsize::new(0),
            alive: AtomicBool::new(true),
            last_used: StdMutex::new(Instant::now()),
            pending: StdMutex::new(HashMap::new()),
            sessions: StdMutex::new(HashMap::new()),
            models: StdMutex::new(AcpModelSet::default()),
            stderr_tail: stderr_tail.clone(),
        });

        // Writer loop
        let writer_client = client.clone();
        tokio::spawn(async move {
            let mut stdin = stdin;
            while let Some(line) = write_rx.recv().await {
                if stdin.write_all(line.as_bytes()).await.is_err()
                    || stdin.flush().await.is_err()
                {
                    break;
                }
            }
            writer_client.mark_dead("agy acp stdin 已关闭");
        });

        // Stderr tail reader
        if let Some(stderr) = stderr {
            let tail_buf = stderr_tail;
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut guard) = tail_buf.lock() {
                        guard.push_str(&line);
                        if guard.len() > STDERR_TAIL_LIMIT {
                            let trim_at = guard.len() - STDERR_TAIL_LIMIT;
                            let safe = guard
                                .char_indices()
                                .find(|(idx, _)| *idx >= trim_at)
                                .map(|(idx, _)| idx)
                                .unwrap_or(0);
                            guard.drain(..safe);
                        }
                    }
                    line.clear();
                }
            });
        }

        // Reader & process reaper loop
        let reader_client = client.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) => break,
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(msg) = serde_json::from_str::<Value>(trimmed) {
                            reader_client.dispatch(msg);
                        }
                    }
                    Err(_) => break,
                }
            }
            reader_client.mark_dead("agy acp 进程已退出");
            kill_process_group(reader_client.pid);
            let _ = child.wait().await;
        });

        // ACP initialize handshake
        let init_res = client
            .call(
                "initialize",
                json!({
                    "protocolVersion": 1,
                    "clientCapabilities": {},
                    "clientInfo": {
                        "name": "uni-api-panel",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }),
                ACP_INIT_TIMEOUT,
            )
            .await;
        if let Err(err) = init_res {
            client.shutdown();
            return Err(client.classify_rpc_error(err));
        }

        Ok(client)
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    fn touch(&self) {
        if let Ok(mut guard) = self.last_used.lock() {
            *guard = Instant::now();
        }
    }

    fn last_used(&self) -> Instant {
        self.last_used
            .lock()
            .map(|guard| *guard)
            .unwrap_or_else(|_| Instant::now())
    }

    fn stderr_string(&self) -> String {
        self.stderr_tail
            .lock()
            .map(|guard| guard.trim().to_owned())
            .unwrap_or_default()
    }

    fn mark_dead(&self, reason: &str) {
        if !self.alive.swap(false, Ordering::AcqRel) {
            return;
        }
        if let Ok(mut pending) = self.pending.lock() {
            for (_, tx) in pending.drain() {
                let _ = tx.send(Err(AcpRpcError {
                    code: -32000,
                    message: reason.to_owned(),
                }));
            }
        }
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.clear();
        }
    }

    fn shutdown(&self) {
        self.mark_dead("agy acp 已回收");
        kill_process_group(self.pid);
    }

    fn dispatch(&self, msg: Value) {
        let method = msg
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let id = msg.get("id").filter(|v| !v.is_null());

        if !method.is_empty() && id.is_some() {
            // Agent -> Client request: ALWAYS deny local permissions / tools for host isolation.
            let id_val = id.cloned().unwrap_or(Value::Null);
            let reply = if method == "session/request_permission" {
                json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "outcome": { "outcome": "cancelled" }
                    }
                })
            } else {
                json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "error": {
                        "code": -32601,
                        "message": "not supported in headless gateway mode"
                    }
                })
            };
            if let Ok(mut encoded) = serde_json::to_string(&reply) {
                encoded.push('\n');
                let _ = self.write_tx.try_send(encoded);
            }
            return;
        }

        if method == "session/update" {
            let Some(params) = msg.get("params") else {
                return;
            };
            let Some(session_id) = params.get("sessionId").and_then(Value::as_str) else {
                return;
            };
            let Some(update) = params.get("update") else {
                return;
            };
            let kind = update
                .get("sessionUpdate")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let text = update
                .get("content")
                .filter(|c| c.get("type").and_then(Value::as_str) == Some("text"))
                .and_then(|c| c.get("text"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if let Ok(sessions) = self.sessions.lock() {
                if let Some(tx) = sessions.get(session_id) {
                    let _ = tx.send(AcpUpdate { kind, text });
                }
            }
            return;
        }

        if method.is_empty() {
            let Some(num_id) = id.and_then(Value::as_i64) else {
                return;
            };
            let tx = self
                .pending
                .lock()
                .ok()
                .and_then(|mut map| map.remove(&num_id));
            let Some(tx) = tx else {
                return;
            };
            if let Some(err) = msg.get("error").filter(|v| !v.is_null()) {
                let code = err.get("code").and_then(Value::as_i64).unwrap_or(-32000);
                let message = err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("agy acp error")
                    .to_owned();
                let _ = tx.send(Err(AcpRpcError { code, message }));
            } else {
                let _ = tx.send(Ok(msg.get("result").cloned().unwrap_or(Value::Null)));
            }
        }
    }

    async fn call(&self, method: &str, params: Value, timeout: Duration) -> Result<Value, AcpRpcError> {
        if !self.is_alive() {
            return Err(AcpRpcError {
                code: -32000,
                message: "agy acp 进程未运行".into(),
            });
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        if let Ok(mut pending) = self.pending.lock() {
            pending.insert(id, tx);
        }
        let mut encoded = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))
        .map_err(|err| AcpRpcError {
            code: -32700,
            message: format!("serialize ACP request failed: {err}"),
        })?;
        encoded.push('\n');

        if self
            .write_tx
            .send_timeout(encoded, Duration::from_secs(10))
            .await
            .is_err()
        {
            if let Ok(mut pending) = self.pending.lock() {
                pending.remove(&id);
            }
            self.shutdown();
            return Err(AcpRpcError {
                code: -32000,
                message: "写入 agy acp 管道超时或已断开".into(),
            });
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(AcpRpcError {
                code: -32000,
                message: "agy acp 连接已关闭".into(),
            }),
            Err(_) => {
                if let Ok(mut pending) = self.pending.lock() {
                    pending.remove(&id);
                }
                Err(AcpRpcError {
                    code: -32001,
                    message: format!("agy acp 调用 {method} 超时"),
                })
            }
        }
    }

    fn notify(&self, method: &str, params: Value) {
        if let Ok(mut encoded) = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        })) {
            encoded.push('\n');
            let _ = self.write_tx.try_send(encoded);
        }
    }

    async fn new_session(&self, cwd: &Path) -> Result<(String, AcpModelSet), AcpRpcError> {
        let raw = self
            .call(
                "session/new",
                json!({
                    "cwd": cwd.to_string_lossy(),
                    "mcpServers": [],
                }),
                ACP_SESSION_TIMEOUT,
            )
            .await?;
        let session_id = raw
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AcpRpcError {
                code: -32002,
                message: "agy acp 未返回有效的 sessionId".into(),
            })?
            .to_owned();
        let set = parse_acp_model_set(&raw);
        let effective_set = if !set.is_empty() {
            if let Ok(mut guard) = self.models.lock() {
                *guard = set.clone();
            }
            set
        } else {
            self.models
                .lock()
                .map(|guard| guard.clone())
                .unwrap_or(set)
        };
        Ok((session_id, effective_set))
    }

    async fn close_session(&self, session_id: &str) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.remove(session_id);
        }
        if !self.is_alive() {
            return;
        }
        let _ = self
            .call(
                "session/close",
                json!({ "sessionId": session_id }),
                ACP_CLOSE_TIMEOUT,
            )
            .await;
    }

    fn register_session(&self, session_id: &str) -> mpsc::UnboundedReceiver<AcpUpdate> {
        let (tx, rx) = mpsc::unbounded_channel();
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.insert(session_id.to_owned(), tx);
        }
        rx
    }

    fn unregister_session(&self, session_id: &str) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.remove(session_id);
        }
    }

    fn classify_rpc_error(&self, err: AcpRpcError) -> AgyExecError {
        let tail = self.stderr_string();
        let combined = if tail.is_empty() {
            err.message.clone()
        } else if err.message.to_ascii_lowercase().contains("exited")
            || err.message.contains("退出")
            || err.message.contains("关闭")
        {
            format!("{} ({tail})", err.message)
        } else {
            err.message.clone()
        };
        classify_agy_error_text(err.code, &combined)
    }
}

struct LoginSession {
    account_id: String,
    home: PathBuf,
    helper_dir: PathBuf,
    #[cfg(unix)]
    master_fd: StdMutex<Option<std::fs::File>>,
    child_pid: StdMutex<Option<u32>>,
    output: Arc<StdMutex<Vec<u8>>>,
    exited: Arc<AtomicBool>,
    created_at: Instant,
}

impl LoginSession {
    fn cleanup(&self, remove_home_if_unsigned: bool) {
        if let Ok(mut pid_guard) = self.child_pid.lock() {
            if let Some(pid) = pid_guard.take() {
                kill_process_group(Some(pid));
            }
        }
        #[cfg(unix)]
        if let Ok(mut fd_guard) = self.master_fd.lock() {
            let _ = fd_guard.take();
        }
        let _ = std::fs::remove_dir_all(&self.helper_dir);
        if remove_home_if_unsigned && !account_signed_in(&self.home) {
            let _ = std::fs::remove_dir_all(&self.home);
        }
    }

    fn screen_tail(&self) -> String {
        let raw = self
            .output
            .lock()
            .map(|guard| String::from_utf8_lossy(&guard).into_owned())
            .unwrap_or_default();
        let clean = strip_ansi(&raw);
        let lines: Vec<&str> = clean
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.contains('▀') && !l.contains('▄'))
            .collect();
        let start = lines.len().saturating_sub(4);
        lines[start..].join(" / ")
    }

    #[cfg(unix)]
    fn write_input(&self, data: &[u8]) -> Result<(), String> {
        use std::io::Write;
        let mut guard = self
            .master_fd
            .lock()
            .map_err(|_| "login PTY lock poisoned".to_owned())?;
        let Some(file) = guard.as_mut() else {
            return Err("登录终端已关闭，请重新生成登录链接".into());
        };
        file.write_all(data)
            .and_then(|_| file.flush())
            .map_err(|err| format!("写入授权码到 agy 终端失败: {err}"))
    }
}

#[derive(Clone)]
struct CooldownEntry {
    until: Instant,
    consecutive: u32,
}

#[derive(Clone)]
struct QuotaCacheEntry {
    fetched_at: Instant,
    result: Result<AgyQuotaReport, String>,
}

#[derive(Clone)]
struct ModelsCacheEntry {
    fetched_at: Instant,
    models: Vec<String>,
}

struct InFlightGuard {
    map: Arc<StdMutex<HashMap<String, usize>>>,
    account_id: String,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            if let Some(count) = guard.get_mut(&self.account_id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    guard.remove(&self.account_id);
                }
            }
        }
    }
}

type AccountSemaphoreMap = StdMutex<HashMap<String, Arc<Semaphore>>>;
type AccountHitsMap = StdMutex<HashMap<String, VecDeque<Instant>>>;
type QuotaCacheMap = StdMutex<HashMap<String, QuotaCacheEntry>>;
type ModelsCacheMap = StdMutex<HashMap<String, ModelsCacheEntry>>;

#[derive(Clone)]
pub struct AgyCliManager {
    residents: Arc<Mutex<HashMap<String, Arc<AcpClient>>>>,
    cooldowns: Arc<StdMutex<HashMap<String, CooldownEntry>>>,
    account_sems: Arc<AccountSemaphoreMap>,
    account_hits: Arc<AccountHitsMap>,
    last_turn_end: Arc<StdMutex<HashMap<String, Instant>>>,
    in_flight_accounts: Arc<StdMutex<HashMap<String, usize>>>,
    rr_cursor: Arc<AtomicUsize>,
    quota_cache: Arc<QuotaCacheMap>,
    models_cache: Arc<ModelsCacheMap>,
    login_sessions: Arc<StdMutex<HashMap<String, Arc<LoginSession>>>>,
    cached_version: Arc<StdMutex<Option<(PathBuf, String)>>>,
    reaper_started: Arc<AtomicBool>,
}

impl Default for AgyCliManager {
    fn default() -> Self {
        Self::new()
    }
}

impl AgyCliManager {
    pub fn new() -> Self {
        Self {
            residents: Arc::new(Mutex::new(HashMap::new())),
            cooldowns: Arc::new(StdMutex::new(HashMap::new())),
            account_sems: Arc::new(StdMutex::new(HashMap::new())),
            account_hits: Arc::new(StdMutex::new(HashMap::new())),
            last_turn_end: Arc::new(StdMutex::new(HashMap::new())),
            in_flight_accounts: Arc::new(StdMutex::new(HashMap::new())),
            rr_cursor: Arc::new(AtomicUsize::new(0)),
            quota_cache: Arc::new(StdMutex::new(HashMap::new())),
            models_cache: Arc::new(StdMutex::new(HashMap::new())),
            login_sessions: Arc::new(StdMutex::new(HashMap::new())),
            cached_version: Arc::new(StdMutex::new(None)),
            reaper_started: Arc::new(AtomicBool::new(false)),
        }
    }

    fn ensure_reaper(&self) {
        if self.reaper_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let residents = self.residents.clone();
        let login_sessions = self.login_sessions.clone();
        let idle_timeout = Duration::from_secs(idle_timeout_secs());
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                // Evict idle ACP residents to protect memory on 2GB VPS deployments.
                let mut to_shutdown = Vec::new();
                {
                    let mut map = residents.lock().await;
                    let now = Instant::now();
                    let stale_keys: Vec<String> = map
                        .iter()
                        .filter_map(|(key, client)| {
                            if !client.is_alive() {
                                return Some(key.clone());
                            }
                            if client.in_flight.load(Ordering::Acquire) == 0
                                && now.saturating_duration_since(client.last_used()) >= idle_timeout
                            {
                                return Some(key.clone());
                            }
                            None
                        })
                        .collect();
                    for key in stale_keys {
                        if let Some(client) = map.remove(&key) {
                            to_shutdown.push(client);
                        }
                    }
                }
                for client in to_shutdown {
                    client.shutdown();
                }

                // Clean expired login sessions.
                let mut expired = Vec::new();
                if let Ok(mut map) = login_sessions.lock() {
                    let now = Instant::now();
                    let keys: Vec<String> = map
                        .iter()
                        .filter(|(_, s)| {
                            now.saturating_duration_since(s.created_at) >= LOGIN_SESSION_TTL
                        })
                        .map(|(k, _)| k.clone())
                        .collect();
                    for k in keys {
                        if let Some(s) = map.remove(&k) {
                            expired.push(s);
                        }
                    }
                }
                for s in expired {
                    s.cleanup(true);
                }
            }
        });
    }

    pub async fn status(&self) -> Value {
        let bin = resolve_binary_path();
        let version = match bin.as_deref() {
            Some(path) => {
                let cached = self.cached_version.lock().ok().and_then(|g| {
                    g.as_ref()
                        .filter(|(p, _)| p.as_path() == path)
                        .map(|(_, v)| v.clone())
                });
                if let Some(v) = cached {
                    Some(v)
                } else {
                    let detected = detect_agy_version(path).await;
                    if let Some(ref v) = detected {
                        if let Ok(mut g) = self.cached_version.lock() {
                            *g = Some((path.to_path_buf(), v.clone()));
                        }
                    }
                    detected
                }
            }
            None => None,
        };
        let accounts = list_discovered_accounts();
        let active_residents = {
            let map = self.residents.lock().await;
            map.values().filter(|c| c.is_alive()).count()
        };
        json!({
            "installed": bin.is_some(),
            "binary_path": bin.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
            "version": version.unwrap_or_default(),
            "accounts_dir": accounts_dir().to_string_lossy().into_owned(),
            "active_residents": active_residents,
            "max_residents": max_residents(),
            "idle_timeout_secs": idle_timeout_secs(),
            "max_concurrent_per_account": max_concurrent_per_account(),
            "min_turn_interval_ms": min_turn_interval_ms(),
            "max_turn_jitter_ms": max_turn_jitter_ms(),
            "max_rpm_per_account": max_rpm_per_account(),
            "max_rph_per_account": max_rph_per_account(),
            "accounts": accounts,
        })
    }

    pub async fn start_login(&self, proxy: Option<&str>) -> Result<Value, String> {
        self.ensure_reaper();
        #[cfg(not(unix))]
        {
            let _ = proxy;
            return Err("原生 agy 交互登录仅支持 Linux / macOS 服务器".into());
        }
        #[cfg(unix)]
        {
            // Evict any prior unsubmitted login PTY so regenerating links never stacks ~270MB processes.
            let stale: Vec<Arc<LoginSession>> = self
                .login_sessions
                .lock()
                .ok()
                .map(|mut map| map.drain().map(|(_, s)| s).collect())
                .unwrap_or_default();
            for old in stale {
                old.cleanup(true);
            }

            let binary = resolve_binary_path().ok_or_else(|| {
                "服务器未安装官方 agy CLI，请先安装并挂载到容器 /usr/local/bin/agy".to_owned()
            })?;
            let acc_dir = accounts_dir();
            std::fs::create_dir_all(&acc_dir)
                .map_err(|e| format!("创建账号目录失败 ({}): {e}", acc_dir.display()))?;
            let account_id = generate_account_id();
            let home = acc_dir.join(&account_id);
            std::fs::create_dir_all(&home)
                .map_err(|e| format!("创建账号隔离目录失败: {e}"))?;
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700));
            }
            let helper_dir = std::env::temp_dir().join(format!("agy-login-{account_id}"));
            std::fs::create_dir_all(&helper_dir)
                .map_err(|e| format!("创建临时辅助目录失败: {e}"))?;
            let url_file = helper_dir.join("url");
            let browser_script = helper_dir.join("browser.sh");
            let script_body = format!(
                "#!/bin/sh\nprintf '%s\\n' \"$1\" > '{}'\n",
                url_file.to_string_lossy().replace('\'', "'\\''")
            );
            std::fs::write(&browser_script, script_body)
                .map_err(|e| format!("写入浏览器回调捕获脚本失败: {e}"))?;
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    &browser_script,
                    std::fs::Permissions::from_mode(0o700),
                );
            }

            let proxy_owned = proxy
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let spawned = spawn_agy_login_pty(
                &binary,
                &home,
                &browser_script,
                proxy_owned.as_deref(),
            )?;

            let session = Arc::new(LoginSession {
                account_id: account_id.clone(),
                home: home.clone(),
                helper_dir: helper_dir.clone(),
                master_fd: StdMutex::new(Some(spawned.master_file)),
                child_pid: StdMutex::new(Some(spawned.child_pid)),
                output: spawned.output,
                exited: spawned.exited,
                created_at: Instant::now(),
            });

            // Poll for the Google OAuth URL printed or handed to $BROWSER.
            let deadline = Instant::now() + LOGIN_START_TIMEOUT;
            let mut found_url: Option<String> = None;
            while Instant::now() < deadline {
                if let Ok(text) = tokio::fs::read_to_string(&url_file).await {
                    if let Some(url) = extract_google_auth_url(&text) {
                        found_url = Some(url);
                        break;
                    }
                }
                {
                    let raw = session
                        .output
                        .lock()
                        .map(|g| String::from_utf8_lossy(&g).into_owned())
                        .unwrap_or_default();
                    if let Some(url) = extract_google_auth_url(&raw) {
                        found_url = Some(url);
                        break;
                    }
                }
                if session.exited.load(Ordering::Acquire) {
                    let tail = session.screen_tail();
                    session.cleanup(true);
                    return Err(format!("agy 登录进程提前退出: {tail}"));
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }

            let Some(auth_url) = found_url else {
                let tail = session.screen_tail();
                session.cleanup(true);
                return Err(format!("等待 agy 输出官方登录链接超时: {tail}"));
            };

            let state = url::Url::parse(&auth_url)
                .ok()
                .and_then(|u| {
                    u.query_pairs()
                        .find(|(k, _)| k == "state")
                        .map(|(_, v)| v.into_owned())
                })
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| account_id.clone());

            if let Ok(mut map) = self.login_sessions.lock() {
                map.insert(state.clone(), session);
            }

            Ok(json!({
                "auth_url": auth_url,
                "state": state,
                "account_id": account_id,
                "home": home.to_string_lossy().into_owned(),
            }))
        }
    }

    pub async fn submit_login(&self, state: &str, callback_or_code: &str) -> Result<Value, String> {
        #[cfg(not(unix))]
        {
            let _ = (state, callback_or_code);
            return Err("原生 agy 交互登录仅支持 Linux / macOS 服务器".into());
        }
        #[cfg(unix)]
        {
            let session = self
                .login_sessions
                .lock()
                .ok()
                .and_then(|map| map.get(state).cloned())
                .ok_or_else(|| "登录会话已过期或不存在，请重新生成官方登录链接".to_owned())?;

            let code = extract_oauth_code_input(callback_or_code)
                .ok_or_else(|| "未识别到有效的授权码或回调 URL，请粘贴完整回调地址或授权码".to_owned())?;
            session.write_input(format!("{code}\r").as_bytes())?;

            let deadline = Instant::now() + LOGIN_SUBMIT_TIMEOUT;
            while Instant::now() < deadline {
                if account_signed_in(&session.home) {
                    // Brief grace window so agy finishes flushing email metadata.
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    let email = email_from_home(&session.home).unwrap_or_default();
                    let account_id = session.account_id.clone();
                    let home = session.home.to_string_lossy().into_owned();
                    if let Ok(mut map) = self.login_sessions.lock() {
                        map.remove(state);
                    }
                    session.cleanup(false);
                    return Ok(json!({
                        "ok": true,
                        "account_id": account_id,
                        "home": home,
                        "email": email,
                    }));
                }
                if session.exited.load(Ordering::Acquire) {
                    if account_signed_in(&session.home) {
                        let email = email_from_home(&session.home).unwrap_or_default();
                        let account_id = session.account_id.clone();
                        let home = session.home.to_string_lossy().into_owned();
                        if let Ok(mut map) = self.login_sessions.lock() {
                            map.remove(state);
                        }
                        session.cleanup(false);
                        return Ok(json!({
                            "ok": true,
                            "account_id": account_id,
                            "home": home,
                            "email": email,
                        }));
                    }
                    let tail = session.screen_tail();
                    if let Ok(mut map) = self.login_sessions.lock() {
                        map.remove(state);
                    }
                    session.cleanup(true);
                    return Err(format!("agy 登录未成功完成: {tail}"));
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }

            let tail = session.screen_tail();
            if let Ok(mut map) = self.login_sessions.lock() {
                map.remove(state);
            }
            session.cleanup(true);
            Err(format!("等待 agy 完成登录超时: {tail}"))
        }
    }

    pub fn pick_account(&self, accounts: &[AgyCliAccount]) -> Result<AgyCliAccount, AgyExecError> {
        let enabled: Vec<&AgyCliAccount> = accounts
            .iter()
            .filter(|a| a.enabled && account_signed_in(&a.home))
            .collect();
        if enabled.is_empty() {
            return Err(AgyExecError {
                status: 401,
                message: "未找到已登录的原生 agy 账号，请在渠道配置中完成官方登录".into(),
            });
        }
        let now = Instant::now();
        let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % enabled.len();
        let mut best_cooling: Option<(Duration, bool)> = None;
        let mut ready: Vec<&AgyCliAccount> = Vec::with_capacity(enabled.len());

        if let Ok(map) = self.cooldowns.lock() {
            for offset in 0..enabled.len() {
                let acc = enabled[(start + offset) % enabled.len()];
                if let Some(entry) = map.get(&acc.account_id) {
                    if entry.until > now {
                        let rem = entry.until.saturating_duration_since(now);
                        if best_cooling.as_ref().is_none_or(|(d, _)| rem < *d) {
                            best_cooling = Some((rem, false));
                        }
                        continue;
                    }
                }
                if let Err(wait) = self.check_rate_guard(&acc.account_id) {
                    if best_cooling.as_ref().is_none_or(|(d, _)| wait < *d) {
                        best_cooling = Some((wait, true));
                    }
                    continue;
                }
                ready.push(acc);
            }
        } else {
            return Ok(enabled[start].clone());
        }

        if !ready.is_empty() {
            // Prefer an idle account first to spread traffic evenly and avoid concurrent bursts.
            if let Ok(inflight) = self.in_flight_accounts.lock() {
                if let Some(idle) = ready
                    .iter()
                    .find(|acc| inflight.get(&acc.account_id).copied().unwrap_or(0) == 0)
                {
                    return Ok((*idle).clone());
                }
                if let Some(least_busy) = ready
                    .iter()
                    .min_by_key(|acc| inflight.get(&acc.account_id).copied().unwrap_or(0))
                {
                    return Ok((*least_busy).clone());
                }
            }
            return Ok(ready[0].clone());
        }

        let (wait_secs, is_guard) = best_cooling
            .map(|(d, g)| (d.as_secs().max(1), g))
            .unwrap_or((60, false));
        let msg = if is_guard {
            format!(
                "原生 agy 账号已触发低风控频率护栏（每分钟≤{}次 / 每小时≤{}次），请 {wait_secs}s 后重试",
                max_rpm_per_account(),
                max_rph_per_account()
            )
        } else {
            format!("所有原生 agy 账号均在冷却保护中，请 {wait_secs}s 后重试")
        };
        Err(AgyExecError {
            status: 429,
            message: msg,
        })
    }

    pub fn mark_success(&self, account_id: &str) {
        if let Ok(mut map) = self.cooldowns.lock() {
            map.remove(account_id);
        }
    }

    pub fn mark_failure(&self, account_id: &str, status: u16) {
        if !matches!(status, 401 | 403 | 429) {
            return;
        }
        if let Ok(mut map) = self.cooldowns.lock() {
            let consecutive = map
                .get(account_id)
                .map(|e| e.consecutive.saturating_add(1))
                .unwrap_or(1);
            let secs = match status {
                401 | 403 => 1800,
                429 => match consecutive {
                    1 => 180,
                    2 => 600,
                    _ => 1800,
                },
                _ => return,
            };
            map.insert(
                account_id.to_owned(),
                CooldownEntry {
                    until: Instant::now() + Duration::from_secs(secs),
                    consecutive,
                },
            );
        }
    }

    fn account_semaphore(&self, account_id: &str) -> Arc<Semaphore> {
        let cap = max_concurrent_per_account().max(1);
        if let Ok(mut map) = self.account_sems.lock() {
            return map
                .entry(account_id.to_owned())
                .or_insert_with(|| Arc::new(Semaphore::new(cap)))
                .clone();
        }
        Arc::new(Semaphore::new(cap))
    }

    fn check_rate_guard(&self, account_id: &str) -> Result<(), Duration> {
        let rpm_limit = max_rpm_per_account();
        let rph_limit = max_rph_per_account();
        if rpm_limit == 0 && rph_limit == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let hour = Duration::from_secs(3600);
        let minute = Duration::from_secs(60);
        let Ok(mut map) = self.account_hits.lock() else {
            return Ok(());
        };
        let Some(queue) = map.get_mut(account_id) else {
            return Ok(());
        };
        while let Some(&front) = queue.front() {
            if now.saturating_duration_since(front) >= hour {
                queue.pop_front();
            } else {
                break;
            }
        }
        if rpm_limit > 0 {
            let mut min_count = 0usize;
            let mut oldest_in_min: Option<Instant> = None;
            for &ts in queue.iter() {
                if now.saturating_duration_since(ts) < minute {
                    if oldest_in_min.is_none() {
                        oldest_in_min = Some(ts);
                    }
                    min_count += 1;
                }
            }
            if min_count >= rpm_limit {
                let wait = oldest_in_min
                    .map(|ts| minute.saturating_sub(now.saturating_duration_since(ts)))
                    .unwrap_or(Duration::from_secs(15))
                    .max(Duration::from_secs(1));
                return Err(wait);
            }
        }
        if rph_limit > 0 && queue.len() >= rph_limit {
            let wait = queue
                .front()
                .map(|&ts| hour.saturating_sub(now.saturating_duration_since(ts)))
                .unwrap_or(Duration::from_secs(60))
                .max(Duration::from_secs(1));
            return Err(wait);
        }
        Ok(())
    }

    fn record_turn_hit(&self, account_id: &str) {
        let now = Instant::now();
        let hour = Duration::from_secs(3600);
        if let Ok(mut map) = self.account_hits.lock() {
            let queue = map.entry(account_id.to_owned()).or_default();
            while let Some(&front) = queue.front() {
                if now.saturating_duration_since(front) >= hour {
                    queue.pop_front();
                } else {
                    break;
                }
            }
            queue.push_back(now);
        }
    }

    async fn wait_turn_pacing(&self, account_id: &str) {
        let min_ms = min_turn_interval_ms();
        let jitter_ms = max_turn_jitter_ms();
        if min_ms == 0 && jitter_ms == 0 {
            return;
        }
        let target_gap = Duration::from_millis(min_ms + random_jitter_ms(jitter_ms));
        let wait_for = self
            .last_turn_end
            .lock()
            .ok()
            .and_then(|map| map.get(account_id).copied())
            .and_then(|last| target_gap.checked_sub(Instant::now().saturating_duration_since(last)));
        if let Some(delay) = wait_for {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
    }

    async fn acquire_acp(
        &self,
        home: &Path,
        proxy: Option<&str>,
    ) -> Result<Arc<AcpClient>, AgyExecError> {
        self.ensure_reaper();
        let binary = resolve_binary_path().ok_or_else(|| AgyExecError {
            status: 503,
            message: "服务器未安装官方 agy CLI（请挂载 /usr/local/bin/agy）".into(),
        })?;
        let proxy_key = proxy.map(str::trim).unwrap_or_default();
        let key = format!("{}|{}", home.to_string_lossy(), proxy_key);

        let mut evicted = None;
        {
            let mut map = self.residents.lock().await;
            if let Some(existing) = map.get(&key) {
                if existing.is_alive() {
                    existing.touch();
                    return Ok(existing.clone());
                }
                map.remove(&key);
            }
            // Enforce memory cap (default 2 resident agy processes on 2GB VPS).
            let cap = max_residents().max(1);
            if map.len() >= cap {
                let oldest_idle = map
                    .iter()
                    .filter(|(_, c)| c.in_flight.load(Ordering::Acquire) == 0)
                    .min_by_key(|(_, c)| c.last_used())
                    .map(|(k, _)| k.clone());
                if let Some(evict_key) = oldest_idle {
                    evicted = map.remove(&evict_key);
                }
            }
        }
        if let Some(old) = evicted {
            old.shutdown();
        }

        let workdir = account_workdir(home);
        let client = AcpClient::start(&binary, home, &workdir, proxy).await?;
        let mut map = self.residents.lock().await;
        map.insert(key, client.clone());
        Ok(client)
    }

    pub async fn fetch_models(
        &self,
        accounts: &[AgyCliAccount],
        default_proxy: Option<&str>,
    ) -> Result<Vec<String>, String> {
        let mut last_err = "原生 agy 模型列表拉取失败".to_owned();
        let candidates: Vec<&AgyCliAccount> = accounts
            .iter()
            .filter(|a| a.enabled && account_signed_in(&a.home))
            .collect();
        if candidates.is_empty() {
            return Err("请先完成至少一个原生 agy 账号的官方登录".into());
        }
        for acc in candidates {
            let proxy = acc.proxy.as_deref().or(default_proxy);
            match self.fetch_models_for_home(&acc.account_id, &acc.home, proxy).await {
                Ok(models) if !models.is_empty() => return Ok(models),
                Ok(_) => last_err = "agy 未返回任何可用模型".into(),
                Err(err) => last_err = err,
            }
        }
        Err(last_err)
    }

    async fn fetch_models_for_home(
        &self,
        account_id: &str,
        home: &Path,
        proxy: Option<&str>,
    ) -> Result<Vec<String>, String> {
        // 1. Return recent cached model list (10 min TTL) to avoid unnecessary upstream probes.
        if let Ok(cache) = self.models_cache.lock() {
            if let Some(entry) = cache.get(account_id) {
                if Instant::now().saturating_duration_since(entry.fetched_at) < MODELS_CACHE_TTL
                    && !entry.models.is_empty()
                {
                    return Ok(entry.models.clone());
                }
            }
        }

        // 2. Reuse cached models from an already-live resident `agy acp` without churning sessions.
        if let Ok(client) = self.acquire_acp(home, proxy).await {
            let cached_from_client = client
                .models
                .lock()
                .ok()
                .map(|g| g.ordered_models())
                .unwrap_or_default();
            if !cached_from_client.is_empty() {
                if let Ok(mut cache) = self.models_cache.lock() {
                    cache.insert(
                        account_id.to_owned(),
                        ModelsCacheEntry {
                            fetched_at: Instant::now(),
                            models: cached_from_client.clone(),
                        },
                    );
                }
                return Ok(cached_from_client);
            }

            client.in_flight.fetch_add(1, Ordering::AcqRel);
            client.touch();
            let workdir = account_workdir(home);
            let res = client.new_session(&workdir).await;
            let models = match res {
                Ok((session_id, set)) => {
                    client.close_session(&session_id).await;
                    set.ordered_models()
                }
                Err(_) => Vec::new(),
            };
            client.in_flight.fetch_sub(1, Ordering::AcqRel);
            if !models.is_empty() {
                if let Ok(mut cache) = self.models_cache.lock() {
                    cache.insert(
                        account_id.to_owned(),
                        ModelsCacheEntry {
                            fetched_at: Instant::now(),
                            models: models.clone(),
                        },
                    );
                }
                return Ok(models);
            }
        }

        // 3. Fallback: invoke `agy models` directly.
        let binary = resolve_binary_path()
            .ok_or_else(|| "服务器未安装官方 agy CLI".to_owned())?;
        let workdir = account_workdir(home);
        let _ = tokio::fs::create_dir_all(&workdir).await;
        let mut cmd = Command::new(&binary);
        cmd.arg("models")
            .current_dir(&workdir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        apply_account_env(&mut cmd, home, proxy);
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }
        let output = tokio::time::timeout(Duration::from_secs(20), cmd.output())
            .await
            .map_err(|_| "执行 agy models 超时".to_owned())?
            .map_err(|e| format!("执行 agy models 失败: {e}"))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let models = parse_agy_models_cli_output(&stdout);
        if !models.is_empty() {
            if let Ok(mut cache) = self.models_cache.lock() {
                cache.insert(
                    account_id.to_owned(),
                    ModelsCacheEntry {
                        fetched_at: Instant::now(),
                        models: models.clone(),
                    },
                );
            }
            return Ok(models);
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(if stderr.is_empty() {
            "agy models 未返回可用模型".into()
        } else {
            format!("agy models 失败: {stderr}")
        })
    }

    pub async fn fetch_quota(
        &self,
        account: &AgyCliAccount,
        default_proxy: Option<&str>,
        force: bool,
    ) -> Result<AgyQuotaReport, String> {
        if !account_signed_in(&account.home) {
            return Err("该 agy 账号尚未登录或凭据不存在".into());
        }
        if let Ok(cache) = self.quota_cache.lock() {
            if let Some(entry) = cache.get(&account.account_id) {
                let age = Instant::now().saturating_duration_since(entry.fetched_at);
                let ttl = if force {
                    QUOTA_FORCE_DEBOUNCE
                } else if entry.result.is_ok() {
                    QUOTA_CACHE_OK_TTL
                } else {
                    QUOTA_CACHE_ERR_TTL
                };
                if age < ttl {
                    return entry.result.clone();
                }
            }
        }

        let res = self.fetch_quota_live(account, default_proxy).await;
        match &res {
            Ok(_) => self.mark_success(&account.account_id),
            Err(err) => {
                let lower = err.to_ascii_lowercase();
                if lower.contains("eligibility")
                    || lower.contains("verify your account")
                    || lower.contains("not eligible")
                    || lower.contains("unauthenticated")
                    || lower.contains("not logged in")
                {
                    self.mark_failure(&account.account_id, 403);
                }
            }
        }
        if let Ok(mut cache) = self.quota_cache.lock() {
            cache.insert(
                account.account_id.clone(),
                QuotaCacheEntry {
                    fetched_at: Instant::now(),
                    result: res.clone(),
                },
            );
        }
        res
    }

    async fn fetch_quota_live(
        &self,
        account: &AgyCliAccount,
        default_proxy: Option<&str>,
    ) -> Result<AgyQuotaReport, String> {
        let binary = resolve_binary_path()
            .ok_or_else(|| "服务器未安装官方 agy CLI".to_owned())?;
        let workdir = account_workdir(&account.home);
        let _ = tokio::fs::create_dir_all(&workdir).await;
        let proxy = account.proxy.as_deref().or(default_proxy);

        // Primary: official `agy usage --json`.
        let mut cmd = Command::new(&binary);
        cmd.args(["usage", "--json"])
            .current_dir(&workdir)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        apply_account_env(&mut cmd, &account.home, proxy);
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }
        if let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(30), cmd.output()).await {
            if let Ok(report) = parse_agy_usage_json(&out.stdout) {
                return Ok(report);
            }
            let se = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            let so = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            let primary_err = if !se.is_empty() { se } else { so };
            let lower = primary_err.to_ascii_lowercase();
            if lower.contains("eligibility")
                || lower.contains("verify your account")
                || lower.contains("not logged in")
                || lower.contains("unauthenticated")
            {
                return Err(primary_err);
            }
        }

        // Fallback: `/usage` via print mode (`--output-format json`).
        let mut cmd2 = Command::new(&binary);
        cmd2.args(["--output-format", "json", "--print-timeout", "25s"])
            .current_dir(&workdir)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        apply_account_env(&mut cmd2, &account.home, proxy);
        #[cfg(unix)]
        {
            cmd2.process_group(0);
        }
        let mut child = cmd2
            .spawn()
            .map_err(|e| format!("启动 agy /usage 失败: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(b"/usage\n").await;
            let _ = stdin.shutdown().await;
        }
        let out2 = tokio::time::timeout(Duration::from_secs(35), child.wait_with_output())
            .await
            .map_err(|_| "查询 agy 额度超时".to_owned())?
            .map_err(|e| format!("读取 agy /usage 输出失败: {e}"))?;
        parse_agy_usage_json(&out2.stdout).map_err(|err| {
            let stderr = String::from_utf8_lossy(&out2.stderr).trim().to_owned();
            if stderr.is_empty()
                || err.contains(&stderr)
                || err.contains("accounts.google.com")
                || err.to_ascii_lowercase().contains("eligibility")
            {
                err
            } else {
                format!("{err} ({stderr})")
            }
        })
    }

    /// Execute one chat turn over a resident `agy acp` process with per-account
    /// serialization and gentle pacing, streaming text deltas through `delta_tx`.
    pub async fn run_turn(
        &self,
        account: &AgyCliAccount,
        default_proxy: Option<&str>,
        req: AgyTurnRequest,
        delta_tx: Option<mpsc::UnboundedSender<String>>,
    ) -> Result<AgyChatResult, AgyExecError> {
        if let Ok(mut map) = self.in_flight_accounts.lock() {
            *map.entry(account.account_id.clone()).or_insert(0) += 1;
        }
        let _inflight_guard = InFlightGuard {
            map: self.in_flight_accounts.clone(),
            account_id: account.account_id.clone(),
        };

        let sem = self.account_semaphore(&account.account_id);
        let _permit = sem.acquire_owned().await.map_err(|_| AgyExecError {
            status: 503,
            message: "账号并发信号量已关闭".into(),
        })?;
        if let Err(wait) = self.check_rate_guard(&account.account_id) {
            return Err(AgyExecError {
                status: 429,
                message: format!(
                    "原生 agy 账号已触发低风控频率护栏（每分钟≤{}次 / 每小时≤{}次），请 {}s 后重试",
                    max_rpm_per_account(),
                    max_rph_per_account(),
                    wait.as_secs().max(1)
                ),
            });
        }
        self.wait_turn_pacing(&account.account_id).await;
        self.record_turn_hit(&account.account_id);

        let proxy = account.proxy.as_deref().or(default_proxy);
        let client = self.acquire_acp(&account.home, proxy).await?;
        client.in_flight.fetch_add(1, Ordering::AcqRel);
        client.touch();

        let workdir = account_workdir(&account.home);
        let result = run_turn_inner(&client, &workdir, req, delta_tx.as_ref()).await;

        client.touch();
        client.in_flight.fetch_sub(1, Ordering::AcqRel);
        if let Ok(mut map) = self.last_turn_end.lock() {
            map.insert(account.account_id.clone(), Instant::now());
        }
        result
    }
}

async fn run_turn_inner(
    client: &Arc<AcpClient>,
    workdir: &Path,
    req: AgyTurnRequest,
    delta_tx: Option<&mpsc::UnboundedSender<String>>,
) -> Result<AgyChatResult, AgyExecError> {
    let _ = tokio::fs::create_dir_all(workdir).await;
    let (session_id, model_set) = client
        .new_session(workdir)
        .await
        .map_err(|err| client.classify_rpc_error(err))?;

    let chosen_model = choose_acp_model(
        &req.model,
        req.reasoning_effort.as_deref(),
        &model_set,
    );
    if !chosen_model.is_empty() {
        if let Err(err) = client
            .call(
                "session/set_model",
                json!({
                    "sessionId": session_id,
                    "modelId": chosen_model,
                }),
                ACP_SESSION_TIMEOUT,
            )
            .await
        {
            client.close_session(&session_id).await;
            return Err(client.classify_rpc_error(err));
        }
    }

    let mut rx = client.register_session(&session_id);
    let call_client = client.clone();
    let call_session = session_id.clone();
    let prompt_blocks = req.prompt_blocks;
    let prompt_handle = tokio::spawn(async move {
        call_client
            .call(
                "session/prompt",
                json!({
                    "sessionId": call_session,
                    "prompt": prompt_blocks,
                }),
                ACP_PROMPT_TIMEOUT,
            )
            .await
    });

    let mut full_text = String::new();
    let mut emitted_len = 0usize;
    let mut tool_pending = req.has_tools;
    let mut is_tool_stream = false;

    tokio::pin!(prompt_handle);
    let prompt_res: Result<Value, AcpRpcError>;
    loop {
        tokio::select! {
            maybe_update = rx.recv() => {
                let Some(update) = maybe_update else {
                    break;
                };
                if update.kind != "agent_message_chunk" || update.text.is_empty() {
                    continue;
                }
                full_text.push_str(&update.text);
                if let Some(tx) = delta_tx {
                    if tool_pending {
                        match tool_prefix_state(&full_text) {
                            ToolPrefix::Match => {
                                is_tool_stream = true;
                                tool_pending = false;
                            }
                            ToolPrefix::None => {
                                tool_pending = false;
                            }
                            ToolPrefix::Maybe => {}
                        }
                    }
                    if !is_tool_stream && !tool_pending && full_text.len() > emitted_len {
                        let chunk = full_text[emitted_len..].to_owned();
                        emitted_len = full_text.len();
                        if tx.send(chunk).is_err() {
                            client.notify("session/cancel", json!({ "sessionId": session_id }));
                            client.unregister_session(&session_id);
                            client.close_session(&session_id).await;
                            return Err(AgyExecError {
                                status: 499,
                                message: "客户端已断开连接".into(),
                            });
                        }
                    }
                }
            }
            joined = &mut prompt_handle => {
                // Drain any buffered chunks arrived just before completion.
                while let Ok(update) = rx.try_recv() {
                    if update.kind == "agent_message_chunk" && !update.text.is_empty() {
                        full_text.push_str(&update.text);
                    }
                }
                prompt_res = match joined {
                    Ok(res) => res,
                    Err(join_err) => Err(AcpRpcError {
                        code: -32000,
                        message: format!("agy acp 任务异常终止: {join_err}"),
                    }),
                };
                client.unregister_session(&session_id);
                client.close_session(&session_id).await;
                return finish_turn(
                    client,
                    prompt_res,
                    full_text,
                    emitted_len,
                    (req.has_tools, &req.declared_tools),
                    delta_tx,
                );
            }
        }
    }

    client.unregister_session(&session_id);
    client.close_session(&session_id).await;
    Err(AgyExecError {
        status: 502,
        message: "agy acp 会话意外中断".into(),
    })
}

fn finish_turn(
    client: &AcpClient,
    prompt_res: Result<Value, AcpRpcError>,
    full_text: String,
    emitted_len: usize,
    tools_ctx: (bool, &[String]),
    delta_tx: Option<&mpsc::UnboundedSender<String>>,
) -> Result<AgyChatResult, AgyExecError> {
    let (has_tools, declared_tools) = tools_ctx;
    let raw = prompt_res.map_err(|err| client.classify_rpc_error(err))?;
    let stop_reason = raw
        .get("stopReason")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if stop_reason == "cancelled" {
        return Err(AgyExecError {
            status: 502,
            message: "Antigravity CLI 回合被取消".into(),
        });
    }
    if stop_reason == "refusal" {
        return Err(AgyExecError {
            status: 400,
            message: "Antigravity 拒绝了该请求".into(),
        });
    }
    let usage = parse_acp_usage(raw.get("usage"));
    let tool_calls = if has_tools {
        extract_tool_calls(&full_text, declared_tools)
    } else {
        Vec::new()
    };
    if tool_calls.is_empty() && full_text.trim().is_empty() {
        return Err(AgyExecError {
            status: 502,
            message: "agy 返回了空回复，请重试或切换模型".into(),
        });
    }
    if let Some(tx) = delta_tx {
        if tool_calls.is_empty() && full_text.len() > emitted_len {
            let _ = tx.send(full_text[emitted_len..].to_owned());
        }
    }
    Ok(AgyChatResult {
        text: full_text,
        tool_calls,
        usage,
    })
}

pub fn accounts_from_preferences(prefs: &serde_json::Map<String, Value>) -> Vec<AgyCliAccount> {
    let mut out = Vec::new();
    if let Some(arr) = prefs.get("agy_accounts").and_then(Value::as_array) {
        for item in arr {
            if let Some(acc) = parse_account_value(item) {
                out.push(acc);
            }
        }
    }
    if out.is_empty() {
        if let Some(obj) = prefs.get("agy_account").or_else(|| prefs.get("oauth")) {
            if let Some(acc) = parse_account_value(obj) {
                out.push(acc);
            }
        }
    }
    out
}

pub fn accounts_from_json_array(arr: &[Value]) -> Vec<AgyCliAccount> {
    arr.iter().filter_map(parse_account_value).collect()
}

fn parse_account_value(item: &Value) -> Option<AgyCliAccount> {
    let account_id = item
        .get("account_id")
        .or_else(|| item.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let raw_home = item
        .get("home")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (resolved_id, home) = match (account_id, raw_home) {
        (Some(id), _) => {
            let home = resolve_safe_account_home(&id)?;
            (id, home)
        }
        (None, Some(home_str)) => {
            let home = validate_account_home_path(home_str)?;
            let id = home
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("account")
                .to_owned();
            (id, home)
        }
        (None, None) => return None,
    };

    let email = item
        .get("email")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| email_from_home(&home))
        .unwrap_or_default();
    let proxy = item
        .get("proxy")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let enabled = item.get("enabled").and_then(Value::as_bool).unwrap_or(true);
    Some(AgyCliAccount {
        account_id: resolved_id,
        home,
        email,
        proxy,
        enabled,
    })
}

pub fn resolve_binary_path() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("AGY_CLI_PATH") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let path = PathBuf::from(trimmed);
            if path.is_file() {
                return Some(path);
            }
        }
    }
    let mut candidates = vec![
        PathBuf::from("/usr/local/bin/agy"),
        PathBuf::from("/opt/uni-api-panel/bin/agy"),
    ];
    if let Ok(home) = std::env::var("HOME") {
        candidates.push(PathBuf::from(home).join(".local/bin/agy"));
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            candidates.push(dir.join("agy"));
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

pub fn accounts_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("AGY_ACCOUNTS_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let container_data = PathBuf::from("/home/data");
    if container_data.is_dir() {
        return container_data.join("agy-accounts");
    }
    PathBuf::from("data").join("agy-accounts")
}

fn account_workdir(home: &Path) -> PathBuf {
    home.join("workspace")
}

fn max_residents() -> usize {
    std::env::var("AGY_MAX_RESIDENTS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_MAX_RESIDENTS)
}

fn idle_timeout_secs() -> u64 {
    std::env::var("AGY_IDLE_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v >= 30)
        .unwrap_or(DEFAULT_IDLE_TIMEOUT_SECS)
}

fn max_concurrent_per_account() -> usize {
    std::env::var("AGY_MAX_CONCURRENT_PER_ACCOUNT")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_MAX_CONCURRENT_PER_ACCOUNT)
}

fn min_turn_interval_ms() -> u64 {
    std::env::var("AGY_MIN_TURN_INTERVAL_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_MIN_TURN_INTERVAL_MS)
}

fn max_turn_jitter_ms() -> u64 {
    std::env::var("AGY_MAX_TURN_JITTER_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_MAX_TURN_JITTER_MS)
}

fn max_rpm_per_account() -> usize {
    std::env::var("AGY_MAX_RPM_PER_ACCOUNT")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(DEFAULT_MAX_RPM_PER_ACCOUNT)
}

fn max_rph_per_account() -> usize {
    std::env::var("AGY_MAX_RPH_PER_ACCOUNT")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(DEFAULT_MAX_RPH_PER_ACCOUNT)
}

fn random_jitter_ms(max_ms: u64) -> u64 {
    use ring::rand::{SecureRandom, SystemRandom};
    if max_ms == 0 {
        return 0;
    }
    let mut buf = [0u8; 2];
    if SystemRandom::new().fill(&mut buf).is_err() {
        return 0;
    }
    u64::from(u16::from_le_bytes(buf)) % max_ms
}

fn resolve_safe_account_home(account_id: &str) -> Option<PathBuf> {
    let trimmed = account_id.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed == "."
        || trimmed == ".."
    {
        return None;
    }
    Some(accounts_dir().join(trimmed))
}

fn validate_account_home_path(raw: &str) -> Option<PathBuf> {
    let path = PathBuf::from(raw.trim());
    if raw.contains('\0')
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    let base = accounts_dir();
    if path.starts_with(&base) {
        return Some(path);
    }
    // Also map host-side /opt/uni-api-panel/data/agy-accounts/<id> to container accounts_dir/<id>.
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if raw.contains("agy-accounts") {
            return resolve_safe_account_home(name);
        }
    }
    None
}

fn agy_state_dir(home: &Path) -> PathBuf {
    home.join(".gemini").join("antigravity-cli")
}

pub fn account_signed_in(home: &Path) -> bool {
    let token_file = agy_state_dir(home).join("antigravity-oauth-token");
    std::fs::metadata(token_file)
        .map(|m| m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

pub fn email_from_home(home: &Path) -> Option<String> {
    let token_path = agy_state_dir(home).join("antigravity-oauth-token");
    if let Ok(bytes) = std::fs::read(&token_path) {
        if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
            if let Some(email) = val
                .get("id_token_email")
                .or_else(|| val.get("email"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(email.to_owned());
            }
        }
    }
    let settings_path = agy_state_dir(home).join("settings.json");
    if let Ok(bytes) = std::fs::read(&settings_path) {
        if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
            if let Some(email) = val
                .get("email")
                .or_else(|| val.get("user"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(email.to_owned());
            }
        }
    }
    None
}

pub fn list_discovered_accounts() -> Vec<Value> {
    let dir = accounts_dir();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let signed_in = account_signed_in(&path);
        let email = email_from_home(&path).unwrap_or_default();
        out.push(json!({
            "account_id": name,
            "home": path.to_string_lossy().into_owned(),
            "email": email,
            "signed_in": signed_in,
        }));
    }
    out.sort_by(|a, b| {
        a.get("account_id")
            .and_then(Value::as_str)
            .cmp(&b.get("account_id").and_then(Value::as_str))
    });
    out
}

async fn detect_agy_version(binary: &Path) -> Option<String> {
    let mut cmd = Command::new(binary);
    cmd.arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(5), cmd.output())
        .await
        .ok()?
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!text.is_empty()).then_some(text)
}

fn apply_account_env(cmd: &mut Command, home: &Path, proxy: Option<&str>) {
    cmd.env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local").join("share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("DBUS_SESSION_BUS_ADDRESS", "/dev/null")
        .env("DISPLAY", "")
        .env("WAYLAND_DISPLAY", "");
    if let Some(p) = proxy.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.env("HTTPS_PROXY", p)
            .env("HTTP_PROXY", p)
            .env("ALL_PROXY", p)
            .env("https_proxy", p)
            .env("http_proxy", p)
            .env("all_proxy", p);
    }
}

fn kill_process_group(pid: Option<u32>) {
    #[cfg(unix)]
    if let Some(pid) = pid {
        if let Ok(pgid) = i32::try_from(pid) {
            unsafe {
                let _ = libc::kill(-pgid, libc::SIGKILL);
                let _ = libc::kill(pgid, libc::SIGKILL);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

#[cfg(unix)]
struct SpawnedLoginPty {
    master_file: std::fs::File,
    child_pid: u32,
    exited: Arc<AtomicBool>,
    output: Arc<StdMutex<Vec<u8>>>,
}

#[cfg(unix)]
fn spawn_agy_login_pty(
    binary: &Path,
    home: &Path,
    browser_script: &Path,
    proxy: Option<&str>,
) -> Result<SpawnedLoginPty, String> {
    use std::ffi::CStr;
    use std::io::{Read, Write};
    use std::os::unix::io::FromRawFd;
    use std::os::unix::process::CommandExt;

    static PTY_NAME_LOCK: StdMutex<()> = StdMutex::new(());

    let (master_fd, slave_path) = {
        let _guard = PTY_NAME_LOCK
            .lock()
            .map_err(|_| "PTY lock poisoned".to_owned())?;
        let fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
        if fd < 0 {
            return Err("打开伪终端 (posix_openpt) 失败".into());
        }
        if unsafe { libc::grantpt(fd) } != 0 || unsafe { libc::unlockpt(fd) } != 0 {
            unsafe { libc::close(fd) };
            return Err("初始化伪终端 (grantpt/unlockpt) 失败".into());
        }
        let name_ptr = unsafe { libc::ptsname(fd) };
        if name_ptr.is_null() {
            unsafe { libc::close(fd) };
            return Err("获取伪终端从设备路径失败".into());
        }
        let slave_name = unsafe { CStr::from_ptr(name_ptr) }
            .to_string_lossy()
            .into_owned();
        let ws = libc::winsize {
            ws_row: 50,
            ws_col: 4000,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        unsafe {
            let _ = libc::ioctl(fd, libc::TIOCSWINSZ, &ws);
        }
        (fd, slave_name)
    };

    let master_file = unsafe { std::fs::File::from_raw_fd(master_fd) };
    let slave_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&slave_path)
        .map_err(|e| format!("打开伪终端从设备 {slave_path} 失败: {e}"))?;

    let slave_in = slave_file
        .try_clone()
        .map_err(|e| format!("复制伪终端 stdin 失败: {e}"))?;
    let slave_out = slave_file
        .try_clone()
        .map_err(|e| format!("复制伪终端 stdout 失败: {e}"))?;
    let slave_err = slave_file;

    let mut cmd = std::process::Command::new(binary);
    cmd.current_dir(home)
        .stdin(std::process::Stdio::from(slave_in))
        .stdout(std::process::Stdio::from(slave_out))
        .stderr(std::process::Stdio::from(slave_err))
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local").join("share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("BROWSER", browser_script)
        .env("DISPLAY", "")
        .env("WAYLAND_DISPLAY", "")
        .env("TERM", "xterm-256color")
        .env("DBUS_SESSION_BUS_ADDRESS", "/dev/null")
        .env("SSH_CONNECTION", "127.0.0.1 1 127.0.0.1 22");
    if let Some(p) = proxy.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.env("HTTPS_PROXY", p)
            .env("HTTP_PROXY", p)
            .env("ALL_PROXY", p)
            .env("https_proxy", p)
            .env("http_proxy", p)
            .env("all_proxy", p);
    }
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            let _ = libc::ioctl(0, libc::TIOCSCTTY, 0);
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动官方 agy 登录进程失败: {e}"))?;
    let pid = child.id();
    let exited = Arc::new(AtomicBool::new(false));
    let output = Arc::new(StdMutex::new(Vec::<u8>::new()));

    // Spawn reaper thread for the child process.
    let exited_reaper = exited.clone();
    std::thread::spawn(move || {
        let _ = child.wait();
        exited_reaper.store(true, Ordering::Release);
    });

    // Spawn PTY reader thread; auto-selects "Google OAuth" if agy prompts for login method.
    let mut reader_file = master_file
        .try_clone()
        .map_err(|e| format!("复制伪终端读句柄失败: {e}"))?;
    let mut auto_writer = master_file
        .try_clone()
        .map_err(|e| format!("复制伪终端写句柄失败: {e}"))?;
    let output_reader = output.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        let mut answered = false;
        while let Ok(n) = reader_file.read(&mut buf) {
            if n == 0 {
                break;
            }
            let should_confirm = {
                if let Ok(mut guard) = output_reader.lock() {
                    guard.extend_from_slice(&buf[..n]);
                    if guard.len() > 256 * 1024 {
                        let drop_len = guard.len() - 256 * 1024;
                        guard.drain(..drop_len);
                    }
                    if !answered
                        && strip_ansi(&String::from_utf8_lossy(&guard))
                            .contains("Select login method")
                    {
                        answered = true;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            };
            if should_confirm {
                let _ = auto_writer.write_all(b"\r");
                let _ = auto_writer.flush();
            }
        }
    });

    Ok(SpawnedLoginPty {
        master_file,
        child_pid: pid,
        exited,
        output,
    })
}

fn generate_account_id() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut rand_bytes = [0u8; 4];
    let _ = SystemRandom::new().fill(&mut rand_bytes);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!(
        "acct-{ts}-{:02x}{:02x}{:02x}{:02x}",
        rand_bytes[0], rand_bytes[1], rand_bytes[2], rand_bytes[3]
    )
}

fn strip_ansi(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b {
            if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                i += 2;
                while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b']' {
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            i += 2;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn extract_google_auth_url(raw: &str) -> Option<String> {
    // Prefer OSC 8 hyperlink target (`\x1b]8;;https://accounts.google.com/o/oauth2/...`)
    if let Some(pos) = raw.find("]8;") {
        let rest = &raw[pos + 3..];
        if let Some(semi) = rest.find(';') {
            let after = &rest[semi + 1..];
            if after.starts_with("https://accounts.google.com/o/oauth2/") {
                let end = after
                    .find(|c: char| c.is_whitespace() || c == '\x07' || c == '\x1b' || c == '"' || c == '\'' || c == '<' || c == '>')
                    .unwrap_or(after.len());
                let candidate = &after[..end];
                if candidate.contains("client_id=") {
                    return Some(candidate.to_owned());
                }
            }
        }
    }
    let clean = strip_ansi(raw);
    let idx = clean.find("https://accounts.google.com/o/oauth2/")?;
    let tail = &clean[idx..];
    let end = tail
        .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '<' || c == '>')
        .unwrap_or(tail.len());
    let url_str = tail[..end].trim();
    if url_str.contains("client_id=") {
        Some(url_str.to_owned())
    } else {
        None
    }
}

pub fn extract_oauth_code_input(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        if let Ok(parsed) = url::Url::parse(trimmed) {
            if let Some((_, code)) = parsed.query_pairs().find(|(k, _)| k == "code") {
                let c = code.trim();
                if !c.is_empty() {
                    return Some(c.to_owned());
                }
            }
        }
    }
    // Accept raw pasted code directly (strip newlines).
    let single = trimmed.lines().next().unwrap_or_default().trim();
    (!single.is_empty()).then(|| single.to_owned())
}

fn parse_acp_model_set(raw: &Value) -> AcpModelSet {
    let mut set = AcpModelSet {
        bases: Vec::new(),
        variants: Vec::new(),
    };
    if let Some(opts) = raw.get("configOptions").and_then(Value::as_array) {
        for opt in opts {
            let is_model = opt.get("category").and_then(Value::as_str) == Some("model")
                || opt.get("id").and_then(Value::as_str) == Some("model");
            if !is_model {
                continue;
            }
            if let Some(values) = opt.get("options").and_then(Value::as_array) {
                for v in values {
                    if let Some(id) = v.get("value").and_then(Value::as_str).map(str::trim) {
                        if !id.is_empty() {
                            set.bases.push(id.to_owned());
                        }
                    }
                }
            }
        }
    }
    if let Some(avail) = raw
        .get("models")
        .and_then(|m| m.get("availableModels"))
        .and_then(Value::as_array)
    {
        for item in avail {
            if let Some(id) = item.get("modelId").and_then(Value::as_str).map(str::trim) {
                if !id.is_empty() {
                    set.variants.push(id.to_owned());
                }
            }
        }
    }
    set
}

fn choose_acp_model(requested: &str, effort: Option<&str>, set: &AcpModelSet) -> String {
    let clean = requested
        .trim()
        .trim_start_matches("agy/")
        .trim_start_matches("antigravity/");
    if clean.is_empty() || clean.eq_ignore_ascii_case("default") {
        return String::new();
    }
    if let Some(eff) = effort.map(str::trim).filter(|s| !s.is_empty()) {
        let eff_lower = eff.to_ascii_lowercase();
        let has_suffix = ["-low", "-medium", "-high", "-xhigh", "-max"]
            .iter()
            .any(|s| clean.ends_with(s));
        if !has_suffix {
            let cand = format!("{clean}-{eff_lower}");
            if set.has(&cand) {
                return cand;
            }
        }
    }
    if set.has(clean) {
        return clean.to_owned();
    }
    clean.to_owned()
}

pub fn parse_agy_models_cli_output(output: &str) -> Vec<String> {
    let clean = strip_ansi(output);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw_line in clean.lines() {
        let line = raw_line
            .trim()
            .trim_start_matches(['*', '•', '-', ' '])
            .trim();
        if line.is_empty() {
            continue;
        }
        let first = line.split_whitespace().next().unwrap_or_default().trim();
        if looks_like_model_slug(first) && seen.insert(first.to_owned()) {
            out.push(first.to_owned());
        }
    }
    out
}

fn looks_like_model_slug(s: &str) -> bool {
    if s.len() < 4 || !s.contains('-') {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("http") || lower.starts_with("usage") || lower.starts_with("error") {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && s.chars().any(|c| c.is_ascii_alphabetic())
}

pub fn parse_agy_usage_json(raw: &[u8]) -> Result<AgyQuotaReport, String> {
    let text = String::from_utf8_lossy(raw);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("agy usage 输出为空".into());
    }
    let parsed: Value = serde_json::from_str(trimmed).or_else(|_| {
        let last_line = trimmed
            .lines()
            .rev()
            .find(|l| l.trim().starts_with('{'))
            .unwrap_or(trimmed);
        serde_json::from_str(last_line).map_err(|e| format!("解析 agy usage JSON 失败: {e}"))
    })?;

    if let Some(status) = parsed.get("status").and_then(Value::as_str) {
        if !status.eq_ignore_ascii_case("SUCCESS") && !status.eq_ignore_ascii_case("OK") {
            let err = parsed
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown error");
            return Err(format!("agy usage 返回失败 ({status}): {err}"));
        }
    }

    let data = parsed
        .pointer("/command/data")
        .or_else(|| parsed.get("data"))
        .unwrap_or(&parsed);
    let groups_val = data
        .get("groups")
        .and_then(Value::as_array)
        .ok_or_else(|| "agy usage 未返回额度分组".to_owned())?;

    let mut groups = Vec::new();
    for entry in groups_val {
        let name = entry
            .get("name")
            .or_else(|| entry.get("displayName"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let desc = entry
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let lower = name.to_ascii_lowercase();
        let buckets = entry
            .get("buckets")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let is_claude = lower.contains("claude")
            || lower.contains("gpt")
            || buckets.iter().any(|b| {
                b.get("id")
                    .or_else(|| b.get("bucketId"))
                    .and_then(Value::as_str)
                    .is_some_and(|id| id.starts_with("3p"))
            });
        let mut five_hour: Option<AgyQuotaWindow> = None;
        let mut weekly: Option<AgyQuotaWindow> = None;
        for b in &buckets {
            let Some(remaining) = b
                .get("remaining_fraction")
                .or_else(|| b.get("remainingFraction"))
                .and_then(Value::as_f64)
            else {
                continue;
            };
            let win = AgyQuotaWindow {
                remaining: remaining.clamp(0.0, 1.0),
                reset_time: b
                    .get("reset_time")
                    .or_else(|| b.get("resetTime"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                disabled: b.get("disabled").and_then(Value::as_bool).unwrap_or(false),
                description: b
                    .get("description")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            };
            let w = b
                .get("window")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_ascii_lowercase();
            if w.contains("week") {
                weekly = Some(win);
            } else {
                five_hour = Some(win);
            }
        }
        let model_count = desc
            .split_once(':')
            .map(|(_, rhs)| {
                rhs.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .count()
            })
            .unwrap_or(0);
        groups.push(AgyQuotaGroup {
            key: if is_claude { "claude" } else { "gemini" },
            label: if is_claude {
                "Claude 和 GPT 模型"
            } else {
                "Gemini 模型"
            },
            five_hour,
            weekly,
            model_count,
        });
    }
    if groups.is_empty() {
        return Err("agy usage 返回空额度分组".into());
    }
    let plan = data
        .get("plan")
        .or_else(|| data.get("tier"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Antigravity CLI")
        .to_owned();
    Ok(AgyQuotaReport {
        plan,
        tier_id: "agy-cli".into(),
        groups,
    })
}

fn parse_acp_usage(val: Option<&Value>) -> AgyUsage {
    let Some(v) = val else {
        return AgyUsage {
            input_tokens: 0,
            output_tokens: 0,
            total_tokens: 0,
            cached_tokens: 0,
        };
    };
    let input = v
        .get("inputTokens")
        .or_else(|| v.get("input_tokens"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let output = v
        .get("outputTokens")
        .or_else(|| v.get("output_tokens"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let thought = v
        .get("thoughtTokens")
        .or_else(|| v.get("thinking_tokens"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let cached = v
        .get("cachedReadTokens")
        .or_else(|| v.get("cache_read_tokens"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let total = v
        .get("totalTokens")
        .or_else(|| v.get("total_tokens"))
        .and_then(Value::as_i64)
        .unwrap_or(input + output + thought);
    AgyUsage {
        input_tokens: input,
        output_tokens: output + thought,
        total_tokens: total,
        cached_tokens: cached,
    }
}

fn classify_agy_error_text(code: i64, message: &str) -> AgyExecError {
    let lower = message.to_ascii_lowercase();
    if code == -32602
        || (lower.contains("model")
            && (lower.contains("not found")
                || lower.contains("unknown")
                || lower.contains("unsupported")
                || lower.contains("not available")))
    {
        return AgyExecError {
            status: 404,
            message: message.to_owned(),
        };
    }
    if lower.contains("quota")
        || lower.contains("rate limit")
        || lower.contains("429")
        || lower.contains("resource_exhausted")
        || lower.contains("limit reached")
    {
        return AgyExecError {
            status: 429,
            message: message.to_owned(),
        };
    }
    if lower.contains("eligibility")
        || lower.contains("verify your account")
        || lower.contains("not eligible")
        || lower.contains("permission_denied")
        || lower.contains("suspended")
        || lower.contains("disabled")
        || lower.contains("403")
    {
        return AgyExecError {
            status: 403,
            message: message.to_owned(),
        };
    }
    if lower.contains("unauthenticated")
        || lower.contains("unauthorized")
        || lower.contains("not logged in")
        || lower.contains("sign in")
        || lower.contains("login required")
        || lower.contains("401")
    {
        return AgyExecError {
            status: 401,
            message: message.to_owned(),
        };
    }
    if lower.contains("timeout") || lower.contains("超时") {
        return AgyExecError {
            status: 504,
            message: message.to_owned(),
        };
    }
    AgyExecError {
        status: 502,
        message: message.to_owned(),
    }
}

/* ===== Prompt Building & Client-Side Tool Emulation ===== */

pub struct PreparedAgyPrompt {
    pub blocks: Vec<Value>,
    pub has_tools: bool,
    pub declared_tools: Vec<String>,
    pub reasoning_effort: Option<String>,
    pub stream: bool,
    pub include_usage: bool,
}

pub fn prepare_prompt_from_chat(payload: &Value) -> Result<PreparedAgyPrompt, String> {
    let messages = payload
        .get("messages")
        .and_then(Value::as_array)
        .filter(|m| !m.is_empty())
        .ok_or_else(|| "messages must be a non-empty array".to_owned())?;
    let tools = payload
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let stream = payload
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let include_usage = payload
        .pointer("/stream_options/include_usage")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let reasoning_effort = payload
        .get("reasoning_effort")
        .or_else(|| payload.pointer("/reasoning/effort"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut prompt = String::new();
    let declared_tools = append_tool_instructions(&mut prompt, &tools);

    let mut attachments: Vec<Value> = Vec::new();
    let is_simple_single_user = tools.is_empty()
        && messages.len() == 1
        && messages[0]
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("user")
            .trim()
            .eq_ignore_ascii_case("user")
        && messages[0]
            .get("tool_calls")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty);

    if is_simple_single_user {
        let text = extract_content_and_images(messages[0].get("content"), &mut attachments);
        prompt.push_str(&text);
    } else {
        for (idx, msg) in messages.iter().enumerate() {
            let role = msg
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("user")
                .trim()
                .to_ascii_lowercase();
            let text = extract_content_and_images(msg.get("content"), &mut attachments);
            if idx > 0 {
                prompt.push('\n');
            }
            prompt.push_str(&format!("[{role}"));
            if let Some(name) = msg.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                prompt.push_str(&format!(" name={name}"));
            }
            if let Some(tcid) = msg
                .get("tool_call_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                prompt.push_str(&format!(" tool_call_id={tcid}"));
            }
            prompt.push_str("]\n");
            if !text.is_empty() {
                prompt.push_str(&text);
                if !text.ends_with('\n') {
                    prompt.push('\n');
                }
            }
            if let Some(tcs) = msg
                .get("tool_calls")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty())
            {
                prompt.push_str("Prior assistant tool calls:\n");
                prompt.push_str(&serde_json::to_string(tcs).unwrap_or_default());
                prompt.push('\n');
            }
        }
    }

    let mut blocks = vec![json!({ "type": "text", "text": prompt })];
    blocks.extend(attachments);
    Ok(PreparedAgyPrompt {
        blocks,
        has_tools: !tools.is_empty(),
        declared_tools,
        reasoning_effort,
        stream,
        include_usage,
    })
}

pub fn prepare_prompt_from_anthropic(payload: &Value) -> Result<PreparedAgyPrompt, String> {
    let messages = payload
        .get("messages")
        .and_then(Value::as_array)
        .filter(|m| !m.is_empty())
        .ok_or_else(|| "messages must be a non-empty array".to_owned())?;
    let tools = payload
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let stream = payload
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let reasoning_effort = payload
        .pointer("/thinking/budget_tokens")
        .and_then(Value::as_u64)
        .map(|b| {
            if b >= 16000 {
                "high".to_owned()
            } else if b >= 4000 {
                "medium".to_owned()
            } else {
                "low".to_owned()
            }
        });

    let mut prompt = String::new();
    let declared_tools = append_tool_instructions(&mut prompt, &tools);

    let mut attachments = Vec::new();
    let has_system = payload.get("system").is_some_and(|s| !s.is_null());
    if let Some(sys) = payload.get("system") {
        let sys_text = extract_content_and_images(Some(sys), &mut attachments);
        if !sys_text.is_empty() {
            prompt.push_str("[system]\n");
            prompt.push_str(&sys_text);
            if !sys_text.ends_with('\n') {
                prompt.push('\n');
            }
            prompt.push('\n');
        }
    }
    let is_simple_single_user = tools.is_empty()
        && !has_system
        && messages.len() == 1
        && messages[0]
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("user")
            .eq_ignore_ascii_case("user");
    if is_simple_single_user {
        let text = extract_content_and_images(messages[0].get("content"), &mut attachments);
        prompt.push_str(&text);
    } else {
        for (idx, msg) in messages.iter().enumerate() {
            let role = msg.get("role").and_then(Value::as_str).unwrap_or("user");
            let text = extract_content_and_images(msg.get("content"), &mut attachments);
            if idx > 0 {
                prompt.push('\n');
            }
            prompt.push_str(&format!("[{role}]\n"));
            if !text.is_empty() {
                prompt.push_str(&text);
                if !text.ends_with('\n') {
                    prompt.push('\n');
                }
            }
        }
    }
    let mut blocks = vec![json!({ "type": "text", "text": prompt })];
    blocks.extend(attachments);
    Ok(PreparedAgyPrompt {
        blocks,
        has_tools: !tools.is_empty(),
        declared_tools,
        reasoning_effort,
        stream,
        include_usage: true,
    })
}

pub fn prepare_prompt_from_responses(payload: &Value) -> Result<PreparedAgyPrompt, String> {
    let stream = payload
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let tools = payload
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let reasoning_effort = payload
        .pointer("/reasoning/effort")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut prompt = String::new();
    let declared_tools = append_tool_instructions(&mut prompt, &tools);
    let mut attachments = Vec::new();

    let has_instructions = payload
        .get("instructions")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if let Some(inst) = payload
        .get("instructions")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        prompt.push_str("[instructions]\n");
        prompt.push_str(inst);
        prompt.push_str("\n\n");
    }
    match payload.get("input") {
        Some(Value::String(s)) => {
            if tools.is_empty() && !has_instructions {
                prompt.push_str(s);
            } else {
                prompt.push_str("[user]\n");
                prompt.push_str(s);
                prompt.push('\n');
            }
        }
        Some(Value::Array(items)) => {
            let is_simple_single_user = tools.is_empty()
                && !has_instructions
                && items.len() == 1
                && items[0]
                    .get("role")
                    .and_then(Value::as_str)
                    .unwrap_or("user")
                    .eq_ignore_ascii_case("user");
            if is_simple_single_user {
                let text = extract_content_and_images(
                    items[0].get("content").or(Some(&items[0])),
                    &mut attachments,
                );
                prompt.push_str(&text);
            } else {
                for (idx, item) in items.iter().enumerate() {
                    let role = item
                        .get("role")
                        .and_then(Value::as_str)
                        .unwrap_or("user");
                    let text = extract_content_and_images(
                        item.get("content").or(Some(item)),
                        &mut attachments,
                    );
                    if idx > 0 {
                        prompt.push('\n');
                    }
                    prompt.push_str(&format!("[{role}]\n"));
                    if !text.is_empty() {
                        prompt.push_str(&text);
                        if !text.ends_with('\n') {
                            prompt.push('\n');
                        }
                    }
                }
            }
        }
        _ => return Err("responses input is required".into()),
    }

    let mut blocks = vec![json!({ "type": "text", "text": prompt })];
    blocks.extend(attachments);
    Ok(PreparedAgyPrompt {
        blocks,
        has_tools: !tools.is_empty(),
        declared_tools,
        reasoning_effort,
        stream,
        include_usage: true,
    })
}

fn append_tool_instructions(prompt: &mut String, tools: &[Value]) -> Vec<String> {
    if tools.is_empty() {
        return Vec::new();
    }
    let mut names = Vec::new();
    prompt.push_str("[SYSTEM INSTRUCTION: CLIENT-SIDE TOOL CALLING]\n");
    prompt.push_str("The client application has provided the following tools:\n");
    for tool in tools {
        if let Some(name) = tool
            .pointer("/function/name")
            .or_else(|| tool.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            names.push(name.to_owned());
        }
        if let Ok(compact) = serde_json::to_string(tool) {
            prompt.push_str(&compact);
            prompt.push('\n');
        }
    }
    if !names.is_empty() {
        prompt.push_str(&format!(
            "\nCall tools by these exact names (case-sensitive): {}\n",
            names.join(", ")
        ));
    }
    prompt.push_str(
        "\nIf a client tool call is needed, reply ONLY with a JSON array inside this exact markdown code fence:\n```tool_calls\n[{\"name\": \"tool_name\", \"arguments\": {}}]\n```\nIf no tool call is needed, provide your regular assistant response without the ```tool_calls code block.\nDo not execute local commands for client tools.\n\n",
    );
    names
}

fn extract_content_and_images(content: Option<&Value>, attachments: &mut Vec<Value>) -> String {
    let Some(val) = content else {
        return String::new();
    };
    if let Some(s) = val.as_str() {
        return s.to_owned();
    }
    let Some(parts) = val.as_array() else {
        return String::new();
    };
    let mut text = String::new();
    for part in parts {
        if let Some(s) = part.as_str() {
            text.push_str(s);
            continue;
        }
        let kind = part.get("type").and_then(Value::as_str).unwrap_or_default();
        match kind {
            "text" | "input_text" | "output_text" => {
                if let Some(t) = part.get("text").and_then(Value::as_str) {
                    if !text.is_empty() {
                        text.push('\n');
                    }
                    text.push_str(t);
                }
            }
            "image_url" | "input_image" => {
                let url_str = part
                    .pointer("/image_url/url")
                    .or_else(|| part.get("image_url"))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if let Some((mime, data)) = parse_base64_data_url(url_str) {
                    attachments.push(json!({
                        "type": "image",
                        "mimeType": mime,
                        "data": data,
                    }));
                }
            }
            "image" => {
                // Anthropic image block: {source: {type: "base64", media_type, data}}
                if part.pointer("/source/type").and_then(Value::as_str) == Some("base64") {
                    if let Some(data) = part.pointer("/source/data").and_then(Value::as_str) {
                        let mime = part
                            .pointer("/source/media_type")
                            .and_then(Value::as_str)
                            .unwrap_or("image/png");
                        attachments.push(json!({
                            "type": "image",
                            "mimeType": mime,
                            "data": data,
                        }));
                    }
                }
            }
            "tool_use" => {
                if let Ok(s) = serde_json::to_string(part) {
                    text.push_str("\nTool use: ");
                    text.push_str(&s);
                }
            }
            "tool_result" => {
                let res = extract_content_and_images(part.get("content"), attachments);
                if !res.is_empty() {
                    text.push_str("\nTool result: ");
                    text.push_str(&res);
                }
            }
            _ => {}
        }
    }
    text
}

fn parse_base64_data_url(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix("data:")?;
    let (header, data) = rest.split_once(',')?;
    if !header.contains(";base64") {
        return None;
    }
    let mime = header
        .split(';')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("image/png");
    let data = data.trim();
    if data.is_empty() {
        return None;
    }
    Some((mime.to_owned(), data.to_owned()))
}

enum ToolPrefix {
    Match,
    Maybe,
    None,
}

fn tool_prefix_state(s: &str) -> ToolPrefix {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return ToolPrefix::Maybe;
    }
    let marker = "```tool_calls";
    if trimmed.starts_with(marker) || trimmed.starts_with("[{\"name\"") || trimmed.starts_with("{\"name\"") {
        return ToolPrefix::Match;
    }
    if marker.starts_with(trimmed) || "[{\"name\"".starts_with(trimmed) || "{\"name\"".starts_with(trimmed) {
        return ToolPrefix::Maybe;
    }
    ToolPrefix::None
}

pub fn extract_tool_calls(response: &str, declared: &[String]) -> Vec<AgyToolCall> {
    let trimmed = response.trim();
    let mut blocks: Vec<&str> = Vec::new();
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        blocks.push(trimmed);
    }
    // Extract ```tool_calls ... ``` fenced payloads
    let mut rest = trimmed;
    while let Some(idx) = rest.find("```tool_calls") {
        let after = &rest[idx + "```tool_calls".len()..];
        let after = after.trim_start_matches(['\r', '\n', ' ']);
        if let Some(end) = after.find("```") {
            blocks.push(after[..end].trim());
            rest = &after[end + 3..];
        } else {
            blocks.push(after.trim());
            break;
        }
    }

    for block in blocks {
        let Ok(val) = serde_json::from_str::<Value>(block) else {
            continue;
        };
        let items: Vec<&Value> = match &val {
            Value::Array(arr) => arr.iter().collect(),
            Value::Object(_) => vec![&val],
            _ => continue,
        };
        let mut calls = Vec::new();
        for (i, item) in items.into_iter().enumerate() {
            let Some(raw_name) = item
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let name = declared
                .iter()
                .find(|d| d.eq_ignore_ascii_case(raw_name))
                .cloned()
                .unwrap_or_else(|| raw_name.to_owned());
            let args = match item.get("arguments") {
                Some(Value::String(s)) => s.clone(),
                Some(other) => serde_json::to_string(other).unwrap_or_else(|_| "{}".into()),
                None => "{}".into(),
            };
            calls.push(AgyToolCall {
                id: format!("call_agy_{}_{i}", unix_millis_short()),
                name,
                arguments: args,
            });
        }
        if !calls.is_empty() {
            return calls;
        }
    }
    Vec::new()
}

fn unix_millis_short() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_agy_models_cli_output_and_acp_model_set() {
        let cli_out = "\x1b[1mAvailable Models\x1b[0m\n  * gemini-4-neon-high\tGemini 4 Neon (High)\n  - claude-opus-5-5-high  Claude Opus 5.5\n  gemini-4-carbon-medium\n";
        assert_eq!(
            parse_agy_models_cli_output(cli_out),
            vec![
                "gemini-4-neon-high",
                "claude-opus-5-5-high",
                "gemini-4-carbon-medium"
            ]
        );

        let acp_raw = json!({
            "sessionId": "sess-1",
            "configOptions": [{
                "id": "model",
                "category": "model",
                "options": [{"value": "gemini-4-neon", "name": "Gemini 4 Neon"}]
            }],
            "models": {
                "availableModels": [
                    {"modelId": "gemini-4-neon-high", "name": "Gemini 4 Neon (High)"},
                    {"modelId": "claude-opus-5-5-high", "name": "Claude Opus 5.5 (High)"}
                ]
            }
        });
        let set = parse_acp_model_set(&acp_raw);
        assert_eq!(
            set.ordered_models(),
            vec!["gemini-4-neon-high", "claude-opus-5-5-high", "gemini-4-neon"]
        );
        assert_eq!(
            choose_acp_model("gemini-4-neon", Some("high"), &set),
            "gemini-4-neon-high"
        );
    }

    #[test]
    fn extracts_oauth_url_and_code() {
        let osc = "\x1b]8;;https://accounts.google.com/o/oauth2/v2/auth?client_id=abc&state=xyz123\x07Click\x1b]8;;\x07";
        assert_eq!(
            extract_google_auth_url(osc).as_deref(),
            Some("https://accounts.google.com/o/oauth2/v2/auth?client_id=abc&state=xyz123")
        );
        assert_eq!(
            extract_oauth_code_input("https://antigravity.google/oauth-callback?code=4/0AbC&state=s").as_deref(),
            Some("4/0AbC")
        );
        assert_eq!(extract_oauth_code_input("4/0RawCode").as_deref(), Some("4/0RawCode"));
    }

    #[test]
    fn parses_agy_usage_and_tool_calls() {
        let usage_raw = br#"{"status":"SUCCESS","command":{"name":"/usage","data":{"groups":[{"name":"Gemini Models","description":"Models within this group: Gemini 4 Neon, Gemini 4 Carbon","buckets":[{"id":"gemini-5h","window":"5h","remaining_fraction":0.85,"reset_time":"2026-12-03T18:00:00Z"},{"id":"gemini-weekly","window":"weekly","remaining_fraction":0.60}]},{"name":"Claude and GPT models","description":"Models within this group: Claude Opus 5.5","buckets":[{"id":"3p-5h","window":"5h","disabled":true,"remaining_fraction":1.0},{"id":"3p-weekly","window":"weekly","remaining_fraction":0.0}]}]}}}"#;
        let report = parse_agy_usage_json(usage_raw).unwrap();
        assert_eq!(report.groups.len(), 2);
        assert_eq!(report.groups[0].key, "gemini");
        assert_eq!(report.groups[0].model_count, 2);
        assert!((report.groups[0].five_hour.as_ref().unwrap().remaining - 0.85).abs() < 1e-6);
        assert_eq!(report.groups[1].key, "claude");
        assert!(report.groups[1].five_hour.as_ref().unwrap().disabled);

        let reply = "```tool_calls\n[{\"name\":\"get_weather\",\"arguments\":{\"city\":\"Tokyo\"}}]\n```";
        let calls = extract_tool_calls(reply, &["get_weather".into()]);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].name, "get_weather");
        assert_eq!(calls[0].arguments, "{\"city\":\"Tokyo\"}");
    }

    #[test]
    fn natural_single_turn_prompt_and_eligibility_circuit_breaker() {
        let chat = json!({
            "messages": [{"role": "user", "content": "你好，介绍一下你自己"}]
        });
        let prep = prepare_prompt_from_chat(&chat).unwrap();
        assert_eq!(
            prep.blocks[0].get("text").and_then(Value::as_str),
            Some("你好，介绍一下你自己")
        );

        let err = classify_agy_error_text(
            -32000,
            "Eligibility check failed: Your current account is not eligible for Antigravity.",
        );
        assert_eq!(err.status, 403);

        let mgr = AgyCliManager::new();
        mgr.mark_failure("acct-1", 429);
        let first_wait = mgr
            .cooldowns
            .lock()
            .unwrap()
            .get("acct-1")
            .unwrap()
            .until
            .saturating_duration_since(Instant::now())
            .as_secs();
        assert!((170..=185).contains(&first_wait));
        mgr.mark_failure("acct-1", 429);
        let second_wait = mgr
            .cooldowns
            .lock()
            .unwrap()
            .get("acct-1")
            .unwrap()
            .until
            .saturating_duration_since(Instant::now())
            .as_secs();
        assert!((590..=605).contains(&second_wait));
        mgr.mark_success("acct-1");
        assert!(!mgr.cooldowns.lock().unwrap().contains_key("acct-1"));

        for _ in 0..DEFAULT_MAX_RPM_PER_ACCOUNT {
            assert!(mgr.check_rate_guard("acct-rate").is_ok());
            mgr.record_turn_hit("acct-rate");
        }
        let wait = mgr.check_rate_guard("acct-rate").unwrap_err();
        assert!((1..=60).contains(&wait.as_secs()));
    }
}
