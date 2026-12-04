//! Synchronous JMAP transport for the read-only Fastmail token.
//!
//! Two guarantees are structural, not advisory:
//!
//! * `call` refuses any method outside `READ_METHODS` *before* it touches the
//!   network, so a programming mistake cannot turn into a write request.
//! * The `apiUrl` and `downloadUrl` advertised by the session must have the
//!   same scheme, host and port as the session URL. A session response cannot
//!   redirect the bearer token to another origin.
//!
//! Every HTTP exchange is reported through [`RequestLogger`] with the method
//! name, status, byte counts and duration. URLs and tokens are never logged.

use crate::keychain::KeychainError;
use hxmail_core::store::{Store, StoreError};
use serde_json::{json, Value};
use std::cell::Cell;
use std::fmt;
use std::io::Read;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const CORE: &str = "urn:ietf:params:jmap:core";
pub const MAIL: &str = "urn:ietf:params:jmap:mail";

/// The only methods this program is allowed to send.
pub const READ_METHODS: [&str; 6] = [
    "Mailbox/get",
    "Mailbox/changes",
    "Email/query",
    "Email/get",
    "Email/changes",
    "Thread/get",
];

/// Backoff schedule, in seconds, between attempts. Seven attempts total: the
/// first request plus six retries.
pub const BACKOFF_SECONDS: [f64; 6] = [0.5, 1.0, 2.0, 4.0, 8.0, 16.0];

const ATTEMPTS: usize = 7;
const MAX_RESPONSE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("refused: {0} is not a read method")]
    WriteMethodRefused(String),
    #[error("the server refused the token")]
    Auth,
    #[error("server error: {0}")]
    Server(String),
    #[error("the server cannot calculate changes; a full reconcile is required")]
    CannotCalculateChanges,
    #[error("the anchor disappeared from the listing")]
    AnchorNotFound,
    #[error("the session advertised a different origin than the session URL")]
    HostMismatch,
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("database error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("the run was interrupted")]
    Interrupted,
    #[error("not a read-only account: {0}")]
    NotReadOnly(String),
    #[error("no token configured")]
    NoToken,
    #[error("keychain error: {0}")]
    Keychain(#[from] KeychainError),
}

/// The sync process writes one row per HTTP exchange through this trait.
pub trait RequestLogger {
    fn log_request(
        &self,
        at: i64,
        method: &str,
        status: i64,
        bytes_out: i64,
        bytes_in: i64,
        duration_ms: i64,
    );
}

impl RequestLogger for Store {
    fn log_request(
        &self,
        at: i64,
        method: &str,
        status: i64,
        bytes_out: i64,
        bytes_in: i64,
        duration_ms: i64,
    ) {
        let _ = Store::log_request(self, at, method, status, bytes_out, bytes_in, duration_ms);
    }
}

/// Session discovery fields this program uses.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub account: String,
    pub api_url: String,
    pub download_url: String,
    pub event_source_url: Option<String>,
    pub max_get: usize,
    pub is_read_only: Option<bool>,
}

/// A `(scheme, host, port)` origin, parsed without external URL crates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

impl Origin {
    pub fn parse(url: &str) -> Option<Origin> {
        let (scheme, rest) = url.split_once("://")?;
        let scheme = scheme.to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "https" => 443,
            "http" => 80,
            _ => return None,
        };
        let authority = rest.split(['/', '?', '#']).next()?;
        if authority.is_empty() || authority.contains('@') {
            return None;
        }
        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let (h, tail) = stripped.split_once(']')?;
            let port = match tail.strip_prefix(':') {
                Some(p) => p.parse().ok()?,
                None => default_port,
            };
            (h.to_ascii_lowercase(), port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            if h.contains(':') {
                return None;
            }
            (h.to_ascii_lowercase(), p.parse().ok()?)
        } else {
            (authority.to_ascii_lowercase(), default_port)
        };
        if host.is_empty() {
            return None;
        }
        Some(Origin { scheme, host, port })
    }

    fn is_loopback(&self) -> bool {
        self.host == "127.0.0.1" || self.host == "localhost" || self.host == "::1"
    }

    fn is_transport_secure(&self) -> bool {
        self.scheme == "https" || (self.scheme == "http" && self.is_loopback())
    }

    fn is_fastmail_session(&self) -> bool {
        self.scheme == "https"
            && self.port == 443
            && (self.host == "api.fastmail.com" || self.host == "jmap.fastmail.com")
    }

    pub fn is_allowed_api(&self, advertised: &Origin) -> bool {
        if !self.is_transport_secure() || !advertised.is_transport_secure() {
            return false;
        }
        if advertised == self {
            return true;
        }
        if !self.is_fastmail_session() || advertised.scheme != "https" || advertised.port != 443 {
            return false;
        }
        advertised.host == "api.fastmail.com"
            || advertised.host == "jmap.fastmail.com"
            || advertised.host.ends_with(".api.fastmail.com")
    }

    pub fn is_allowed_download(&self, advertised: &Origin) -> bool {
        if !self.is_transport_secure() || !advertised.is_transport_secure() {
            return false;
        }
        if advertised == self {
            return true;
        }
        if !self.is_fastmail_session() || advertised.scheme != "https" || advertised.port != 443 {
            return false;
        }
        advertised.host == "fastmailusercontent.com"
            || advertised.host.ends_with(".fastmailusercontent.com")
    }

    pub fn is_allowed_event_source(&self, advertised: &Origin) -> bool {
        self.is_allowed_api(advertised)
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn transport_label(err: &ureq::Error) -> String {
    // Never use `Display` here: some ureq errors embed the requested URI.
    match err {
        ureq::Error::Timeout(_) => "request timed out".to_string(),
        ureq::Error::Io(_) => "i/o error".to_string(),
        ureq::Error::HostNotFound => "host not found".to_string(),
        ureq::Error::ConnectionFailed => "connection failed".to_string(),
        ureq::Error::Protocol(_) => "protocol error".to_string(),
        ureq::Error::BodyExceedsLimit(n) => format!("response body exceeds {n} byte limit"),
        _ => "transport error".to_string(),
    }
}

pub struct JmapClient {
    session_url: String,
    token: String,
    agent: ureq::Agent,
    api_url: Option<String>,
    download_url: Option<String>,
    event_source_url: Option<String>,
    account: Option<String>,
    max_get: usize,
    sleep_fn: Box<dyn Fn(f64)>,
    logger: Option<Rc<dyn RequestLogger>>,
    http_count: Cell<u64>,
    /// Method names sent, in order. Unit tests assert this stays within
    /// `READ_METHODS`.
    pub sent: Vec<String>,
}

impl fmt::Debug for JmapClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The token is intentionally absent.
        f.debug_struct("JmapClient")
            .field("session_origin", &Origin::parse(&self.session_url))
            .field("account", &self.account)
            .field("max_get", &self.max_get)
            .field("http_count", &self.http_count.get())
            .finish()
    }
}

impl JmapClient {
    pub fn new(session_url: &str, token: &str) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .timeout_connect(Some(Duration::from_secs(10)))
            .max_redirects(0)
            .http_status_as_error(false)
            .build();
        Self {
            session_url: session_url.to_string(),
            token: token.to_string(),
            agent: config.into(),
            api_url: None,
            download_url: None,
            event_source_url: None,
            account: None,
            max_get: 500,
            sleep_fn: Box::new(|secs| std::thread::sleep(Duration::from_secs_f64(secs))),
            logger: None,
            http_count: Cell::new(0),
            sent: Vec::new(),
        }
    }

    /// Replace the sleep used between retries. Tests pass a recorder so the
    /// backoff schedule is verified without waiting.
    pub fn with_sleep(mut self, f: impl Fn(f64) + 'static) -> Self {
        self.sleep_fn = Box::new(f);
        self
    }

    pub fn with_logger(mut self, logger: Rc<dyn RequestLogger>) -> Self {
        self.logger = Some(logger);
        self
    }

    pub fn session_url(&self) -> &str {
        &self.session_url
    }

    pub fn max_get(&self) -> usize {
        self.max_get
    }

    pub fn account(&self) -> Option<&str> {
        self.account.as_deref()
    }

    pub fn api_url(&self) -> Option<&str> {
        self.api_url.as_deref()
    }

    pub fn http_count(&self) -> u64 {
        self.http_count.get()
    }

    fn log(&self, method: &str, status: u16, out: usize, inb: usize, started: Instant) {
        if let Some(logger) = &self.logger {
            logger.log_request(
                unix_now(),
                method,
                status as i64,
                out as i64,
                inb as i64,
                started.elapsed().as_millis() as i64,
            );
        }
    }

    /// GET one URL with the bearer token. Returns the HTTP status and body.
    fn get_once(&self, url: &str, method: &str) -> Result<(u16, Vec<u8>), String> {
        self.http_count.set(self.http_count.get() + 1);
        let started = Instant::now();
        let req = self
            .agent
            .get(url)
            .header("Authorization", format!("Bearer {}", self.token));
        match req.call() {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let body = resp
                    .body_mut()
                    .with_config()
                    .limit(MAX_RESPONSE_BYTES)
                    .read_to_vec()
                    .map_err(|e| {
                        self.log(method, 0, 0, 0, started);
                        transport_label(&e)
                    })?;
                self.log(method, status, 0, body.len(), started);
                Ok((status, body))
            }
            Err(e) => {
                self.log(method, 0, 0, 0, started);
                Err(transport_label(&e))
            }
        }
    }

    fn post_once(&self, url: &str, body: &[u8], method: &str) -> Result<(u16, Vec<u8>), String> {
        self.http_count.set(self.http_count.get() + 1);
        let started = Instant::now();
        let req = self
            .agent
            .post(url)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/json");
        match req.send(body) {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let bytes = resp
                    .body_mut()
                    .with_config()
                    .limit(MAX_RESPONSE_BYTES)
                    .read_to_vec()
                    .map_err(|e| {
                        self.log(method, 0, body.len(), 0, started);
                        transport_label(&e)
                    })?;
                self.log(method, status, body.len(), bytes.len(), started);
                Ok((status, bytes))
            }
            Err(e) => {
                self.log(method, 0, body.len(), 0, started);
                Err(transport_label(&e))
            }
        }
    }

    fn retry_sleep(&self, attempt: usize) {
        if let Some(delay) = BACKOFF_SECONDS.get(attempt) {
            (self.sleep_fn)(*delay);
        }
    }

    /// POST JSON with the retry policy: 429/5xx/transport retry; 401/403 stop
    /// immediately as `Auth`; other 4xx fail without retrying.
    fn post_json(&self, url: &str, body: &[u8], method: &str) -> Result<Value, SyncError> {
        let mut last = String::new();
        for attempt in 0..ATTEMPTS {
            match self.post_once(url, body, method) {
                Ok((status, bytes)) => {
                    if status == 401 || status == 403 {
                        return Err(SyncError::Auth);
                    }
                    if status == 429 || status >= 500 {
                        last = format!("HTTP {status}");
                        if attempt + 1 == ATTEMPTS {
                            break;
                        }
                        self.retry_sleep(attempt);
                        continue;
                    }
                    if !(200..300).contains(&status) {
                        return Err(SyncError::Server(format!("HTTP {status}")));
                    }
                    return serde_json::from_slice(&bytes)
                        .map_err(|_| SyncError::Protocol("the server sent invalid JSON".into()));
                }
                Err(label) => {
                    last = label;
                    if attempt + 1 == ATTEMPTS {
                        break;
                    }
                    self.retry_sleep(attempt);
                }
            }
        }
        Err(SyncError::Server(format!(
            "gave up after {ATTEMPTS} attempts: {last}"
        )))
    }

    fn get_retrying(&self, url: &str, method: &str) -> Result<Vec<u8>, SyncError> {
        let mut last = String::new();
        for attempt in 0..ATTEMPTS {
            match self.get_once(url, method) {
                Ok((status, bytes)) => {
                    if status == 401 || status == 403 {
                        return Err(SyncError::Auth);
                    }
                    if status == 429 || status >= 500 {
                        last = format!("HTTP {status}");
                        if attempt + 1 == ATTEMPTS {
                            break;
                        }
                        self.retry_sleep(attempt);
                        continue;
                    }
                    if !(200..300).contains(&status) {
                        return Err(SyncError::Server(format!("HTTP {status}")));
                    }
                    return Ok(bytes);
                }
                Err(label) => {
                    last = label;
                    if attempt + 1 == ATTEMPTS {
                        break;
                    }
                    self.retry_sleep(attempt);
                }
            }
        }
        Err(SyncError::Server(format!(
            "gave up after {ATTEMPTS} attempts: {last}"
        )))
    }

    /// Discover the session and pin every advertised endpoint to the session
    /// origin before storing any of them.
    pub fn session(&mut self) -> Result<SessionInfo, SyncError> {
        let (status, bytes) = {
            let mut last = String::new();
            let mut found: Option<(u16, Vec<u8>)> = None;
            for attempt in 0..ATTEMPTS {
                match self.get_once(&self.session_url, "GET") {
                    Ok((s, b)) => {
                        if s == 401 || s == 403 {
                            return Err(SyncError::Auth);
                        }
                        if s == 429 || s >= 500 {
                            last = format!("HTTP {s}");
                            if attempt + 1 == ATTEMPTS {
                                break;
                            }
                            self.retry_sleep(attempt);
                            continue;
                        }
                        if !(200..300).contains(&s) {
                            return Err(SyncError::Server(format!("HTTP {s}")));
                        }
                        found = Some((s, b));
                        break;
                    }
                    Err(label) => {
                        last = label;
                        if attempt + 1 == ATTEMPTS {
                            break;
                        }
                        self.retry_sleep(attempt);
                    }
                }
            }
            match found {
                Some(v) => v,
                None => {
                    return Err(SyncError::Server(format!(
                        "gave up after {ATTEMPTS} attempts: {last}"
                    )))
                }
            }
        };
        let _ = status;
        let v: Value = serde_json::from_slice(&bytes)
            .map_err(|_| SyncError::Protocol("the session response is not JSON".into()))?;

        let session_origin = Origin::parse(&self.session_url)
            .ok_or_else(|| SyncError::Protocol("invalid session URL".into()))?;
        if !session_origin.is_transport_secure() {
            return Err(SyncError::HostMismatch);
        }

        let account = v["primaryAccounts"][MAIL]
            .as_str()
            .ok_or_else(|| SyncError::Protocol("the session has no mail account".into()))?
            .to_string();
        let api_url = v["apiUrl"]
            .as_str()
            .ok_or_else(|| SyncError::Protocol("the session has no apiUrl".into()))?
            .to_string();
        let download_url = v["downloadUrl"]
            .as_str()
            .ok_or_else(|| SyncError::Protocol("the session has no downloadUrl".into()))?
            .to_string();
        match Origin::parse(&api_url) {
            Some(o) if session_origin.is_allowed_api(&o) => {}
            _ => return Err(SyncError::HostMismatch),
        }
        match Origin::parse(&download_url) {
            Some(o) if session_origin.is_allowed_download(&o) => {}
            _ => return Err(SyncError::HostMismatch),
        }
        let event_source_url = match v["eventSourceUrl"].as_str() {
            Some(s) if !s.is_empty() => {
                match Origin::parse(s) {
                    Some(o) if session_origin.is_allowed_event_source(&o) => Some(s.to_string()),
                    _ => return Err(SyncError::HostMismatch),
                }
            }
            _ => None,
        };

        let max_get = v["capabilities"][CORE]["maxObjectsInGet"]
            .as_u64()
            .unwrap_or(500)
            .clamp(1, 500) as usize;
        let is_read_only = v["accounts"][&account]["isReadOnly"].as_bool();

        self.account = Some(account.clone());
        self.api_url = Some(api_url.clone());
        self.download_url = Some(download_url.clone());
        self.event_source_url = event_source_url.clone();
        self.max_get = max_get;

        Ok(SessionInfo {
            account,
            api_url,
            download_url,
            event_source_url,
            max_get,
            is_read_only,
        })
    }

    fn method_error(&self, name: &str, args: &Value) -> SyncError {
        match args["type"].as_str().unwrap_or("unknown") {
            "cannotCalculateChanges" => SyncError::CannotCalculateChanges,
            "anchorNotFound" => SyncError::AnchorNotFound,
            other => SyncError::Server(format!("{name}: {other}")),
        }
    }

    /// Send one read method. The allowlist check happens before any HTTP.
    pub fn call(&mut self, name: &str, args: Value) -> Result<Value, SyncError> {
        if !READ_METHODS.contains(&name) {
            return Err(SyncError::WriteMethodRefused(name.to_string()));
        }
        let api = self
            .api_url
            .clone()
            .ok_or_else(|| SyncError::Protocol("session not discovered".into()))?;
        let account = self
            .account
            .clone()
            .ok_or_else(|| SyncError::Protocol("session not discovered".into()))?;

        let mut args = args;
        if let Value::Object(map) = &mut args {
            map.insert("accountId".into(), Value::String(account));
        }
        let payload = json!({
            "using": [CORE, MAIL],
            "methodCalls": [[name, args, "c"]],
        });
        let body = serde_json::to_vec(&payload)?;
        self.sent.push(name.to_string());
        let out = self.post_json(&api, &body, name)?;
        let responses = out["methodResponses"]
            .as_array()
            .ok_or_else(|| SyncError::Protocol("response has no methodResponses".into()))?;
        let first = responses
            .first()
            .ok_or_else(|| SyncError::Protocol("empty methodResponses".into()))?;
        let rname = first[0].as_str().unwrap_or("");
        if rname == "error" {
            return Err(self.method_error(name, &first[1]));
        }
        Ok(first[1].clone())
    }

    /// Verify that the account is read-only and that the server rejects a
    /// no-op `Email/set`. This is the only place a write-shaped method is
    /// built, and it is never reachable from `call`.
    pub fn verify_readonly_server(&mut self) -> Result<(), SyncError> {
        let session = self.session()?;
        if session.is_read_only == Some(false) {
            return Err(SyncError::NotReadOnly(
                "the account reports isReadOnly=false".into(),
            ));
        }
        let api = session.api_url;
        let account = session.account;
        let payload = json!({
            "using": [CORE, MAIL],
            "methodCalls": [["Email/set", {"accountId": account}, "c"]],
        });
        let body = serde_json::to_vec(&payload)?;
        let (status, bytes) = self
            .post_once(&api, &body, "verify-readonly")
            .map_err(SyncError::Server)?;
        if status == 401 {
            return Err(SyncError::Auth);
        }
        if status == 403 {
            if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                if v.get("type").and_then(|t| t.as_str()).is_some() {
                    return Ok(());
                }
            }
            return Err(SyncError::Server("HTTP 403 (non-JMAP response)".into()));
        }
        if !(200..300).contains(&status) {
            return Err(SyncError::Server(format!("HTTP {status}")));
        }
        let v: Value = serde_json::from_slice(&bytes)
            .map_err(|_| SyncError::Protocol("verify response is not JSON".into()))?;
        let first = v["methodResponses"]
            .as_array()
            .and_then(|a| a.first())
            .ok_or_else(|| SyncError::Protocol("verify response has no methodResponses".into()))?;
        if first[0].as_str() == Some("error")
            && matches!(
                first[1]["type"].as_str(),
                Some("accountReadOnly" | "forbidden")
            )
        {
            return Ok(());
        }
        Err(SyncError::NotReadOnly(
            "the server accepted a no-op Email/set".into(),
        ))
    }

    /// Verify that the token authenticates, session origins match policy, and a
    /// read-only `Mailbox/get` call succeeds (works for both read-only and
    /// read-write tokens without sending any write method).
    pub fn verify_session_read(&mut self) -> Result<SessionInfo, SyncError> {
        let session = self.session()?;
        let _ = self.call(
            "Mailbox/get",
            json!({ "accountId": session.account, "ids": [] }),
        )?;
        Ok(session)
    }

    /// Download a blob through the pinned download template.
    pub fn download(&self, blob_id: &str, name: &str) -> Result<Vec<u8>, SyncError> {
        let template = self
            .download_url
            .as_ref()
            .ok_or_else(|| SyncError::Protocol("session not discovered".into()))?;
        let account = self
            .account
            .as_ref()
            .ok_or_else(|| SyncError::Protocol("session not discovered".into()))?;
        let url = template
            .replace("{accountId}", &encode_segment(account))
            .replace("{blobId}", &encode_segment(blob_id))
            .replace("{name}", &encode_segment(name))
            .replace("{type}", &encode_segment("application/octet-stream"));
        // The template was pinned at session time; verify again so a corrupt
        // template cannot leak the token even if the session changed.
        let template_origin = Origin::parse(template)
            .ok_or_else(|| SyncError::Protocol("invalid download URL".into()))?;
        let origin = Origin::parse(&url)
            .ok_or_else(|| SyncError::Protocol("invalid download URL".into()))?;
        let session_origin = Origin::parse(&self.session_url)
            .ok_or_else(|| SyncError::Protocol("invalid session URL".into()))?;
        if origin != template_origin || !session_origin.is_allowed_download(&origin) {
            return Err(SyncError::HostMismatch);
        }
        self.get_retrying(&url, "download")
    }

    pub fn token(&self) -> &str {
        &self.token
    }
}

#[derive(Debug)]
pub enum StreamConnectError {
    Auth,
    NoContent,
    NotSupported(u16),
    HostMismatch,
    Protocol(String),
    Transport(String),
}

/// Thread-safe handle to cancel a blocked [`EventStream`] read by shutting down
/// its dedicated `ureq::Agent`.
#[derive(Clone)]
pub struct EventStreamHandle {
    agent: ureq::Agent,
}

impl EventStreamHandle {
    pub fn cancel(&self) {
        self.agent.clone().shutdown();
    }
}

/// Streaming RFC 8620 §7.3 EventSource connection over a dedicated, disposable
/// `ureq::Agent` (never shared with polling calls).
pub struct EventStream {
    handle: EventStreamHandle,
    reader: Box<dyn Read + Send>,
}

impl EventStream {
    pub fn connect(
        session_url: &str,
        template: &str,
        token: &str,
        types: &[&str],
        ping_secs: u64,
        last_event_id: Option<&str>,
        idle_timeout: Duration,
        max_stream_age: Option<Duration>,
    ) -> Result<Self, StreamConnectError> {
        let session_origin = Origin::parse(session_url)
            .ok_or_else(|| StreamConnectError::Protocol("invalid session URL".into()))?;
        if !session_origin.is_transport_secure() {
            return Err(StreamConnectError::HostMismatch);
        }

        let mut current_url = expand_event_source_url(template, types, "no", ping_secs)
            .map_err(|e| match e {
                SyncError::HostMismatch => StreamConnectError::HostMismatch,
                SyncError::Protocol(s) => StreamConnectError::Protocol(s),
                other => StreamConnectError::Protocol(other.to_string()),
            })?;

        let mut current_origin = Origin::parse(&current_url)
            .ok_or_else(|| StreamConnectError::Protocol("invalid eventSourceUrl".into()))?;
        if !session_origin.is_allowed_event_source(&current_origin) {
            return Err(StreamConnectError::HostMismatch);
        }

        let config = ureq::Agent::config_builder()
            .timeout_global(None)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_per_read(Some(idle_timeout))
            .timeout_recv_body(max_stream_age)
            .https_only(!session_origin.is_loopback())
            .max_redirects(0)
            .http_status_as_error(false)
            .build();
        let agent = ureq::Agent::new_with_config(config);
        let auth = format!("Bearer {token}");

        for _hop in 0..=3 {
            let mut req = agent
                .get(&current_url)
                .header("Authorization", &auth)
                .header("Accept", "text/event-stream")
                .header("Cache-Control", "no-cache")
                .header("Accept-Encoding", "identity");
            if let Some(id) = last_event_id {
                if !id.is_empty() && !id.contains(['\r', '\n', '\0']) {
                    req = req.header("Last-Event-ID", id);
                }
            }
            let resp = req.call().map_err(|e| {
                agent.clone().shutdown();
                StreamConnectError::Transport(transport_label(&e))
            })?;
            let status = resp.status().as_u16();
            if status == 401 || status == 403 {
                agent.clone().shutdown();
                return Err(StreamConnectError::Auth);
            }
            if status == 204 {
                agent.clone().shutdown();
                return Err(StreamConnectError::NoContent);
            }
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) else {
                    agent.clone().shutdown();
                    return Err(StreamConnectError::Protocol("redirect without Location".into()));
                };
                let next_url = resolve_redirect_url(&current_url, loc)
                    .ok_or_else(|| {
                        agent.clone().shutdown();
                        StreamConnectError::Protocol("invalid redirect Location".into())
                    })?;
                let next_origin = Origin::parse(&next_url).ok_or_else(|| {
                    agent.clone().shutdown();
                    StreamConnectError::HostMismatch
                })?;
                if !session_origin.is_allowed_event_source(&next_origin)
                    || (next_origin != current_origin && !session_origin.is_fastmail_session())
                {
                    agent.clone().shutdown();
                    return Err(StreamConnectError::HostMismatch);
                }
                current_url = next_url;
                current_origin = next_origin;
                continue;
            }
            if status == 404 || status == 405 || status == 501 {
                agent.clone().shutdown();
                return Err(StreamConnectError::NotSupported(status));
            }
            if status != 200 {
                agent.clone().shutdown();
                return Err(StreamConnectError::Transport(format!("HTTP {status}")));
            }
            let ct = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let media_type = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            if media_type != "text/event-stream" {
                agent.clone().shutdown();
                return Err(StreamConnectError::Protocol(format!(
                    "unexpected event stream Content-Type: {media_type}"
                )));
            }
            let reader = resp.into_body().into_reader();
            return Ok(Self {
                handle: EventStreamHandle { agent },
                reader: Box::new(reader),
            });
        }

        agent.shutdown();
        Err(StreamConnectError::Protocol("too many redirects on eventSourceUrl".into()))
    }

    pub fn handle(&self) -> EventStreamHandle {
        self.handle.clone()
    }

    pub fn read_chunk(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reader.read(buf)
    }

    pub fn cancel(&self) {
        self.handle.cancel();
    }
}

impl Drop for EventStream {
    fn drop(&mut self) {
        self.handle.cancel();
    }
}

/// Expand an RFC 8620 §7.3 `eventSourceUrl` template (or append query params
/// when the server omits `{types}`/`{closeafter}`/`{ping}` placeholders, as Fastmail does).
pub fn expand_event_source_url(
    template: &str,
    types: &[&str],
    closeafter: &str,
    ping_secs: u64,
) -> Result<String, SyncError> {
    let template_origin = Origin::parse(template)
        .ok_or_else(|| SyncError::Protocol("invalid eventSourceUrl".into()))?;
    let types_val: String = types
        .iter()
        .map(|t| encode_segment(t))
        .collect::<Vec<_>>()
        .join(",");
    let close_val = encode_segment(closeafter);
    let ping_val = ping_secs.to_string();

    let has_all_rfc_vars = template.contains("{types}")
        && template.contains("{closeafter}")
        && template.contains("{ping}");
    let has_any_vars = template.contains("{types}")
        || template.contains("{closeafter}")
        || template.contains("{ping}");

    let url = if has_all_rfc_vars {
        template
            .replace("{types}", &types_val)
            .replace("{closeafter}", &close_val)
            .replace("{ping}", &ping_val)
    } else if has_any_vars {
        return Err(SyncError::Protocol(
            "eventSourceUrl template missing required RFC 8620 §7.3 variables".into(),
        ));
    } else {
        // Explicit compatibility fallback for providers (e.g. Fastmail) that
        // advertise an untemplated eventSourceUrl without {types}/{closeafter}/{ping}.
        append_compat_event_query(template, &types_val, &close_val, &ping_val)
    };

    if url.contains('{') || url.contains('}') {
        return Err(SyncError::Protocol(
            "eventSourceUrl contains unexpanded template variables".into(),
        ));
    }
    let expanded_origin = Origin::parse(&url)
        .ok_or_else(|| SyncError::Protocol("invalid expanded eventSourceUrl".into()))?;
    if expanded_origin != template_origin {
        return Err(SyncError::HostMismatch);
    }
    Ok(url)
}

fn append_compat_event_query(
    base_url: &str,
    types_val: &str,
    close_val: &str,
    ping_val: &str,
) -> String {
    let sep = if base_url.contains('?') { '&' } else { '?' };
    format!("{base_url}{sep}types={types_val}&closeafter={close_val}&ping={ping_val}")
}

fn resolve_redirect_url(base: &str, loc: &str) -> Option<String> {
    if loc.starts_with("https://") || loc.starts_with("http://") {
        return Some(loc.to_string());
    }
    let (scheme, rest) = base.split_once("://")?;
    let (authority, path_and_query) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if loc.starts_with('/') {
        return Some(format!("{scheme}://{authority}{loc}"));
    }
    if loc.starts_with('?') {
        let path = path_and_query.split(['?', '#']).next().unwrap_or("/");
        return Some(format!("{scheme}://{authority}{path}{loc}"));
    }
    let base_path = path_and_query.split(['?', '#']).next().unwrap_or("/");
    let dir = match base_path.rfind('/') {
        Some(idx) => &base_path[..=idx],
        None => "/",
    };
    Some(format!("{scheme}://{authority}{dir}{loc}"))
}

fn encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_pins_scheme_host_and_port() {
        assert_eq!(
            Origin::parse("https://api.fastmail.com/jmap/session"),
            Some(Origin {
                scheme: "https".into(),
                host: "api.fastmail.com".into(),
                port: 443
            })
        );
        assert_eq!(
            Origin::parse("http://127.0.0.1:8080/x"),
            Some(Origin {
                scheme: "http".into(),
                host: "127.0.0.1".into(),
                port: 8080
            })
        );
        assert_ne!(
            Origin::parse("https://api.fastmail.com/x"),
            Origin::parse("http://api.fastmail.com/x")
        );
        assert_eq!(Origin::parse("file:///etc/passwd"), None);
        assert_eq!(Origin::parse("https://user:pw@host/x"), None);
    }

    #[test]
    fn write_methods_are_refused_before_any_network_call() {
        let mut c = JmapClient::new("http://127.0.0.1:1/jmap/session", "t");
        let err = c.call("Email/set", json!({})).unwrap_err();
        assert!(matches!(err, SyncError::WriteMethodRefused(_)));
        assert_eq!(c.http_count(), 0);
        assert!(c.sent.is_empty());
    }

    #[test]
    fn fastmail_origin_pinning_allows_fastmailusercontent_and_rejects_spoofs() {
        let session = Origin::parse("https://api.fastmail.com/jmap/session").unwrap();
        let api_same = Origin::parse("https://api.fastmail.com/jmap/api/").unwrap();
        let api_regional = Origin::parse("https://phl.api.fastmail.com/jmap/api/").unwrap();
        let dl_cdn = Origin::parse("https://www.fastmailusercontent.com/jmap/download/a/b/c").unwrap();
        let dl_regional = Origin::parse("https://phl-www.fastmailusercontent.com/jmap/download/a/b/c").unwrap();
        assert!(session.is_allowed_api(&api_same));
        assert!(session.is_allowed_api(&api_regional));
        assert!(session.is_allowed_download(&dl_cdn));
        assert!(session.is_allowed_download(&dl_regional));

        // Reject HTTP downgrade, non-443 port, suffix spoofing, and third-party origins
        let dl_http = Origin::parse("http://www.fastmailusercontent.com/jmap/download/a/b/c").unwrap();
        let dl_port = Origin::parse("https://www.fastmailusercontent.com:8443/jmap/download/a/b/c").unwrap();
        let dl_spoof = Origin::parse("https://evilfastmailusercontent.com/jmap/download/a/b/c").unwrap();
        let dl_other = Origin::parse("https://evil.example/jmap/download/a/b/c").unwrap();
        assert!(!session.is_allowed_download(&dl_http));
        assert!(!session.is_allowed_download(&dl_port));
        assert!(!session.is_allowed_download(&dl_spoof));
        assert!(!session.is_allowed_download(&dl_other));
        assert!(!session.is_allowed_api(&dl_cdn));

        // Local/mock sessions must never accept external Fastmail origins
        let local = Origin::parse("http://127.0.0.1:8080/jmap/session").unwrap();
        assert!(!local.is_allowed_download(&dl_cdn));
        assert!(!local.is_allowed_api(&api_regional));
    }
}
