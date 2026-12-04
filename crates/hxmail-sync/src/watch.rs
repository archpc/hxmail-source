//! Event-driven JMAP RFC 8620 §7.3 SSE watch coordinator.
//!
//! Architecture:
//! - One `Engine` + `JmapClient` + `Store` owned by the coordinator thread
//!   (no duplicate sync machinery, single-flight by construction).
//! - One dedicated SSE reader thread using a disposable `ureq::Agent`
//!   (`timeout_per_read`, `Accept-Encoding: identity`, `agent.shutdown()` cancel).
//! - Bounded O(1) `Mutex<WakeShared> + Condvar` signaling (coalesces bursts,
//!   never queues unbounded events).
//! - Subscription-before-catchup ordering with preserved pending invalidations.
//! - `SyncFileLock` acquired ONLY during active sync passes so external
//!   one-shot `hxmail-sync run` invocations can interleave cleanly.
//! - Sleep/wake detection via `CLOCK_UPTIME_RAW` (Darwin) / `CLOCK_UPTIME`
//!   (FreeBSD) vs `CLOCK_MONOTONIC` divergence.

use crate::engine::{Engine, RunSummary};
use crate::jmap::{EventStream, EventStreamHandle, SessionInfo, StreamConnectError, SyncError};
use crate::sse::{parse_ping_interval, parse_state_change, SseParser};
use std::fs::OpenOptions;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct WatchConfig {
    pub ping_secs: u64,
    pub poll_fallback_secs: u64,
    pub debounce_ms: u64,
    pub max_backoff_secs: u64,
    pub sse_fail_threshold: u32,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            ping_secs: 60,
            poll_fallback_secs: 300,
            debounce_ms: 150,
            max_backoff_secs: 60,
            sse_fail_threshold: 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEndReason {
    Closed,
    IdleTimeout,
    PingIntervalAdjusted,
    ParseError,
    Cancelled,
}

struct WakeShared {
    stop: bool,
    generation: u64,
    dirty_email: bool,
    dirty_mailbox: bool,
    force_sync: bool,
    reconcile_missed: bool,
    latest_email_state: Option<String>,
    latest_mailbox_state: Option<String>,
    server_ping_secs: Option<u64>,
    stream_connected: bool,
    stream_ended: Option<StreamEndReason>,
    stream_connect_err: Option<ConnectOutcome>,
    active_stream: Option<EventStreamHandle>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectOutcome {
    Auth,
    NoContent,
    NotSupported,
    HostMismatch,
    Transient,
}

#[derive(Clone)]
pub struct WatchHandle {
    inner: Arc<(Mutex<WakeShared>, Condvar)>,
}

impl WatchHandle {
    pub fn stop(&self) {
        let (lock, cvar) = &*self.inner;
        let mut g = lock.lock().unwrap();
        g.stop = true;
        if let Some(ref h) = g.active_stream {
            h.cancel();
        }
        cvar.notify_all();
    }

    pub fn trigger_sync(&self) {
        let (lock, cvar) = &*self.inner;
        let mut g = lock.lock().unwrap();
        g.force_sync = true;
        g.generation = g.generation.wrapping_add(1);
        cvar.notify_all();
    }
}

pub fn make_watch_handle() -> WatchHandle {
    WatchHandle {
        inner: Arc::new((
            Mutex::new(WakeShared {
                stop: false,
                generation: 0,
                dirty_email: false,
                dirty_mailbox: false,
                force_sync: false,
                reconcile_missed: false,
                latest_email_state: None,
                latest_mailbox_state: None,
                server_ping_secs: None,
                stream_connected: false,
                stream_ended: None,
                stream_connect_err: None,
                active_stream: None,
            }),
            Condvar::new(),
        )),
    }
}

/// Canonicalize the lock path (`realpath` of parent + filename) and acquire
/// `flock(LOCK_EX | LOCK_NB)` with `O_NOFOLLOW`.
pub fn acquire_sync_lock(db_path: &Path) -> Result<Option<std::fs::File>, SyncError> {
    let lock_path = canonical_lock_path(db_path);
    if let Some(parent) = lock_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| SyncError::Protocol(format!("cannot create lock dir: {e}")))?;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    let file = opts
        .open(&lock_path)
        .map_err(|e| SyncError::Protocol(format!("cannot open sync lock: {e}")))?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Ok(None);
        }
        return Err(SyncError::Protocol(format!("flock failed: {err}")));
    }
    Ok(Some(file))
}

pub fn canonical_lock_path(db_path: &Path) -> PathBuf {
    let parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_parent = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    let name = db_path
        .file_name()
        .map(|n| format!("{}.sync.lock", n.to_string_lossy()))
        .unwrap_or_else(|| "mail.db.sync.lock".to_string());
    canon_parent.join(name)
}

#[cfg(target_os = "macos")]
fn set_thread_qos_background() {
    unsafe {
        // QOS_CLASS_BACKGROUND = 0x09
        let _ = libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_BACKGROUND, 0);
    }
}

#[cfg(not(target_os = "macos"))]
fn set_thread_qos_background() {}

#[cfg(target_os = "macos")]
fn set_thread_qos_utility() {
    unsafe {
        let _ = libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_UTILITY, 0);
    }
}

#[cfg(not(target_os = "macos"))]
fn set_thread_qos_utility() {}

/// Monotonic seconds INCLUDING suspend (`CLOCK_MONOTONIC` on Darwin and FreeBSD).
fn monotonic_incl_sleep_secs() -> Option<f64> {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc == 0 {
        Some(ts.tv_sec as f64 + ts.tv_nsec as f64 / 1_000_000_000.0)
    } else {
        None
    }
}

/// Awake-only monotonic seconds (`CLOCK_UPTIME_RAW` on macOS, `CLOCK_UPTIME` on FreeBSD).
fn awake_uptime_secs() -> Option<f64> {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    #[cfg(target_os = "macos")]
    let clk = libc::CLOCK_UPTIME_RAW;
    #[cfg(target_os = "freebsd")]
    let clk = libc::CLOCK_UPTIME;
    #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
    let clk = libc::CLOCK_MONOTONIC;

    let rc = unsafe { libc::clock_gettime(clk, &mut ts) };
    if rc == 0 {
        Some(ts.tv_sec as f64 + ts.tv_nsec as f64 / 1_000_000_000.0)
    } else {
        None
    }
}

fn emit_watch_status(phase: &str, detail: &str) {
    let line = serde_json::json!({
        "phase": phase,
        "detail": detail,
        "done": 0,
        "total": Option::<usize>::None,
    });
    eprintln!("@@progress {line}");
}

fn backoff_with_jitter(attempt: u32, max_secs: u64) -> Duration {
    let exp = 1u64.checked_shl(attempt.min(10)).unwrap_or(max_secs);
    let base = exp.min(max_secs) as f64;
    // Deterministic +/-15% jitter from low bits of monotonic nanoseconds (no rand crate).
    let nanos = Instant::now().elapsed().subsec_nanos() as u64;
    let frac = ((nanos % 31) as f64 - 15.0) / 100.0; // [-0.15, +0.15]
    Duration::from_secs_f64((base * (1.0 + frac)).max(0.5))
}

/// Run the event-driven JMAP SSE watch loop until `handle.stop()` is called
/// or a fatal auth/origin error occurs.
pub fn run_watch(
    engine: &mut Engine,
    db_path: &Path,
    cfg: WatchConfig,
    handle: WatchHandle,
    progress_enabled: bool,
) -> Result<(), SyncError> {
    set_thread_qos_utility();

    let session_url = engine.client.session_url().to_string();
    let token = engine.client.token().to_string();

    if progress_enabled {
        emit_watch_status("watch", "discovering JMAP session");
    }
    let mut session = engine.refresh_session()?;
    let mut last_session_at = Instant::now();
    let mut last_event_id: Option<String> = None;
    let mut min_retry_ms: u64 = 0;
    let mut sse_failures: u32 = 0;
    let mut polling_fallback = session.event_source_url.is_none();

    // Subscription-before-catchup: start SSE stream BEFORE initial sync pass
    // so any StateChange occurring during catch-up sets dirty_* and triggers a
    // clean follow-up pass.
    let mut reader_join: Option<std::thread::JoinHandle<(Option<String>, u64)>> = None;
    let mut stream_started_at = Instant::now();
    if let Some(ref es_url) = session.event_source_url {
        reader_join = Some(spawn_sse_reader(
            session_url.clone(),
            es_url.clone(),
            token.clone(),
            session.account.clone(),
            last_event_id.clone(),
            cfg.clone(),
            handle.clone(),
        ));
        wait_for_stream_connect_or_stop(&handle, Duration::from_secs(5));
    }

    // Initial catch-up sync pass.
    if !is_stopped(&handle) {
        let _ = run_locked_pass(engine, db_path, &session, &handle);
    }

    let mut last_mono = monotonic_incl_sleep_secs();
    let mut last_awake = awake_uptime_secs();

    loop {
        if is_stopped(&handle) {
            break;
        }

        // Detect sleep/wake via CLOCK_MONOTONIC (ticks in sleep) vs awake-only
        // clock divergence (>15s).
        if let (Some(prev_m), Some(cur_m), Some(prev_up), Some(cur_up)) = (
            last_mono,
            monotonic_incl_sleep_secs(),
            last_awake,
            awake_uptime_secs(),
        ) {
            last_mono = Some(cur_m);
            last_awake = Some(cur_up);
            if (cur_m - prev_m) - (cur_up - prev_up) > 15.0 {
                if progress_enabled {
                    emit_watch_status("wake", "sleep/wake detected; reconciling");
                }
                let (lock, _) = &*handle.inner;
                {
                    let mut g = lock.lock().unwrap();
                    g.reconcile_missed = true;
                    if let Some(ref h) = g.active_stream {
                        h.cancel();
                    }
                }
            }
        }

        // Handle stream end or connection failure.
        let mut need_reconnect = false;
        let mut connect_err: Option<ConnectOutcome> = None;
        let mut ended_reason: Option<StreamEndReason> = None;
        {
            let (lock, _) = &*handle.inner;
            let mut g = lock.lock().unwrap();
            if let Some(err) = g.stream_connect_err.take() {
                connect_err = Some(err);
                need_reconnect = true;
            } else if let Some(reason) = g.stream_ended.take() {
                ended_reason = Some(reason);
                g.reconcile_missed = true;
                need_reconnect = true;
            }
        }

        if let Some(join) = reader_join.take() {
            if need_reconnect || is_stopped(&handle) {
                if let Ok((saved_id, retry_ms)) = join.join() {
                    if saved_id.is_some() {
                        last_event_id = saved_id;
                    }
                    min_retry_ms = retry_ms;
                }
            } else {
                reader_join = Some(join);
            }
        }

        if is_stopped(&handle) {
            break;
        }

        if let Some(reason) = ended_reason {
            if matches!(reason, StreamEndReason::PingIntervalAdjusted) {
                // Server clamped ping higher than our initial timeout_per_read;
                // reconnect immediately with the updated interval without penalty.
            } else {
                let short_lived = stream_started_at.elapsed() < Duration::from_secs(5);
                if matches!(reason, StreamEndReason::ParseError) || short_lived {
                    sse_failures = sse_failures.saturating_add(1);
                    if sse_failures >= cfg.sse_fail_threshold {
                        polling_fallback = true;
                        if progress_enabled {
                            emit_watch_status("watch", "SSE unstable; polling fallback");
                        }
                    } else {
                        let wait = backoff_with_jitter(sse_failures - 1, cfg.max_backoff_secs)
                            .max(Duration::from_millis(min_retry_ms));
                        wait_timeout_or_stop(&handle, wait);
                    }
                } else if min_retry_ms > 0 && !matches!(reason, StreamEndReason::Cancelled) {
                    wait_timeout_or_stop(&handle, Duration::from_millis(min_retry_ms));
                }
            }
        }

        if let Some(err) = connect_err {
            match err {
                ConnectOutcome::Auth => return Err(SyncError::Auth),
                ConnectOutcome::HostMismatch => return Err(SyncError::HostMismatch),
                ConnectOutcome::NoContent | ConnectOutcome::NotSupported => {
                    polling_fallback = true;
                    if progress_enabled {
                        emit_watch_status("watch", "SSE unsupported; polling fallback");
                    }
                }
                ConnectOutcome::Transient => {
                    sse_failures = sse_failures.saturating_add(1);
                    if sse_failures >= cfg.sse_fail_threshold {
                        polling_fallback = true;
                        if progress_enabled {
                            emit_watch_status("watch", "SSE degraded; polling fallback");
                        }
                    } else {
                        let wait = backoff_with_jitter(sse_failures - 1, cfg.max_backoff_secs)
                            .max(Duration::from_millis(min_retry_ms));
                        if progress_enabled {
                            emit_watch_status(
                                "backoff",
                                &format!("reconnecting SSE in {:.1}s", wait.as_secs_f64()),
                            );
                        }
                        wait_timeout_or_stop(&handle, wait);
                    }
                }
            }
        }

        if is_stopped(&handle) {
            break;
        }

        // Reconnect SSE if needed and not in polling fallback.
        if !polling_fallback && reader_join.is_none() {
            if last_session_at.elapsed() >= Duration::from_secs(30 * 60) {
                if let Ok(new_sess) = engine.refresh_session() {
                    session = new_sess;
                    last_session_at = Instant::now();
                }
            }
            if let Some(ref es_url) = session.event_source_url {
                stream_started_at = Instant::now();
                reader_join = Some(spawn_sse_reader(
                    session_url.clone(),
                    es_url.clone(),
                    token.clone(),
                    session.account.clone(),
                    last_event_id.clone(),
                    cfg.clone(),
                    handle.clone(),
                ));
                wait_for_stream_connect_or_stop(&handle, Duration::from_secs(5));
                let connected = {
                    let (lock, _) = &*handle.inner;
                    lock.lock().unwrap().stream_connected
                };
                if connected {
                    sse_failures = 0;
                }
            } else {
                polling_fallback = true;
            }
        }

        // Check if we have pending work to sync.
        let (should_sync, debounce_needed) = {
            let (lock, _) = &*handle.inner;
            let g = lock.lock().unwrap();
            let dirty = g.dirty_email || g.dirty_mailbox;
            (
                g.force_sync || g.reconcile_missed || dirty,
                dirty && !g.force_sync && !g.reconcile_missed,
            )
        };

        if should_sync {
            if debounce_needed && cfg.debounce_ms > 0 {
                wait_timeout_or_stop(&handle, Duration::from_millis(cfg.debounce_ms));
                if is_stopped(&handle) {
                    break;
                }
            }
            match run_locked_pass(engine, db_path, &session, &handle) {
                Ok(Some(_summary)) => {
                    sse_failures = 0;
                }
                Ok(None) => {} // skipped no-op or lock busy
                Err(SyncError::Auth) => return Err(SyncError::Auth),
                Err(SyncError::HostMismatch) => return Err(SyncError::HostMismatch),
                Err(e) => {
                    if progress_enabled {
                        emit_watch_status("error", &e.to_string());
                    }
                }
            }
            continue;
        }

        // Idle wait: kernel-blocked on Condvar (0 CPU, 0 wakeups until event,
        // signal, or polling fallback interval).
        let (lock, cvar) = &*handle.inner;
        let mut g = lock.lock().unwrap();
        if g.stop
            || g.force_sync
            || g.reconcile_missed
            || g.dirty_email
            || g.dirty_mailbox
            || g.stream_ended.is_some()
            || g.stream_connect_err.is_some()
        {
            continue;
        }
        if polling_fallback {
            let wait = Duration::from_secs(cfg.poll_fallback_secs.max(5));
            let (guard, res) = cvar.wait_timeout(g, wait).unwrap();
            g = guard;
            if res.timed_out() && !g.stop {
                g.force_sync = true;
                // Periodically re-probe session to recover from polling fallback.
                if last_session_at.elapsed() >= Duration::from_secs(30 * 60) {
                    drop(g);
                    if let Ok(new_sess) = engine.refresh_session() {
                        session = new_sess;
                        last_session_at = Instant::now();
                        if session.event_source_url.is_some() {
                            polling_fallback = false;
                            sse_failures = 0;
                        }
                    }
                }
            }
        } else {
            let _g = cvar.wait(g).unwrap();
        }
    }

    if let Some(join) = reader_join {
        let _ = join.join();
    }
    Ok(())
}

fn is_stopped(handle: &WatchHandle) -> bool {
    let (lock, _) = &*handle.inner;
    lock.lock().unwrap().stop
}

fn wait_timeout_or_stop(handle: &WatchHandle, dur: Duration) {
    let (lock, cvar) = &*handle.inner;
    let g = lock.lock().unwrap();
    if g.stop {
        return;
    }
    let _ = cvar.wait_timeout(g, dur);
}

fn wait_for_stream_connect_or_stop(handle: &WatchHandle, dur: Duration) {
    let (lock, cvar) = &*handle.inner;
    let mut g = lock.lock().unwrap();
    let deadline = Instant::now() + dur;
    while !g.stop && !g.stream_connected && g.stream_connect_err.is_none() {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        let (guard, _) = cvar.wait_timeout(g, rem).unwrap();
        g = guard;
    }
}

fn run_locked_pass(
    engine: &mut Engine,
    db_path: &Path,
    session: &SessionInfo,
    handle: &WatchHandle,
) -> Result<Option<RunSummary>, SyncError> {
    // Snapshot and clear pending flags BEFORE running so any StateChange arriving
    // during the pass sets dirty_* again for a follow-up pass.
    let (force, reconcile_missed, adv_email, adv_mailbox) = {
        let (lock, _) = &*handle.inner;
        let mut g = lock.lock().unwrap();
        let tup = (
            g.force_sync,
            g.reconcile_missed,
            g.latest_email_state.clone(),
            g.latest_mailbox_state.clone(),
        );
        g.force_sync = false;
        g.reconcile_missed = false;
        g.dirty_email = false;
        g.dirty_mailbox = false;
        tup
    };

    // Acquire SyncFileLock only for this pass; if another process holds it,
    // sleep on the Condvar (wakeable by stop/signal) rather than tight-looping.
    let _lock_file = match acquire_sync_lock(db_path)? {
        Some(f) => f,
        None => {
            wait_timeout_or_stop(handle, Duration::from_millis(500));
            let (lock, _) = &*handle.inner;
            let mut g = lock.lock().unwrap();
            g.reconcile_missed = true;
            return Ok(None);
        }
    };

    // Reload committed SQLite sync_state under lock; skip no-op if StateChange matches local state.
    if !force && !reconcile_missed {
        let local_email = engine.current_state("Email")?;
        let local_mb = engine.current_state("Mailbox")?;
        let pending_fetch = engine.has_pending_fetch_requests()?;
        let email_matches = match (&adv_email, &local_email) {
            (Some(a), Some(b)) => a == b,
            (None, _) => true,
            _ => false,
        };
        let mb_matches = match (&adv_mailbox, &local_mb) {
            (Some(a), Some(b)) => a == b,
            (None, _) => true,
            _ => false,
        };
        if email_matches && mb_matches && !pending_fetch {
            return Ok(None);
        }
    }

    let summary = engine.run_with_session(session)?;
    Ok(Some(summary))
}

fn spawn_sse_reader(
    session_url: String,
    es_url: String,
    token: String,
    account_id: String,
    last_event_id: Option<String>,
    cfg: WatchConfig,
    handle: WatchHandle,
) -> std::thread::JoinHandle<(Option<String>, u64)> {
    std::thread::Builder::new()
        .name("hxmail-sse-reader".into())
        .spawn(move || {
            set_thread_qos_background();
            let effective_ping = {
                let (lock, _) = &*handle.inner;
                lock.lock()
                    .unwrap()
                    .server_ping_secs
                    .unwrap_or(cfg.ping_secs)
            };
            let idle_timeout = Duration::from_secs(effective_ping.saturating_mul(2).clamp(30, 620));
            let mut stream = match EventStream::connect(
                &session_url,
                &es_url,
                &token,
                &["Email", "Mailbox"],
                cfg.ping_secs,
                last_event_id.as_deref(),
                idle_timeout,
                None,
            ) {
                Ok(s) => s,
                Err(err) => {
                    let outcome = match err {
                        StreamConnectError::Auth => ConnectOutcome::Auth,
                        StreamConnectError::NoContent => ConnectOutcome::NoContent,
                        StreamConnectError::NotSupported(_) => ConnectOutcome::NotSupported,
                        StreamConnectError::HostMismatch => ConnectOutcome::HostMismatch,
                        StreamConnectError::Protocol(_) | StreamConnectError::Transport(_) => {
                            ConnectOutcome::Transient
                        }
                    };
                    let (lock, cvar) = &*handle.inner;
                    let mut g = lock.lock().unwrap();
                    g.stream_connect_err = Some(outcome);
                    cvar.notify_all();
                    return (last_event_id, crate::sse::DEFAULT_RETRY_MS);
                }
            };

            {
                let (lock, cvar) = &*handle.inner;
                let mut g = lock.lock().unwrap();
                g.stream_connected = true;
                g.active_stream = Some(stream.handle());
                cvar.notify_all();
            }

            let mut parser = SseParser::with_last_event_id(last_event_id);
            let mut events = Vec::new();
            let mut buf = [0u8; 8192];
            let end_reason;

            loop {
                if is_stopped(&handle) {
                    end_reason = StreamEndReason::Cancelled;
                    break;
                }
                match stream.read_chunk(&mut buf) {
                    Ok(0) => {
                        parser.finish();
                        end_reason = StreamEndReason::Closed;
                        break;
                    }
                    Ok(n) => {
                        if parser.feed(&buf[..n], &mut events).is_err() {
                            end_reason = StreamEndReason::ParseError;
                            break;
                        }
                        for ev in events.drain(..) {
                            match ev.event.as_str() {
                                "state" | "message" => match parse_state_change(&ev.data, &account_id)
                                {
                                    Ok(Some(upd)) => {
                                        let (lock, cvar) = &*handle.inner;
                                        let mut g = lock.lock().unwrap();
                                        if let Some(es) = upd.email_state {
                                            g.dirty_email = true;
                                            g.latest_email_state = Some(es);
                                        }
                                        if let Some(ms) = upd.mailbox_state {
                                            g.dirty_mailbox = true;
                                            g.latest_mailbox_state = Some(ms);
                                        }
                                        g.generation = g.generation.wrapping_add(1);
                                        cvar.notify_all();
                                    }
                                    Ok(None) => {}
                                    Err(_) => {
                                        let (lock, cvar) = &*handle.inner;
                                        let mut g = lock.lock().unwrap();
                                        g.reconcile_missed = true;
                                        g.generation = g.generation.wrapping_add(1);
                                        cvar.notify_all();
                                    }
                                }
                                "ping" => {
                                    if let Some(srv_ping) = parse_ping_interval(&ev.data) {
                                        let clamped = srv_ping.clamp(10, 300);
                                        let (lock, _) = &*handle.inner;
                                        lock.lock().unwrap().server_ping_secs = Some(clamped);
                                        let needed = Duration::from_secs(clamped.saturating_mul(2));
                                        if needed > idle_timeout {
                                            end_reason = StreamEndReason::PingIntervalAdjusted;
                                            let (lock, cvar) = &*handle.inner;
                                            let mut g = lock.lock().unwrap();
                                            g.stream_connected = false;
                                            g.active_stream = None;
                                            g.stream_ended = Some(end_reason);
                                            cvar.notify_all();
                                            return (
                                                parser.last_event_id().map(|s| s.to_string()),
                                                parser.retry_ms(),
                                            );
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    Err(e) => {
                        let is_timeout = e.kind() == std::io::ErrorKind::TimedOut
                            || e.get_ref()
                                .and_then(|err| err.downcast_ref::<ureq::Error>())
                                .is_some_and(|ue| matches!(ue, ureq::Error::Timeout(_)));
                        end_reason = if is_timeout {
                            StreamEndReason::IdleTimeout
                        } else {
                            StreamEndReason::Closed
                        };
                        break;
                    }
                }
            }

            let (lock, cvar) = &*handle.inner;
            let mut g = lock.lock().unwrap();
            g.stream_connected = false;
            g.active_stream = None;
            g.stream_ended = Some(end_reason);
            cvar.notify_all();
            (
                parser.last_event_id().map(|s| s.to_string()),
                parser.retry_ms(),
            )
        })
        .expect("spawn sse reader")
}
