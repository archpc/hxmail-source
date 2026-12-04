use crate::handoff::{execute_handoff_cancellable, HandoffConfig, HandoffOutcome, PreparedHandoff};
use hxmail_core::blastdoor::{
    resolve_worker_binary, BlastdoorClient, BlastdoorError, CancelSignal, ParseStatus, RequestKind,
    PARSER_VERSION,
};
use hxmail_core::sanitize::sanitize_single_line;
use hxmail_core::store::{Store, StoredLink, SyncProgress};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::os::unix::io::RawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const MAX_CAPTURE_BYTES: usize = 32 * 1024;
const MAX_PROGRESS_LINE_BYTES: usize = 4096;

/// Lock-free-fast self-pipe notifier used by background worker threads to wake
/// the TUI's `kqueue` event loop immediately without racing `close(fd)`.
#[derive(Clone, Default)]
pub struct WakeNotifier {
    fd: Arc<Mutex<Option<RawFd>>>,
}

impl WakeNotifier {
    pub fn new() -> Self {
        Self {
            fd: Arc::new(Mutex::new(None)),
        }
    }

    pub fn set_fd(&self, fd: RawFd) {
        if let Ok(mut g) = self.fd.lock() {
            *g = Some(fd);
        }
    }

    pub fn clear_fd(&self) {
        if let Ok(mut g) = self.fd.lock() {
            *g = None;
        }
    }

    pub fn notify(&self) {
        if let Ok(g) = self.fd.lock() {
            if let Some(fd) = *g {
                let b: u8 = 1;
                unsafe {
                    let _ = libc::write(fd, &b as *const u8 as *const libc::c_void, 1);
                }
            }
        }
    }
}

#[cfg(target_os = "freebsd")]
fn make_kevent(ident: usize, filter: i16, flags: u16, fflags: u32, data: isize) -> libc::kevent {
    libc::kevent {
        ident,
        filter,
        flags,
        fflags,
        data: data as i64,
        udata: std::ptr::null_mut(),
        ext: [0; 4],
    }
}

#[cfg(not(target_os = "freebsd"))]
fn make_kevent(ident: usize, filter: i16, flags: u16, fflags: u32, data: isize) -> libc::kevent {
    libc::kevent {
        ident,
        filter,
        flags,
        fflags,
        data,
        udata: std::ptr::null_mut(),
    }
}

/// Wait for `child` to exit up to `timeout` using `kqueue(EVFILT_PROC, NOTE_EXIT)`
/// (zero 10ms polling), then `SIGKILL` if still alive.
fn wait_child_exit_kqueue(child: &mut Child, timeout: Duration) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    let pid = child.id() as libc::pid_t;
    let kq = unsafe { libc::kqueue() };
    if kq >= 0 && pid > 0 {
        let kev = make_kevent(
            pid as usize,
            libc::EVFILT_PROC,
            libc::EV_ADD | libc::EV_ONESHOT,
            libc::NOTE_EXIT,
            0,
        );
        let ts = libc::timespec {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_nsec: timeout.subsec_nanos() as libc::c_long,
        };
        let mut out: libc::kevent = unsafe { std::mem::zeroed() };
        let _ = unsafe { libc::kevent(kq, &kev, 1, &mut out, 1, &ts) };
        unsafe { libc::close(kq) };
    } else {
        std::thread::sleep(timeout);
    }

    if let Ok(None) = child.try_wait() {
        if pid > 0 {
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncTrigger {
    Manual,
    OnDemand,
    Auto,
}

#[derive(Debug, Clone)]
pub struct SyncOutcome {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub cancelled: bool,
    pub elapsed: Duration,
}

pub enum PollSync {
    Running { progressed: bool },
    Finished(SyncOutcome),
}

pub struct ActiveSync {
    child: Child,
    pub started_at: Instant,
    pub trigger: SyncTrigger,
    pub progress: Option<SyncProgress>,
    progress_rx: mpsc::Receiver<SyncProgress>,
    out_handle: Option<JoinHandle<String>>,
    err_handle: Option<JoinHandle<String>>,
    pub cancelling: bool,
    cancel_requested_at: Option<Instant>,
    reaped: bool,
}

impl ActiveSync {
    pub fn spawn(bin: &Path, db_path: &Path, trigger: SyncTrigger) -> Result<Self, String> {
        let mut cmd = Command::new(bin);
        cmd.arg("run")
            .arg("--db")
            .arg(db_path)
            .arg("--progress")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            cmd.pre_exec(|| {
                libc::setpgid(0, 0);
                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("cannot run {}: {}", bin.display(), e))?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let (prog_tx, prog_rx) = mpsc::channel();

        let out_handle = std::thread::Builder::new()
            .name("hxmail-sync-out".into())
            .spawn(move || match stdout {
                Some(r) => drain_bounded_stream(r, MAX_CAPTURE_BYTES),
                None => String::new(),
            })
            .ok();

        let err_handle = std::thread::Builder::new()
            .name("hxmail-sync-err".into())
            .spawn(move || match stderr {
                Some(r) => drain_stderr_with_progress(r, MAX_CAPTURE_BYTES, prog_tx),
                None => String::new(),
            })
            .ok();

        Ok(Self {
            child,
            started_at: Instant::now(),
            trigger,
            progress: None,
            progress_rx: prog_rx,
            out_handle,
            err_handle,
            cancelling: false,
            cancel_requested_at: None,
            reaped: false,
        })
    }

    pub fn request_cancel(&mut self) {
        if self.cancelling {
            return;
        }
        self.cancelling = true;
        self.cancel_requested_at = Some(Instant::now());
        let pid = self.child.id() as libc::pid_t;
        if pid > 0 {
            unsafe {
                libc::kill(-pid, libc::SIGTERM);
                libc::kill(pid, libc::SIGTERM);
            }
        }
    }

    pub fn poll(&mut self) -> PollSync {
        let mut progressed = false;
        while let Ok(p) = self.progress_rx.try_recv() {
            self.progress = Some(p);
            progressed = true;
        }

        if self.cancelling {
            if let Some(t) = self.cancel_requested_at {
                if t.elapsed() >= Duration::from_secs(2) {
                    let pid = self.child.id() as libc::pid_t;
                    if pid > 0 {
                        unsafe {
                            libc::kill(-pid, libc::SIGKILL);
                        }
                    }
                    let _ = self.child.kill();
                }
            }
        }

        match self.child.try_wait() {
            Ok(Some(status)) => {
                self.reaped = true;
                let stdout = self
                    .out_handle
                    .take()
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                let stderr = self
                    .err_handle
                    .take()
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                while let Ok(p) = self.progress_rx.try_recv() {
                    self.progress = Some(p);
                }
                PollSync::Finished(SyncOutcome {
                    code: status.code().unwrap_or(-1),
                    stdout,
                    stderr,
                    cancelled: self.cancelling,
                    elapsed: self.started_at.elapsed(),
                })
            }
            Ok(None) => PollSync::Running { progressed },
            Err(e) => {
                self.reaped = true;
                let stdout = self
                    .out_handle
                    .take()
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                let mut stderr = self
                    .err_handle
                    .take()
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                if stderr.is_empty() {
                    stderr = e.to_string();
                }
                PollSync::Finished(SyncOutcome {
                    code: -1,
                    stdout,
                    stderr,
                    cancelled: self.cancelling,
                    elapsed: self.started_at.elapsed(),
                })
            }
        }
    }
}

impl Drop for ActiveSync {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        self.reaped = true;
        if let Ok(None) = self.child.try_wait() {
            let pid = self.child.id() as libc::pid_t;
            if pid > 0 {
                unsafe {
                    libc::kill(-pid, libc::SIGTERM);
                    libc::kill(pid, libc::SIGTERM);
                }
            }
            wait_child_exit_kqueue(&mut self.child, Duration::from_millis(150));
        }
        if let Some(h) = self.out_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.err_handle.take() {
            let _ = h.join();
        }
    }
}

pub struct TokenProbe {
    tx: mpsc::Sender<String>,
    rx: mpsc::Receiver<String>,
    pub in_flight: bool,
}

impl Default for TokenProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenProbe {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            tx,
            rx,
            in_flight: false,
        }
    }

    pub fn trigger(&mut self, bin: std::path::PathBuf) {
        if self.in_flight {
            return;
        }
        self.in_flight = true;
        let tx = self.tx.clone();
        if std::thread::Builder::new()
            .name("hxmail-token-probe".into())
            .spawn(move || {
                let label = Command::new(&bin)
                    .arg("token-status")
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .and_then(|mut c| {
                        let out = c
                            .stdout
                            .take()
                            .map(|r| drain_bounded_stream(r, 1024))
                            .unwrap_or_default();
                        let _ = c.wait();
                        Ok(out)
                    })
                    .ok()
                    .map(|s| sanitize_single_line(&s))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "missing".to_string());
                let _ = tx.send(label);
            })
            .is_err()
        {
            self.in_flight = false;
        }
    }

    pub fn poll(&mut self) -> Option<String> {
        let mut latest = None;
        while let Ok(label) = self.rx.try_recv() {
            latest = Some(label);
            self.in_flight = false;
        }
        latest
    }
}

fn push_bounded(buf: &mut Vec<u8>, chunk: &[u8], limit: usize) {
    if chunk.len() >= limit {
        buf.clear();
        buf.extend_from_slice(&chunk[chunk.len() - limit..]);
        return;
    }
    buf.extend_from_slice(chunk);
    if buf.len() > limit * 2 {
        let drop_n = buf.len() - limit;
        buf.drain(..drop_n);
    }
}

fn finalize_bounded(buf: Vec<u8>, limit: usize) -> String {
    let slice = if buf.len() > limit {
        &buf[buf.len() - limit..]
    } else {
        &buf[..]
    };
    String::from_utf8_lossy(slice).into_owned()
}

pub fn drain_bounded_stream<R: Read>(mut reader: R, limit: usize) -> String {
    let mut buf = Vec::with_capacity(limit.min(8192));
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => push_bounded(&mut buf, &chunk[..n], limit),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    finalize_bounded(buf, limit)
}

fn drain_stderr_with_progress<R: Read>(
    mut reader: R,
    limit: usize,
    prog_tx: mpsc::Sender<SyncProgress>,
) -> String {
    let mut captured = Vec::with_capacity(limit.min(8192));
    let mut line_buf: Vec<u8> = Vec::with_capacity(512);
    let mut line_overflow = false;
    let mut chunk = [0u8; 4096];

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                for &b in &chunk[..n] {
                    if b == b'\n' {
                        if !line_overflow {
                            if let Ok(s) = std::str::from_utf8(&line_buf) {
                                if let Some(rest) = s.strip_prefix("@@progress ") {
                                    if let Ok(mut p) = serde_json::from_str::<SyncProgress>(rest.trim()) {
                                        p.phase = sanitize_single_line(&p.phase);
                                        p.detail = sanitize_single_line(&p.detail);
                                        let _ = prog_tx.send(p);
                                        line_buf.clear();
                                        continue;
                                    }
                                }
                            }
                        }
                        push_bounded(&mut captured, &line_buf, limit);
                        push_bounded(&mut captured, b"\n", limit);
                        line_buf.clear();
                        line_overflow = false;
                    } else if !line_overflow {
                        if line_buf.len() < MAX_PROGRESS_LINE_BYTES {
                            line_buf.push(b);
                        } else {
                            push_bounded(&mut captured, &line_buf, limit);
                            line_buf.clear();
                            line_overflow = true;
                            push_bounded(&mut captured, &[b], limit);
                        }
                    } else {
                        push_bounded(&mut captured, &[b], limit);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    if !line_buf.is_empty() {
        let mut handled_prog = false;
        if !line_overflow {
            if let Ok(s) = std::str::from_utf8(&line_buf) {
                if let Some(rest) = s.strip_prefix("@@progress ") {
                    if let Ok(mut p) = serde_json::from_str::<SyncProgress>(rest.trim()) {
                        p.phase = sanitize_single_line(&p.phase);
                        p.detail = sanitize_single_line(&p.detail);
                        let _ = prog_tx.send(p);
                        handled_prog = true;
                    }
                }
            }
        }
        if !handled_prog {
            push_bounded(&mut captured, &line_buf, limit);
        }
    }

    finalize_bounded(captured, limit)
}

pub struct HandoffCompletion {
    pub thread_id: String,
    pub outcome: HandoffOutcome,
}

pub struct ActiveHandoff {
    cancel: Arc<AtomicBool>,
    rx: mpsc::Receiver<HandoffCompletion>,
    handle: Option<JoinHandle<()>>,
    pub started_at: Instant,
    pub thread_id: String,
    pub action_title: &'static str,
    pub cancelling: bool,
}

impl ActiveHandoff {
    pub fn spawn(
        prep: PreparedHandoff,
        cfg: HandoffConfig,
        store_path: PathBuf,
        local_dir: PathBuf,
    ) -> Result<Self, String> {
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel();
        let thread_id = prep.thread_id.clone();
        let worker_tid = thread_id.clone();
        let action_title = prep.action.title();

        let handle = std::thread::Builder::new()
            .name("hxmail-handoff".into())
            .spawn(move || {
                let outcome = match Store::open_rw(&store_path) {
                    Ok(store) => {
                        execute_handoff_cancellable(&prep, &cfg, &store, &local_dir, &cancel_worker)
                    }
                    Err(e) => HandoffOutcome::Unavailable {
                        reason: format!("cannot open local store: {}", e),
                    },
                };
                let _ = tx.send(HandoffCompletion {
                    thread_id: worker_tid,
                    outcome,
                });
            })
            .map_err(|e| format!("cannot spawn Ask Hermes worker: {}", e))?;

        Ok(Self {
            cancel,
            rx,
            handle: Some(handle),
            started_at: Instant::now(),
            thread_id,
            action_title,
            cancelling: false,
        })
    }

    pub fn request_cancel(&mut self) {
        if !self.cancelling {
            self.cancelling = true;
            self.cancel.store(true, Ordering::Release);
        }
    }

    pub fn poll(&mut self) -> Option<HandoffCompletion> {
        match self.rx.try_recv() {
            Ok(done) => {
                if let Some(h) = self.handle.take() {
                    let _ = h.join();
                }
                Some(done)
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                if let Some(h) = self.handle.take() {
                    let _ = h.join();
                }
                Some(HandoffCompletion {
                    thread_id: self.thread_id.clone(),
                    outcome: HandoffOutcome::Unavailable {
                        reason: "Ask Hermes worker exited unexpectedly".into(),
                    },
                })
            }
            Err(mpsc::TryRecvError::Empty) => None,
        }
    }
}

impl Drop for ActiveHandoff {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub const MAX_BLASTDOOR_QUEUE: usize = 32;

pub struct ParsedBlastdoorMessage {
    pub raw_html: Option<String>,
    pub display_text: String,
    pub blocked_remote_images: i64,
    pub links: Vec<StoredLink>,
}

pub struct BlastdoorCompletion {
    pub gen: u64,
    pub thread_id: String,
    pub msg_id: String,
    pub parsed: Option<ParsedBlastdoorMessage>,
}

struct BlastdoorJob {
    gen: u64,
    thread_id: String,
    msg_id: String,
    sha_hex: String,
    raw_body: String,
}

struct BlastdoorQueueState {
    queue: VecDeque<BlastdoorJob>,
    in_flight: bool,
    stop: bool,
}

pub struct BlastdoorWorker {
    latest_gen: Arc<AtomicU64>,
    busy: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    cancel: Option<Arc<CancelSignal>>,
    state: Arc<(Mutex<BlastdoorQueueState>, Condvar)>,
    tx: mpsc::Sender<BlastdoorCompletion>,
    rx: mpsc::Receiver<BlastdoorCompletion>,
    handle: Option<JoinHandle<()>>,
}

impl BlastdoorWorker {
    pub fn new(store_path: PathBuf) -> Self {
        Self::new_with_binary(store_path, resolve_worker_binary())
    }

    pub fn new_with_binary(store_path: PathBuf, bin_path: PathBuf) -> Self {
        let latest_gen = Arc::new(AtomicU64::new(0));
        let busy = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let cancel = CancelSignal::new().ok().map(Arc::new);
        let state = Arc::new((
            Mutex::new(BlastdoorQueueState {
                queue: VecDeque::new(),
                in_flight: false,
                stop: false,
            }),
            Condvar::new(),
        ));
        let (tx, rx) = mpsc::channel();

        let latest_gen_w = Arc::clone(&latest_gen);
        let busy_w = Arc::clone(&busy);
        let stop_flag_w = Arc::clone(&stop_flag);
        let cancel_w = cancel.clone();
        let state_w = Arc::clone(&state);
        let tx_w = tx.clone();

        let handle = std::thread::Builder::new()
            .name("hxmail-blastdoor-worker".into())
            .spawn(move || {
                let mut client = BlastdoorClient::new(bin_path);
                if let Some(c) = cancel_w {
                    client.set_cancel_signal(c);
                }
                let mut store_opt: Option<Store> = None;

                loop {
                    let job = {
                        let (lock, cvar) = &*state_w;
                        let mut st = lock.lock().unwrap();
                        loop {
                            if st.stop || stop_flag_w.load(Ordering::Acquire) {
                                client.shutdown();
                                return;
                            }
                            if let Some(j) = st.queue.pop_front() {
                                st.in_flight = true;
                                busy_w.store(true, Ordering::Release);
                                break j;
                            }
                            st.in_flight = false;
                            busy_w.store(false, Ordering::Release);
                            st = cvar.wait(st).unwrap();
                        }
                    };

                    if stop_flag_w.load(Ordering::Acquire) {
                        client.shutdown();
                        return;
                    }
                    if job.gen < latest_gen_w.load(Ordering::Acquire) {
                        continue;
                    }

                    if store_opt.is_none() {
                        store_opt = Store::open_rw(&store_path).ok();
                    }

                    // Recheck semantic_ir_cache at dispatch time so duplicate bodies
                    // queued in the same batch respect cooldown/quarantine or reuse hits.
                    let cached_at_dispatch = store_opt.as_ref().and_then(|s| {
                        s.get_semantic_ir(&job.sha_hex, PARSER_VERSION, RequestKind::ParseHtml)
                            .ok()
                            .flatten()
                    });
                    let parsed = if let Some((_status, maybe_ir)) = cached_at_dispatch {
                        maybe_ir.map(|ir| ParsedBlastdoorMessage {
                            raw_html: ir.raw_html_sanitized,
                            display_text: ir.display_text,
                            blocked_remote_images: ir.blocked_remote_images as i64,
                            links: ir
                                .links
                                .into_iter()
                                .map(|l| StoredLink {
                                    num: l.num,
                                    scheme: l.scheme,
                                    host: l.host,
                                    display_host: l.display_host,
                                    is_punycode: l.is_punycode,
                                    path: l.path,
                                    full_url: l.full_url,
                                    new_for_sender: false,
                                })
                                .collect(),
                        })
                    } else {
                        match client.request(RequestKind::ParseHtml, job.raw_body.as_bytes())
                    {
                        Ok((resp, _)) => {
                            if let Some(ref store) = store_opt {
                                let _ = store.put_semantic_ir(
                                    &job.sha_hex,
                                    PARSER_VERSION,
                                    RequestKind::ParseHtml,
                                    resp.status,
                                    resp.ir.as_ref(),
                                );
                            }
                            resp.ir.map(|ir| ParsedBlastdoorMessage {
                                raw_html: ir.raw_html_sanitized,
                                display_text: ir.display_text,
                                blocked_remote_images: ir.blocked_remote_images as i64,
                                links: ir
                                    .links
                                    .into_iter()
                                    .map(|l| StoredLink {
                                        num: l.num,
                                        scheme: l.scheme,
                                        host: l.host,
                                        display_host: l.display_host,
                                        is_punycode: l.is_punycode,
                                        path: l.path,
                                        full_url: l.full_url,
                                        new_for_sender: false,
                                    })
                                    .collect(),
                            })
                        }
                        Err(BlastdoorError::Cancelled) => {
                            client.shutdown();
                            return;
                        }
                        Err(BlastdoorError::Validation(_))
                        | Err(BlastdoorError::PayloadTooLarge) => {
                            if let Some(ref store) = store_opt {
                                let _ = store.put_semantic_ir(
                                    &job.sha_hex,
                                    PARSER_VERSION,
                                    RequestKind::ParseHtml,
                                    ParseStatus::ParseFailed,
                                    None,
                                );
                            }
                            None
                        }
                        Err(BlastdoorError::WorkerCrashed)
                        | Err(BlastdoorError::Timeout(_))
                        | Err(BlastdoorError::Io(_)) => {
                            if let Some(ref store) = store_opt {
                                let now = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_secs() as i64)
                                    .unwrap_or(0);
                                let _ = store.record_transient_blastdoor_failure(
                                    &job.sha_hex,
                                    PARSER_VERSION,
                                    RequestKind::ParseHtml,
                                    now,
                                );
                            }
                            None
                        }
                        Err(_) => None,
                    }
                    };

                    if job.gen >= latest_gen_w.load(Ordering::Acquire) {
                        let _ = tx_w.send(BlastdoorCompletion {
                            gen: job.gen,
                            thread_id: job.thread_id,
                            msg_id: job.msg_id,
                            parsed,
                        });
                    }
                }
            })
            .ok();

        Self {
            latest_gen,
            busy,
            stop_flag,
            cancel,
            state,
            tx,
            rx,
            handle,
        }
    }

    pub fn enqueue_batch(
        &self,
        gen: u64,
        thread_id: &str,
        items: Vec<(String, String, String)>,
    ) {
        self.latest_gen.store(gen, Ordering::Release);
        let (lock, cvar) = &*self.state;
        let mut st = lock.lock().unwrap();
        st.queue.retain(|j| j.gen >= gen);
        for (msg_id, sha_hex, raw_body) in items {
            if st.queue.len() >= MAX_BLASTDOOR_QUEUE {
                // Never silently drop current-generation items; fail closed on overflow
                let _ = self.tx.send(BlastdoorCompletion {
                    gen,
                    thread_id: thread_id.to_string(),
                    msg_id,
                    parsed: None,
                });
                continue;
            }
            st.queue.push_back(BlastdoorJob {
                gen,
                thread_id: thread_id.to_string(),
                msg_id,
                sha_hex,
                raw_body,
            });
        }
        if !st.queue.is_empty() || st.in_flight {
            self.busy.store(true, Ordering::Release);
        }
        cvar.notify_one();
    }

    pub fn invalidate_generation(&self, gen: u64) {
        self.latest_gen.store(gen, Ordering::Release);
        let (lock, _) = &*self.state;
        let mut st = lock.lock().unwrap();
        st.queue.retain(|j| j.gen >= gen);
        if st.queue.is_empty() && !st.in_flight {
            self.busy.store(false, Ordering::Release);
        }
    }

    pub fn is_busy(&self) -> bool {
        self.busy.load(Ordering::Acquire)
    }

    pub fn poll(&self) -> Vec<BlastdoorCompletion> {
        let mut out = Vec::new();
        while let Ok(c) = self.rx.try_recv() {
            out.push(c);
        }
        out
    }
}

impl Drop for BlastdoorWorker {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(ref c) = self.cancel {
            c.cancel();
        }
        {
            let (lock, cvar) = &*self.state;
            let mut st = lock.lock().unwrap();
            st.stop = true;
            st.queue.clear();
            cvar.notify_all();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub struct ActiveBackup {
    rx: mpsc::Receiver<Result<PathBuf, String>>,
    handle: Option<JoinHandle<()>>,
}

impl ActiveBackup {
    pub fn spawn(store_path: PathBuf, dest: PathBuf) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::Builder::new()
            .name("hxmail-backup".into())
            .spawn(move || {
                let res = Store::open_ui(&store_path)
                    .map_err(|e| e.to_string())
                    .and_then(|s| s.backup_into(&dest).map(|()| dest).map_err(|e| e.to_string()));
                let _ = tx.send(res);
            })
            .map_err(|e| format!("cannot spawn backup worker: {}", e))?;
        Ok(Self {
            rx,
            handle: Some(handle),
        })
    }

    pub fn poll(&mut self) -> Option<Result<PathBuf, String>> {
        match self.rx.try_recv() {
            Ok(res) => {
                if let Some(h) = self.handle.take() {
                    let _ = h.join();
                }
                Some(res)
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                if let Some(h) = self.handle.take() {
                    let _ = h.join();
                }
                Some(Err("backup worker exited unexpectedly".into()))
            }
            Err(mpsc::TryRecvError::Empty) => None,
        }
    }
}

pub struct ActiveClipboard {
    rx: mpsc::Receiver<Result<(), String>>,
    handle: Option<JoinHandle<()>>,
}

impl ActiveClipboard {
    pub fn spawn(text: String) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::Builder::new()
            .name("hxmail-clipboard".into())
            .spawn(move || {
                let res = Command::new("/usr/bin/pbcopy")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .map_err(|e| e.to_string())
                    .and_then(|mut child| {
                        if let Some(mut stdin) = child.stdin.take() {
                            stdin.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
                        }
                        let deadline = Instant::now() + Duration::from_secs(3);
                        loop {
                            match child.try_wait() {
                                Ok(Some(st)) if st.success() => return Ok(()),
                                Ok(Some(_)) => return Err("pbcopy failed".into()),
                                Ok(None) if Instant::now() >= deadline => {
                                    let _ = child.kill();
                                    let _ = child.wait();
                                    return Err("pbcopy timed out".into());
                                }
                                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                                Err(e) => return Err(e.to_string()),
                            }
                        }
                    });
                let _ = tx.send(res);
            })
            .map_err(|e| format!("cannot spawn clipboard worker: {}", e))?;
        Ok(Self {
            rx,
            handle: Some(handle),
        })
    }

    pub fn poll(&mut self) -> Option<Result<(), String>> {
        match self.rx.try_recv() {
            Ok(res) => {
                if let Some(h) = self.handle.take() {
                    let _ = h.join();
                }
                Some(res)
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                if let Some(h) = self.handle.take() {
                    let _ = h.join();
                }
                Some(Err("clipboard worker exited unexpectedly".into()))
            }
            Err(mpsc::TryRecvError::Empty) => None,
        }
    }
}

pub enum PushPoll {
    Idle,
    Updated { synced: bool },
    Exited(i32),
}

/// Long-lived `hxmail-sync watch` subprocess manager. Idle-waiting consumes zero
/// TUI wakeups; `@@progress` lines on stderr wake the TUI via [`WakeNotifier`].
pub struct ActivePushWatcher {
    child: Child,
    pub started_at: Instant,
    progress_rx: mpsc::Receiver<SyncProgress>,
    out_handle: Option<JoinHandle<String>>,
    err_handle: Option<JoinHandle<String>>,
    pub last_phase: String,
    pub last_detail: String,
    reaped: bool,
}

impl ActivePushWatcher {
    pub fn spawn(bin: &Path, db_path: &Path, wake: WakeNotifier) -> Result<Self, String> {
        let mut cmd = Command::new(bin);
        cmd.arg("watch")
            .arg("--db")
            .arg(db_path)
            .arg("--progress")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            cmd.pre_exec(|| {
                libc::setpgid(0, 0);
                Ok(())
            });
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("cannot run {} watch: {}", bin.display(), e))?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let (prog_tx, prog_rx) = mpsc::channel();

        let out_handle = std::thread::Builder::new()
            .name("hxmail-watch-out".into())
            .spawn(move || match stdout {
                Some(r) => drain_bounded_stream(r, MAX_CAPTURE_BYTES),
                None => String::new(),
            })
            .ok();

        let err_handle = std::thread::Builder::new()
            .name("hxmail-watch-err".into())
            .spawn(move || match stderr {
                Some(r) => drain_watch_stderr(r, MAX_CAPTURE_BYTES, prog_tx, wake),
                None => String::new(),
            })
            .ok();

        Ok(Self {
            child,
            started_at: Instant::now(),
            progress_rx: prog_rx,
            out_handle,
            err_handle,
            last_phase: "watch".into(),
            last_detail: "starting".into(),
            reaped: false,
        })
    }

    pub fn trigger_now(&self) {
        let pid = self.child.id() as libc::pid_t;
        if pid > 0 {
            unsafe {
                libc::kill(pid, libc::SIGUSR1);
            }
        }
    }

    pub fn poll(&mut self) -> PushPoll {
        let mut updated = false;
        let mut synced = false;
        while let Ok(p) = self.progress_rx.try_recv() {
            if p.phase == "done" {
                synced = true;
            }
            self.last_phase = p.phase;
            self.last_detail = p.detail;
            updated = true;
        }
        if let Ok(Some(status)) = self.child.try_wait() {
            self.reaped = true;
            if let Some(h) = self.out_handle.take() {
                let _ = h.join();
            }
            if let Some(h) = self.err_handle.take() {
                let _ = h.join();
            }
            return PushPoll::Exited(status.code().unwrap_or(-1));
        }
        if updated {
            PushPoll::Updated { synced }
        } else {
            PushPoll::Idle
        }
    }
}

impl Drop for ActivePushWatcher {
    fn drop(&mut self) {
        if !self.reaped {
            let pid = self.child.id() as libc::pid_t;
            if pid > 0 {
                unsafe {
                    libc::kill(-pid, libc::SIGTERM);
                    libc::kill(pid, libc::SIGTERM);
                }
            }
            wait_child_exit_kqueue(&mut self.child, Duration::from_millis(250));
        }
        if let Some(h) = self.out_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.err_handle.take() {
            let _ = h.join();
        }
    }
}

fn drain_watch_stderr(
    mut r: impl Read,
    max_bytes: usize,
    tx: mpsc::Sender<SyncProgress>,
    wake: WakeNotifier,
) -> String {
    let mut cap = Vec::with_capacity(max_bytes.min(4096));
    let mut line_buf = Vec::new();
    let mut buf = [0u8; 4096];
    let mut skipped_long = false;
    loop {
        match r.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                for &b in &buf[..n] {
                    if b == b'\n' {
                        if !skipped_long {
                            let line = String::from_utf8_lossy(&line_buf);
                            if let Some(rest) = line.strip_prefix("@@progress ") {
                                if let Ok(p) = serde_json::from_str::<SyncProgress>(rest) {
                                    let _ = tx.send(p);
                                    wake.notify();
                                }
                            } else if cap.len() < max_bytes {
                                let rem = max_bytes - cap.len();
                                let take = line_buf.len().min(rem);
                                cap.extend_from_slice(&line_buf[..take]);
                                if cap.len() < max_bytes {
                                    cap.push(b'\n');
                                }
                            }
                        }
                        line_buf.clear();
                        skipped_long = false;
                    } else if !skipped_long {
                        if line_buf.len() < MAX_PROGRESS_LINE_BYTES {
                            line_buf.push(b);
                        } else {
                            skipped_long = true;
                            line_buf.clear();
                        }
                    }
                }
            }
        }
    }
    wake.notify();
    sanitize_single_line(&String::from_utf8_lossy(&cap))
}
