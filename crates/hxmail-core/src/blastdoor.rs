use crate::mime::AttachmentMeta;
use crate::sanitize::{
    has_forbidden_control_or_format, has_forbidden_single_line_char, parse_single_url,
    ExtractedLink,
};
use sha2::{Digest, Sha256};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use thiserror::Error;

pub const PROTOCOL_VERSION: u32 = 1;
pub const PARSER_VERSION: u32 = 1;
pub const REQUEST_MAGIC: u32 = 0x4244_0001;
pub const RESPONSE_MAGIC: u32 = 0x4244_8001;
pub const READY_BANNER: &[u8; 4] = b"BDR1";

pub const MAX_IPC_FRAME_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_DISPLAY_BYTES: usize = 512 * 1024;
pub const MAX_HEADERS_BYTES: usize = 128 * 1024;
pub const MAX_LINKS: usize = 512;
pub const MAX_ATTACHMENTS: usize = 256;
pub const MAX_LINK_SCHEME_BYTES: usize = 64;
pub const MAX_LINK_HOST_BYTES: usize = 1024;
pub const MAX_LINK_PATH_BYTES: usize = 4096;
pub const MAX_LINK_URL_BYTES: usize = 8192;
pub const MAX_ATT_PART_ID_BYTES: usize = 1024;
pub const MAX_ATT_BLOB_ID_BYTES: usize = 1024;
pub const MAX_ATT_FILENAME_BYTES: usize = 1024;
pub const MAX_ATT_MIME_BYTES: usize = 512;
/// Fixed header bytes in an encoded `WorkerResponse` before the optional IR payload.
pub const RESPONSE_HEADER_OVERHEAD: usize = 4 + 4 + 8 + 32 + 1 + 1;

pub const STARTUP_TIMEOUT_MS: i32 = 2_000;
pub const NORMAL_TIMEOUT_MS: i32 = 2_000;
pub const LARGE_TIMEOUT_MS: i32 = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RequestKind {
    ParseHtml = 1,
    ParsePlain = 2,
    ParseRfc5322 = 3,
    ParseJmapBody = 4,
}

impl RequestKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::ParseHtml),
            2 => Some(Self::ParsePlain),
            3 => Some(Self::ParseRfc5322),
            4 => Some(Self::ParseJmapBody),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ParseStatus {
    Ok = 0,
    Truncated = 1,
    RejectedTooLarge = 2,
    ParseFailed = 3,
}

impl ParseStatus {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Ok),
            1 => Some(Self::Truncated),
            2 => Some(Self::RejectedTooLarge),
            3 => Some(Self::ParseFailed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticEmailIr {
    pub display_text: String,
    pub raw_html_sanitized: Option<String>,
    pub headers_formatted: Option<String>,
    pub from_html: bool,
    pub blocked_remote_images: usize,
    pub links: Vec<ExtractedLink>,
    pub attachments: Vec<AttachmentMeta>,
}

#[derive(Debug, Clone)]
pub struct WorkerResponse {
    pub protocol_version: u32,
    pub parser_version: u32,
    pub request_id: u64,
    pub content_sha256: [u8; 32],
    pub status: ParseStatus,
    pub ir: Option<SemanticEmailIr>,
}

#[derive(Debug, Error)]
pub enum BlastdoorError {
    #[error("worker spawn failed: {0}")]
    Spawn(String),
    #[error("worker sandbox activation failed or missing ready banner: {0}")]
    SandboxActivation(String),
    #[error("ipc io error: {0}")]
    Io(#[from] io::Error),
    #[error("worker timed out after {0} ms")]
    Timeout(i32),
    #[error("worker crashed or exited prematurely")]
    WorkerCrashed,
    #[error("protocol or validation failure: {0}")]
    Validation(&'static str),
    #[error("payload exceeds maximum IPC size")]
    PayloadTooLarge,
    #[error("worker request cancelled")]
    Cancelled,
}

/// Lifecycle-safe cancellation signal backed by a non-blocking self-pipe.
/// Wakes `poll()` inside `BlastdoorClient` immediately without raw PID signaling.
#[derive(Debug)]
pub struct CancelSignal {
    cancelled: AtomicBool,
    read_fd: OwnedFd,
    write_fd: OwnedFd,
}

impl CancelSignal {
    pub fn new() -> io::Result<Self> {
        let mut fds = [0i32; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for fd in fds {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags >= 0 {
                unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
            }
            let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if fl >= 0 {
                unsafe { libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) };
            }
        }
        // SAFETY: fds[0] and fds[1] are newly created valid pipe descriptors.
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        Ok(Self {
            cancelled: AtomicBool::new(false),
            read_fd,
            write_fd,
        })
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let b = [1u8; 1];
        let _ = unsafe { libc::write(self.write_fd.as_raw_fd(), b.as_ptr() as *const libc::c_void, 1) };
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub fn poll_fd(&self) -> RawFd {
        self.read_fd.as_raw_fd()
    }
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

/// Encode JMAP body inputs into a compact, bounded binary payload for `RequestKind::ParseJmapBody`.
pub fn encode_jmap_body_payload(
    plain_parts: &[String],
    html_parts: &[String],
    attachments: &[AttachmentMeta],
) -> Result<Vec<u8>, BlastdoorError> {
    let mut out = Vec::with_capacity(4096);
    write_u32(&mut out, plain_parts.len() as u32);
    for p in plain_parts {
        write_str(&mut out, p)?;
    }
    write_u32(&mut out, html_parts.len() as u32);
    for h in html_parts {
        write_str(&mut out, h)?;
    }
    write_u32(&mut out, attachments.len().min(MAX_ATTACHMENTS) as u32);
    for a in attachments.iter().take(MAX_ATTACHMENTS) {
        write_str(&mut out, &a.part_id)?;
        write_opt_str(&mut out, a.blob_id.as_deref())?;
        write_str(&mut out, &a.filename)?;
        write_str(&mut out, &a.mime_type)?;
        out.extend_from_slice(&a.size.to_le_bytes());
    }
    if out.len() > MAX_IPC_FRAME_BYTES {
        return Err(BlastdoorError::PayloadTooLarge);
    }
    Ok(out)
}

pub fn decode_jmap_body_payload(
    mut buf: &[u8],
) -> Result<(Vec<String>, Vec<String>, Vec<AttachmentMeta>), &'static str> {
    let n_plain = read_u32(&mut buf)? as usize;
    if n_plain > 1024 {
        return Err("too many plain parts");
    }
    let mut plain_parts = Vec::with_capacity(n_plain);
    for _ in 0..n_plain {
        plain_parts.push(read_str(&mut buf, MAX_IPC_FRAME_BYTES)?);
    }
    let n_html = read_u32(&mut buf)? as usize;
    if n_html > 1024 {
        return Err("too many html parts");
    }
    let mut html_parts = Vec::with_capacity(n_html);
    for _ in 0..n_html {
        html_parts.push(read_str(&mut buf, MAX_IPC_FRAME_BYTES)?);
    }
    let n_att = read_u32(&mut buf)? as usize;
    if n_att > MAX_ATTACHMENTS {
        return Err("too many attachments");
    }
    let mut attachments = Vec::with_capacity(n_att);
    for _ in 0..n_att {
        let part_id = read_str(&mut buf, 1024)?;
        let blob_id = read_opt_str(&mut buf, 1024)?;
        let filename = read_str(&mut buf, 1024)?;
        let mime_type = read_str(&mut buf, 512)?;
        let size = read_i64(&mut buf)?;
        attachments.push(AttachmentMeta {
            part_id,
            blob_id,
            filename,
            mime_type,
            size,
        });
    }
    if !buf.is_empty() {
        return Err("trailing bytes in jmap payload");
    }
    Ok((plain_parts, html_parts, attachments))
}

pub fn encode_ir(ir: &SemanticEmailIr) -> Result<Vec<u8>, BlastdoorError> {
    let mut out = Vec::with_capacity(ir.display_text.len() + 256);
    write_str(&mut out, &ir.display_text)?;
    write_opt_str(&mut out, ir.raw_html_sanitized.as_deref())?;
    write_opt_str(&mut out, ir.headers_formatted.as_deref())?;
    out.push(if ir.from_html { 1 } else { 0 });
    write_u32(&mut out, ir.blocked_remote_images as u32);
    write_u32(&mut out, ir.links.len() as u32);
    for l in &ir.links {
        write_u32(&mut out, l.num as u32);
        write_str(&mut out, &l.scheme)?;
        write_str(&mut out, &l.host)?;
        write_str(&mut out, &l.display_host)?;
        out.push(if l.is_punycode { 1 } else { 0 });
        write_str(&mut out, &l.path)?;
        write_str(&mut out, &l.full_url)?;
    }
    write_u32(&mut out, ir.attachments.len() as u32);
    for a in &ir.attachments {
        write_str(&mut out, &a.part_id)?;
        write_opt_str(&mut out, a.blob_id.as_deref())?;
        write_str(&mut out, &a.filename)?;
        write_str(&mut out, &a.mime_type)?;
        out.extend_from_slice(&a.size.to_le_bytes());
    }
    if out.len() > MAX_OUTPUT_BYTES {
        return Err(BlastdoorError::PayloadTooLarge);
    }
    Ok(out)
}

pub fn decode_ir(mut buf: &[u8]) -> Result<SemanticEmailIr, &'static str> {
    let display_text = read_str(&mut buf, MAX_DISPLAY_BYTES)?;
    let raw_html_sanitized = read_opt_str(&mut buf, MAX_DISPLAY_BYTES)?;
    let headers_formatted = read_opt_str(&mut buf, MAX_HEADERS_BYTES)?;
    let from_html = read_bool(&mut buf)?;
    let blocked_remote_images = read_u32(&mut buf)? as usize;

    let n_links = read_u32(&mut buf)? as usize;
    if n_links > MAX_LINKS {
        return Err("links exceeds MAX_LINKS");
    }
    let mut links = Vec::with_capacity(n_links);
    for _ in 0..n_links {
        let num = read_u32(&mut buf)? as usize;
        let scheme = read_str(&mut buf, 64)?;
        let host = read_str(&mut buf, 1024)?;
        let display_host = read_str(&mut buf, 1024)?;
        let is_punycode = read_bool(&mut buf)?;
        let path = read_str(&mut buf, 4096)?;
        let full_url = read_str(&mut buf, 8192)?;
        links.push(ExtractedLink {
            num,
            scheme,
            host,
            display_host,
            is_punycode,
            path,
            full_url,
        });
    }

    let n_att = read_u32(&mut buf)? as usize;
    if n_att > MAX_ATTACHMENTS {
        return Err("attachments exceeds MAX_ATTACHMENTS");
    }
    let mut attachments = Vec::with_capacity(n_att);
    for _ in 0..n_att {
        let part_id = read_str(&mut buf, 1024)?;
        let blob_id = read_opt_str(&mut buf, 1024)?;
        let filename = read_str(&mut buf, 1024)?;
        let mime_type = read_str(&mut buf, 512)?;
        let size = read_i64(&mut buf)?;
        attachments.push(AttachmentMeta {
            part_id,
            blob_id,
            filename,
            mime_type,
            size,
        });
    }
    if !buf.is_empty() {
        return Err("trailing bytes in SemanticEmailIr");
    }
    Ok(SemanticEmailIr {
        display_text,
        raw_html_sanitized,
        headers_formatted,
        from_html,
        blocked_remote_images,
        links,
        attachments,
    })
}

pub fn encode_response(resp: &WorkerResponse) -> Result<Vec<u8>, BlastdoorError> {
    let mut out = Vec::with_capacity(1024);
    write_u32(&mut out, resp.protocol_version);
    write_u32(&mut out, resp.parser_version);
    out.extend_from_slice(&resp.request_id.to_le_bytes());
    out.extend_from_slice(&resp.content_sha256);
    out.push(resp.status as u8);
    match &resp.ir {
        Some(ir) => {
            out.push(1);
            let ir_bytes = encode_ir(ir)?;
            out.extend_from_slice(&ir_bytes);
        }
        None => out.push(0),
    }
    if out.len() > MAX_OUTPUT_BYTES {
        return Err(BlastdoorError::PayloadTooLarge);
    }
    Ok(out)
}

pub fn decode_response(mut buf: &[u8]) -> Result<WorkerResponse, &'static str> {
    let protocol_version = read_u32(&mut buf)?;
    let parser_version = read_u32(&mut buf)?;
    let request_id = read_u64(&mut buf)?;
    if buf.len() < 32 {
        return Err("truncated sha256");
    }
    let mut content_sha256 = [0u8; 32];
    content_sha256.copy_from_slice(&buf[..32]);
    buf = &buf[32..];
    let status = ParseStatus::from_u8(read_u8(&mut buf)?).ok_or("invalid ParseStatus")?;
    let has_ir = read_u8(&mut buf)?;
    let ir = match has_ir {
        0 => {
            if !buf.is_empty() {
                return Err("trailing bytes after None ir");
            }
            None
        }
        1 => Some(decode_ir(buf)?),
        _ => return Err("invalid has_ir flag"),
    };
    Ok(WorkerResponse {
        protocol_version,
        parser_version,
        request_id,
        content_sha256,
        status,
        ir,
    })
}

/// Parent-side strict validator: treats worker output as untrusted.
pub fn validate_worker_response(
    resp: &WorkerResponse,
    expected_req_id: u64,
    expected_sha256: &[u8; 32],
) -> Result<(), &'static str> {
    if resp.protocol_version != PROTOCOL_VERSION {
        return Err("protocol_version mismatch");
    }
    if resp.parser_version != PARSER_VERSION {
        return Err("parser_version mismatch");
    }
    if resp.request_id != expected_req_id {
        return Err("request_id mismatch");
    }
    if &resp.content_sha256 != expected_sha256 {
        return Err("content_sha256 mismatch");
    }
    match resp.status {
        ParseStatus::ParseFailed | ParseStatus::RejectedTooLarge => {
            if resp.ir.is_some() {
                return Err("failed status must not carry IR");
            }
            return Ok(());
        }
        ParseStatus::Ok | ParseStatus::Truncated => {
            if resp.ir.is_none() {
                return Err("ok status missing IR");
            }
        }
    }
    if let Some(ref ir) = resp.ir {
        validate_ir(ir)?;
    }
    Ok(())
}

pub fn encoded_link_size(l: &ExtractedLink) -> usize {
    4 + (4 + l.scheme.len())
        + (4 + l.host.len())
        + (4 + l.display_host.len())
        + 1
        + (4 + l.path.len())
        + (4 + l.full_url.len())
}

pub fn encoded_attachment_size(a: &AttachmentMeta) -> usize {
    (4 + a.part_id.len())
        + (1 + a.blob_id.as_ref().map_or(0, |b| 4 + b.len()))
        + (4 + a.filename.len())
        + (4 + a.mime_type.len())
        + 8
}

/// Exact encoded byte size of `ir` without allocating.
pub fn encoded_ir_size(ir: &SemanticEmailIr) -> usize {
    let mut n = 4usize.saturating_add(ir.display_text.len());
    n = n.saturating_add(1 + ir.raw_html_sanitized.as_ref().map_or(0, |s| 4 + s.len()));
    n = n.saturating_add(1 + ir.headers_formatted.as_ref().map_or(0, |s| 4 + s.len()));
    n = n.saturating_add(1 + 4 + 4); // from_html + blocked_remote_images + n_links
    for l in &ir.links {
        n = n.saturating_add(encoded_link_size(l));
    }
    n = n.saturating_add(4); // n_att
    for a in &ir.attachments {
        n = n.saturating_add(encoded_attachment_size(a));
    }
    n
}

pub fn encoded_response_size(resp: &WorkerResponse) -> usize {
    RESPONSE_HEADER_OVERHEAD.saturating_add(resp.ir.as_ref().map_or(0, encoded_ir_size))
}

pub fn validate_ir(ir: &SemanticEmailIr) -> Result<(), &'static str> {
    if encoded_ir_size(ir).saturating_add(RESPONSE_HEADER_OVERHEAD) > MAX_OUTPUT_BYTES {
        return Err("aggregate IR exceeds MAX_OUTPUT_BYTES");
    }
    if ir.display_text.len() > MAX_DISPLAY_BYTES {
        return Err("display_text exceeds cap");
    }
    if has_forbidden_control_or_format(&ir.display_text) {
        return Err("forbidden control/format char in display_text");
    }
    if let Some(ref raw) = ir.raw_html_sanitized {
        if raw.len() > MAX_DISPLAY_BYTES {
            return Err("raw_html_sanitized exceeds cap");
        }
        if has_forbidden_control_or_format(raw) {
            return Err("forbidden control/format char in raw_html_sanitized");
        }
    }
    if let Some(ref hdrs) = ir.headers_formatted {
        if hdrs.len() > MAX_HEADERS_BYTES {
            return Err("headers_formatted exceeds cap");
        }
        if has_forbidden_control_or_format(hdrs) {
            return Err("forbidden control/format char in headers_formatted");
        }
    }
    if ir.links.len() > MAX_LINKS {
        return Err("links exceeds cap");
    }
    let mut prev_num = 0usize;
    for l in &ir.links {
        if l.num == 0 || l.num <= prev_num || l.num > 10_000 {
            return Err("non-monotonic link num");
        }
        prev_num = l.num;
        if l.scheme.len() > MAX_LINK_SCHEME_BYTES
            || l.host.len() > MAX_LINK_HOST_BYTES
            || l.display_host.len() > MAX_LINK_HOST_BYTES
            || l.path.len() > MAX_LINK_PATH_BYTES
            || l.full_url.len() > MAX_LINK_URL_BYTES
        {
            return Err("link field exceeds cap");
        }
        if l.scheme.is_empty()
            || !l.scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
        {
            return Err("invalid link scheme");
        }
        if has_forbidden_single_line_char(&l.host)
            || has_forbidden_single_line_char(&l.display_host)
            || has_forbidden_single_line_char(&l.path)
            || has_forbidden_single_line_char(&l.full_url)
        {
            return Err("forbidden control/format char in link");
        }
        // Independently re-derive authority/scheme/punycode from full_url so TUI
        // warnings cannot be spoofed by mismatched worker metadata.
        let Some(reparsed) = parse_single_url(l.num, &l.full_url) else {
            return Err("full_url failed parent re-parse");
        };
        if reparsed.scheme != l.scheme
            || reparsed.host != l.host
            || reparsed.display_host != l.display_host
            || reparsed.is_punycode != l.is_punycode
            || reparsed.path != l.path
        {
            return Err("link metadata disagrees with full_url");
        }
    }
    if ir.attachments.len() > MAX_ATTACHMENTS {
        return Err("attachments exceeds cap");
    }
    for a in &ir.attachments {
        if a.size < 0 {
            return Err("negative attachment size");
        }
        if a.part_id.len() > MAX_ATT_PART_ID_BYTES
            || a.blob_id.as_ref().is_some_and(|b| b.len() > MAX_ATT_BLOB_ID_BYTES)
            || a.filename.len() > MAX_ATT_FILENAME_BYTES
            || a.mime_type.len() > MAX_ATT_MIME_BYTES
        {
            return Err("attachment field exceeds cap");
        }
        if has_forbidden_single_line_char(&a.part_id)
            || has_forbidden_single_line_char(&a.filename)
            || has_forbidden_single_line_char(&a.mime_type)
        {
            return Err("forbidden control/format char in attachment");
        }
        if let Some(ref bid) = a.blob_id {
            if has_forbidden_single_line_char(bid) {
                return Err("forbidden control/format char in attachment blob_id");
            }
        }
        if a.filename.contains('/') || a.filename.contains('\\') {
            return Err("unsafe attachment filename");
        }
    }
    Ok(())
}

/// Byte-cap a UTF-8 string on a char boundary, mirroring the worker's
/// `cap_str_to` (hxmail-blastdoor src/main.rs:42-51).
fn cap_str(char_boundary_cut: String, max_bytes: usize) -> String {
    if char_boundary_cut.len() <= max_bytes {
        return char_boundary_cut;
    }
    let mut end = max_bytes;
    while end > 0 && !char_boundary_cut.is_char_boundary(end) {
        end -= 1;
    }
    char_boundary_cut[..end].to_string()
}

/// Parent-side mirror of the worker's `bound_attachments` (hxmail-blastdoor
/// src/main.rs:76-95). Length-caps every untrusted attachment metadata field
/// and clamps `size` to >= 0 (validate_ir rejects negative sizes on worker
/// responses; this is the same invariant for swapped-in server metadata).
/// The sync engine swaps server-supplied attachment metadata into a validated
/// IR after both cache hits and fresh parses; this keeps those fields under
/// the same caps the worker guarantees, so every `SemanticEmailIr` that
/// reaches caches or consumers enforces the validated-IR invariant.
///
/// Deliberately not enforced here, and why:
/// - Charset of `part_id`/`blob_id`: they are functional identifiers, never
///   rendered (render paths draw_safe `filename`/`mime_type` only); mutating
///   them would silently break attachment-to-part linkage.
/// - Aggregate MAX_OUTPUT_BYTES: nothing re-encodes the merged IR post-swap;
///   worst case is a ~2-3 MiB row in the semantic_ir_cache, which stays well
///   inside bounded-memory expectations.
/// Display safety (control/bidi chars in rendered fields) is separately
/// enforced at render time (`draw_safe`) just as it is for worker-capped
/// fields.
pub fn bound_untrusted_attachments(atts: Vec<AttachmentMeta>) -> Vec<AttachmentMeta> {
    atts.into_iter()
        .take(MAX_ATTACHMENTS)
        .map(|mut a| {
            a.part_id = cap_str(a.part_id, MAX_ATT_PART_ID_BYTES);
            a.filename = cap_str(a.filename, MAX_ATT_FILENAME_BYTES);
            a.mime_type = cap_str(a.mime_type, MAX_ATT_MIME_BYTES);
            if a.size < 0 {
                a.size = 0;
            }
            if let Some(bid) = a.blob_id.take() {
                a.blob_id = Some(cap_str(bid, MAX_ATT_BLOB_ID_BYTES));
            }
            a
        })
        .collect()
}

pub fn resolve_worker_binary() -> PathBuf {
    if let Ok(p) = std::env::var("HXMAIL_BLASTDOOR_BIN") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors().skip(1).take(6) {
            let candidate = ancestor.join("hxmail-blastdoor");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    PathBuf::from("hxmail-blastdoor")
}

pub struct BlastdoorClient {
    bin_path: PathBuf,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    next_req_id: u64,
    pub restart_count: u64,
    cancel: Option<Arc<CancelSignal>>,
    max_worker_rss_bytes: u64,
}

impl BlastdoorClient {
    pub fn new(bin_path: PathBuf) -> Self {
        Self {
            bin_path,
            child: None,
            stdin: None,
            stdout: None,
            next_req_id: 1,
            restart_count: 0,
            cancel: None,
            max_worker_rss_bytes: worker_rss_cap(),
        }
    }

    pub fn new_default() -> Self {
        Self::new(resolve_worker_binary())
    }

    pub fn set_cancel_signal(&mut self, cancel: Arc<CancelSignal>) {
        self.cancel = Some(cancel);
    }

    /// Lower-only override for the per-worker RSS ceiling (clamped to `1..=MAX_WORKER_RSS_BYTES`).
    pub fn set_max_worker_rss_bytes(&mut self, bytes: u64) {
        self.max_worker_rss_bytes = bytes.clamp(1, MAX_WORKER_RSS_BYTES);
    }

    fn is_cancelled(&self) -> bool {
        self.cancel.as_ref().is_some_and(|c| c.is_cancelled())
    }

    pub fn is_alive(&mut self) -> bool {
        if let Some(ref mut c) = self.child {
            matches!(c.try_wait(), Ok(None))
        } else {
            false
        }
    }

    pub fn shutdown(&mut self) {
        self.stdin.take();
        self.stdout.take();
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn ensure_started(&mut self) -> Result<(), BlastdoorError> {
        if self.is_cancelled() {
            self.shutdown();
            return Err(BlastdoorError::Cancelled);
        }
        if self.is_alive() {
            return Ok(());
        }
        if self.child.is_some() {
            self.restart_count += 1;
        }
        self.shutdown();

        let mut cmd = Command::new(&self.bin_path);
        cmd.env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| BlastdoorError::Spawn(format!("{}: {e}", self.bin_path.display())))?;
        let stdin = child.stdin.take().ok_or_else(|| BlastdoorError::Spawn("no stdin".into()))?;
        let stdout = child.stdout.take().ok_or_else(|| BlastdoorError::Spawn("no stdout".into()))?;

        // Set non-blocking I/O on pipes so every read/write is strictly bounded by deadline.
        if let Err(e) = set_nonblocking(stdin.as_raw_fd()).and_then(|_| set_nonblocking(stdout.as_raw_fd())) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }

        // Verify worker entered Seatbelt sandbox and emitted READY_BANNER before sending any untrusted bytes.
        let startup_deadline =
            Instant::now() + std::time::Duration::from_millis(STARTUP_TIMEOUT_MS as u64);
        let mut banner = [0u8; 4];
        let cancel_ref = self.cancel.as_deref();
        if let Err(e) = read_exact_deadline(stdout.as_raw_fd(), &mut banner, startup_deadline, STARTUP_TIMEOUT_MS, cancel_ref, Some((child.id(), self.max_worker_rss_bytes))) {
            let _ = child.kill();
            let _ = child.wait();
            if matches!(e, BlastdoorError::Cancelled) {
                return Err(BlastdoorError::Cancelled);
            }
            let err_msg = read_stderr_bounded(&mut child);
            return Err(BlastdoorError::SandboxActivation(format!("{e}; stderr={err_msg}")));
        }
        if &banner != READY_BANNER {
            let _ = child.kill();
            let _ = child.wait();
            return Err(BlastdoorError::SandboxActivation("bad ready banner".into()));
        }

        self.child = Some(child);
        self.stdin = Some(stdin);
        self.stdout = Some(stdout);
        Ok(())
    }

    pub fn child_pid(&self) -> Option<u32> {
        self.child.as_ref().map(|c| c.id())
    }

    /// Execute one isolated parse request with bounded 1x respawn on transient crash.
    /// Poison inputs that crash twice fail closed immediately.
    pub fn request(
        &mut self,
        kind: RequestKind,
        payload: &[u8],
    ) -> Result<(WorkerResponse, [u8; 32]), BlastdoorError> {
        if payload.len() > MAX_IPC_FRAME_BYTES {
            return Err(BlastdoorError::PayloadTooLarge);
        }
        let expected_sha = sha256_bytes(payload);
        let timeout_ms = if payload.len() > 256 * 1024 || kind == RequestKind::ParseRfc5322 {
            LARGE_TIMEOUT_MS
        } else {
            NORMAL_TIMEOUT_MS
        };

        let mut attempts = 0usize;
        loop {
            attempts += 1;
            self.ensure_started()?;
            let req_id = self.next_req_id;
            self.next_req_id += 1;

            match self.send_and_recv(req_id, kind, payload, &expected_sha, timeout_ms) {
                Ok(resp) => return Ok((resp, expected_sha)),
                Err(e @ BlastdoorError::WorkerCrashed)
                | Err(e @ BlastdoorError::Io(_))
                | Err(e @ BlastdoorError::Timeout(_)) => {
                    self.shutdown();
                    if attempts >= 2 {
                        return Err(e);
                    }
                    self.restart_count += 1;
                }
                Err(e) => {
                    self.shutdown();
                    return Err(e);
                }
            }
        }
    }

    fn send_and_recv(
        &mut self,
        req_id: u64,
        kind: RequestKind,
        payload: &[u8],
        expected_sha: &[u8; 32],
        timeout_ms: i32,
    ) -> Result<WorkerResponse, BlastdoorError> {
        let stdin_fd = self.stdin.as_ref().ok_or(BlastdoorError::WorkerCrashed)?.as_raw_fd();
        let stdout_fd = self.stdout.as_ref().ok_or(BlastdoorError::WorkerCrashed)?.as_raw_fd();
        let child_pid = self.child_pid().ok_or(BlastdoorError::WorkerCrashed)?;
        let rss_guard = Some((child_pid, self.max_worker_rss_bytes));
        let cancel_ref = self.cancel.as_deref();

        let deadline = Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);

        let mut hdr = [0u8; 17];
        hdr[0..4].copy_from_slice(&REQUEST_MAGIC.to_le_bytes());
        hdr[4..12].copy_from_slice(&req_id.to_le_bytes());
        hdr[12] = kind as u8;
        hdr[13..17].copy_from_slice(&(payload.len() as u32).to_le_bytes());

        write_all_deadline(stdin_fd, &hdr, deadline, timeout_ms, cancel_ref, rss_guard)?;
        write_all_deadline(stdin_fd, payload, deadline, timeout_ms, cancel_ref, rss_guard)?;

        let mut resp_hdr = [0u8; 8];
        read_exact_deadline(stdout_fd, &mut resp_hdr, deadline, timeout_ms, cancel_ref, rss_guard)?;

        let magic = u32::from_le_bytes(resp_hdr[0..4].try_into().unwrap());
        if magic != RESPONSE_MAGIC {
            return Err(BlastdoorError::Validation("bad response magic"));
        }
        let frame_len = u32::from_le_bytes(resp_hdr[4..8].try_into().unwrap()) as usize;
        if frame_len == 0 || frame_len > MAX_OUTPUT_BYTES {
            return Err(BlastdoorError::Validation("response frame_len out of bounds"));
        }

        let mut buf = vec![0u8; frame_len];
        read_exact_deadline(stdout_fd, &mut buf, deadline, timeout_ms, cancel_ref, rss_guard)?;

        if Instant::now() >= deadline {
            return Err(BlastdoorError::Timeout(timeout_ms));
        }

        let resp = decode_response(&buf).map_err(BlastdoorError::Validation)?;
        validate_worker_response(&resp, req_id, expected_sha).map_err(BlastdoorError::Validation)?;
        Ok(resp)
    }
}

impl Drop for BlastdoorClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Hard ceiling on the confined worker's resident memory, sampled by the
/// parent during every IPC wait. `RLIMIT_CPU` bounds CPU time and the
/// Seatbelt profile bounds syscalls, but no kernel rlimit on macOS bounds
/// RSS (`setrlimit(RLIMIT_DATA)` is refused), and a worker demonstrated
/// ~16 GiB resident in ~2 s under the production confinement (probe:
/// ~/Code/blastdoor-redteam/hxbd-probe-audit-2026-11). A breach reads as a
/// crash to the request loop: kill + bounded 1x respawn + transient-failure
/// escalation, so poison inputs stay poison via existing quarantine.
/// Known limits: sampling cannot catch allocations that complete (alloc +
/// free) between two samples, and sampling fails open if proc_pidinfo returns
/// no data (e.g., a harness denying process-info-pidinfo) rather than wedging
/// normal IPC.
pub const MAX_WORKER_RSS_BYTES: u64 = 1024 * 1024 * 1024;

/// Test/lower-only override. The cap cannot be raised above
/// `MAX_WORKER_RSS_BYTES` via this variable.
fn worker_rss_cap() -> u64 {
    if let Ok(v) = std::env::var("HXMAIL_BLASTDOOR_MAX_WORKER_RSS_BYTES") {
        if let Ok(bytes) = v.parse::<u64>() {
            if bytes > 0 && bytes < MAX_WORKER_RSS_BYTES {
                return bytes;
            }
        }
    }
    MAX_WORKER_RSS_BYTES
}

const POLL_SAMPLE_INTERVAL_MS: i32 = 250;

#[cfg(target_os = "macos")]
fn worker_resident_bytes(pid: u32) -> Option<u64> {
    // libproc's proc_pidinfo(PROC_PIDTASKINFO): resident_size is the second
    // uint64 field of struct proc_taskinfo (stable ABI across macOS).
    const PROC_PIDTASKINFO: i32 = 4;
    extern "C" {
        fn proc_pidinfo(
            pid: i32,
            flavor: i32,
            arg: u64,
            buf: *mut libc::c_void,
            size: i32,
        ) -> i32;
    }
    let mut buf = [0u8; 256];
    let n = unsafe {
        proc_pidinfo(
            pid as libc::pid_t,
            PROC_PIDTASKINFO,
            0,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len() as i32,
        )
    };
    if n < 16 {
        return None;
    }
    Some(u64::from_le_bytes(buf[8..16].try_into().unwrap()))
}

#[cfg(not(target_os = "macos"))]
fn worker_resident_bytes(_pid: u32) -> Option<u64> {
    None
}

/// Parent-side footprint sample; breach reported like any other worker death.
fn worker_rss_breach(pid: u32, cap: u64) -> bool {
    match worker_resident_bytes(pid) {
        Some(rss) => rss > cap,
        None => false,
    }
}

fn set_nonblocking(fd: std::os::fd::RawFd) -> Result<(), BlastdoorError> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(BlastdoorError::Io(io::Error::last_os_error()));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(BlastdoorError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

fn poll_fd(
    fd: RawFd,
    events: i16,
    deadline: Instant,
    timeout_ms: i32,
    cancel: Option<&CancelSignal>,
    rss_guard: Option<(u32, u64)>,
) -> Result<(), BlastdoorError> {
    loop {
        if cancel.is_some_and(|c| c.is_cancelled()) {
            return Err(BlastdoorError::Cancelled);
        }
        // Memory supervision: sampled on every poll wake (including silent
        // waits, which are split into POLL_SAMPLE_INTERVAL_MS segments below).
        if let Some((pid, cap)) = rss_guard {
            if worker_rss_breach(pid, cap) {
                return Err(BlastdoorError::WorkerCrashed);
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(BlastdoorError::Timeout(timeout_ms));
        }
        let rem_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .min(POLL_SAMPLE_INTERVAL_MS as u128)
            .clamp(1, i32::MAX as u128) as i32;
        let mut pfds = [
            libc::pollfd {
                fd,
                events,
                revents: 0,
            },
            libc::pollfd {
                fd: cancel.map_or(-1, |c| c.poll_fd()),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds: libc::nfds_t = if cancel.is_some() { 2 } else { 1 };
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, rem_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(BlastdoorError::Io(err));
        }
        if rc == 0 {
            // Segment timeout: only a real deadline expiry is an error.
            if Instant::now() >= deadline {
                return Err(BlastdoorError::Timeout(timeout_ms));
            }
            continue;
        }
        if cancel.is_some()
            && pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
        {
            return Err(BlastdoorError::Cancelled);
        }
        if pfds[0].revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return Err(BlastdoorError::WorkerCrashed);
        }
        return Ok(());
    }
}

fn write_all_deadline(
    fd: RawFd,
    mut data: &[u8],
    deadline: Instant,
    timeout_ms: i32,
    cancel: Option<&CancelSignal>,
    rss_guard: Option<(u32, u64)>,
) -> Result<(), BlastdoorError> {
    while !data.is_empty() {
        if cancel.is_some_and(|c| c.is_cancelled()) {
            return Err(BlastdoorError::Cancelled);
        }
        if let Some((pid, cap)) = rss_guard {
            if worker_rss_breach(pid, cap) {
                return Err(BlastdoorError::WorkerCrashed);
            }
        }
        if Instant::now() >= deadline {
            return Err(BlastdoorError::Timeout(timeout_ms));
        }
        let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
        if n > 0 {
            data = &data[n as usize..];
            continue;
        }
        if n == 0 {
            return Err(BlastdoorError::WorkerCrashed);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
            poll_fd(fd, libc::POLLOUT, deadline, timeout_ms, cancel, rss_guard)?;
        } else if err.kind() == io::ErrorKind::BrokenPipe {
            return Err(BlastdoorError::WorkerCrashed);
        } else {
            return Err(BlastdoorError::Io(err));
        }
    }
    Ok(())
}

fn read_exact_deadline(
    fd: RawFd,
    mut buf: &mut [u8],
    deadline: Instant,
    timeout_ms: i32,
    cancel: Option<&CancelSignal>,
    rss_guard: Option<(u32, u64)>,
) -> Result<(), BlastdoorError> {
    while !buf.is_empty() {
        if cancel.is_some_and(|c| c.is_cancelled()) {
            return Err(BlastdoorError::Cancelled);
        }
        if let Some((pid, cap)) = rss_guard {
            if worker_rss_breach(pid, cap) {
                return Err(BlastdoorError::WorkerCrashed);
            }
        }
        if Instant::now() >= deadline {
            return Err(BlastdoorError::Timeout(timeout_ms));
        }
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n > 0 {
            buf = &mut buf[n as usize..];
            continue;
        }
        if n == 0 {
            return Err(BlastdoorError::WorkerCrashed);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted {
            poll_fd(fd, libc::POLLIN, deadline, timeout_ms, cancel, rss_guard)?;
        } else {
            return Err(BlastdoorError::Io(err));
        }
    }
    Ok(())
}

fn read_stderr_bounded(child: &mut Child) -> String {
    if let Some(mut se) = child.stderr.take() {
        let _ = set_nonblocking(se.as_raw_fd());
        let mut buf = [0u8; 512];
        if let Ok(n) = se.read(&mut buf) {
            return String::from_utf8_lossy(&buf[..n]).trim().to_string();
        }
    }
    String::new()
}

fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_str(out: &mut Vec<u8>, s: &str) -> Result<(), BlastdoorError> {
    if out.len().saturating_add(4).saturating_add(s.len()) > MAX_IPC_FRAME_BYTES {
        return Err(BlastdoorError::PayloadTooLarge);
    }
    let len = u32::try_from(s.len()).map_err(|_| BlastdoorError::PayloadTooLarge)?;
    write_u32(out, len);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn write_opt_str(out: &mut Vec<u8>, s: Option<&str>) -> Result<(), BlastdoorError> {
    match s {
        Some(v) => {
            out.push(1);
            write_str(out, v)?;
        }
        None => out.push(0),
    }
    Ok(())
}

fn read_u8(buf: &mut &[u8]) -> Result<u8, &'static str> {
    if buf.is_empty() {
        return Err("unexpected eof u8");
    }
    let v = buf[0];
    *buf = &buf[1..];
    Ok(v)
}

fn read_bool(buf: &mut &[u8]) -> Result<bool, &'static str> {
    match read_u8(buf)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err("non-canonical bool"),
    }
}

fn read_u32(buf: &mut &[u8]) -> Result<u32, &'static str> {
    if buf.len() < 4 {
        return Err("unexpected eof u32");
    }
    let v = u32::from_le_bytes(buf[..4].try_into().unwrap());
    *buf = &buf[4..];
    Ok(v)
}

fn read_u64(buf: &mut &[u8]) -> Result<u64, &'static str> {
    if buf.len() < 8 {
        return Err("unexpected eof u64");
    }
    let v = u64::from_le_bytes(buf[..8].try_into().unwrap());
    *buf = &buf[8..];
    Ok(v)
}

fn read_i64(buf: &mut &[u8]) -> Result<i64, &'static str> {
    if buf.len() < 8 {
        return Err("unexpected eof i64");
    }
    let v = i64::from_le_bytes(buf[..8].try_into().unwrap());
    *buf = &buf[8..];
    Ok(v)
}

fn read_str(buf: &mut &[u8], max_len: usize) -> Result<String, &'static str> {
    let len = read_u32(buf)? as usize;
    if len > max_len {
        return Err("string exceeds max_len");
    }
    if buf.len() < len {
        return Err("unexpected eof str");
    }
    let s = std::str::from_utf8(&buf[..len]).map_err(|_| "invalid utf8")?;
    *buf = &buf[len..];
    Ok(s.to_string())
}

fn read_opt_str(buf: &mut &[u8], max_len: usize) -> Result<Option<String>, &'static str> {
    match read_u8(buf)? {
        0 => Ok(None),
        1 => Ok(Some(read_str(buf, max_len)?)),
        _ => Err("invalid opt tag"),
    }
}

pub mod sandbox {
    use std::ffi::{CStr, CString};
    use std::os::raw::{c_char, c_int};

    extern "C" {
        fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> c_int;
        fn sandbox_free_error(errorbuf: *mut c_char);
    }

    pub const BLASTDOOR_SEATBELT_PROFILE: &str = r#"(version 1)
(deny default)
(deny file-map-executable process-info* nvram*)
(deny dynamic-code-generation)
(deny network*)
(deny process-exec*)
(deny process-fork)
(deny mach-lookup)
(deny iokit-open)
(allow process-info-pidinfo (target self))
(allow signal (target self))
(allow file-read* (literal "/dev/urandom") (literal "/dev/random"))
(allow file-read* file-write-data (literal "/dev/null"))
(allow sysctl-read
    (sysctl-name "hw.activecpu" "hw.cachelinesize" "hw.cpufamily"
                 "hw.logicalcpu" "hw.logicalcpu_max" "hw.machine"
                 "hw.memsize" "hw.ncpu" "hw.nperflevels"
                 "hw.optional.arm.caps" "hw.pagesize" "hw.pagesize_compat"
                 "hw.physicalcpu" "hw.physicalcpu_max"
                 "kern.osproductversion" "kern.osversion"
                 "vm.malloc_ranges"))
"#;

    pub fn scrub_fds() -> Result<(), String> {
        let entries = std::fs::read_dir("/dev/fd")
            .map_err(|e| format!("failed to enumerate /dev/fd: {e}"))?;
        let mut to_close = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|e| format!("failed to read /dev/fd entry: {e}"))?;
            let name = entry.file_name();
            let s = name
                .to_str()
                .ok_or_else(|| "non-utf8 /dev/fd entry".to_string())?;
            let fd = s
                .parse::<i32>()
                .map_err(|_| format!("non-numeric /dev/fd entry: {s}"))?;
            if fd >= 3 {
                to_close.push(fd);
            }
        }
        for fd in to_close {
            let rc = unsafe { libc::close(fd) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EBADF) {
                    return Err(format!("close(fd={fd}) failed: {err}"));
                }
            }
        }
        Ok(())
    }

    pub fn apply_rlimits() -> Result<(), String> {
        unsafe {
            let zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &zero) != 0 {
                return Err("setrlimit RLIMIT_CORE failed".into());
            }
            let nofile = libc::rlimit {
                rlim_cur: 32,
                rlim_max: 32,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &nofile) != 0 {
                return Err("setrlimit RLIMIT_NOFILE failed".into());
            }
            let cpu = libc::rlimit {
                rlim_cur: 60,
                rlim_max: 60,
            };
            if libc::setrlimit(libc::RLIMIT_CPU, &cpu) != 0 {
                return Err("setrlimit RLIMIT_CPU failed".into());
            }
        }
        Ok(())
    }

    pub fn enter_sandbox() -> Result<(), String> {
        let prof = CString::new(BLASTDOOR_SEATBELT_PROFILE).map_err(|e| e.to_string())?;
        let mut err_ptr: *mut c_char = std::ptr::null_mut();
        let rc = unsafe { sandbox_init(prof.as_ptr(), 0, &mut err_ptr) };
        if rc != 0 {
            let msg = if !err_ptr.is_null() {
                let s = unsafe { CStr::from_ptr(err_ptr) }
                    .to_string_lossy()
                    .into_owned();
                unsafe { sandbox_free_error(err_ptr) };
                s
            } else {
                format!("sandbox_init returned {rc}")
            };
            return Err(msg);
        }
        Ok(())
    }
}

#[cfg(test)]
mod audit_ag5_tests {
    use super::*;

    #[test]
    fn untrusted_attachments_are_field_capped() {
        let att = AttachmentMeta {
            part_id: "p".repeat(5000),
            blob_id: Some("b".repeat(5000)),
            filename: format!("f{}", "a".repeat(2000)),
            mime_type: "m".repeat(4000),
            size: 7,
        };
        let got = bound_untrusted_attachments(vec![att; 300]);
        assert_eq!(got.len(), MAX_ATTACHMENTS, "count must be capped");
        for a in got {
            assert!(a.part_id.len() <= MAX_ATT_PART_ID_BYTES, "part_id cap");
            assert!(
                a.filename.len() <= MAX_ATT_FILENAME_BYTES,
                "filename cap"
            );
            assert!(a.mime_type.len() <= MAX_ATT_MIME_BYTES, "mime cap");
            assert!(
                a.blob_id.unwrap().len() <= MAX_ATT_BLOB_ID_BYTES,
                "blob_id cap"
            );
        }
    }

    #[test]
    fn untrusted_attachment_slicing_stays_on_char_boundaries() {
        // A multi-byte code point straddling the cap must not be split.
        let filename = "é".repeat(MAX_ATT_FILENAME_BYTES / 2); // 2-byte UTF-8
        let got = bound_untrusted_attachments(vec![AttachmentMeta {
            part_id: "1".into(),
            blob_id: None,
            filename,
            mime_type: "text/plain".into(),
            size: 1,
        }]);
        let capped = &got[0].filename;
        assert!(capped.len() <= MAX_ATT_FILENAME_BYTES);
        assert!(
            std::str::from_utf8(capped.as_bytes()).is_ok(),
            "cap must not split a code point"
        );
        assert!(!capped.is_empty(), "cap must not drop the whole string");
    }

    #[test]
    fn untrusted_attachment_negative_size_is_clamped() {
        let att = AttachmentMeta {
            part_id: "1".into(),
            blob_id: None,
            filename: "x.pdf".into(),
            mime_type: "application/pdf".into(),
            size: -5,
        };
        let got = bound_untrusted_attachments(vec![att]);
        assert_eq!(got[0].size, 0, "mirror validate_ir: size must be >= 0");
    }

    #[test]
    fn small_attachments_pass_through_unchanged() {
        let att = AttachmentMeta {
            part_id: "p1".into(),
            blob_id: Some("b1".into()),
            filename: "doc.pdf".into(),
            mime_type: "application/pdf".into(),
            size: 1024,
        };
        let got = bound_untrusted_attachments(vec![att.clone()]);
        assert_eq!(got, vec![att]);
    }
}
