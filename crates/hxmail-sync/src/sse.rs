//! Bounded WHATWG EventSource (SSE) parser and RFC 8620 §7.1 StateChange decoder.

use std::collections::BTreeMap;

pub const MAX_SSE_LINE_BYTES: usize = 16 * 1024;
pub const MAX_SSE_EVENT_BYTES: usize = 64 * 1024;
pub const MAX_SSE_ID_BYTES: usize = 1024;
pub const DEFAULT_RETRY_MS: u64 = 3_000;
pub const MIN_RETRY_MS: u64 = 1_000;
pub const MAX_RETRY_MS: u64 = 300_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: String,
    pub data: String,
    pub id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseParseError {
    LineTooLong(usize),
    EventTooLarge(usize),
    InvalidUtf8,
}

impl std::fmt::Display for SseParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LineTooLong(n) => write!(f, "SSE line exceeds {n} byte limit"),
            Self::EventTooLarge(n) => write!(f, "SSE event exceeds {n} byte limit"),
            Self::InvalidUtf8 => write!(f, "SSE stream contains invalid UTF-8"),
        }
    }
}

impl std::error::Error for SseParseError {}

/// Incremental, bounded WHATWG HTML §9.2 EventSource parser.
///
/// Handles UTF-8 BOM at stream start, `\r\n` / `\r` / `\n` line terminators
/// split across arbitrary read chunks, comments, multi-line `data:`, `event:`,
/// `id:` (NUL rejection + empty id reset), `retry:` clamping, and EOF discard
/// of unterminated events.
pub struct SseParser {
    line_buf: Vec<u8>,
    saw_first_byte: bool,
    pending_cr: bool,
    event_type: String,
    data_buf: String,
    pending_id: Option<String>,
    last_event_id: Option<String>,
    retry_ms: u64,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::new()
    }
}

impl SseParser {
    pub fn new() -> Self {
        Self {
            line_buf: Vec::with_capacity(512),
            saw_first_byte: false,
            pending_cr: false,
            event_type: String::new(),
            data_buf: String::new(),
            pending_id: None,
            last_event_id: None,
            retry_ms: DEFAULT_RETRY_MS,
        }
    }

    pub fn with_last_event_id(last_event_id: Option<String>) -> Self {
        let mut p = Self::new();
        p.last_event_id = last_event_id;
        p
    }

    pub fn last_event_id(&self) -> Option<&str> {
        self.last_event_id.as_deref()
    }

    pub fn retry_ms(&self) -> u64 {
        self.retry_ms
    }

    /// Feed a raw byte chunk into the parser and append any complete events to `out`.
    pub fn feed(&mut self, mut chunk: &[u8], out: &mut Vec<SseEvent>) -> Result<(), SseParseError> {
        if !self.saw_first_byte && !chunk.is_empty() && self.line_buf.is_empty() {
            if chunk.starts_with(&[0xEF, 0xBB, 0xBF]) {
                chunk = &chunk[3..];
                self.saw_first_byte = true;
            } else if chunk[0] != 0xEF {
                self.saw_first_byte = true;
            }
        }

        for &b in chunk {
            if self.pending_cr {
                self.pending_cr = false;
                if b == b'\n' {
                    continue;
                }
            }
            if b == b'\r' {
                self.pending_cr = true;
                self.process_line(out)?;
            } else if b == b'\n' {
                self.process_line(out)?;
            } else {
                if self.line_buf.len() >= MAX_SSE_LINE_BYTES {
                    return Err(SseParseError::LineTooLong(MAX_SSE_LINE_BYTES));
                }
                self.line_buf.push(b);
                if !self.saw_first_byte && self.line_buf.len() >= 3 {
                    self.saw_first_byte = true;
                    if self.line_buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
                        self.line_buf.drain(..3);
                    }
                }
            }
        }
        Ok(())
    }

    /// Signal EOF: per WHATWG HTML §9.2.6, an unterminated event is discarded.
    pub fn finish(&mut self) {
        self.line_buf.clear();
        self.data_buf.clear();
        self.event_type.clear();
        self.pending_id = None;
        self.pending_cr = false;
    }

    fn process_line(&mut self, out: &mut Vec<SseEvent>) -> Result<(), SseParseError> {
        if !self.saw_first_byte {
            self.saw_first_byte = true;
            if self.line_buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
                self.line_buf.drain(..3);
            }
        }

        let line = std::str::from_utf8(&self.line_buf).map_err(|_| SseParseError::InvalidUtf8)?;
        if line.is_empty() {
            self.line_buf.clear();
            self.dispatch(out);
            return Ok(());
        }
        if line.starts_with(':') {
            self.line_buf.clear();
            return Ok(());
        }

        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };

        match field {
            "event" => {
                if value.len() > MAX_SSE_LINE_BYTES {
                    return Err(SseParseError::LineTooLong(MAX_SSE_LINE_BYTES));
                }
                self.event_type.clear();
                self.event_type.push_str(value);
            }
            "data" => {
                let needed = self.data_buf.len() + value.len() + 1;
                if needed > MAX_SSE_EVENT_BYTES {
                    return Err(SseParseError::EventTooLarge(MAX_SSE_EVENT_BYTES));
                }
                self.data_buf.push_str(value);
                self.data_buf.push('\n');
            }
            "id" => {
                if !value.contains('\0') && value.len() <= MAX_SSE_ID_BYTES {
                    self.pending_id = Some(value.to_string());
                }
            }
            "retry" => {
                if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(ms) = value.parse::<u64>() {
                        self.retry_ms = ms.clamp(MIN_RETRY_MS, MAX_RETRY_MS);
                    }
                }
            }
            _ => {}
        }

        self.line_buf.clear();
        Ok(())
    }

    fn dispatch(&mut self, out: &mut Vec<SseEvent>) {
        let ev_name = if self.event_type.is_empty() {
            "message".to_string()
        } else {
            std::mem::take(&mut self.event_type)
        };

        // RFC 8620 §7.3: ping events MUST NOT set a new event id.
        if ev_name != "ping" {
            if let Some(id) = self.pending_id.take() {
                if id.is_empty() {
                    self.last_event_id = None;
                } else {
                    self.last_event_id = Some(id);
                }
            }
        } else {
            self.pending_id = None;
        }

        if self.data_buf.is_empty() {
            return;
        }
        if self.data_buf.ends_with('\n') {
            self.data_buf.pop();
        }
        let data = std::mem::take(&mut self.data_buf);
        out.push(SseEvent {
            event: ev_name,
            data,
            id: self.last_event_id.clone(),
        });
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StateChangeUpdate {
    pub email_state: Option<String>,
    pub mailbox_state: Option<String>,
    pub other_types: BTreeMap<String, String>,
}

/// Decode an RFC 8620 §7.1 `StateChange` JSON payload for `account_id`.
/// Returns `Ok(None)` if the payload is valid StateChange JSON but contains
/// no changes for `account_id`.
pub fn parse_state_change(data: &str, account_id: &str) -> Result<Option<StateChangeUpdate>, String> {
    let v: serde_json::Value =
        serde_json::from_str(data).map_err(|_| "StateChange payload is not valid JSON".to_string())?;
    if let Some(ty) = v.get("@type").and_then(|t| t.as_str()) {
        if ty != "StateChange" {
            return Err(format!("unexpected @type in state event: {ty}"));
        }
    }
    let Some(changed) = v.get("changed").and_then(|c| c.as_object()) else {
        return Err("StateChange missing changed object".to_string());
    };
    let Some(acct_map) = changed.get(account_id).and_then(|a| a.as_object()) else {
        return Ok(None);
    };
    let mut upd = StateChangeUpdate::default();
    for (k, val) in acct_map {
        if let Some(s) = val.as_str() {
            match k.as_str() {
                "Email" => upd.email_state = Some(s.to_string()),
                "Mailbox" => upd.mailbox_state = Some(s.to_string()),
                _ => {
                    upd.other_types.insert(k.clone(), s.to_string());
                }
            }
        }
    }
    Ok(Some(upd))
}

/// Decode an RFC 8620 §7.3 `ping` event payload (`{"interval": N}`).
pub fn parse_ping_interval(data: &str) -> Option<u64> {
    let v: serde_json::Value = serde_json::from_str(data).ok()?;
    v.get("interval").and_then(|n| n.as_u64())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bom_crlf_cr_lf_multiline_and_comments() {
        let mut p = SseParser::new();
        let mut out = Vec::new();
        let stream = b"\xEF\xBB\xBF: keepalive\r\nevent: state\rid: e-1\ndata: {\"@type\":\"StateChange\",\r\ndata: \"changed\":{\"a1\":{\"Email\":\"s9\"}}}\n\n";
        for chunk in stream.chunks(3) {
            p.feed(chunk, &mut out).unwrap();
        }
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].event, "state");
        assert_eq!(out[0].id.as_deref(), Some("e-1"));
        assert_eq!(
            out[0].data,
            "{\"@type\":\"StateChange\",\n\"changed\":{\"a1\":{\"Email\":\"s9\"}}}"
        );
    }

    #[test]
    fn id_nul_rejected_empty_id_clears_and_ping_does_not_overwrite_id() {
        let mut p = SseParser::new();
        let mut out = Vec::new();
        p.feed(b"event: state\nid: good-1\ndata: {\"changed\":{}}\n\n", &mut out)
            .unwrap();
        assert_eq!(p.last_event_id(), Some("good-1"));

        p.feed(b"event: ping\nid: bad-ping-id\ndata: {\"interval\":60}\n\n", &mut out)
            .unwrap();
        assert_eq!(p.last_event_id(), Some("good-1"));
        assert_eq!(parse_ping_interval(&out[1].data), Some(60));

        p.feed(b"id: has\0nul\ndata: x\n\n", &mut out).unwrap();
        assert_eq!(p.last_event_id(), Some("good-1"));

        p.feed(b"id:\ndata: y\n\n", &mut out).unwrap();
        assert_eq!(p.last_event_id(), None);
    }

    #[test]
    fn eof_discards_unterminated_event_and_retry_is_clamped() {
        let mut p = SseParser::new();
        let mut out = Vec::new();
        p.feed(b"retry: 50\nretry: 9999999\nretry: abc\ndata: partial", &mut out)
            .unwrap();
        p.finish();
        assert!(out.is_empty());
        assert_eq!(p.retry_ms(), MAX_RETRY_MS);
    }

    #[test]
    fn parses_split_bom_across_one_byte_chunks() {
        let mut p = SseParser::new();
        let mut out = Vec::new();
        let stream = b"\xEF\xBB\xBFdata: hello\n\n";
        for b in stream {
            p.feed(std::slice::from_ref(b), &mut out).unwrap();
        }
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].data, "hello");
    }

    #[test]
    fn enforces_line_and_event_bounds() {
        let mut p = SseParser::new();
        let mut out = Vec::new();
        let big_line = vec![b'a'; MAX_SSE_LINE_BYTES + 1];
        assert!(matches!(
            p.feed(&big_line, &mut out),
            Err(SseParseError::LineTooLong(_))
        ));

        let mut p2 = SseParser::new();
        let chunk = format!("data: {}\n", "x".repeat(8000));
        let mut hit = false;
        for _ in 0..12 {
            if matches!(
                p2.feed(chunk.as_bytes(), &mut out),
                Err(SseParseError::EventTooLarge(_))
            ) {
                hit = true;
                break;
            }
        }
        assert!(hit);
    }

    #[test]
    fn state_change_filters_account() {
        let upd = parse_state_change(
            r#"{"@type":"StateChange","changed":{"acct1":{"Email":"e5","Mailbox":"m2"},"other":{"Email":"e9"}}}"#,
            "acct1",
        )
        .unwrap()
        .unwrap();
        assert_eq!(upd.email_state.as_deref(), Some("e5"));
        assert_eq!(upd.mailbox_state.as_deref(), Some("m2"));
        assert!(parse_state_change(r#"{"@type":"StateChange","changed":{}}"#, "acct1")
            .unwrap()
            .is_none());
    }
}
