use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedLink {
    pub num: usize,
    pub scheme: String,
    pub host: String,
    pub display_host: String,
    pub is_punycode: bool,
    pub path: String,
    pub full_url: String,
}

impl ExtractedLink {
    pub fn can_open_in_browser(&self) -> bool {
        self.scheme == "https" || self.scheme == "http"
    }
}

fn is_forbidden_format_or_control(ch: char) -> bool {
    let cp = ch as u32;
    if cp < 0x20 {
        return ch != '\n' && ch != '\t';
    }
    if cp == 0x7F || (0x80..=0x9F).contains(&cp) {
        return true;
    }
    matches!(
        cp,
        0x00AD               // soft hyphen
        | 0x034F             // combining grapheme joiner
        | 0x061C             // Arabic letter mark
        | 0x180E             // Mongolian vowel separator
        | 0x200B             // zero-width space
        | 0x200C             // zero-width non-joiner
        | 0x200E..=0x200F    // LRM, RLM
        | 0x202A..=0x202E    // bidi embeddings & overrides
        | 0x2060..=0x2064    // word joiner & invisible operators
        | 0x2066..=0x206F    // bidi isolates & deprecated format controls
        | 0xFEFF             // BOM / ZWNBSP
        | 0xFFF9..=0xFFFB    // interlinear annotations
        | 0xE0000..=0xE007F  // tag characters
    )
}

pub fn has_forbidden_control_or_format(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let next = scan_clean_sanitize(bytes, i);
        i = next;
        if i >= bytes.len() {
            break;
        }
        let ch = s[i..].chars().next().unwrap();
        if is_forbidden_format_or_control(ch) {
            return true;
        }
        i += ch.len_utf8();
    }
    false
}

/// Single-pass check for single-line fields (rejects `\n`, `\r`, `\t`, U+2028, U+2029
/// in addition to all forbidden control/format code points).
pub fn has_forbidden_single_line_char(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let next = scan_clean_ascii_printable(bytes, i);
        i = next;
        if i >= bytes.len() {
            break;
        }
        let ch = s[i..].chars().next().unwrap();
        if ch == '\n'
            || ch == '\t'
            || ch == '\u{2028}'
            || ch == '\u{2029}'
            || is_forbidden_format_or_control(ch)
        {
            return true;
        }
        i += ch.len_utf8();
    }
    false
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn scan_clean_ascii_printable_neon(bytes: &[u8], start: usize) -> usize {
    use std::arch::aarch64::*;
    let mut i = start;
    let len = bytes.len();
    let ptr = bytes.as_ptr();
    let v_20 = vdupq_n_u8(0x20);
    let v_5e = vdupq_n_u8(0x5E);
    while i + 16 <= len {
        let v = unsafe { vld1q_u8(ptr.add(i)) };
        let shifted = vsubq_u8(v, v_20);
        if vmaxvq_u8(shifted) > 0x5E {
            // Find exact first byte in this 16-byte block that is out of 0x20..=0x7E.
            let _ = v_5e;
            break;
        }
        i += 16;
    }
    while i < len {
        let b = bytes[i];
        if b < 0x20 || b > 0x7E {
            break;
        }
        i += 1;
    }
    i
}

#[inline]
fn scan_clean_ascii_printable(bytes: &[u8], start: usize) -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on aarch64 and pointer reads are strictly in-bounds.
        return unsafe { scan_clean_ascii_printable_neon(bytes, start) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut i = start;
        while i < bytes.len() {
            let b = bytes[i];
            if b < 0x20 || b > 0x7E {
                break;
            }
            i += 1;
        }
        i
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn scan_clean_sanitize_neon(bytes: &[u8], start: usize) -> usize {
    use std::arch::aarch64::*;
    let mut i = start;
    let len = bytes.len();
    let ptr = bytes.as_ptr();
    let v_20 = vdupq_n_u8(0x20);
    let v_5e = vdupq_n_u8(0x5E);
    let v_lf = vdupq_n_u8(b'\n');
    let v_tab = vdupq_n_u8(b'\t');
    while i + 16 <= len {
        let v = unsafe { vld1q_u8(ptr.add(i)) };
        let in_print = vcleq_u8(vsubq_u8(v, v_20), v_5e);
        let is_ws = vorrq_u8(vceqq_u8(v, v_lf), vceqq_u8(v, v_tab));
        let ok = vorrq_u8(in_print, is_ws);
        if vminvq_u8(ok) != 0xFF {
            break;
        }
        i += 16;
    }
    while i < len {
        let b = bytes[i];
        if !((b >= 0x20 && b <= 0x7E) || b == b'\n' || b == b'\t') {
            break;
        }
        i += 1;
    }
    i
}

#[inline]
fn scan_clean_sanitize(bytes: &[u8], start: usize) -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on aarch64 and pointer reads are strictly in-bounds.
        return unsafe { scan_clean_sanitize_neon(bytes, start) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut i = start;
        while i < bytes.len() {
            let b = bytes[i];
            if !((b >= 0x20 && b <= 0x7E) || b == b'\n' || b == b'\t') {
                break;
            }
            i += 1;
        }
        i
    }
}

#[inline]
fn skip_string_escape_body(bytes: &[u8], mut j: usize) -> usize {
    while j < bytes.len() {
        let b = bytes[j];
        if b == 0x07 {
            return j + 1;
        }
        if b == 0xC2 && j + 1 < bytes.len() && bytes[j + 1] == 0x9C {
            return j + 2;
        }
        if b == 0x1B && j + 1 < bytes.len() && bytes[j + 1] == b'\\' {
            return j + 2;
        }
        if b == b'\n' || b == b'\r' {
            return j;
        }
        j += 1;
    }
    j
}

#[inline]
fn skip_escape_at(bytes: &[u8], i: usize) -> Option<usize> {
    let b = bytes[i];
    if b == 0x1B {
        let mut j = i + 1;
        if j >= bytes.len() {
            return Some(j);
        }
        match bytes[j] {
            b'[' => {
                // CSI: parameter 0x30..=0x3F, intermediate 0x20..=0x2F, final 0x40..=0x7E
                j += 1;
                while j < bytes.len() && (0x20..=0x3F).contains(&bytes[j]) {
                    j += 1;
                }
                if j < bytes.len() && (0x40..=0x7E).contains(&bytes[j]) {
                    j += 1;
                }
                return Some(j);
            }
            b']' | b'P' | b'_' | b'^' | b'X' => {
                // OSC / DCS / APC / PM / SOS string until BEL (\x07), ST (\x1b\\ or \u{9c}), or newline
                return Some(skip_string_escape_body(bytes, j + 1));
            }
            _ => {
                // Nf / Fp / Fs 2+ byte escape sequence
                while j < bytes.len() && (0x20..=0x2F).contains(&bytes[j]) {
                    j += 1;
                }
                if j < bytes.len() && (0x30..=0x7E).contains(&bytes[j]) {
                    j += 1;
                }
                return Some(j);
            }
        }
    }
    if b == 0xC2 && i + 1 < bytes.len() {
        let b1 = bytes[i + 1];
        // 8-bit C1 CSI (\u{009B})
        if b1 == 0x9B {
            let mut j = i + 2;
            while j < bytes.len() && (0x20..=0x3F).contains(&bytes[j]) {
                j += 1;
            }
            if j < bytes.len() && (0x40..=0x7E).contains(&bytes[j]) {
                j += 1;
            }
            return Some(j);
        }
        // 8-bit C1 string introducers: DCS (0x90), SOS (0x98), OSC (0x9D), PM (0x9E), APC (0x9F)
        if matches!(b1, 0x90 | 0x98 | 0x9D | 0x9E | 0x9F) {
            return Some(skip_string_escape_body(bytes, i + 2));
        }
    }
    None
}

fn strip_terminal_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = scan_clean_sanitize(bytes, 0);
    if i == len {
        return input.to_string();
    }
    let mut out = String::with_capacity(len);
    out.push_str(&input[..i]);
    while i < len {
        if let Some(next_i) = skip_escape_at(bytes, i) {
            i = next_i;
            continue;
        }
        let b = bytes[i];
        if b < 0x80 {
            let clean_end = scan_clean_sanitize(bytes, i + 1);
            out.push_str(&input[i..clean_end]);
            i = clean_end;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Allowlist sanitizer for untrusted multi-line email and model output text.
pub fn sanitize_text(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = scan_clean_sanitize(bytes, 0);
    if i == len {
        return input.to_string();
    }
    let mut out = String::with_capacity(len);
    out.push_str(&input[..i]);
    while i < len {
        let span_end = scan_clean_sanitize(bytes, i);
        if span_end > i {
            out.push_str(&input[i..span_end]);
            i = span_end;
            if i >= len {
                break;
            }
        }
        if let Some(next_i) = skip_escape_at(bytes, i) {
            i = next_i;
            continue;
        }
        let b = bytes[i];
        if b == b'\r' {
            i += 1;
            while i < len {
                if let Some(next_i) = skip_escape_at(bytes, i) {
                    i = next_i;
                } else {
                    break;
                }
            }
            if i < len && bytes[i] == b'\n' {
                i += 1;
            }
            out.push('\n');
            continue;
        }
        if b < 0x80 {
            // Other C0 (<0x20, not \n/\t/\r/\x1b) or DEL (0x7F) are forbidden.
            i += 1;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        i += ch.len_utf8();
        if ch == '\u{2028}' || ch == '\u{2029}' {
            out.push('\n');
        } else if !is_forbidden_format_or_control(ch) {
            out.push(ch);
        }
    }
    out
}

/// Single-line sanitizer for headers, subjects, sender names, previews, and mailbox names.
pub fn sanitize_single_line(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;
    let mut prev_space = false;

    while i < len {
        if let Some(next_i) = skip_escape_at(bytes, i) {
            i = next_i;
            continue;
        }
        let b = bytes[i];
        if b == b' ' || b == b'\n' || b == b'\t' || b == b'\r' {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
            i += 1;
            continue;
        }
        if b > 0x20 && b <= 0x7E {
            // Scan contiguous non-space printable ASCII (0x21..=0x7E)
            let start = i;
            i += 1;
            while i < len && bytes[i] > 0x20 && bytes[i] <= 0x7E {
                i += 1;
            }
            out.push_str(&input[start..i]);
            prev_space = false;
            continue;
        }
        if b < 0x80 {
            // Forbidden C0 / DEL
            i += 1;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        i += ch.len_utf8();
        if ch == '\u{2028}' || ch == '\u{2029}' {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else if !is_forbidden_format_or_control(ch) {
            out.push(ch);
            prev_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Second line of defense at UI draw time: refuses all control bytes (including \n and \x1b),
/// expanding tabs to spaces, and dropping DEL, C1, bidi, and zero-width format characters.
pub fn draw_safe(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = scan_clean_ascii_printable(bytes, 0);
    if i == len {
        return input.to_string();
    }
    let mut out = String::with_capacity(len);
    out.push_str(&input[..i]);
    while i < len {
        let span_end = scan_clean_ascii_printable(bytes, i);
        if span_end > i {
            out.push_str(&input[i..span_end]);
            i = span_end;
            if i >= len {
                break;
            }
        }
        if let Some(next_i) = skip_escape_at(bytes, i) {
            i = next_i;
            continue;
        }
        let b = bytes[i];
        if b == b'\t' || b == b'\n' || b == b'\r' {
            out.push(' ');
            i += 1;
            continue;
        }
        if b < 0x80 {
            i += 1;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        i += ch.len_utf8();
        if !is_forbidden_format_or_control(ch) {
            out.push(ch);
        }
    }
    out
}

/// Sanitize an untrusted attachment filename so it can never traverse directories or inject controls.
pub fn sanitize_filename(input: &str) -> String {
    let no_esc = strip_terminal_escapes(input);
    // Take only the basename after any '/' or '\\'
    let base = no_esc
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    let mut out = String::new();
    for ch in base.chars() {
        if (ch as u32) < 0x20 || is_forbidden_format_or_control(ch) {
            continue;
        }
        if matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            out.push('_');
            continue;
        }
        out.push(ch);
        if out.len() >= 120 {
            break;
        }
    }
    let trimmed = out.trim_matches(|c: char| c == '.' || c == ' ');
    if trimmed.is_empty() {
        "attachment.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Format a host for display, converting non-ASCII / IDN hosts to ASCII punycode so lookalike
/// homographs are always visible. Returns (display_host, was_converted_to_punycode).
pub fn format_host_display(host: &str) -> (String, bool) {
    let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
    let lower = trimmed.to_lowercase();
    if lower.is_ascii() {
        let already_puny = lower.split('.').any(|lbl| lbl.starts_with("xn--"));
        return (lower, already_puny);
    }
    match idna::domain_to_ascii(&lower) {
        Ok(ascii) => (ascii, true),
        Err(_) => {
            // Fallback: escape non-ASCII code points explicitly so homographs can never masquerade
            let mut safe = String::new();
            for ch in lower.chars() {
                if ch.is_ascii() {
                    safe.push(ch);
                } else {
                    safe.push_str(&format!("\\u{{{:04X}}}", ch as u32));
                }
            }
            (safe, true)
        }
    }
}

const KNOWN_SCHEMES: &[&str] = &[
    "https://",
    "http://",
    "file://",
    "ftp://",
    "ssh://",
    "smb://",
    "javascript:",
    "mailto:",
    "data:",
    "tel:",
];

fn trim_url_trailing_punct(mut s: &str) -> &str {
    // Parenthesis depth is computed once. Recounting it inside the loop made
    // URLs with long trailing ')' runs quadratic in the URL length, so a
    // compromised worker could spend unbounded parent CPU inside `validate_ir`.
    let opens = s.bytes().filter(|&b| b == b'(').count();
    let mut closes = s.bytes().filter(|&b| b == b')').count();
    loop {
        if let Some(ch) = s.chars().next_back() {
            if matches!(
                ch,
                '.' | ',' | ';' | ':' | '!' | '?' | '>' | ']' | '"' | '\''
            ) {
                s = &s[..s.len() - ch.len_utf8()];
                continue;
            }
            if ch == ')' && closes > opens {
                closes -= 1;
                s = &s[..s.len() - 1];
                continue;
            }
        }
        break;
    }
    s
}

pub fn parse_single_url(num: usize, raw_url: &str) -> Option<ExtractedLink> {
    let cleaned = sanitize_single_line(raw_url);
    let trimmed = trim_url_trailing_punct(cleaned.trim());
    let colon = trimmed.find(':')?;
    let scheme = trimmed[..colon].to_ascii_lowercase();
    if scheme.is_empty() || !scheme.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.') {
        return None;
    }
    let rest = &trimmed[colon + 1..];
    if let Some(after_slashes) = rest.strip_prefix("//") {
        let (authority, path_part) = match after_slashes.find(['/', '?', '#']) {
            Some(idx) => (&after_slashes[..idx], &after_slashes[idx..]),
            None => (after_slashes, ""),
        };
        // Strip userinfo@ if present so attacker user@trusted.com@evil.com shows evil.com!
        let host_port = authority.rsplit('@').next().unwrap_or(authority);
        let host_only = if host_port.starts_with('[') {
            host_port
        } else {
            host_port.split(':').next().unwrap_or(host_port)
        };
        if host_only.is_empty() && scheme != "file" {
            return None;
        }
        let (display_host, is_punycode) = if host_only.is_empty() {
            ("(local)".to_string(), false)
        } else {
            format_host_display(host_only)
        };
        Some(ExtractedLink {
            num,
            scheme,
            host: host_only.to_lowercase(),
            display_host,
            is_punycode,
            path: path_part.to_string(),
            full_url: trimmed.to_string(),
        })
    } else {
        // Non-hierarchical scheme like javascript: or mailto: or data:
        Some(ExtractedLink {
            num,
            scheme: scheme.clone(),
            host: String::new(),
            display_host: format!("{}:", scheme),
            is_punycode: false,
            path: rest.chars().take(120).collect(),
            full_url: trimmed.to_string(),
        })
    }
}

/// Extract URLs from sanitized body text, returning numbered `[N]` reference metadata.
pub fn extract_links(text: &str) -> Vec<ExtractedLink> {
    let mut out = Vec::new();
    // Duplicate detection over a Vec was quadratic; a link-dense body is
    // attacker-controlled input on the worker's hot path.
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for token in text.split_whitespace() {
        let candidate = token.trim_start_matches(['<', '(', '[', '"', '\'']);
        let lower = candidate.to_ascii_lowercase();
        if KNOWN_SCHEMES.iter().any(|p| lower.starts_with(p)) {
            if let Some(link) = parse_single_url(out.len() + 1, candidate) {
                if seen.insert(link.full_url.clone()) {
                    let mut numbered = link;
                    numbered.num = out.len() + 1;
                    out.push(numbered);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_osc52_osc8_csi_dcs_and_c1() {
        let hostile = concat!(
            "Hello\x1b]52;c;SGVsbG8=\x07World",
            "\x1b]8;;https://evil.example\x1b\\Click\x1b]8;;\x1b\\",
            "\x1b[2J\x1b[?1049h\x1bP1$r\x1b\\Safe\u{009b}31mRed",
        );
        let cleaned = sanitize_text(hostile);
        assert!(!cleaned.contains('\x1b'));
        assert!(!cleaned.contains("52;c;"));
        assert!(!cleaned.contains("evil.example"));
        assert!(!cleaned.contains('\u{009b}'));
        assert_eq!(cleaned, "HelloWorldClickSafeRed");
    }

    #[test]
    fn strips_every_forbidden_codepoint_and_keeps_lf_tab() {
        for cp in 0x00u32..=0x1F {
            if cp == 0x09 || cp == 0x0A || cp == 0x0D || cp == 0x1B {
                continue;
            }
            let ch = char::from_u32(cp).unwrap();
            let s = format!("a{}b", ch);
            assert_eq!(sanitize_text(&s), "ab", "failed for C0 U+{:04X}", cp);
        }
        // ESC introduces a 2-byte ECMA-48 escape (e.g. ESC c RIS reset) or trailing bare ESC
        assert_eq!(sanitize_text("a\x1bcZ"), "aZ");
        assert_eq!(sanitize_text("a\x1b"), "a");
        assert_eq!(sanitize_text("a\r\nb\rc\td"), "a\nb\nc\td");
        assert_eq!(sanitize_text("a\x7fb"), "ab");
        for cp in 0x80u32..=0x9F {
            if cp == 0x9B {
                // 8-bit CSI consumes parameters + final byte (0x40..=0x7E)
                assert_eq!(sanitize_text("a\u{009b}31mb"), "ab");
                continue;
            }
            if matches!(cp, 0x90 | 0x98 | 0x9D | 0x9E | 0x9F) {
                // C1 string introducers consume up to BEL/ST
                let ch = char::from_u32(cp).unwrap();
                assert_eq!(sanitize_text(&format!("a{}payload\x07b", ch)), "ab");
                continue;
            }
            let ch = char::from_u32(cp).unwrap();
            assert_eq!(sanitize_text(&format!("a{}b", ch)), "ab", "failed C1 U+{:04X}", cp);
        }
        let forbidden = [
            '\u{00AD}', '\u{061C}', '\u{200B}', '\u{200C}', '\u{200E}', '\u{200F}',
            '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2060}',
            '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{FEFF}',
        ];
        for ch in forbidden {
            assert_eq!(
                sanitize_text(&format!("x{}y", ch)),
                "xy",
                "failed forbidden U+{:04X}",
                ch as u32
            );
        }
    }

    #[test]
    fn draw_safe_blocks_newlines_and_raw_controls() {
        let dirty = "line1\nline2\x1b[31m\tcol\u{202E}gpj.exe";
        let out = draw_safe(dirty);
        assert!(!out.chars().any(|c| (c as u32) < 0x20 || c == '\x7f'));
        assert!(!out.contains('\u{202E}'));
        assert!(out.contains("line1 line2"));
    }

    #[test]
    fn sanitizes_hostile_filenames_against_traversal_and_controls() {
        assert_eq!(sanitize_filename("../../.ssh/authorized_keys"), "authorized_keys");
        assert_eq!(sanitize_filename("..\\..\\evil\x1b[2J.exe"), "evil.exe");
        assert_eq!(sanitize_filename("..."), "attachment.bin");
        assert_eq!(sanitize_filename(""), "attachment.bin");
        assert_eq!(sanitize_filename("invoice\u{202E}fdp.scr"), "invoicefdp.scr");
    }

    #[test]
    fn punycode_encodes_homograph_hosts_and_restricts_browser_schemes() {
        let (disp, puny) = format_host_display("аррӏе.com");
        assert!(puny);
        assert!(disp.starts_with("xn--"));

        let body = "Pay at https://pay.whitfield-b00ks.example/portal?id=1 or javascript:alert(1) or file:///etc/passwd or http://аррӏе.com/login.";
        let links = extract_links(body);
        assert_eq!(links.len(), 4);
        assert_eq!(links[0].scheme, "https");
        assert_eq!(links[0].display_host, "pay.whitfield-b00ks.example");
        assert!(links[0].can_open_in_browser());
        assert_eq!(links[1].scheme, "javascript");
        assert!(!links[1].can_open_in_browser());
        assert_eq!(links[2].scheme, "file");
        assert!(!links[2].can_open_in_browser());
        assert!(links[3].is_punycode);
        assert!(links[3].display_host.starts_with("xn--"));
    }

    #[test]
    fn userinfo_spoofed_authority_extracts_real_host() {
        let link = parse_single_url(1, "https://fastmail.com@evil-phish.example/login").unwrap();
        assert_eq!(link.display_host, "evil-phish.example");
    }
}
