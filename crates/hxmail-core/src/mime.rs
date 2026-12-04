use crate::sanitize::{
    extract_links, parse_single_url, sanitize_filename, sanitize_single_line, sanitize_text,
    ExtractedLink,
};
use mail_parser::MessageParser;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt::Write as _;
use std::io::Read;

// Re-exported so integration tests can build compressed fixtures without adding
// another dependency edge to the crate manifest.
#[doc(hidden)]
pub use flate2;

pub const MAX_RAW_EMAIL_BYTES: usize = 32 * 1024 * 1024; // 32 MiB cap
pub const MAX_DISPLAY_TEXT_BYTES: usize = 512 * 1024; // 512 KiB display text cap
pub const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024; // 16 MiB decompression cap
pub const MAX_MIME_PARTS: usize = 256; // pathological MIME part cap
const MAX_HEADER_SUMMARY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub part_id: String,
    pub blob_id: Option<String>,
    pub filename: String,
    pub mime_type: String,
    pub size: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedEmail {
    pub display_text: String,
    pub from_html: bool,
    pub raw_html: Option<String>,
    pub blocked_remote_images: usize,
    pub parse_failed: bool,
    pub attachments: Vec<AttachmentMeta>,
    pub links: Vec<ExtractedLink>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListKind {
    Ul,
    Ol(usize),
}

fn is_void_element(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn is_always_suppressed_tag(tag: &str) -> bool {
    matches!(
        tag,
        "script" | "style" | "form" | "head" | "noscript" | "svg" | "template"
    )
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn find_byte_neon(haystack: &[u8], needle: u8) -> Option<usize> {
    use std::arch::aarch64::*;
    let len = haystack.len();
    let ptr = haystack.as_ptr();
    let v_needle = vdupq_n_u8(needle);
    let mut i = 0;
    while i + 16 <= len {
        let v = unsafe { vld1q_u8(ptr.add(i)) };
        let eq = vceqq_u8(v, v_needle);
        if vmaxvq_u8(eq) != 0 {
            break;
        }
        i += 16;
    }
    while i < len {
        if haystack[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on aarch64 and pointer reads are strictly in-bounds.
        return unsafe { find_byte_neon(haystack, needle) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        haystack.iter().position(|&b| b == needle)
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn find_lt_or_amp_neon(haystack: &[u8]) -> usize {
    use std::arch::aarch64::*;
    let len = haystack.len();
    let ptr = haystack.as_ptr();
    let v_lt = vdupq_n_u8(b'<');
    let v_amp = vdupq_n_u8(b'&');
    let mut i = 0;
    while i + 16 <= len {
        let v = unsafe { vld1q_u8(ptr.add(i)) };
        let hit = vorrq_u8(vceqq_u8(v, v_lt), vceqq_u8(v, v_amp));
        if vmaxvq_u8(hit) != 0 {
            break;
        }
        i += 16;
    }
    while i < len {
        let b = haystack[i];
        if b == b'<' || b == b'&' {
            return i;
        }
        i += 1;
    }
    len
}

#[inline]
fn find_lt_or_amp(haystack: &[u8]) -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on aarch64 and pointer reads are strictly in-bounds.
        return unsafe { find_lt_or_amp_neon(haystack) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut i = 0;
        while i < haystack.len() {
            let b = haystack[i];
            if b == b'<' || b == b'&' {
                return i;
            }
            i += 1;
        }
        haystack.len()
    }
}

#[inline]
fn starts_with_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    haystack.len() >= needle_lower.len() && haystack[..needle_lower.len()].eq_ignore_ascii_case(needle_lower)
}

#[inline]
fn strip_important_ci(val: &str) -> &str {
    let t = val.trim();
    // Byte-index arithmetic on attacker-controlled UTF-8: `t.len() - 10` can land
    // inside a multi-byte character, so probe with `get` before slicing.
    if t.len() >= 10 {
        if let Some(tail) = t.get(t.len() - 10..) {
            if tail.eq_ignore_ascii_case("!important") {
                return t[..t.len() - 10].trim();
            }
        }
    }
    t
}

fn is_css_zero_value_ci(val: &str) -> bool {
    let v = strip_important_ci(val);
    if v == "0" {
        return true;
    }
    if let Some(rest) = v.strip_prefix('0') {
        if rest.is_empty() {
            return true;
        }
        // 0px, 0pt, 0em, 0rem, 0%, etc. — but NOT 0.5 or 0.8em!
        return rest.eq_ignore_ascii_case("px")
            || rest.eq_ignore_ascii_case("pt")
            || rest.eq_ignore_ascii_case("em")
            || rest.eq_ignore_ascii_case("rem")
            || rest.eq_ignore_ascii_case("ex")
            || rest.eq_ignore_ascii_case("ch")
            || rest.eq_ignore_ascii_case("vh")
            || rest.eq_ignore_ascii_case("vw")
            || rest == "%";
    }
    false
}

fn is_css_one_or_zero_px_ci(val: &str) -> bool {
    let v = strip_important_ci(val);
    is_css_zero_value_ci(v) || v == "1" || v.eq_ignore_ascii_case("1px")
}

fn style_hides_element(style: &str) -> bool {
    for decl in style.split(';') {
        let Some((prop, val)) = decl.split_once(':') else {
            continue;
        };
        let p = prop.trim();
        let v_clean = strip_important_ci(val);
        if p.eq_ignore_ascii_case("display") {
            if v_clean.eq_ignore_ascii_case("none") {
                return true;
            }
        } else if p.eq_ignore_ascii_case("visibility") {
            if v_clean.eq_ignore_ascii_case("hidden") || v_clean.eq_ignore_ascii_case("collapse") {
                return true;
            }
        } else if p.eq_ignore_ascii_case("opacity")
            || p.eq_ignore_ascii_case("font-size")
            || p.eq_ignore_ascii_case("max-height")
        {
            if is_css_zero_value_ci(v_clean) {
                return true;
            }
        } else if p.eq_ignore_ascii_case("mso-hide") && v_clean.eq_ignore_ascii_case("all") {
            return true;
        }
    }
    false
}

fn style_is_tracking_pixel(style: &str) -> bool {
    for decl in style.split(';') {
        if let Some((prop, val)) = decl.split_once(':') {
            let p = prop.trim();
            if (p.eq_ignore_ascii_case("width") || p.eq_ignore_ascii_case("height"))
                && is_css_one_or_zero_px_ci(val)
            {
                return true;
            }
        }
    }
    false
}

#[inline]
fn is_small_dim_attr(val: &str) -> bool {
    let t = val.trim();
    // `t.len() - 2` can fall inside a multi-byte character: probe, don't slice.
    let without_px = if t.len() >= 2 {
        match t.get(t.len() - 2..) {
            Some(tail) if tail.eq_ignore_ascii_case("px") => t[..t.len() - 2].trim(),
            _ => t,
        }
    } else {
        t
    };
    if let Ok(n) = without_px.parse::<u32>() {
        return n <= 1;
    }
    false
}

struct TagScan<'a> {
    hidden: bool,
    tracking_pixel: bool,
    src: Option<&'a str>,
    alt: Option<&'a str>,
    href: Option<&'a str>,
    ol_start: Option<&'a str>,
}

fn scan_tag_attrs<'a>(tag_trim: &'a str, is_img: bool, is_a: bool, is_ol: bool) -> TagScan<'a> {
    let mut res = TagScan {
        hidden: false,
        tracking_pixel: false,
        src: None,
        alt: None,
        href: None,
        ol_start: None,
    };
    let b = tag_trim.as_bytes();
    let mut i = 0;
    // Skip tag name
    while i < b.len() && !b[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= b.len() {
        return res;
    }

    let mut seen_aria_hidden = false;
    let mut seen_style = false;
    let mut seen_width = false;
    let mut seen_height = false;

    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let start = i;
        while i < b.len()
            && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'-' | b'_' | b':' | b'.'))
        {
            i += 1;
        }
        if i == start {
            i += 1;
            continue;
        }
        let name = &tag_trim[start..i];
        if name.eq_ignore_ascii_case("hidden") {
            res.hidden = true;
        }
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() || b[i] != b'=' {
            continue;
        }
        i += 1;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let value = if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
            let quote = b[i];
            i += 1;
            let vstart = i;
            if let Some(rel) = find_byte(&b[i..], quote) {
                i += rel;
                let v = &tag_trim[vstart..i];
                i += 1;
                v
            } else {
                i = b.len();
                &tag_trim[vstart..]
            }
        } else {
            let vstart = i;
            while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
                i += 1;
            }
            &tag_trim[vstart..i]
        };

        if !seen_aria_hidden && name.eq_ignore_ascii_case("aria-hidden") {
            seen_aria_hidden = true;
            if value.trim().eq_ignore_ascii_case("true") {
                res.hidden = true;
            }
        } else if !seen_style && name.eq_ignore_ascii_case("style") {
            seen_style = true;
            if style_hides_element(value) {
                res.hidden = true;
            }
            if is_img && !res.tracking_pixel && style_is_tracking_pixel(value) {
                res.tracking_pixel = true;
            }
        } else if is_img {
            if res.src.is_none() && name.eq_ignore_ascii_case("src") {
                res.src = Some(value);
            } else if res.alt.is_none() && name.eq_ignore_ascii_case("alt") {
                res.alt = Some(value);
            } else if !seen_width && name.eq_ignore_ascii_case("width") {
                seen_width = true;
                if is_small_dim_attr(value) {
                    res.tracking_pixel = true;
                }
            } else if !seen_height && name.eq_ignore_ascii_case("height") {
                seen_height = true;
                if is_small_dim_attr(value) {
                    res.tracking_pixel = true;
                }
            }
        } else if is_a && res.href.is_none() && name.eq_ignore_ascii_case("href") {
            res.href = Some(value);
        } else if is_ol && res.ol_start.is_none() && name.eq_ignore_ascii_case("start") {
            res.ol_start = Some(value);
        }
    }
    res
}

/// Heuristic check for raw HTML markup in a plain-text field (e.g. legacy DB rows).
pub fn looks_like_html(s: &str) -> bool {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return false;
    }
    let bytes = trimmed.as_bytes();
    if find_byte(bytes, b'<').is_none() {
        return false;
    }
    if bytes[0] == b'<'
        && (starts_with_ci(bytes, b"<!doctype")
            || starts_with_ci(bytes, b"<html")
            || starts_with_ci(bytes, b"<head")
            || starts_with_ci(bytes, b"<body")
            || starts_with_ci(bytes, b"<div")
            || starts_with_ci(bytes, b"<table")
            || starts_with_ci(bytes, b"<p>")
            || starts_with_ci(bytes, b"<p ")
            || starts_with_ci(bytes, b"<style")
            || starts_with_ci(bytes, b"<center")
            || starts_with_ci(bytes, b"<meta"))
    {
        return true;
    }
    let sample_end = if bytes.len() <= 4096 {
        bytes.len()
    } else {
        trimmed
            .char_indices()
            .nth(4096)
            .map(|(idx, _)| idx)
            .unwrap_or(bytes.len())
    };
    let sample = &bytes[..sample_end];
    let mut pos = 0;
    while let Some(rel) = find_byte(&sample[pos..], b'<') {
        let p = pos + rel;
        let sub = &sample[p..];
        if sub.len() >= 4 && sub[1] == b'/' {
            if starts_with_ci(sub, b"</html>")
                || starts_with_ci(sub, b"</body>")
                || starts_with_ci(sub, b"</head>")
                || starts_with_ci(sub, b"</style>")
                || starts_with_ci(sub, b"</table>")
                || starts_with_ci(sub, b"</div>")
                || starts_with_ci(sub, b"</p>")
            {
                return true;
            }
        }
        pos = p + 1;
    }
    false
}

/// Convert untrusted HTML into sanitized display text without making any network requests.
/// Drops <script>, <style>, <form>, <head>, <noscript>, <svg>, <template>, hidden elements,
/// and HTML comments; counts remote <img src="http..."> tags, and preserves readable block
/// structure, lists, and table cells. Each `<a href>` is numbered in document order and
/// referenced inline as `[N]` where the anchor appeared, so a lying anchor label can never
/// hide the real destination host.
pub fn html_to_text(html: &str) -> (String, usize, Vec<ExtractedLink>) {
    let capped = if html.len() > MAX_RAW_EMAIL_BYTES {
        &html[..html.floor_char_boundary(MAX_RAW_EMAIL_BYTES)]
    } else {
        html
    };
    let mut out = String::with_capacity(capped.len().min(65536));
    let mut blocked_imgs = 0usize;
    let mut links: Vec<ExtractedLink> = Vec::new();
    let mut href_to_num: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut open_anchors: Vec<usize> = Vec::new();
    let mut list_stack: Vec<ListKind> = Vec::new();
    let bytes = capped.as_bytes();
    let mut i = 0;
    let mut suppressed: Option<(String, usize)> = None;
    let mut no_more_gt = false;

    while i < bytes.len() {
        if out.len() >= MAX_DISPLAY_TEXT_BYTES {
            break;
        }
        if suppressed.is_some() {
            if bytes[i] != b'<' {
                match find_byte(&bytes[i..], b'<') {
                    Some(rel) => i += rel,
                    None => break,
                }
            }
        } else if bytes[i] != b'<' && bytes[i] != b'&' {
            let run = find_lt_or_amp(&bytes[i..]);
            let avail = MAX_DISPLAY_TEXT_BYTES - out.len();
            if run >= avail {
                let end = capped.floor_char_boundary(i + avail);
                out.push_str(&capped[i..end]);
                break;
            }
            out.push_str(&capped[i..i + run]);
            i += run;
            continue;
        }

        if bytes[i] == b'<' {
            // HTML comments are never text and never contain real images.
            if bytes[i..].starts_with(b"<!--") {
                match find_bytes(&bytes[i + 4..], b"-->") {
                    Some(rel) => i += 4 + rel + 3,
                    None => i = bytes.len(),
                }
                continue;
            }

            let gt_rel = if no_more_gt {
                None
            } else {
                let found = find_byte(&bytes[i..], b'>');
                if found.is_none() {
                    no_more_gt = true;
                }
                found
            };
            if let Some(end_rel) = gt_rel {
                let tag_raw = &capped[i + 1..i + end_rel];
                let tag_trim = tag_raw.trim();
                let is_close = tag_trim.starts_with('/');
                let self_closing = tag_trim.ends_with('/');
                let tag_name_buf = tag_name_of(tag_trim);
                let tag_name = tag_name_buf.as_str();
                i += end_rel + 1;

                if let Some((ref sup_tag, ref mut depth)) = suppressed {
                    if !is_close && !self_closing && !is_void_element(tag_name) && tag_name == sup_tag {
                        *depth += 1;
                    } else if is_close && tag_name == sup_tag {
                        *depth = depth.saturating_sub(1);
                        if *depth == 0 {
                            suppressed = None;
                        }
                    }
                    continue;
                }

                if is_close {
                    match tag_name {
                        "a" => append_anchor_ref(&mut out, &mut open_anchors),
                        "ul" | "ol" => {
                            if let Some(pos) = list_stack.iter().rposition(|k| {
                                matches!(
                                    (k, tag_name),
                                    (ListKind::Ul, "ul") | (ListKind::Ol(_), "ol")
                                )
                            }) {
                                list_stack.truncate(pos);
                            }
                            if !out.ends_with('\n') && !out.is_empty() {
                                out.push('\n');
                            }
                        }
                        "p" | "div" | "tr" | "li" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6"
                        | "blockquote" | "table" | "section" | "article" | "header" | "footer"
                        | "main" | "aside" | "nav" | "pre"
                            if !out.ends_with('\n') && !out.is_empty() =>
                        {
                            out.push('\n');
                        }
                        _ => {}
                    }
                    continue;
                }

                if is_always_suppressed_tag(tag_name) {
                    if !self_closing {
                        suppressed = Some((tag_name.to_string(), 1));
                    }
                    continue;
                }

                let is_img = tag_name == "img";
                let is_a = tag_name == "a";
                let is_ol = tag_name == "ol";
                let scan = scan_tag_attrs(tag_trim, is_img, is_a, is_ol);

                if is_img {
                    if let Some(src) = scan.src {
                        let decoded_src = decode_entities_in_str(src);
                        let st = decoded_src.trim().as_bytes();
                        if starts_with_ci(st, b"http://")
                            || starts_with_ci(st, b"https://")
                            || st.starts_with(b"//")
                        {
                            blocked_imgs += 1;
                        }
                    }
                    if !scan.hidden && !scan.tracking_pixel {
                        if let Some(alt) = scan.alt {
                            let decoded_alt = decode_entities_in_str(alt);
                            let alt_trim = decoded_alt.trim();
                            if !alt_trim.is_empty() {
                                if !out.is_empty()
                                    && !out.ends_with('\n')
                                    && !out.ends_with(' ')
                                {
                                    out.push(' ');
                                }
                                out.push_str(alt_trim);
                            }
                        }
                    }
                    continue;
                }

                if scan.hidden {
                    if !self_closing && !is_void_element(tag_name) {
                        suppressed = Some((tag_name.to_string(), 1));
                    }
                    continue;
                }

                match tag_name {
                    "a" => {
                        if let Some(href) = scan.href {
                            let decoded_href = decode_entities_in_str(href);
                            let h = decoded_href.trim();
                            if !h.is_empty() && !h.starts_with('#') {
                                // A repeated href reuses its existing reference number.
                                let num = match href_to_num.get(h).copied() {
                                    Some(n) => n,
                                    None if links.len() < 1024 => {
                                        let n = links.len() + 1;
                                        match parse_single_url(n, h) {
                                            Some(link) => {
                                                href_to_num.insert(h.to_string(), n);
                                                links.push(link);
                                                n
                                            }
                                            None => 0,
                                        }
                                    }
                                    None => 0,
                                };
                                if num > 0 && open_anchors.len() < 64 {
                                    open_anchors.push(num);
                                }
                            }
                        }
                    }
                    "br" | "hr" => out.push('\n'),
                    "ul" => {
                        if !out.ends_with('\n') && !out.is_empty() {
                            out.push('\n');
                        }
                        if list_stack.len() < 32 {
                            list_stack.push(ListKind::Ul);
                        }
                    }
                    "ol" => {
                        if !out.ends_with('\n') && !out.is_empty() {
                            out.push('\n');
                        }
                        if list_stack.len() < 32 {
                            let start = scan
                                .ol_start
                                .and_then(|s| s.trim().parse::<usize>().ok())
                                .filter(|&n| n > 0)
                                .unwrap_or(1);
                            list_stack.push(ListKind::Ol(start));
                        }
                    }
                    "li" => {
                        if !out.ends_with('\n') && !out.is_empty() {
                            out.push('\n');
                        }
                        let indent = list_stack.len().saturating_sub(1).min(8) * 2 + 2;
                        for _ in 0..indent {
                            out.push(' ');
                        }
                        match list_stack.last_mut() {
                            Some(ListKind::Ol(ref mut n)) => {
                                let _ = write!(out, "{n}. ");
                                *n += 1;
                            }
                            _ => {
                                out.push_str("· ");
                            }
                        }
                    }
                    "td" | "th" => {
                        if !out.is_empty()
                            && !out.ends_with('\n')
                            && !out.ends_with(' ')
                            && !out.ends_with('\t')
                        {
                            out.push_str("  ");
                        }
                    }
                    "p" | "div" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6"
                    | "blockquote" | "table" | "section" | "article" | "header" | "footer"
                    | "main" | "aside" | "nav" | "pre" => {
                        if !out.ends_with('\n') && !out.is_empty() {
                            out.push('\n');
                        }
                    }
                    _ => {}
                }
                continue;
            } else {
                // Unterminated tag at EOF: if it opens a suppressed element, drop the rest.
                let rest = &capped[i + 1..];
                let rest_trim = rest.trim_start();
                let name = tag_name_of(rest_trim);
                if rest_trim.starts_with("!--") || is_always_suppressed_tag(name.as_str()) {
                    i = bytes.len();
                    continue;
                }
            }
        }

        if suppressed.is_some() {
            let ch = capped[i..].chars().next().unwrap();
            i += ch.len_utf8();
            continue;
        }

        if bytes[i] == b'&' {
            if let Some((decoded, consumed)) = decode_entity(&capped[i..]) {
                out.push_str(decoded.as_str());
                i += consumed;
                continue;
            }
        }

        let ch = capped[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
        if out.len() >= MAX_DISPLAY_TEXT_BYTES {
            break;
        }
    }

    // Anchors left open at EOF still get their inline reference.
    while !open_anchors.is_empty() {
        append_anchor_ref(&mut out, &mut open_anchors);
    }

    let cleaned = collapse_blank_runs(&sanitize_text(&out));

    // Bare URLs visible in text get references after the anchor links, in order.
    for mut bare in extract_links(&cleaned) {
        if links.len() >= 1024 {
            break;
        }
        if href_to_num.contains_key(&bare.full_url) {
            continue;
        }
        bare.num = links.len() + 1;
        href_to_num.insert(bare.full_url.clone(), bare.num);
        links.push(bare);
    }

    (cleaned, blocked_imgs, links)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut pos = 0;
    let limit = haystack.len() - needle.len();
    while pos <= limit {
        let rel = find_byte(&haystack[pos..=limit], first)?;
        let idx = pos + rel;
        if haystack[idx..].starts_with(needle) {
            return Some(idx);
        }
        pos = idx + 1;
    }
    None
}

enum TagName<'a> {
    Borrowed(&'a str),
    Inline { buf: [u8; 32], len: u8 },
    Heap(String),
}

impl<'a> TagName<'a> {
    #[inline]
    fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Inline { buf, len } => {
                // SAFETY: all bytes are ASCII alphanumeric lowercased.
                unsafe { std::str::from_utf8_unchecked(&buf[..*len as usize]) }
            }
            Self::Heap(s) => s.as_str(),
        }
    }
}

fn tag_name_of(tag: &str) -> TagName<'_> {
    let trimmed = tag.trim_start_matches('/');
    let b = trimmed.as_bytes();
    let mut len = 0usize;
    let mut has_upper = false;
    while len < b.len() && b[len].is_ascii_alphanumeric() {
        if b[len].is_ascii_uppercase() {
            has_upper = true;
        }
        len += 1;
    }
    if !has_upper {
        return TagName::Borrowed(&trimmed[..len]);
    }
    if len <= 32 {
        let mut buf = [0u8; 32];
        for i in 0..len {
            buf[i] = b[i].to_ascii_lowercase();
        }
        return TagName::Inline {
            buf,
            len: len as u8,
        };
    }
    TagName::Heap(trimmed[..len].to_ascii_lowercase())
}

fn append_anchor_ref(out: &mut String, open_anchors: &mut Vec<usize>) {
    if let Some(num) = open_anchors.pop() {
        if !out.is_empty() && !out.ends_with(' ') {
            out.push(' ');
        }
        let _ = write!(out, "[{num}]");
    }
}

fn decode_entities_in_str(s: &str) -> Cow<'_, str> {
    let bytes = s.as_bytes();
    if find_byte(bytes, b'&').is_none() {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some((decoded, consumed)) = decode_entity(&s[i..]) {
                out.push_str(decoded.as_str());
                i += consumed;
                continue;
            }
            out.push('&');
            i += 1;
            continue;
        }
        match find_byte(&bytes[i..], b'&') {
            Some(rel) => {
                out.push_str(&s[i..i + rel]);
                i += rel;
            }
            None => {
                out.push_str(&s[i..]);
                break;
            }
        }
    }
    Cow::Owned(out)
}

enum DecodedEntity {
    Static(&'static str),
    Char { buf: [u8; 4], len: u8 },
}

impl DecodedEntity {
    #[inline]
    fn as_str(&self) -> &str {
        match self {
            Self::Static(s) => s,
            Self::Char { buf, len } => {
                // SAFETY: encoded from a valid char via char::encode_utf8.
                unsafe { std::str::from_utf8_unchecked(&buf[..*len as usize]) }
            }
        }
    }
}

fn decode_entity(s: &str) -> Option<(DecodedEntity, usize)> {
    let bytes = s.as_bytes();
    let limit = bytes.len().min(12);
    let semi = find_byte(&bytes[..limit], b';')?;
    let ent = &s[1..semi];
    let ent_bytes = ent.as_bytes();
    if !ent_bytes.is_ascii() {
        return None;
    }
    let mut lower_buf = [0u8; 12];
    for (idx, &b) in ent_bytes.iter().enumerate() {
        lower_buf[idx] = b.to_ascii_lowercase();
    }
    let lower = unsafe { std::str::from_utf8_unchecked(&lower_buf[..ent_bytes.len()]) };
    let repl = match lower {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" | "#39" => "'",
        "nbsp" | "ensp" | "emsp" | "thinsp" => " ",
        "mdash" => "—",
        "ndash" => "–",
        "lsquo" => "‘",
        "rsquo" => "’",
        "ldquo" => "“",
        "rdquo" => "”",
        "sbquo" => "‚",
        "bdquo" => "„",
        "lsaquo" => "‹",
        "rsaquo" => "›",
        "hellip" => "…",
        "bull" => "•",
        "middot" => "·",
        "copy" => "©",
        "reg" => "®",
        "trade" => "™",
        "deg" => "°",
        "euro" => "€",
        "pound" => "£",
        "yen" => "¥",
        "cent" => "¢",
        "times" => "×",
        "divide" => "÷",
        "plusmn" => "±",
        "minus" => "−",
        "laquo" => "«",
        "raquo" => "»",
        "sect" => "§",
        "para" => "¶",
        "larr" => "←",
        "rarr" => "→",
        "uarr" => "↑",
        "darr" => "↓",
        "harr" => "↔",
        "ne" => "≠",
        "le" => "≤",
        "ge" => "≥",
        "frac12" => "½",
        "frac14" => "¼",
        "frac34" => "¾",
        "iexcl" => "¡",
        "iquest" => "¿",
        "permil" => "‰",
        "prime" => "′",
        "sup1" => "¹",
        "sup2" => "²",
        "sup3" => "³",
        "zwj" | "zwnj" | "shy" => "",
        _ if ent.starts_with("#x") || ent.starts_with("#X") => {
            let cp = u32::from_str_radix(&ent[2..], 16).ok()?;
            let ch = char::from_u32(cp)?;
            let mut buf = [0u8; 4];
            let len = ch.encode_utf8(&mut buf).len() as u8;
            return Some((DecodedEntity::Char { buf, len }, semi + 1));
        }
        _ if ent.starts_with('#') => {
            let cp: u32 = ent[1..].parse().ok()?;
            let ch = char::from_u32(cp)?;
            let mut buf = [0u8; 4];
            let len = ch.encode_utf8(&mut buf).len() as u8;
            return Some((DecodedEntity::Char { buf, len }, semi + 1));
        }
        _ => return None,
    };
    Some((DecodedEntity::Static(repl), semi + 1))
}

fn collapse_blank_runs(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut blank_streak = 0usize;
    for line in s.lines() {
        let trimmed_end = line.trim_end();
        if trimmed_end.trim().is_empty() {
            blank_streak += 1;
            if blank_streak <= 1 && !out.is_empty() {
                out.push('\n');
            }
        } else {
            blank_streak = 0;
            out.push_str(trimmed_end);
            out.push('\n');
        }
    }
    while out.ends_with('\n') {
        out.pop();
    }
    out
}

/// Decompress a gzip byte stream with a hard output bound.
///
/// Returns `None` if the input is not valid gzip or if the expansion exceeds
/// `max_bytes`. Reading is bounded with `Read::take(max_bytes + 1)`, so a
/// decompression bomb cannot force an allocation larger than the cap.
pub fn decompress_bounded(bytes: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    let decoder = flate2::read::GzDecoder::new(bytes);
    let mut limited = decoder.take(max_bytes as u64 + 1);
    let mut out = Vec::new();
    match limited.read_to_end(&mut out) {
        Ok(_) if out.len() <= max_bytes => Some(out),
        _ => None,
    }
}

/// Format the raw RFC 5322 header block as a safe one-header-per-line summary.
///
/// Header folding is unfolded, malformed lines are kept as literal text, the
/// body is never included, and every output line passes through
/// `sanitize_single_line` so no escape, control, bidi, or zero-width character
/// can reach the UI.
pub fn format_safe_headers(raw: &[u8]) -> String {
    let limit = raw.len().min(MAX_HEADER_SUMMARY_BYTES);
    let text = String::from_utf8_lossy(&raw[..limit]);

    let mut logical: Vec<String> = Vec::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if (line.starts_with(' ') || line.starts_with('\t')) && !logical.is_empty() {
            let last = logical.last_mut().unwrap();
            let cont = line.trim();
            if !cont.is_empty() {
                last.push(' ');
                last.push_str(cont);
            }
        } else {
            logical.push(line.to_string());
        }
    }

    let mut out = String::new();
    for header in logical {
        let formatted = match header.find(':') {
            Some(colon) => {
                let name = sanitize_single_line(header[..colon].trim());
                if name.is_empty() {
                    continue;
                }
                let value = sanitize_single_line(header[colon + 1..].trim());
                if value.is_empty() {
                    name
                } else {
                    format!("{name}: {value}")
                }
            }
            None => sanitize_single_line(header.trim()),
        };
        if formatted.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&formatted);
    }
    out
}

/// Parse raw RFC 5322 / MIME bytes safely with size and part caps.
pub fn parse_rfc5322(raw: &[u8]) -> ParsedEmail {
    if raw.len() > MAX_RAW_EMAIL_BYTES {
        return ParsedEmail {
            display_text: "[message exceeds maximum size limit (32 MiB); could not be parsed]"
                .into(),
            from_html: false,
            raw_html: None,
            blocked_remote_images: 0,
            parse_failed: true,
            attachments: Vec::new(),
            links: Vec::new(),
        };
    }
    let parser = MessageParser::default();
    let Some(msg) = parser.parse(raw) else {
        return ParsedEmail {
            display_text: "[could not be parsed]".into(),
            from_html: false,
            raw_html: None,
            blocked_remote_images: 0,
            parse_failed: true,
            attachments: Vec::new(),
            links: Vec::new(),
        };
    };

    let mut plain_parts: Vec<String> = msg
        .text_bodies()
        .take(MAX_MIME_PARTS)
        .map(|c| c.into_owned())
        .collect();
    let mut html_parts = Vec::new();
    let mut h_idx = 0;
    while h_idx < MAX_MIME_PARTS {
        let Some(hb) = msg.body_html(h_idx) else {
            break;
        };
        html_parts.push(hb.into_owned());
        h_idx += 1;
    }
    if plain_parts.is_empty() && html_parts.is_empty() {
        for part in msg.parts().take(MAX_MIME_PARTS) {
            if let Some(txt) = part.text() {
                let is_html = part
                    .content_type()
                    .and_then(|ct| ct.subtype())
                    .map(|st| st.eq_ignore_ascii_case("html"))
                    .unwrap_or(false);
                if is_html {
                    html_parts.push(txt.into_owned());
                } else {
                    plain_parts.push(txt.into_owned());
                }
            }
        }
    }

    let mut attachments = Vec::new();
    for (idx, att) in msg.attachments().take(MAX_MIME_PARTS).enumerate() {
        let fname = att
            .attachment_name()
            .map(sanitize_filename)
            .unwrap_or_else(|| format!("attachment-{}.bin", idx + 1));
        let mtype = att
            .content_type()
            .map(|ct| {
                if let Some(sub) = ct.subtype() {
                    format!("{}/{}", ct.ctype(), sub)
                } else {
                    ct.ctype().to_string()
                }
            })
            .unwrap_or_else(|| "application/octet-stream".into());
        attachments.push(AttachmentMeta {
            part_id: idx.to_string(),
            blob_id: None,
            filename: fname,
            mime_type: sanitize_single_line(&mtype),
            size: att.decoded_len() as i64,
        });
    }

    ingest_jmap_body(&plain_parts, &html_parts, attachments)
}

fn is_meaningful_plain_text(plain: &str, has_html: bool) -> bool {
    let trimmed = plain.trim();
    if trimmed.is_empty() {
        return false;
    }
    if !has_html {
        return true;
    }
    if looks_like_html(trimmed) {
        return false;
    }
    if trimmed.len() < 400 {
        let lower = trimmed.to_ascii_lowercase();
        let is_stub = lower.contains("please enable html")
            || lower.contains("enable html to view")
            || lower.contains("does not support html")
            || lower.contains("requires html")
            || lower.contains("requires an html")
            || lower.contains("need an html")
            || lower.contains("cannot view html")
            || lower.contains("can't view html")
            || lower.contains("view this email in an html")
            || lower.contains("view this email as a web page")
            || lower.contains("to view this email, please use an html")
            || lower == "view this email in your browser"
            || lower == "view in browser";
        if is_stub {
            return false;
        }
    }
    true
}

fn cap_sanitized_raw_html(html: &str) -> String {
    let capped = if html.len() > MAX_DISPLAY_TEXT_BYTES {
        &html[..html.floor_char_boundary(MAX_DISPLAY_TEXT_BYTES)]
    } else {
        html
    };
    sanitize_text(capped)
}

fn count_blocked_remote_images(html: &str) -> usize {
    let capped = if html.len() > MAX_RAW_EMAIL_BYTES {
        &html[..html.floor_char_boundary(MAX_RAW_EMAIL_BYTES)]
    } else {
        html
    };
    let bytes = capped.as_bytes();
    let mut blocked_imgs = 0usize;
    let mut i = 0;
    let mut suppressed: Option<(String, usize)> = None;
    let mut no_more_gt = false;

    while i < bytes.len() {
        let Some(rel) = find_byte(&bytes[i..], b'<') else {
            break;
        };
        i += rel;
        if bytes[i..].starts_with(b"<!--") {
            match find_bytes(&bytes[i + 4..], b"-->") {
                Some(crel) => i += 4 + crel + 3,
                None => break,
            }
            continue;
        }
        let gt_rel = if no_more_gt {
            None
        } else {
            let found = find_byte(&bytes[i..], b'>');
            if found.is_none() {
                no_more_gt = true;
            }
            found
        };
        let Some(end_rel) = gt_rel else {
            break;
        };
        let tag_trim = capped[i + 1..i + end_rel].trim();
        let is_close = tag_trim.starts_with('/');
        let self_closing = tag_trim.ends_with('/');
        let tag_name_buf = tag_name_of(tag_trim);
        let tag_name = tag_name_buf.as_str();
        i += end_rel + 1;

        if let Some((ref sup_tag, ref mut depth)) = suppressed {
            if !is_close && !self_closing && !is_void_element(tag_name) && tag_name == sup_tag {
                *depth += 1;
            } else if is_close && tag_name == sup_tag {
                *depth = depth.saturating_sub(1);
                if *depth == 0 {
                    suppressed = None;
                }
            }
            continue;
        }
        if is_close {
            continue;
        }
        if is_always_suppressed_tag(tag_name) {
            if !self_closing {
                suppressed = Some((tag_name.to_string(), 1));
            }
            continue;
        }
        if tag_name == "img" {
            let scan = scan_tag_attrs(tag_trim, true, false, false);
            if let Some(src) = scan.src {
                let decoded_src = decode_entities_in_str(src);
                let st = decoded_src.trim().as_bytes();
                if starts_with_ci(st, b"http://")
                    || starts_with_ci(st, b"https://")
                    || st.starts_with(b"//")
                {
                    blocked_imgs += 1;
                }
            }
            continue;
        }
        let scan = scan_tag_attrs(tag_trim, false, false, false);
        if scan.hidden && !self_closing && !is_void_element(tag_name) {
            suppressed = Some((tag_name.to_string(), 1));
        }
    }
    blocked_imgs
}

/// Ingest plain text and/or HTML body values returned by JMAP Email/get.
pub fn ingest_jmap_body(
    plain_parts: &[String],
    html_parts: &[String],
    attachments: Vec<AttachmentMeta>,
) -> ParsedEmail {
    let joined_html = if !html_parts.is_empty() {
        Some(html_parts.join("\n"))
    } else {
        None
    };

    let joined_plain = plain_parts.join("\n\n");
    if is_meaningful_plain_text(&joined_plain, joined_html.is_some()) {
        let mut blocked_remote_images = 0usize;
        for h in html_parts.iter().take(MAX_MIME_PARTS) {
            blocked_remote_images += count_blocked_remote_images(h);
        }
        let capped = if joined_plain.len() > MAX_DISPLAY_TEXT_BYTES {
            &joined_plain[..joined_plain.floor_char_boundary(MAX_DISPLAY_TEXT_BYTES)]
        } else {
            &joined_plain
        };
        let display_text = sanitize_text(capped);
        let links = extract_links(&display_text);
        return ParsedEmail {
            display_text,
            from_html: false,
            raw_html: joined_html.as_deref().map(cap_sanitized_raw_html),
            blocked_remote_images,
            parse_failed: false,
            attachments,
            links,
        };
    }

    if let Some(ref html) = joined_html {
        let (display_text, imgs, links) = html_to_text(html);
        return ParsedEmail {
            display_text,
            from_html: true,
            raw_html: Some(cap_sanitized_raw_html(html)),
            blocked_remote_images: imgs,
            parse_failed: false,
            attachments,
            links,
        };
    }

    if !joined_plain.trim().is_empty() && looks_like_html(&joined_plain) {
        let (display_text, imgs, links) = html_to_text(&joined_plain);
        return ParsedEmail {
            display_text,
            from_html: true,
            raw_html: Some(cap_sanitized_raw_html(&joined_plain)),
            blocked_remote_images: imgs,
            parse_failed: false,
            attachments,
            links,
        };
    }

    ParsedEmail {
        display_text: String::new(),
        from_html: false,
        raw_html: None,
        blocked_remote_images: 0,
        parse_failed: false,
        attachments,
        links: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingest_jmap_body_skips_whitespace_and_html_stub_plain_parts() {
        let html = vec!["<p>Real invoice &mdash; $42.00</p>".to_string()];

        let ws = ingest_jmap_body(&["   \n\t  ".to_string()], &html, vec![]);
        assert!(ws.from_html);
        assert!(ws.display_text.contains("Real invoice — $42.00"));
        assert_eq!(ws.raw_html.as_deref(), Some("<p>Real invoice &mdash; $42.00</p>"));

        let stub = ingest_jmap_body(
            &["Please enable HTML to view this email.".to_string()],
            &html,
            vec![],
        );
        assert!(stub.from_html);
        assert!(stub.display_text.contains("Real invoice — $42.00"));

        let real_plain = ingest_jmap_body(&["Plain invoice $42.00".to_string()], &html, vec![]);
        assert!(!real_plain.from_html);
        assert_eq!(real_plain.display_text, "Plain invoice $42.00");
        assert!(real_plain.raw_html.is_some());
    }

    #[test]
    fn html_to_text_decodes_entities_lists_tables_and_suppresses_hidden_and_tracking() {
        let html = concat!(
            "<noscript>enable js</noscript>",
            "<svg><text>svg-noise</text></svg>",
            "<template><p>tpl-noise</p></template>",
            "<div hidden>hidden-attr</div>",
            "<div aria-hidden=\"true\">aria-hidden-text</div>",
            "<div style=\"display:none\"><div>nested-none</div>still-none</div>",
            "<span style=\"visibility:hidden\">vis-hidden</span>",
            "<span style=\"opacity:0\">op-zero</span>",
            "<span style=\"font-size:0px\">fs-zero</span>",
            "<span style=\"max-height:0;mso-hide:all\">mh-zero</span>",
            "<p>&ldquo;Hello&rdquo; &mdash; &lsquo;world&rsquo; &ndash; &hellip; &bull; &middot; &copy; &reg; &trade; &deg; &euro;&pound;&yen;&cent; 2&times;3&divide;1&plusmn;0 &laquo;ok&raquo;&ensp;&emsp;&thinsp;a&zwj;&zwnj;b</p>",
            "<p><a href=\"https://shop.example/item?a=1&amp;b=2\">Buy</a></p>",
            "<ol><li>First</li><li>Second</li></ol>",
            "<ul><li>Bullet</li></ul>",
            "<table><tr><td>Alice</td><td>100</td></tr></table>",
            "<img src=\"https://trk.example/p.gif\" width=\"1\" height=\"1\" alt=\"tracker\">",
            "<img src=\"https://cdn.example/logo.png\" width=\"120\" height=\"40\" alt=\"Logo\">"
        );
        let (text, blocked, links) = html_to_text(html);
        for forbidden in [
            "enable js",
            "svg-noise",
            "tpl-noise",
            "hidden-attr",
            "aria-hidden-text",
            "nested-none",
            "still-none",
            "vis-hidden",
            "op-zero",
            "fs-zero",
            "mh-zero",
            "tracker",
        ] {
            assert!(!text.contains(forbidden), "{forbidden} leaked into {text:?}");
        }
        assert!(text.contains("“Hello” — ‘world’ – … • · © ® ™ ° €£¥¢ 2×3÷1±0 «ok»   ab"), "{text:?}");
        assert!(text.contains("Buy [1]"), "{text:?}");
        assert_eq!(links[0].full_url, "https://shop.example/item?a=1&b=2");
        assert!(text.contains("1. First") && text.contains("2. Second"), "{text:?}");
        assert!(text.contains("· Bullet"), "{text:?}");
        assert!(text.contains("Alice  100"), "{text:?}");
        assert!(text.contains("Logo"), "{text:?}");
        assert_eq!(blocked, 2);
    }

    #[test]
    fn html_to_text_adversarial_bounds_nested_entities_and_escapes() {
        // 1. Nested / double-encoded entities & numeric escapes must not produce raw VT sequences
        let hostile = concat!(
            "<p>Safe &#x1b;[31mred&#x1b;[0m &amp;lt;script&amp;gt; &amp;#27;[2J \u{009b}31m \u{202e}txt</p>",
            "<div style=\"display:none\">secret</div>",
            "<a href=\"javascript:alert(1)\">JS</a> ",
            "<a href=\"file:///etc/passwd\">File</a> ",
            "<a href=\"https://good.example/ok\">Click</a>"
        );
        let (text, _, links) = html_to_text(hostile);
        assert!(!text.contains('\x1b'));
        assert!(!text.contains('\u{009b}'));
        assert!(!text.contains('\u{202e}'));
        assert!(!text.contains("secret"));
        assert!(text.contains("&lt;script&gt;"));
        assert!(text.contains("Click [3]"));
        assert_eq!(links.len(), 3);
        assert!(!links[0].can_open_in_browser());
        assert!(!links[1].can_open_in_browser());
        assert!(links[2].can_open_in_browser());
        assert_eq!(links[2].full_url, "https://good.example/ok");

        // 2. Unclosed `<` without `>` (O(N) linear scan, no hang on 100k `<`)
        let unclosed_lt = "<".repeat(100_000);
        let t0 = std::time::Instant::now();
        let (lt_out, _, _) = html_to_text(&unclosed_lt);
        assert!(t0.elapsed() < std::time::Duration::from_secs(2));
        assert!(lt_out.len() <= MAX_DISPLAY_TEXT_BYTES);

        // 3. Deeply nested lists cap stack and indentation
        let mut deep_ul = "<ul>".repeat(500);
        deep_ul.push_str("<li>item</li>");
        deep_ul.push_str(&"</ul>".repeat(500));
        let (ul_out, _, _) = html_to_text(&deep_ul);
        assert!(ul_out.contains("· item"));
        assert!(ul_out.len() < 64);

        // 4. Oversized > 32 MiB input is capped before conversion
        let huge = "a".repeat(MAX_RAW_EMAIL_BYTES + 1024);
        let (huge_out, _, _) = html_to_text(&huge);
        assert!(huge_out.len() <= MAX_DISPLAY_TEXT_BYTES);
    }
}
