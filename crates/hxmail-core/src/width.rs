use std::borrow::Cow;
use std::path::PathBuf;
use unicode_width::UnicodeWidthChar;

const VS15: char = '\u{FE0E}';
const VS16: char = '\u{FE0F}';
const ZWJ: char = '\u{200D}';
const KEYCAP: char = '\u{20E3}';
const SHY: char = '\u{00AD}';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlyphMode {
    SfSymbols,
    Unicode,
    Ascii,
}

#[derive(Debug, Clone, Copy)]
pub struct Marks {
    pub cursor: &'static str,
    pub unread: &'static str,
    pub opened: &'static str,
    pub ok: &'static str,
    pub waiting: &'static str,
    pub err: &'static str,
    pub attachment: &'static str,
    pub flagged: &'static str,
    pub rule: &'static str,
    pub mail_app: &'static str, // includes required 2 spaces for SF Symbol or 1 space for Unicode
}

impl GlyphMode {
    pub fn detect() -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some()
            || std::env::var("TERM").map(|t| t == "dumb").unwrap_or(false);
        let ascii_flag = std::env::var("HERMES_TMUX_ASCII")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if let Ok(forced) = std::env::var("HXMAIL_GLYPHS") {
            match forced.as_str() {
                "ascii" => return GlyphMode::Ascii,
                "unicode" => return GlyphMode::Unicode,
                "sf" => return GlyphMode::SfSymbols,
                _ => {}
            }
        }
        Self::from_flags(no_color, ascii_flag, sf_pro_installed())
    }

    pub fn from_flags(no_color: bool, ascii_flag: bool, sf_pro_present: bool) -> Self {
        if no_color || ascii_flag {
            GlyphMode::Ascii
        } else if sf_pro_present {
            GlyphMode::SfSymbols
        } else {
            GlyphMode::Unicode
        }
    }

    pub fn marks(self) -> Marks {
        match self {
            GlyphMode::Ascii => Marks {
                cursor: ">",
                unread: "*",
                opened: "o",
                ok: "ok",
                waiting: "..",
                err: "!!",
                attachment: "+",
                flagged: "!",
                rule: "|",
                mail_app: "",
            },
            GlyphMode::Unicode => Marks {
                cursor: "▸",
                unread: "●",
                opened: "○",
                ok: "✓",
                waiting: "◐",
                err: "✗",
                attachment: "▤",
                flagged: "★",
                rule: "│",
                mail_app: "✉ ",
            },
            GlyphMode::SfSymbols => Marks {
                // Dense row marks always stay 1-cell SF Mono glyphs; SF Symbols only on title/tab identity with 2 spaces!
                cursor: "▸",
                unread: "●",
                opened: "○",
                ok: "✓",
                waiting: "◐",
                err: "✗",
                attachment: "▤",
                flagged: "★",
                rule: "│",
                mail_app: "\u{100355}  ",
            },
        }
    }
}

pub fn sf_pro_installed() -> bool {
    let mut dirs = vec![PathBuf::from("/Library/Fonts")];
    if let Ok(home) = std::env::var("HOME") {
        dirs.push(PathBuf::from(home).join("Library/Fonts"));
    }
    for dir in dirs {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for e in entries.flatten() {
                if let Some(name) = e.file_name().to_str() {
                    if name.starts_with("SF-Pro") || name.starts_with("SFPro") {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn is_skin_modifier(ch: char) -> bool {
    ('\u{1F3FB}'..='\u{1F3FF}').contains(&ch)
}

fn is_regional(ch: char) -> bool {
    ('\u{1F1E6}'..='\u{1F1FF}').contains(&ch)
}

fn is_zero_width_or_combining(ch: char) -> bool {
    if ch == SHY {
        return false;
    }
    let cp = ch as u32;
    if matches!(
        cp,
        0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0xFE00..=0xFE0F | 0xFEFF | 0x061C
    ) {
        return true;
    }
    // Private-use planes (including SF Symbols U+100000+) are 1-cell glyphs, NOT zero-width!
    if (0xE000..=0xF8FF).contains(&cp) || cp >= 0xF0000 {
        return false;
    }
    UnicodeWidthChar::width(ch) == Some(0)
}

fn is_combining_mark_preserve(ch: char) -> bool {
    // Keep non-spacing accent marks (Mn) in list_form while dropping format/variation characters
    let cp = ch as u32;
    if matches!(
        cp,
        0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0xFE00..=0xFE0F
            | 0x20E3
            | 0xFEFF
            | 0x00AD
            | 0x061C
    ) || is_skin_modifier(ch)
    {
        return false;
    }
    UnicodeWidthChar::width(ch) == Some(0) && (0x0300..0xE0000).contains(&cp)
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn is_printable_ascii_neon(bytes: &[u8]) -> bool {
    use std::arch::aarch64::*;
    let mut i = 0;
    let len = bytes.len();
    let ptr = bytes.as_ptr();
    let v_20 = vdupq_n_u8(0x20);
    while i + 16 <= len {
        let v = unsafe { vld1q_u8(ptr.add(i)) };
        if vmaxvq_u8(vsubq_u8(v, v_20)) > 0x5E {
            return false;
        }
        i += 16;
    }
    while i < len {
        let b = bytes[i];
        if b < 0x20 || b > 0x7E {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
fn is_printable_ascii(s: &str) -> bool {
    let bytes = s.as_bytes();
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on aarch64 and pointer reads are strictly in-bounds.
        return unsafe { is_printable_ascii_neon(bytes) };
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        bytes.iter().all(|&b| (0x20..=0x7E).contains(&b))
    }
}

#[inline]
fn push_spaces(out: &mut String, mut count: usize) {
    const SPACES: &str = "                                                                ";
    while count >= SPACES.len() {
        out.push_str(SPACES);
        count -= SPACES.len();
    }
    if count > 0 {
        out.push_str(&SPACES[..count]);
    }
}

struct ClusterIter<'a> {
    rest: &'a str,
}

impl<'a> ClusterIter<'a> {
    #[inline]
    fn new(s: &'a str) -> Self {
        Self { rest: s }
    }
}

impl<'a> Iterator for ClusterIter<'a> {
    type Item = &'a str;

    #[inline]
    fn next(&mut self) -> Option<&'a str> {
        let rest = self.rest;
        if rest.is_empty() {
            return None;
        }
        let bytes = rest.as_bytes();
        // Fast path: printable ASCII followed by printable ASCII (or EOF) is a 1-byte cluster.
        if bytes[0] < 0x80 && (bytes.len() == 1 || (0x20..=0x7E).contains(&bytes[1])) {
            self.rest = &rest[1..];
            return Some(&rest[..1]);
        }

        let c0 = rest.chars().next().unwrap();
        let mut end = c0.len_utf8();
        if is_regional(c0) && end < rest.len() {
            let c1 = rest[end..].chars().next().unwrap();
            if is_regional(c1) {
                end += c1.len_utf8();
            }
        }
        while end < rest.len() {
            let ch = rest[end..].chars().next().unwrap();
            if ch == ZWJ {
                let after_zwj = end + ch.len_utf8();
                if after_zwj < rest.len() {
                    let next_ch = rest[after_zwj..].chars().next().unwrap();
                    end = after_zwj + next_ch.len_utf8();
                } else {
                    break;
                }
            } else if ch == VS15
                || ch == VS16
                || ch == KEYCAP
                || is_skin_modifier(ch)
                || (is_zero_width_or_combining(ch) && ch != ZWJ)
            {
                end += ch.len_utf8();
            } else {
                break;
            }
        }
        self.rest = &rest[end..];
        Some(&rest[..end])
    }
}

pub fn clusters(s: &str) -> Vec<String> {
    ClusterIter::new(s).map(str::to_string).collect()
}

fn single_char_terminal_width(ch: char) -> usize {
    let cp = ch as u32;
    if ch == SHY {
        return 1; // Measured: Ghostty, tmux, and Terminal.app all draw U+00AD in 1 cell before sanitizer removes it
    }
    if is_zero_width_or_combining(ch) {
        return 0;
    }
    // Plane 15/16 private-use (SF Symbols) and BMP private-use are measured as 1 cell in all terminals
    if (0xE000..=0xF8FF).contains(&cp) || cp >= 0xF0000 {
        return 1;
    }
    UnicodeWidthChar::width(ch).unwrap_or(1)
}

pub fn cluster_width(c: &str) -> usize {
    if c.len() == 1 {
        let b = c.as_bytes()[0];
        if (0x20..=0x7E).contains(&b) {
            return 1;
        }
        return single_char_terminal_width(b as char);
    }
    let mut chars = c.chars();
    let Some(base) = chars.next() else {
        return 0;
    };
    let mut len_gt_1 = false;
    let mut has_wide_ext = is_regional(base);
    for ch in chars {
        len_gt_1 = true;
        if ch == VS16 || ch == ZWJ || ch == KEYCAP || is_skin_modifier(ch) {
            has_wide_ext = true;
            break;
        }
    }
    if len_gt_1 && has_wide_ext {
        return 2;
    }
    if is_zero_width_or_combining(base) {
        return 0;
    }
    single_char_terminal_width(base)
}

pub fn display_width(s: &str) -> usize {
    if is_printable_ascii(s) {
        return s.len();
    }
    if s.is_ascii() {
        return s.bytes().filter(|&b| b >= 0x20 && b != 0x7F).count();
    }
    ClusterIter::new(s).map(cluster_width).sum()
}

pub fn list_form(s: &str) -> String {
    if s.is_ascii() {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    for c in ClusterIter::new(s) {
        let mut chars = c.chars();
        let Some(c0) = chars.next() else {
            continue;
        };
        let Some(c1) = chars.next() else {
            if c0 != SHY {
                out.push(c0);
            }
            continue;
        };
        if chars.next().is_none() && is_regional(c0) && is_regional(c1) {
            out.push_str(c);
            continue;
        }
        out.push(c0);
        for ch in c[c0.len_utf8()..].chars() {
            if is_combining_mark_preserve(ch) {
                out.push(ch);
            }
        }
    }
    out
}

pub fn fit(s: &str, cells: usize) -> String {
    if cells == 0 {
        return String::new();
    }
    if is_printable_ascii(s) {
        let w = s.len();
        if w <= cells {
            let mut out = String::with_capacity(cells);
            out.push_str(s);
            push_spaces(&mut out, cells - w);
            return out;
        }
        let mut out = String::with_capacity(cells + 2);
        out.push_str(&s[..cells - 1]);
        out.push('…');
        return out;
    }
    let w = display_width(s);
    if w <= cells {
        let mut out = String::with_capacity(s.len() + (cells - w));
        out.push_str(s);
        push_spaces(&mut out, cells - w);
        return out;
    }
    let mut out = String::with_capacity(cells + 4);
    let mut used = 0;
    let limit = cells.saturating_sub(1);
    for c in ClusterIter::new(s) {
        let cw = cluster_width(c);
        if used + cw > limit {
            break;
        }
        out.push_str(c);
        used += cw;
    }
    out.push('…');
    used += 1;
    if used < cells {
        push_spaces(&mut out, cells - used);
    }
    out
}

pub fn wrap_prose(s: &str, max_cols: usize) -> Vec<String> {
    let width = max_cols.max(10);
    let mut lines = Vec::with_capacity(if s.len() > 256 { s.len() / 64 } else { 8 });
    for raw_line in s.split('\n') {
        let expanded: Cow<'_, str> = if raw_line.as_bytes().contains(&b'\t') {
            Cow::Owned(raw_line.replace('\t', "    "))
        } else {
            Cow::Borrowed(raw_line)
        };
        if expanded.is_empty() {
            lines.push(String::new());
            continue;
        }
        // Preserve leading indentation (e.g. code blocks or "> " quote prefixes)
        let max_indent = width / 3;
        let indent_chars = expanded
            .as_bytes()
            .iter()
            .take(max_indent)
            .take_while(|&&b| b == b' ')
            .count();
        let rest = &expanded[indent_chars..];
        if rest.is_empty() {
            lines.push(String::new());
            continue;
        }
        let mut cur = String::with_capacity(width.min(rest.len() + indent_chars));
        push_spaces(&mut cur, indent_chars);
        let mut cur_w = indent_chars;
        for word in rest.split(' ') {
            let ww = display_width(word);
            if cur_w > indent_chars && cur_w + 1 + ww > width {
                lines.push(cur);
                cur = String::with_capacity(width.min(word.len() + indent_chars + 16));
                push_spaces(&mut cur, indent_chars);
                cur_w = indent_chars;
            }
            if ww > width - indent_chars {
                // Hard-break an oversized token on cluster boundaries
                if cur_w > indent_chars {
                    lines.push(cur);
                    cur = String::with_capacity(width);
                    push_spaces(&mut cur, indent_chars);
                    cur_w = indent_chars;
                }
                for cl in ClusterIter::new(word) {
                    let cw = cluster_width(cl);
                    if cur_w + cw > width && cur_w > 0 {
                        lines.push(cur);
                        cur = String::with_capacity(width);
                        push_spaces(&mut cur, indent_chars);
                        cur_w = indent_chars;
                    }
                    cur.push_str(cl);
                    cur_w += cw;
                }
            } else {
                if cur_w > indent_chars {
                    cur.push(' ');
                    cur_w += 1;
                }
                cur.push_str(word);
                cur_w += ww;
            }
        }
        lines.push(cur);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_probe_samples() -> Vec<(String, String, [usize; 4])> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let out_dir = root.join("bench/terminals/out");
        let names = ["tmux-bare", "tmux-userconf", "ghostty", "terminal"];
        let docs: Vec<serde_json::Value> = names
            .iter()
            .map(|n| {
                serde_json::from_str(&std::fs::read_to_string(out_dir.join(format!("{}.json", n))).unwrap())
                    .unwrap()
            })
            .collect();
        let arr = docs[1]["widths"].as_array().unwrap();
        let mut samples = Vec::with_capacity(arr.len());
        for (i, entry) in arr.iter().enumerate() {
            let label = entry["name"].as_str().unwrap().to_string();
            let s: String = entry["codepoints"]
                .as_str()
                .unwrap()
                .split_whitespace()
                .map(|cp| char::from_u32(u32::from_str_radix(&cp[2..], 16).unwrap()).unwrap())
                .collect();
            let cells = [
                docs[0]["widths"][i]["cells"].as_u64().unwrap() as usize,
                docs[1]["widths"][i]["cells"].as_u64().unwrap() as usize,
                docs[2]["widths"][i]["cells"].as_u64().unwrap() as usize,
                docs[3]["widths"][i]["cells"].as_u64().unwrap() as usize,
            ];
            samples.push((label, s, cells));
        }
        samples
    }

    #[test]
    fn matches_measured_terminal_probes() {
        let samples = load_probe_samples();
        assert!(samples.len() >= 60);
        let mut unchanged_checked = 0;
        let mut disagree_count = 0;

        for (label, s, cells) in &samples {
            // tmux-bare, tmux-userconf, and Ghostty must match display_width() on every sample
            for (ti, term) in ["tmux-bare", "tmux-userconf", "ghostty"].iter().enumerate() {
                assert_eq!(
                    display_width(s),
                    cells[ti],
                    "width mismatch for {} ({:?}) on {}",
                    label,
                    s,
                    term
                );
            }
            let all_equal = cells.iter().all(|&c| c == cells[0]);
            let lf = list_form(s);
            if lf == *s {
                unchanged_checked += 1;
                assert!(
                    all_equal,
                    "list_form left {:?} ({}) unchanged, yet terminals disagreed: {:?}",
                    s, label, cells
                );
            }
            if !all_equal {
                disagree_count += 1;
                if !s.contains('\u{200B}') {
                    assert_ne!(lf, *s, "terminal-disagreeing sample {} was not rewritten", label);
                }
            }
        }
        assert!(unchanged_checked > 40);
        assert!(disagree_count >= 5);
    }

    #[test]
    fn fit_never_splits_wide_or_combining_clusters_and_pads_exact_cells() {
        let rows = [
            "Q3 invoice 1182: corrected totals",
            "漢字の件名が長い場合のテスト",
            "👩\u{200D}💻 wrote ✉️ about 🇵🇹 e\u{0301}té",
            &"a".repeat(80),
            "",
        ];
        for s in rows {
            for target in [1, 2, 7, 20, 33] {
                let f = fit(s, target);
                assert_eq!(
                    display_width(&f),
                    target,
                    "fit({:?}, {}) produced {:?} with width {}",
                    s,
                    target,
                    f,
                    display_width(&f)
                );
            }
        }
    }
}
