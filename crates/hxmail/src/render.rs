use crate::app::{App, MiniMode, ThreadLayoutKey, View, PALETTE_COMMANDS};
use hxmail_core::sanitize::draw_safe;
use hxmail_core::search::SearchHit;
use hxmail_core::store::{civil_ymd_utc, format_ymd_utc, ThreadSummary, UnreadMark};
use hxmail_core::width::{display_width, fit, list_form, wrap_prose, GlyphMode};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::Frame;

#[derive(Clone, Copy)]
struct Palette {
    no_color: bool,
}

impl Palette {
    fn primary(self) -> Style {
        Style::default()
    }
    fn bold(self) -> Style {
        Style::default().add_modifier(Modifier::BOLD)
    }
    fn dim(self) -> Style {
        if self.no_color {
            Style::default()
        } else {
            Style::default().fg(Color::Indexed(244))
        }
    }
    fn grey(self) -> Style {
        if self.no_color {
            Style::default()
        } else {
            Style::default().fg(Color::Indexed(240))
        }
    }
    fn blue(self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::Indexed(39))
        }
    }
    fn green(self) -> Style {
        if self.no_color {
            Style::default()
        } else {
            Style::default().fg(Color::Indexed(114))
        }
    }
    fn amber(self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::Indexed(214))
        }
    }
    fn red(self) -> Style {
        if self.no_color {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::Indexed(203))
        }
    }
    fn selected_bg(self, base: Style) -> Style {
        if self.no_color {
            base.add_modifier(Modifier::REVERSED)
        } else {
            base.bg(Color::Indexed(238))
        }
    }
}

fn spans_width(spans: &[Span<'_>]) -> usize {
    spans.iter().map(|s| display_width(s.content.as_ref())).sum()
}

fn lr_line<'a>(left: Vec<Span<'a>>, right: Vec<Span<'a>>, width: usize) -> Line<'a> {
    let lw = spans_width(&left);
    let rw = spans_width(&right);
    let mut out = left;
    if lw + 1 + rw <= width {
        out.push(Span::raw(" ".repeat(width - lw - rw)));
        out.extend(right);
    } else if lw < width {
        out.push(Span::raw(" ".repeat(width - lw)));
    }
    Line::from(out)
}

fn format_when_short(ts: i64, now: i64) -> String {
    let day_ts = ts.div_euclid(86400);
    let day_now = now.div_euclid(86400);
    if day_ts == day_now {
        let secs = ts.rem_euclid(86400);
        format!("{:02}:{:02}", secs / 3600, (secs % 3600) / 60)
    } else if day_now - day_ts > 0 && day_now - day_ts < 7 {
        let dow = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(day_ts.rem_euclid(7)) as usize];
        dow.to_string()
    } else {
        let (_y, m, d) = civil_ymd_utc(ts);
        let mon = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ][((m.saturating_sub(1)) as usize).min(11)];
        format!("{} {}", d, mon)
    }
}

fn day_bucket(ts: i64, now: i64) -> &'static str {
    let day_ts = ts.div_euclid(86400);
    let day_now = now.div_euclid(86400);
    let diff = day_now - day_ts;
    if diff <= 0 {
        "TODAY"
    } else if diff == 1 {
        "YESTERDAY"
    } else if diff < 7 {
        "THIS WEEK"
    } else {
        "EARLIER"
    }
}

pub fn draw_app(app: &mut App, frame: &mut Frame<'_>) {
    let area = frame.area();
    let w = area.width as usize;
    let h = area.height as usize;
    if w < 10 || h < 4 {
        return;
    }
    let body_h = h.saturating_sub(3);
    app.last_view_height = body_h.max(1);
    let pal = Palette {
        no_color: app.no_color,
    };

    let (title_line, mut body_lines, hints_line) = match &app.current_view {
        View::Mailbox => render_mailbox(app, pal, w, body_h),
        View::Thread => render_thread(app, pal, w, body_h),
        View::Search => render_search(app, pal, w, body_h),
        View::ConfirmHermes => render_confirm_hermes(app, pal, w, body_h),
        View::SyncStatus => render_sync_status(app, pal, w, body_h),
        View::Help => render_help(app, pal, w, body_h),
        View::TextSheet {
            title,
            subtitle,
            lines,
            scroll,
        } => render_text_sheet(pal, w, body_h, title, subtitle, lines, *scroll),
    };

    // Overlay command palette or mailbox picker if active
    if let MiniMode::CommandPrompt { ref input, sel } = app.mini {
        overlay_command_palette(app, pal, w, body_h, &mut body_lines, input, sel);
    } else if let MiniMode::MailboxPicker { sel } = app.mini {
        overlay_mailbox_picker(app, pal, w, body_h, &mut body_lines, sel);
    }

    while body_lines.len() < body_h {
        body_lines.push(Line::raw(""));
    }
    body_lines.truncate(body_h);

    let mini_line = render_minibuffer(app, pal, w);

    frame.render_widget(Paragraph::new(title_line), Rect::new(0, 0, area.width, 1));
    frame.render_widget(
        Paragraph::new(body_lines),
        Rect::new(0, 1, area.width, body_h as u16),
    );
    frame.render_widget(
        Paragraph::new(hints_line),
        Rect::new(0, (h - 2) as u16, area.width, 1),
    );
    frame.render_widget(
        Paragraph::new(mini_line),
        Rect::new(0, (h - 1) as u16, area.width, 1),
    );
}

struct ThreadRowData<'a> {
    received_at: i64,
    from_name: &'a str,
    subject: &'a str,
    preview: &'a str,
    message_count: usize,
    unread_mark: UnreadMark,
    flagged: bool,
    has_attachment: bool,
    has_note: bool,
}

impl<'a> From<&'a ThreadSummary> for ThreadRowData<'a> {
    fn from(t: &'a ThreadSummary) -> Self {
        Self {
            received_at: t.received_at,
            from_name: &t.from_name,
            subject: &t.subject,
            preview: &t.preview,
            message_count: t.message_count,
            unread_mark: t.unread_mark,
            flagged: t.flagged,
            has_attachment: t.has_attachment,
            has_note: t.has_note,
        }
    }
}

impl<'a> From<&'a SearchHit> for ThreadRowData<'a> {
    fn from(h: &'a SearchHit) -> Self {
        Self {
            received_at: h.received_at,
            from_name: &h.from_name,
            subject: &h.subject,
            preview: &h.preview,
            message_count: h.thread_count,
            unread_mark: h.unread_mark,
            flagged: h.flagged,
            has_attachment: h.has_attachment,
            has_note: h.has_note,
        }
    }
}

fn render_thread_row<'a>(
    glyph_mode: GlyphMode,
    pal: Palette,
    w: usize,
    selected: bool,
    t: ThreadRowData<'_>,
    highlight_terms: &[String],
    now: i64,
) -> Line<'a> {
    let marks = glyph_mode.marks();
    let base_bg = |st: Style| if selected { pal.selected_bg(st) } else { st };

    let is_unread = t.unread_mark == UnreadMark::UnreadUnopened;
    let cursor_str = if selected { marks.cursor } else { " " };
    let unread_span = match t.unread_mark {
        UnreadMark::UnreadUnopened => Span::styled(marks.unread.to_string(), base_bg(pal.blue())),
        UnreadMark::OpenedStillUnread => Span::styled(marks.opened.to_string(), base_bg(pal.dim())),
        UnreadMark::Read => Span::styled(" ", base_bg(pal.primary())),
    };

    let when = format!("{:<6}", format_when_short(t.received_at, now));
    let who_col_w = if w >= 90 { 20 } else { (w / 5).max(10) };
    let who_clean = fit(&list_form(&draw_safe(t.from_name)), who_col_w);
    let who_style = if is_unread {
        base_bg(pal.bold())
    } else {
        base_bg(pal.primary())
    };

    let flag_str = if t.flagged { marks.flagged } else { " " };
    let note_str = if t.has_note { marks.ok } else { " " };
    let count_str = if t.message_count > 1 {
        format!("{:>2}", t.message_count.min(99))
    } else {
        "  ".to_string()
    };
    let att_str = if t.has_attachment { marks.attachment } else { " " };

    // Left width: cursor(1) + unread(1) + space(1) + when(6) + space(1) + who(who_col_w) + 2 spaces
    let left_cells = 1 + display_width(marks.unread).max(1) + 1 + 6 + 1 + who_col_w + 2;
    let tail_cells = 10; // space + flag + space + note + space + count(2) + space + att + space
    let mid_budget = w.saturating_sub(left_cells + tail_cells).max(4);

    let subj_clean = list_form(&draw_safe(t.subject));
    let prev_clean = list_form(&draw_safe(t.preview));
    let subj_style = if is_unread {
        base_bg(pal.bold())
    } else {
        base_bg(pal.primary())
    };

    let mut spans = vec![
        Span::styled(cursor_str.to_string(), base_bg(pal.blue())),
        unread_span,
        Span::styled(" ", base_bg(pal.primary())),
        Span::styled(when, base_bg(pal.dim())),
        Span::styled(" ", base_bg(pal.primary())),
        Span::styled(who_clean, who_style),
        Span::styled("  ", base_bg(pal.primary())),
    ];

    let subj_fitted = fit(&subj_clean, mid_budget);
    let subj_actual_w = display_width(&subj_clean);
    if subj_actual_w >= mid_budget {
        spans.extend(highlight_spans(&subj_fitted, subj_style, base_bg(pal.amber()), highlight_terms));
    } else {
        spans.extend(highlight_spans(&subj_clean, subj_style, base_bg(pal.amber()), highlight_terms));
        let rem = mid_budget - subj_actual_w;
        if rem > 3 && !prev_clean.is_empty() {
            spans.push(Span::styled("   ", base_bg(pal.dim())));
            let prev_fitted = fit(&prev_clean, rem - 3);
            spans.extend(highlight_spans(
                &prev_fitted,
                base_bg(pal.dim()),
                base_bg(pal.amber()),
                highlight_terms,
            ));
        } else {
            spans.push(Span::styled(" ".repeat(rem), base_bg(pal.primary())));
        }
    }

    spans.push(Span::styled(" ", base_bg(pal.primary())));
    spans.push(Span::styled(flag_str.to_string(), base_bg(pal.amber())));
    spans.push(Span::styled(" ", base_bg(pal.primary())));
    spans.push(Span::styled(note_str.to_string(), base_bg(pal.green())));
    spans.push(Span::styled(" ", base_bg(pal.primary())));
    spans.push(Span::styled(count_str, base_bg(pal.dim())));
    spans.push(Span::styled(" ", base_bg(pal.primary())));
    spans.push(Span::styled(att_str.to_string(), base_bg(pal.dim())));

    let cur_w = spans_width(&spans);
    if cur_w < w {
        spans.push(Span::styled(" ".repeat(w - cur_w), base_bg(pal.primary())));
    }

    Line::from(spans)
}

fn highlight_spans<'a>(
    text: &str,
    normal: Style,
    hl: Style,
    terms: &[String],
) -> Vec<Span<'a>> {
    if terms.is_empty() {
        return vec![Span::styled(text.to_string(), normal)];
    }
    let lower = text.to_lowercase();
    let first_term = terms
        .iter()
        .filter(|t| !t.is_empty())
        .find_map(|t| lower.find(t.as_str()).map(|pos| (pos, t.len())));
    if let Some((pos, len)) = first_term {
        if text.is_char_boundary(pos) && text.is_char_boundary(pos + len) {
            return vec![
                Span::styled(text[..pos].to_string(), normal),
                Span::styled(text[pos..pos + len].to_string(), hl),
                Span::styled(text[pos + len..].to_string(), normal),
            ];
        }
    }
    vec![Span::styled(text.to_string(), normal)]
}

fn format_sync_progress(app: &App) -> String {
    if let Some(p) = app.sync_progress() {
        let detail = draw_safe(&p.detail);
        match p.total {
            Some(tot) if tot > 0 => format!("syncing: {} ({}/{})", detail, p.done, tot),
            _ => format!("syncing: {}", detail),
        }
    } else if let Some(secs) = app.sync_elapsed_secs() {
        if secs > 0 {
            format!("syncing ({}s)", secs)
        } else {
            "syncing...".to_string()
        }
    } else {
        "syncing...".to_string()
    }
}

fn render_mailbox<'a>(
    app: &mut App,
    pal: Palette,
    w: usize,
    body_h: usize,
) -> (Line<'a>, Vec<Line<'a>>, Line<'a>) {
    let marks = app.glyph_mode.marks();
    let now = app.now();
    let mb_name = draw_safe(&app.current_mailbox_name());
    let (unopened, unread_srv) = app
        .current_mailbox_row()
        .map(|r| (r.unopened_local, r.unread_server))
        .unwrap_or((0, 0));

    let count_label = if app.unopened_only_filter {
        format!(
            "{} unopened · {} matching · {} total · ",
            unopened, app.filtered_mailbox_threads, app.total_mailbox_threads
        )
    } else {
        format!(
            "{} unopened · {} unread on server · {} threads · ",
            unopened, unread_srv, app.total_mailbox_threads
        )
    };
    let mut right = vec![Span::styled(count_label, pal.dim())];
    if app.is_syncing() {
        right.push(Span::styled(format!("{} ", marks.waiting), pal.blue()));
        right.push(Span::styled(format_sync_progress(app), pal.blue()));
    } else if app.is_handoff_running() {
        right.push(Span::styled(format!("{} ", marks.waiting), pal.blue()));
        right.push(Span::styled("Ask Hermes running · Esc cancel", pal.blue()));
    } else if app.is_blastdoor_running() {
        right.push(Span::styled(format!("{} ", marks.waiting), pal.blue()));
        right.push(Span::styled("parsing HTML", pal.blue()));
    } else if app.is_backup_running() {
        right.push(Span::styled(format!("{} ", marks.waiting), pal.blue()));
        right.push(Span::styled("writing backup", pal.blue()));
    } else if app.sync_summary.demo_mode {
        right.push(Span::styled(format!("{} ", marks.waiting), pal.amber()));
        right.push(Span::styled("DEMO/OFFLINE MODE · synthetic mailbox", pal.amber()));
    } else if let Some(ts) = app.sync_summary.last_sync_at {
        right.push(Span::styled(format!("{} ", marks.ok), pal.green()));
        right.push(Span::styled(
            format!("synced {}", format_when_short(ts, now)),
            pal.dim(),
        ));
    } else {
        right.push(Span::styled(format!("{} offline · all local", marks.waiting), pal.amber()));
    }

    let mut left = vec![
        Span::styled(format!("{}MAIL", marks.mail_app), pal.bold()),
        Span::styled(format!(" · {}", mb_name), pal.dim()),
    ];
    if app.unopened_only_filter {
        left.push(Span::styled(" · unopened", pal.blue()));
    }
    let title = lr_line(left, right, w);

    let visible: Vec<Line<'a>> = if app.threads.is_empty() {
        app.list_top = 0;
        if body_h == 0 {
            Vec::new()
        } else if body_h == 1 {
            vec![Line::raw("")]
        } else {
            vec![
                Line::raw(""),
                Line::from(vec![Span::styled(" Nothing here.", pal.dim())]),
            ]
        }
    } else {
        // Pass 1: find visual line index of selected thread without formatting any rows
        let mut sel_line_idx = 0usize;
        if app.list_sel < app.threads.len() {
            let mut line_idx = 1usize; // line 0 is leading blank
            let mut cur_bucket = "";
            for (idx, t) in app.threads.iter().enumerate() {
                let b = day_bucket(t.received_at, now);
                if b != cur_bucket {
                    if !cur_bucket.is_empty() {
                        line_idx += 1;
                    }
                    cur_bucket = b;
                    line_idx += 1;
                }
                if idx == app.list_sel {
                    sel_line_idx = line_idx;
                    break;
                }
                line_idx += 1;
            }
        }

        if sel_line_idx < app.list_top {
            app.list_top = sel_line_idx.saturating_sub(1);
        }
        if body_h > 0 && sel_line_idx >= app.list_top + body_h {
            app.list_top = sel_line_idx + 1 - body_h;
        }

        // Pass 2: render ONLY the visible viewport [app.list_top .. app.list_top + body_h)
        let start = app.list_top;
        let end = start + body_h;
        let mut out = Vec::with_capacity(body_h);
        if body_h > 0 {
            if 0 >= start && 0 < end {
                out.push(Line::raw(""));
            }
            let mut line_idx = 1usize;
            let mut cur_bucket = "";
            for (idx, t) in app.threads.iter().enumerate() {
                if line_idx >= end {
                    break;
                }
                let b = day_bucket(t.received_at, now);
                if b != cur_bucket {
                    if !cur_bucket.is_empty() {
                        if line_idx >= start && line_idx < end {
                            out.push(Line::raw(""));
                        }
                        line_idx += 1;
                        if line_idx >= end {
                            break;
                        }
                    }
                    cur_bucket = b;
                    if line_idx >= start && line_idx < end {
                        out.push(Line::from(vec![Span::styled(format!(" {}", b), pal.dim())]));
                    }
                    line_idx += 1;
                    if line_idx >= end {
                        break;
                    }
                }
                if line_idx >= start && line_idx < end {
                    out.push(render_thread_row(
                        app.glyph_mode,
                        pal,
                        w,
                        idx == app.list_sel,
                        ThreadRowData::from(t),
                        &[],
                        now,
                    ));
                }
                line_idx += 1;
            }
        }
        out
    };

    let hints = key_hints_line(
        pal,
        &[
            ("j k", "move"),
            ("⏎", "open"),
            ("u", "unopened"),
            ("f", if app.unopened_only_filter { "all" } else { "filter" }),
            ("/", "search"),
            ("g", "mailbox"),
            ("U", "sync"),
            ("H", "Hermes"),
            (":", "command"),
            ("?", "keys"),
        ],
        vec![
            Span::styled(marks.unread.to_string(), pal.blue()),
            Span::styled(format!(" unread {} opened ", marks.opened), pal.dim()),
            Span::styled(marks.ok.to_string(), pal.green()),
            Span::styled(
                format!(
                    " note {} file  {}/{}",
                    marks.attachment,
                    if app.threads.is_empty() { 0 } else { app.list_sel + 1 },
                    if app.unopened_only_filter {
                        app.filtered_mailbox_threads
                    } else {
                        app.total_mailbox_threads
                    }
                ),
                pal.dim(),
            ),
        ],
        w,
    );

    (title, visible, hints)
}

fn render_thread<'a>(
    app: &mut App,
    pal: Palette,
    w: usize,
    body_h: usize,
) -> (Line<'a>, Vec<Line<'a>>, Line<'a>) {
    let marks = app.glyph_mode.marks();
    let subj = app
        .thread_messages
        .last()
        .map(|m| draw_safe(&m.subject))
        .unwrap_or_else(|| "(no subject)".into());
    let mbs = if app.thread_mailboxes.is_empty() {
        app.current_mailbox_name()
    } else {
        draw_safe(&app.thread_mailboxes.join(", "))
    };

    let now = app.now();
    let cache_key = ThreadLayoutKey {
        cache_gen: app.thread_cache_gen,
        thread_id: app.active_thread_id.clone(),
        focused_msg_idx: app.focused_msg_idx,
        width: w,
        show_quotes: app.show_quotes,
        show_raw_source: app.show_raw_source,
        note_sig: app
            .thread_note
            .as_ref()
            .map(|n| (n.created_at, n.text.len(), n.session_id.clone())),
        glyph_mode: app.glyph_mode,
        no_color: app.no_color,
        day_now: now.div_euclid(86400),
    };

    if app.thread_layout_cache.key.as_ref() != Some(&cache_key) {
        let mut lines: Vec<Line<'static>> = vec![Line::raw("")];
        let prose_cols = w.saturating_sub(6).clamp(20, 90);

        for (idx, m) in app.thread_messages.iter().enumerate() {
            let who = if !m.from_name.is_empty() {
                draw_safe(&m.from_name)
            } else {
                draw_safe(&m.from_addr)
            };
            let when = format_when_short(m.received_at, now);

            if idx != app.focused_msg_idx {
                let collapsed_prev = fit(
                    &list_form(&draw_safe(&m.preview)),
                    w.saturating_sub(34).max(10),
                );
                lines.push(Line::from(vec![
                    Span::styled(format!(" {:<9}  ", when), pal.dim()),
                    Span::styled(fit(&list_form(&who), 18), pal.primary()),
                    Span::styled("   ", pal.dim()),
                    Span::styled(collapsed_prev, pal.dim()),
                ]));
                continue;
            }

            if idx > 0 {
                lines.push(Line::raw(""));
            }

            // Expanded focused message header
            let dot = if (m.flags & 1) == 0 {
                if m.opened_here {
                    Span::styled(format!(" {} ", marks.opened), pal.dim())
                } else {
                    Span::styled(format!(" {} ", marks.unread), pal.blue())
                }
            } else {
                Span::raw("   ")
            };
            let mut hdr = vec![
                dot,
                Span::styled(who, pal.bold()),
                Span::styled(format!("  {}", draw_safe(&m.from_addr)), pal.dim()),
            ];
            if (m.flags & 2) != 0 {
                hdr.push(Span::styled(format!("  {}", marks.flagged), pal.amber()));
            }
            lines.push(Line::from(hdr));

            let att_meta = if m.attachments.is_empty() {
                String::new()
            } else {
                format!(" · {} attachment(s)", m.attachments.len())
            };
            lines.push(Line::from(vec![Span::styled(
                format!(
                    "   to {} · {}{}",
                    draw_safe(&m.to_display),
                    format_ymd_utc(m.received_at),
                    att_meta
                ),
                pal.dim(),
            )]));
            lines.push(Line::raw(""));

            // Message body rendered strictly inside a dim left rule ` │ ` so message text can NEVER impersonate UI chrome!
            let showing_raw = app.show_raw_source && m.raw_html.is_some();
            let raw_body = if showing_raw {
                m.raw_html.as_deref().unwrap_or("[raw source unavailable]")
            } else {
                m.body_text
                    .as_deref()
                    .unwrap_or("[body not cached locally]")
            };
            let mut quote_hidden_count = 0usize;
            for bline in raw_body.lines() {
                let safe_line = draw_safe(bline);
                let is_quote = !showing_raw && safe_line.trim_start().starts_with('>');
                if is_quote && !app.show_quotes {
                    quote_hidden_count += 1;
                    continue;
                }
                for wrapped in wrap_prose(&safe_line, prose_cols) {
                    lines.push(Line::from(vec![
                        Span::styled(format!(" {} ", marks.rule), pal.grey()),
                        Span::styled(
                            wrapped,
                            if is_quote { pal.dim() } else { pal.primary() },
                        ),
                    ]));
                }
            }
            if quote_hidden_count > 0 {
                lines.push(Line::raw(""));
                lines.push(Line::from(vec![
                    Span::styled(format!(" {} ", marks.rule), pal.grey()),
                    Span::styled(
                        format!("… {} quoted lines (z to show)", quote_hidden_count),
                        pal.dim(),
                    ),
                ]));
            }

            if !m.attachments.is_empty() {
                lines.push(Line::raw(""));
                lines.push(Line::from(vec![Span::styled(" ATTACHMENTS", pal.dim())]));
                for att in &m.attachments {
                    let kb = (att.size.max(0) / 1024).max(1);
                    lines.push(Line::from(vec![
                        Span::styled(format!("   {} ", marks.attachment), pal.dim()),
                        Span::styled(draw_safe(&att.filename), pal.primary()),
                        Span::styled(
                            format!(
                                "   {} KB · {} · not downloaded (s to save)",
                                kb,
                                draw_safe(&att.mime_type)
                            ),
                            pal.dim(),
                        ),
                    ]));
                }
            }

            if !m.links.is_empty() {
                lines.push(Line::raw(""));
                lines.push(Line::from(vec![Span::styled(" LINKS", pal.dim())]));
                for l in &m.links {
                    let suspicious = l.new_for_sender || l.is_punycode || (l.scheme != "https" && l.scheme != "http");
                    let badge_style = if suspicious { pal.amber() } else { pal.blue() };
                    let mut l_spans = vec![
                        Span::styled(format!("   [{}] ", l.num), badge_style),
                        Span::styled(
                            draw_safe(&l.display_host),
                            if suspicious { pal.amber() } else { pal.primary() },
                        ),
                        Span::styled(
                            fit(&list_form(&draw_safe(&l.path)), 48).trim_end().to_string(),
                            pal.dim(),
                        ),
                    ];
                    if l.new_for_sender {
                        l_spans.push(Span::styled(
                            format!("   {} new for this sender: no earlier mail links here", marks.waiting),
                            pal.amber(),
                        ));
                    } else if l.is_punycode {
                        l_spans.push(Span::styled(
                            format!("   {} non-ASCII homograph host shown in punycode", marks.waiting),
                            pal.amber(),
                        ));
                    } else if l.scheme != "https" && l.scheme != "http" {
                        l_spans.push(Span::styled(
                            format!("   {} scheme {}: blocked from browser open", marks.waiting, draw_safe(&l.scheme)),
                            pal.amber(),
                        ));
                    }
                    lines.push(Line::from(l_spans));
                }
            }

            if m.from_html || m.blocked_images > 0 || showing_raw {
                lines.push(Line::raw(""));
                let mut prov = Vec::new();
                if showing_raw {
                    prov.push("raw HTML source (r for text)".to_string());
                } else if m.from_html {
                    prov.push("shown as text from HTML".to_string());
                }
                if m.blocked_images > 0 {
                    prov.push(format!("{} remote images not loaded", m.blocked_images));
                }
                prov.push("nothing was fetched".to_string());
                lines.push(Line::from(vec![Span::styled(
                    format!(" {}", prov.join(" · ")),
                    pal.dim(),
                )]));
            }
        }

        // Render attached Hermes note (06-result), sanitized and clearly bounded
        if let Some(ref note) = app.thread_note {
            lines.push(Line::raw(""));
            lines.push(Line::from(vec![
                Span::styled(format!(" {} ", marks.ok), pal.green()),
                Span::styled("HERMES", pal.bold()),
                Span::styled(
                    format!(
                        " · {} · {} · {} in, {} out · {:.1} s · run ended: {}",
                        draw_safe(&note.action),
                        draw_safe(&note.model),
                        note.input_tokens,
                        note.output_tokens,
                        note.duration_ms as f64 / 1000.0,
                        draw_safe(&note.end_status)
                    ),
                    pal.dim(),
                ),
            ]));
            lines.push(Line::raw(""));
            for raw_ln in note.text.lines() {
                for wrapped in wrap_prose(&draw_safe(raw_ln), prose_cols) {
                    lines.push(Line::from(vec![
                        Span::styled(format!(" {} ", marks.rule), pal.green()),
                        Span::styled(wrapped, pal.primary()),
                    ]));
                }
            }
            lines.push(Line::raw(""));
            lines.push(Line::from(vec![Span::styled(
                "   A model's reading of untrusted text above (zero tools). Check numbers against messages before acting.",
                pal.dim(),
            )]));
            lines.push(Line::from(vec![Span::styled(
                format!(
                    "   note kept locally as a file · y copy · :note delete · Hermes session {}",
                    draw_safe(&note.session_id)
                ),
                pal.dim(),
            )]));
        }

        app.thread_layout_cache.key = Some(cache_key);
        app.thread_layout_cache.lines = lines;
    }

    let total_lines = app.thread_layout_cache.lines.len();
    let max_scroll = total_lines.saturating_sub(body_h.max(1));
    if app.thread_scroll > max_scroll {
        app.thread_scroll = max_scroll;
    }

    let vis_end = (app.thread_scroll + body_h).min(total_lines);
    let visible: Vec<Line<'a>> = if app.thread_scroll < vis_end {
        app.thread_layout_cache.lines[app.thread_scroll..vis_end].to_vec()
    } else {
        Vec::new()
    };

    let pct_str = if max_scroll == 0 {
        String::new()
    } else {
        let pct = ((app.thread_scroll * 100) / max_scroll).min(100);
        format!("{}% · ", pct)
    };
    let total_visible = app.visible_mailbox_threads().max(1);
    let mut right_title = vec![Span::styled(
        format!(
            "{}thread {}/{}",
            pct_str,
            (app.list_sel + 1).min(total_visible),
            total_visible
        ),
        pal.dim(),
    )];
    if app.is_syncing() {
        right_title.insert(
            0,
            Span::styled(format!("{} {} · ", marks.waiting, format_sync_progress(app)), pal.blue()),
        );
    }
    let title = lr_line(
        vec![
            Span::styled(fit(&list_form(&subj), w / 2), pal.bold()),
            Span::styled(
                format!(" · {} messages · {}", app.thread_messages.len(), mbs),
                pal.dim(),
            ),
        ],
        right_title,
        w,
    );

    let hints = key_hints_line(
        pal,
        &[
            ("j k", "scroll"),
            ("n p", "message"),
            ("J K", "thread"),
            ("o", "open link"),
            ("z", "quotes"),
            ("r", if app.show_raw_source { "text" } else { "raw" }),
            ("y", "copy, system clipboard"),
            ("H", "ask Hermes"),
            ("q", "back"),
        ],
        vec![Span::styled(
            format!(
                "message {}/{}",
                (app.focused_msg_idx + 1).min(app.thread_messages.len().max(1)),
                app.thread_messages.len()
            ),
            pal.dim(),
        )],
        w,
    );

    (title, visible, hints)
}

fn render_search<'a>(
    app: &mut App,
    pal: Palette,
    w: usize,
    body_h: usize,
) -> (Line<'a>, Vec<Line<'a>>, Line<'a>) {
    let q_disp = draw_safe(&app.search_query);
    let now = app.now();
    if app.search_hl_cache.0 != app.search_query {
        let parsed = hxmail_core::search::parse_search_query(&app.search_query);
        let terms: Vec<String> = parsed
            .terms
            .into_iter()
            .chain(parsed.phrases)
            .map(|t| t.to_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        app.search_hl_cache = (app.search_query.clone(), terms);
    }

    let (total, ms, hits_len) = match &app.search_outcome {
        Some(o) => (o.total_matches, o.elapsed_ms, o.hits.len()),
        None => (0, 0.0, 0),
    };

    let title = lr_line(
        vec![
            Span::styled("SEARCH", pal.bold()),
            Span::styled(format!(" · {}", q_disp), pal.dim()),
        ],
        vec![Span::styled(
            format!("{} messages · {:.1} ms · local index", total, ms),
            pal.dim(),
        )],
        w,
    );

    let mut search_top = app.search_top;
    let mut visible: Vec<Line<'a>> = {
        let hits: &[SearchHit] = app
            .search_outcome
            .as_ref()
            .map(|o| o.hits.as_slice())
            .unwrap_or(&[]);
        let hl_terms = &app.search_hl_cache.1;

        if hits.is_empty() {
            search_top = 0;
            if body_h == 0 {
                Vec::new()
            } else if body_h == 1 {
                vec![Line::raw("")]
            } else {
                vec![
                    Line::raw(""),
                    Line::from(vec![Span::styled(
                        " No match. The index is complete, so it is not hiding.",
                        pal.dim(),
                    )]),
                ]
            }
        } else {
            // Pass 1: find visual line index of selected hit without cloning/formatting
            let mut sel_line_idx = 0usize;
            if app.search_sel < hits.len() {
                let mut line_idx = 1usize; // line 0 is leading blank
                let mut cur_year: Option<i64> = None;
                for (idx, h) in hits.iter().enumerate() {
                    let (yr, _, _) = civil_ymd_utc(h.received_at);
                    if cur_year != Some(yr) {
                        if cur_year.is_some() {
                            line_idx += 1;
                        }
                        cur_year = Some(yr);
                        line_idx += 1;
                    }
                    if idx == app.search_sel {
                        sel_line_idx = line_idx;
                        break;
                    }
                    line_idx += 1;
                }
            }

            if sel_line_idx < search_top {
                search_top = sel_line_idx.saturating_sub(1);
            }
            if body_h > 0 && sel_line_idx >= search_top + body_h {
                search_top = sel_line_idx + 1 - body_h;
            }

            // Pass 2: render ONLY the visible viewport [search_top .. search_top + body_h)
            let start = search_top;
            let end = start + body_h;
            let mut out = Vec::with_capacity(body_h);
            if body_h > 0 {
                if 0 >= start && 0 < end {
                    out.push(Line::raw(""));
                }
                let mut line_idx = 1usize;
                let mut cur_year: Option<i64> = None;
                for (idx, h) in hits.iter().enumerate() {
                    if line_idx >= end {
                        break;
                    }
                    let (yr, _, _) = civil_ymd_utc(h.received_at);
                    if cur_year != Some(yr) {
                        if cur_year.is_some() {
                            if line_idx >= start && line_idx < end {
                                out.push(Line::raw(""));
                            }
                            line_idx += 1;
                            if line_idx >= end {
                                break;
                            }
                        }
                        cur_year = Some(yr);
                        if line_idx >= start && line_idx < end {
                            out.push(Line::from(vec![Span::styled(format!(" {}", yr), pal.dim())]));
                        }
                        line_idx += 1;
                        if line_idx >= end {
                            break;
                        }
                    }
                    if line_idx >= start && line_idx < end {
                        out.push(render_thread_row(
                            app.glyph_mode,
                            pal,
                            w,
                            idx == app.search_sel,
                            ThreadRowData::from(h),
                            hl_terms,
                            now,
                        ));
                    }
                    line_idx += 1;
                }
            }
            out
        }
    };
    app.search_top = search_top;

    if visible.len() + 6 <= body_h {
        while visible.len() + 5 < body_h {
            visible.push(Line::raw(""));
        }
        visible.push(Line::from(vec![Span::styled(" SEARCH SYNTAX", pal.dim())]));
        visible.push(Line::from(vec![Span::styled(
            "   words        all must match                    from:name            sender",
            pal.dim(),
        )]));
        visible.push(Line::from(vec![Span::styled(
            "   -word        must not appear                   in:\"name\"            one mailbox",
            pal.dim(),
        )]));
        visible.push(Line::from(vec![Span::styled(
            "   is:unread    unread on server                  before: after:       dates, as 2026-11-01",
            pal.dim(),
        )]));
    }

    let hints = key_hints_line(
        pal,
        &[
            ("⏎", "open"),
            ("j k", "move"),
            ("/", "edit search"),
            ("esc", "back"),
        ],
        vec![Span::styled(
            format!(
                "{}/{}",
                if hits_len == 0 { 0 } else { app.search_sel + 1 },
                hits_len
            ),
            pal.dim(),
        )],
        w,
    );

    (title, visible, hints)
}

fn render_confirm_hermes<'a>(
    app: &App,
    pal: Palette,
    w: usize,
    _body_h: usize,
) -> (Line<'a>, Vec<Line<'a>>, Line<'a>) {
    let marks = app.glyph_mode.marks();
    let Some(ref prep) = app.pending_handoff else {
        return (Line::raw("ASK HERMES"), vec![], Line::raw(""));
    };

    let title = lr_line(
        vec![
            Span::styled("ASK HERMES", pal.bold()),
            Span::styled(format!(" · {}", prep.action.title()), pal.dim()),
        ],
        vec![
            Span::styled(format!("{} ", marks.waiting), pal.amber()),
            Span::styled("waiting for you · nothing has been sent", pal.dim()),
        ],
        w,
    );

    let cost_line = match &app.last_handoff_run {
        Some(r) => {
            let cstr = r
                .cost_usd
                .map(|c| format!("${:.5}", c))
                .unwrap_or_else(|| "n/a".into());
            format!(
                "   Last time: {} ({} in, {} out tokens with this model, by Hermes's own estimate).",
                cstr, r.input_tokens, r.output_tokens
            )
        }
        None => "   No history for this action and model yet.".to_string(),
    };

    let lines = vec![
        Line::raw(""),
        Line::from(vec![
            Span::styled(format!(" {}", draw_safe(&prep.thread_subject)), pal.primary()),
            Span::styled(
                format!(
                    "   {} messages · {}",
                    prep.message_count,
                    draw_safe(&prep.participants.join(", "))
                ),
                pal.dim(),
            ),
        ]),
        Line::raw(""),
        Line::from(vec![Span::styled(" SENDS", pal.dim())]),
        Line::from(vec![Span::styled(
            format!(
                "   The sanitized text of {} messages, plus Hermes's safe-mode preamble. No attachments, no other mail, no memory.",
                prep.message_count
            ),
            pal.primary(),
        )]),
        Line::from(vec![
            Span::styled(
                format!(
                    "   {} characters · about {} tokens with preamble · {} quoted lines removed   ",
                    prep.payload_text.len(),
                    prep.estimated_tokens,
                    prep.quoted_lines_removed
                ),
                pal.dim(),
            ),
            Span::styled("p", pal.bold()),
            Span::styled(" preview exact payload", pal.dim()),
        ]),
        Line::raw(""),
        Line::from(vec![Span::styled(" TO", pal.dim())]),
        Line::from(vec![
            Span::styled(format!("   {}", draw_safe(&prep.model)), pal.primary()),
            Span::styled(
                format!("   provider {} · passed explicitly   ", draw_safe(&prep.provider)),
                pal.dim(),
            ),
            Span::styled("m", pal.bold()),
            Span::styled(" change model", pal.dim()),
        ]),
        Line::raw(""),
        Line::from(vec![Span::styled(" TOOLS", pal.dim())]),
        Line::from(vec![
            Span::styled("   None.", pal.bold()),
            Span::styled(
                "   --safe-mode -t bot_room. The model can read the payload and answer; zero terminal, file, browser, or MCP tools.",
                pal.dim(),
            ),
        ]),
        Line::from(vec![Span::styled(
            "   Pre-flight canary + live 50ms check against Hermes state.db; any non-empty tool record kills the process group.",
            pal.dim(),
        )]),
        Line::raw(""),
        Line::from(vec![Span::styled(" COST", pal.dim())]),
        Line::from(vec![Span::styled(cost_line, pal.dim())]),
        Line::raw(""),
        Line::from(vec![Span::styled(" RUNS AS", pal.dim())]),
        Line::from(vec![Span::styled(
            "   One isolated Hermes session in a private 0700 neutral working directory with scrubbed environment.",
            pal.dim(),
        )]),
        Line::raw(""),
        Line::from(vec![Span::styled(" RESULT", pal.dim())]),
        Line::from(vec![Span::styled(
            "   A sanitized note attached to this thread locally. Nothing is sent, moved, or changed in your mailbox.",
            pal.primary(),
        )]),
        Line::raw(""),
        Line::from(vec![
            Span::styled(format!(" {} ", marks.waiting), pal.amber()),
            Span::styled("Mail is untrusted text. ", pal.primary()),
            Span::styled(
                "The answer is a model's reading of untrusted text. It is saved as a note, not as fact.",
                pal.dim(),
            ),
        ]),
    ];

    let hints = key_hints_line(
        pal,
        &[
            ("⏎", "run"),
            ("p", "preview payload"),
            ("m", "model"),
            ("esc", "cancel"),
        ],
        vec![Span::styled("this sheet is shown every time", pal.dim())],
        w,
    );

    (title, lines, hints)
}

fn render_sync_status<'a>(
    app: &App,
    pal: Palette,
    w: usize,
    _body_h: usize,
) -> (Line<'a>, Vec<Line<'a>>, Line<'a>) {
    let marks = app.glyph_mode.marks();
    let s = &app.sync_summary;

    let status_right = if app.is_syncing() {
        vec![
            Span::styled(format!("{} ", marks.waiting), pal.blue()),
            Span::styled(format_sync_progress(app), pal.blue()),
        ]
    } else if s.demo_mode {
        vec![
            Span::styled(format!("{} ", marks.waiting), pal.amber()),
            Span::styled("DEMO/OFFLINE MODE · Fastmail token not configured", pal.amber()),
        ]
    } else {
        vec![
            Span::styled(format!("{} ", marks.ok), pal.green()),
            Span::styled(
                format!(
                    "idle · last sync {}",
                    s.last_sync_at
                        .map(format_ymd_utc)
                        .unwrap_or_else(|| "never".into())
                ),
                pal.dim(),
            ),
        ]
    };

    let title = lr_line(
        vec![
            Span::styled("SYNC", pal.bold()),
            Span::styled(" · fastmail", pal.dim()),
        ],
        status_right,
        w,
    );

    let mut lines = vec![
        Line::raw(""),
        Line::from(vec![Span::styled(" LAST SYNC", pal.dim())]),
        Line::from(vec![Span::styled(
            format!(
                "   {}",
                draw_safe(
                    s.last_status
                        .as_deref()
                        .unwrap_or("no sync recorded yet")
                )
            ),
            if s.demo_mode { pal.amber() } else { pal.primary() },
        )]),
        Line::from(vec![Span::styled(
            format!(
                "   Email state: {} · Mailbox state: {} · Auto-sync: {} · Push: {}",
                draw_safe(s.email_state.as_deref().unwrap_or("(none)")),
                draw_safe(s.mailbox_state.as_deref().unwrap_or("(none)")),
                if app.auto_sync_secs == 0 {
                    "off".to_string()
                } else {
                    format!("every {}s", app.auto_sync_secs)
                },
                draw_safe(&app.push_status),
            ),
            pal.dim(),
        )]),
        Line::raw(""),
        Line::from(vec![Span::styled(" NETWORK, TODAY", pal.dim())]),
        Line::from(vec![Span::styled(
            format!(
                "   {} JMAP requests · {:.1} KB out · {:.1} KB in",
                s.requests_today,
                s.bytes_out_today as f64 / 1024.0,
                s.bytes_in_today as f64 / 1024.0
            ),
            pal.primary(),
        )]),
        Line::from(vec![Span::styled(
            "   no other hosts · no telemetry · the hxmail UI binary itself links zero HTTP/socket libraries",
            pal.dim(),
        )]),
        Line::raw(""),
        Line::from(vec![Span::styled(" LOCAL STORE", pal.dim())]),
        Line::from(vec![Span::styled(
            format!(
                "   {}   {:.1} MB · {} messages · schema {}",
                draw_safe(&app.store.path.display().to_string()),
                s.db_bytes as f64 / 1_000_000.0,
                s.total_messages,
                s.schema_version
            ),
            pal.primary(),
        )]),
        Line::from(vec![Span::styled(
            format!(
                "   notes and opened marks: {} (plain files, P7 rebuildable)",
                draw_safe(&app.local_dir.display().to_string())
            ),
            pal.dim(),
        )]),
        Line::raw(""),
        Line::from(vec![Span::styled(" ACCESS", pal.dim())]),
        Line::from(vec![Span::styled(
            if app.token_status_label == "present" {
                "   Keychain token: present (`ai.hermes.hxmail.fastmail`) · Stage 1 cannot modify or send mail".to_string()
            } else if s.demo_mode {
                format!(
                    "   BLOCKED / UNCONFIGURED (Keychain: {}) — run `hxmail-sync setup-token` to connect Fastmail",
                    draw_safe(&app.token_status_label)
                )
            } else {
                format!(
                    "   Keychain token: {} — run `hxmail-sync setup-token` to restore sync credentials",
                    draw_safe(&app.token_status_label)
                )
            },
            if app.token_status_label == "present" { pal.primary() } else { pal.amber() },
        )]),
        Line::raw(""),
        Line::from(vec![Span::styled(" MODEL RUNS (RECENT)", pal.dim())]),
    ];

    if s.recent_runs.is_empty() {
        lines.push(Line::from(vec![Span::styled(
            "   No Ask Hermes runs recorded in this store.",
            pal.dim(),
        )]));
    } else {
        for r in &s.recent_runs {
            let ok = r.end_status == "completed";
            lines.push(Line::from(vec![
                Span::styled(
                    format!("   {} ", if ok { marks.ok } else { marks.err }),
                    if ok { pal.green() } else { pal.red() },
                ),
                Span::styled(format!("{:<12}", draw_safe(&r.action)), pal.primary()),
                Span::styled(
                    format!(
                        "  {}  {} in, {} out  ({})",
                        draw_safe(&r.model),
                        r.input_tokens,
                        r.output_tokens,
                        draw_safe(&r.end_status)
                    ),
                    pal.dim(),
                ),
            ]));
        }
    }

    let hints = key_hints_line(
        pal,
        if app.is_syncing() {
            &[("s", "sync now"), ("c", "cancel"), ("a", "auto-sync"), ("q", "back")]
        } else {
            &[("s", "sync now"), ("a", "auto-sync"), ("q", "back")]
        },
        vec![Span::styled(
            "network: hxmail-sync only · model: only when you confirm",
            pal.dim(),
        )],
        w,
    );

    (title, lines, hints)
}

fn render_help<'a>(
    _app: &App,
    pal: Palette,
    w: usize,
    _body_h: usize,
) -> (Line<'a>, Vec<Line<'a>>, Line<'a>) {
    let title = lr_line(
        vec![
            Span::styled("KEYS", pal.bold()),
            Span::styled(" · contextual reference", pal.dim()),
        ],
        vec![Span::styled("Stage 1 is read-only: no key can delete, move, or send mail", pal.dim())],
        w,
    );

    let pairs = [
        ("j / k, ↑ / ↓", "move selection or scroll line"),
        ("Ctrl-d / Ctrl-u", "half-page down / up"),
        ("g g / G", "jump to first / last item"),
        ("Enter (⏎)", "open selected thread or confirm prompt"),
        ("u", "jump to next unopened message"),
        ("g i / a / s / d / t", "go to Inbox / Archive / Sent / Drafts / Trash"),
        ("g m", "open interactive mailbox picker"),
        ("/", "local full-text search (words, -word, from:, in:, before:, after:, is:unread)"),
        (":", "open command palette (network and model actions always labeled)"),
        ("n / p", "next / previous message in thread"),
        ("J / K", "next / previous thread while in thread reader"),
        ("z", "show or hide quoted reply lines in thread reader"),
        ("r", "toggle raw HTML source in thread reader"),
        ("o", "inspect & confirm opening an https:/http: link in browser"),
        ("s", "save attachment via hxmail-sync to a chosen folder (never opened)"),
        ("y", "copy message text to macOS clipboard (shared with local apps / Universal Clipboard)"),
        ("H s / H t / H r", "Ask Hermes: summarize / extract tasks / suggest reply (sheet shown first)"),
        (":cobol / :moo / :colophon", "COBOL championship benchmark & system colophon"),
        ("q / Esc", "back one level (asks once before quitting at top level)"),
    ];

    let mut lines = vec![Line::raw("")];
    for (k, desc) in pairs {
        lines.push(Line::from(vec![
            Span::styled(format!("   {:<26}", k), pal.bold()),
            Span::styled(desc, pal.dim()),
        ]));
    }

    let hints = key_hints_line(pal, &[("q", "close help")], vec![], w);
    (title, lines, hints)
}

#[allow(clippy::too_many_arguments)]
fn render_text_sheet<'a>(
    pal: Palette,
    w: usize,
    body_h: usize,
    sheet_title: &str,
    subtitle: &str,
    raw_lines: &[String],
    scroll: usize,
) -> (Line<'a>, Vec<Line<'a>>, Line<'a>) {
    let title = lr_line(
        vec![
            Span::styled(draw_safe(sheet_title), pal.bold()),
            Span::styled(format!(" · {}", draw_safe(subtitle)), pal.dim()),
        ],
        vec![Span::styled(
            format!("line {}/{}", (scroll + 1).min(raw_lines.len().max(1)), raw_lines.len()),
            pal.dim(),
        )],
        w,
    );

    let mut lines = vec![Line::raw("")];
    for l in raw_lines.iter().skip(scroll).take(body_h.saturating_sub(1)) {
        lines.push(Line::from(vec![Span::styled(
            format!("  {}", draw_safe(l)),
            pal.primary(),
        )]));
    }

    let hints = key_hints_line(
        pal,
        &[("j k", "scroll"), ("C-d C-u", "page"), ("q", "back")],
        vec![],
        w,
    );
    (title, lines, hints)
}

fn overlay_command_palette<'a>(
    app: &App,
    pal: Palette,
    w: usize,
    body_h: usize,
    body_lines: &mut Vec<Line<'a>>,
    input: &str,
    sel: usize,
) {
    let matches = app.filtered_palette_commands(input);
    let max_rows = matches.len().min(12).min(body_h.saturating_sub(2));
    let block_h = max_rows + 2;
    let keep_bg = body_h.saturating_sub(block_h);

    while body_lines.len() < keep_bg {
        body_lines.push(Line::raw(""));
    }
    body_lines.truncate(keep_bg);
    // Dim background lines (mockup 04-palette)
    for ln in body_lines.iter_mut() {
        let txt: String = ln.spans.iter().map(|s| s.content.as_ref()).collect();
        *ln = Line::from(vec![Span::styled(txt, pal.grey())]);
    }

    body_lines.push(Line::raw(""));
    body_lines.push(Line::from(vec![
        Span::styled(" COMMANDS", pal.dim()),
        Span::styled("   type to filter · ⏎ run · esc close", pal.dim()),
    ]));

    let start = if sel >= max_rows && max_rows > 0 {
        sel + 1 - max_rows
    } else {
        0
    };
    let marks = app.glyph_mode.marks();
    for (vis_i, &cmd_idx) in matches.iter().skip(start).take(max_rows).enumerate() {
        let is_sel = start + vis_i == sel;
        let bg = |st: Style| if is_sel { pal.selected_bg(st) } else { st };
        let (name, key, note, kind) = PALETTE_COMMANDS[cmd_idx];
        let lead = if is_sel { marks.cursor } else { " " };
        let badge = match kind {
            "network" => Span::styled("network ", bg(pal.amber())),
            "model" => Span::styled("model ", bg(pal.blue())),
            _ => Span::styled("", bg(pal.primary())),
        };
        let mut left = vec![
            Span::styled(format!(" {} ", lead), bg(pal.blue())),
            Span::styled(
                fit(name, 34),
                if is_sel { bg(pal.bold()) } else { bg(pal.primary()) },
            ),
            Span::styled(fit(key, 8), bg(pal.dim())),
            Span::styled(
                fit(note, w.saturating_sub(56).max(4)),
                bg(pal.dim()),
            ),
        ];
        let lw = spans_width(&left);
        let rw = display_width(badge.content.as_ref());
        if lw + rw < w {
            left.push(Span::styled(" ".repeat(w - lw - rw), bg(pal.primary())));
        }
        left.push(badge);
        body_lines.push(Line::from(left));
    }
}

fn overlay_mailbox_picker<'a>(
    app: &App,
    pal: Palette,
    w: usize,
    body_h: usize,
    body_lines: &mut Vec<Line<'a>>,
    sel: usize,
) {
    let max_rows = app.mailboxes.len().min(10).min(body_h.saturating_sub(2));
    let block_h = max_rows + 2;
    let keep_bg = body_h.saturating_sub(block_h);
    while body_lines.len() < keep_bg {
        body_lines.push(Line::raw(""));
    }
    body_lines.truncate(keep_bg);
    body_lines.push(Line::raw(""));
    body_lines.push(Line::from(vec![Span::styled(
        " MAILBOXES   j/k choose · ⏎ switch · esc cancel",
        pal.dim(),
    )]));
    let marks = app.glyph_mode.marks();
    for (i, mb) in app.mailboxes.iter().take(max_rows).enumerate() {
        let is_sel = i == sel;
        let bg = |st: Style| if is_sel { pal.selected_bg(st) } else { st };
        let line = vec![
            Span::styled(
                format!(" {} ", if is_sel { marks.cursor } else { " " }),
                bg(pal.blue()),
            ),
            Span::styled(
                fit(&draw_safe(&mb.name), 24),
                if is_sel { bg(pal.bold()) } else { bg(pal.primary()) },
            ),
            Span::styled(
                fit(
                    &format!(
                        "{} unopened · {} unread · {} messages",
                        mb.unopened_local, mb.unread_server, mb.total_messages
                    ),
                    w.saturating_sub(28).max(8),
                ),
                bg(pal.dim()),
            ),
        ];
        body_lines.push(Line::from(line));
    }
}

fn render_minibuffer<'a>(app: &App, pal: Palette, _w: usize) -> Line<'a> {
    let marks = app.glyph_mode.marks();
    match &app.mini {
        MiniMode::PrefixG => Line::from(vec![
            Span::styled(" g → ", pal.blue()),
            Span::styled(
                "i inbox  a archive  s sent  d drafts  t trash  m mailbox picker  g top",
                pal.dim(),
            ),
        ]),
        MiniMode::PrefixH => Line::from(vec![
            Span::styled(" H → ", pal.blue()),
            Span::styled(
                "s summarize  t extract tasks  r suggest reply   (shows confirmation sheet first)",
                pal.dim(),
            ),
        ]),
        MiniMode::SearchPrompt(s) => Line::from(vec![
            Span::styled(" /", pal.primary()),
            Span::styled(draw_safe(s), pal.primary()),
            Span::styled("▏", pal.blue()),
        ]),
        MiniMode::CommandPrompt { input, .. } => Line::from(vec![
            Span::styled(" :", pal.primary()),
            Span::styled(draw_safe(input), pal.primary()),
            Span::styled("▏", pal.blue()),
        ]),
        MiniMode::ReplyHintPrompt(hint) => Line::from(vec![
            Span::styled(" reply guidance: ", pal.blue()),
            Span::styled(draw_safe(hint), pal.primary()),
            Span::styled("▏", pal.blue()),
        ]),
        MiniMode::LinkNumberPrompt(digits) => Line::from(vec![
            Span::styled(" open link #: ", pal.blue()),
            Span::styled(draw_safe(digits), pal.primary()),
            Span::styled("▏", pal.blue()),
        ]),
        MiniMode::ConfirmOpenUrl { url, warning } => {
            let mut spans = vec![
                Span::styled(format!(" {} open URL in browser? ", marks.waiting), pal.amber()),
                Span::styled(draw_safe(url), pal.bold()),
            ];
            if let Some(w) = warning {
                spans.push(Span::styled(format!(" ({}) ", draw_safe(w)), pal.amber()));
            }
            spans.push(Span::styled(" · ⏎ confirm · esc cancel", pal.dim()));
            Line::from(spans)
        }
        MiniMode::SaveAttachmentPrompt { idx, folder } => {
            let att_label = app
                .thread_messages
                .get(app.focused_msg_idx)
                .and_then(|m| {
                    m.attachments.get(*idx).map(|a| {
                        format!(
                            "[{}/{}: {}{}]",
                            idx + 1,
                            m.attachments.len(),
                            draw_safe(&a.filename),
                            if m.attachments.len() > 1 { " · Tab next" } else { "" }
                        )
                    })
                })
                .unwrap_or_else(|| "[1/1]".to_string());
            Line::from(vec![
                Span::styled(format!(" save {} to folder: ", att_label), pal.amber()),
                Span::styled(draw_safe(folder), pal.primary()),
                Span::styled("▏  (⏎ queue save, never executed · esc cancel)", pal.dim()),
            ])
        }
        MiniMode::MailboxPicker { .. } => {
            Line::from(vec![Span::styled(" choose mailbox with j/k and ⏎", pal.dim())])
        }
        MiniMode::QuitConfirm => Line::from(vec![
            Span::styled(format!(" {} ", marks.waiting), pal.amber()),
            Span::styled("press q again to quit hxmail, or esc to stay", pal.primary()),
        ]),
        MiniMode::None => {
            if let Some((ref msg, is_warn)) = app.flash {
                Line::from(vec![
                    Span::styled(
                        format!(" {} ", if is_warn { marks.waiting } else { marks.ok }),
                        if is_warn { pal.amber() } else { pal.green() },
                    ),
                    Span::styled(draw_safe(msg), if is_warn { pal.amber() } else { pal.dim() }),
                ])
            } else if app.is_syncing() {
                Line::from(vec![
                    Span::styled(format!(" {} ", marks.waiting), pal.blue()),
                    Span::styled(format_sync_progress(app), pal.blue()),
                ])
            } else if app.is_handoff_running() {
                Line::from(vec![
                    Span::styled(format!(" {} ", marks.waiting), pal.blue()),
                    Span::styled("Ask Hermes running · Esc to cancel", pal.blue()),
                ])
            } else if app.is_blastdoor_running() {
                Line::from(vec![
                    Span::styled(format!(" {} ", marks.waiting), pal.blue()),
                    Span::styled("parsing HTML safely...", pal.blue()),
                ])
            } else if app.is_backup_running() {
                Line::from(vec![
                    Span::styled(format!(" {} ", marks.waiting), pal.blue()),
                    Span::styled("writing backup...", pal.blue()),
                ])
            } else if app.sync_summary.demo_mode {
                Line::from(vec![
                    Span::styled(format!(" {} ", marks.waiting), pal.amber()),
                    Span::styled(
                        "DEMO/OFFLINE MODE · synthetic fixture mail · run `hxmail-sync setup-token` to connect Fastmail",
                        pal.dim(),
                    ),
                ])
            } else {
                Line::raw("")
            }
        }
    }
}

fn key_hints_line<'a>(
    pal: Palette,
    pairs: &[(&str, &str)],
    right: Vec<Span<'a>>,
    w: usize,
) -> Line<'a> {
    let mut left = vec![Span::raw(" ")];
    for (idx, (k, label)) in pairs.iter().enumerate() {
        if idx > 0 {
            left.push(Span::raw("  "));
        }
        left.push(Span::styled((*k).to_string(), pal.primary()));
        left.push(Span::raw(" "));
        left.push(Span::styled((*label).to_string(), pal.dim()));
    }
    lr_line(left, right, w)
}
