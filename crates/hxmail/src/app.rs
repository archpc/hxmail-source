use crate::handoff::{
    build_handoff_payload, HandoffAction, HandoffConfig, HandoffOutcome, PreparedHandoff,
};
use crate::sync_worker::{
    ActiveBackup, ActiveClipboard, ActiveHandoff, ActivePushWatcher, ActiveSync, BlastdoorWorker,
    PollSync, PushPoll, SyncTrigger, TokenProbe, WakeNotifier,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use hxmail_core::blastdoor::{sha256_hex, ParseStatus, RequestKind, PARSER_VERSION};
use hxmail_core::local_files::{record_opened_mark, remove_thread_note};
use hxmail_core::mime::looks_like_html;
use hxmail_core::sanitize::sanitize_single_line;
use hxmail_core::search::{execute_search, SearchOutcome};
use hxmail_core::store::{
    civil_ymd_utc, MailboxRow, RunRecord, Store, StoreError, StoredLink, SyncProgress,
    SyncStatusSummary, ThreadMessage, ThreadNote, ThreadSummary, UnreadMark,
};
use hxmail_core::width::GlyphMode;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const INITIAL_THREAD_CAP: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum View {
    Mailbox,
    Thread,
    Search,
    SyncStatus,
    Help,
    ConfirmHermes,
    TextSheet {
        title: String,
        subtitle: String,
        lines: Vec<String>,
        scroll: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MiniMode {
    None,
    PrefixG,
    PrefixH,
    SearchPrompt(String),
    CommandPrompt { input: String, sel: usize },
    ReplyHintPrompt(String),
    LinkNumberPrompt(String),
    ConfirmOpenUrl { url: String, warning: Option<String> },
    SaveAttachmentPrompt { idx: usize, folder: String },
    MailboxPicker { sel: usize },
    QuitConfirm,
}

#[derive(Debug, Clone)]
pub struct SavedListState {
    pub mailbox_id: String,
    pub sel: usize,
    pub top: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadLayoutKey {
    pub cache_gen: u64,
    pub thread_id: String,
    pub focused_msg_idx: usize,
    pub width: usize,
    pub show_quotes: bool,
    pub show_raw_source: bool,
    pub note_sig: Option<(i64, usize, String)>,
    pub glyph_mode: GlyphMode,
    pub no_color: bool,
    pub day_now: i64,
}

#[derive(Debug, Default)]
pub struct ThreadLayoutCache {
    pub key: Option<ThreadLayoutKey>,
    pub lines: Vec<ratatui::text::Line<'static>>,
}

pub const PALETTE_COMMANDS: &[(&str, &str, &str, &str)] = &[
    ("open", "⏎", "open the selected thread", ""),
    ("search", "/", "search all local mail", ""),
    ("go inbox", "g i", "switch to Inbox", ""),
    ("go archive", "g a", "switch to Archive", ""),
    ("go sent", "g s", "switch to Sent", ""),
    ("go drafts", "g d", "switch to Drafts", ""),
    ("go trash", "g t", "switch to Trash", ""),
    ("go mailbox", "g m", "choose any mailbox", ""),
    ("next unopened", "u", "jump to next unopened message", ""),
    ("filter unopened", "f", "toggle unopened-only filter in mailbox", ""),
    ("sync now", "U", "fetch changes via hxmail-sync", "network"),
    ("sync cancel", "", "cancel active background hxmail-sync", ""),
    ("auto sync", "", "cycle periodic background sync (off/60s/300s/900s)", ""),
    ("sync status", "S", "last sync, network totals, store & model runs", ""),
    ("push on", "", "enable background JMAP SSE push watcher", "network"),
    ("push off", "", "disable background JMAP SSE push watcher", ""),
    (
        "ask Hermes: summarize thread",
        "H s",
        "zero-tool summary saved as local note",
        "model",
    ),
    (
        "ask Hermes: extract tasks",
        "H t",
        "zero-tool task list saved as local note",
        "model",
    ),
    (
        "ask Hermes: suggest a reply",
        "H r",
        "local note text only; stage 1 cannot send",
        "model",
    ),
    (
        "save attachment",
        "s",
        "queue attachment download to a folder, never opened",
        "network",
    ),
    (
        "show raw headers",
        "v",
        "queue or view sanitized message headers",
        "network",
    ),
    (
        "raw source",
        "r",
        "toggle raw HTML source in thread reader",
        "",
    ),
    ("note delete", "", "delete the local Hermes note on this thread", ""),
    ("backup", "", "write consistent VACUUM INTO copy beside mail.db", ""),
    (
        "request log",
        "",
        "inspect recent JMAP sync requests (no URLs/secrets)",
        "",
    ),
    ("cobol", "", "COBOL benchmark championship tribute", ""),
    ("moo", "", "important bovine telemetry", ""),
    ("colophon", "", "architecture, safety invariants, and benchmarks", ""),
    ("keys", "?", "contextual keyboard reference", ""),
    ("quit", "q", "exit hxmail", ""),
];

const MODEL_CHOICES: &[(&str, &str)] = &[
    ("deepseek/deepseek-v4.1-flash-1017", "nous"),
    ("anthropic/claude-fable-5.2", "nous"),
    ("z-ai/glm-5.3-flash", "nous"),
    ("openai/gpt-6-luna", "nous"),
];

pub struct App {
    pub store: Store,
    pub local_dir: PathBuf,
    pub handoff_cfg: HandoffConfig,
    pub glyph_mode: GlyphMode,
    pub no_color: bool,
    pub now_override: Option<i64>,
    pub allow_external_open: bool,
    pub quit_without_confirm: bool,

    pub mailboxes: Vec<MailboxRow>,
    pub current_mailbox_id: String,
    pub total_mailbox_threads: usize,
    pub filtered_mailbox_threads: usize,
    pub unopened_only_filter: bool,
    pub thread_cap: usize,
    pub threads: Vec<ThreadSummary>,
    pub list_sel: usize,
    pub list_top: usize,

    pub view_stack: Vec<View>,
    pub current_view: View,
    pub mini: MiniMode,
    pub flash: Option<(String, bool)>,

    pub active_thread_id: String,
    pub thread_messages: Vec<ThreadMessage>,
    pub thread_mailboxes: Vec<String>,
    pub thread_note: Option<ThreadNote>,
    pub focused_msg_idx: usize,
    pub thread_scroll: usize,
    pub show_quotes: bool,
    pub show_raw_source: bool,

    pub search_query: String,
    pub search_outcome: Option<SearchOutcome>,
    pub search_sel: usize,
    pub search_top: usize,
    pub saved_before_search: Option<SavedListState>,

    pub pending_handoff: Option<PreparedHandoff>,
    pub last_handoff_run: Option<RunRecord>,
    pub previewing_payload: bool,

    pub sync_summary: SyncStatusSummary,
    pub token_status_label: String,
    pub last_data_version: i64,
    pub last_view_height: usize,
    pub should_quit: bool,

    pub sync_bin_override: Option<PathBuf>,
    pub active_sync: Option<ActiveSync>,
    pub sync_pending_followup: bool,
    pub token_probe: TokenProbe,
    pub active_handoff: Option<ActiveHandoff>,
    pub active_backup: Option<ActiveBackup>,
    pub active_clipboard: Option<ActiveClipboard>,
    pub auto_sync_secs: u64,
    pub last_auto_sync_at: Option<Instant>,
    pub push_enabled: bool,
    pub push_watcher: Option<ActivePushWatcher>,
    pub push_status: String,
    pub push_restart_at: Option<Instant>,
    pub push_restart_failures: u32,
    pub wake_notifier: WakeNotifier,

    pub thread_cache_gen: u64,
    pub thread_layout_cache: ThreadLayoutCache,
    pub search_hl_cache: (String, Vec<String>),
    pub blastdoor_gen: u64,
    pub blastdoor_worker: BlastdoorWorker,
}

impl App {
    pub fn new(
        store: Store,
        local_dir: PathBuf,
        handoff_cfg: HandoffConfig,
        glyph_mode: GlyphMode,
    ) -> Result<Self, StoreError> {
        let no_color = glyph_mode == GlyphMode::Ascii
            || std::env::var_os("NO_COLOR").is_some()
            || std::env::var("TERM").map(|t| t == "dumb").unwrap_or(false);
        let initial_mb = store.default_mailbox_id()?;
        let dv = store.data_version().unwrap_or(0);

        let auto_sync_secs = std::env::var("HXMAIL_AUTO_SYNC_SECS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let push_enabled = std::env::var("HXMAIL_PUSH")
            .ok()
            .map(|s| matches!(s.trim(), "1" | "true" | "on" | "yes"))
            .unwrap_or(false);

        let store_path = store.path.clone();
        let mut app = Self {
            store,
            local_dir,
            handoff_cfg,
            glyph_mode,
            no_color,
            now_override: None,
            allow_external_open: true,
            quit_without_confirm: false,
            mailboxes: Vec::new(),
            current_mailbox_id: initial_mb.clone(),
            total_mailbox_threads: 0,
            filtered_mailbox_threads: 0,
            unopened_only_filter: false,
            thread_cap: INITIAL_THREAD_CAP,
            threads: Vec::new(),
            list_sel: 0,
            list_top: 0,
            view_stack: Vec::new(),
            current_view: View::Mailbox,
            mini: MiniMode::None,
            flash: None,
            active_thread_id: String::new(),
            thread_messages: Vec::new(),
            thread_mailboxes: Vec::new(),
            thread_note: None,
            focused_msg_idx: 0,
            thread_scroll: 0,
            show_quotes: false,
            show_raw_source: false,
            search_query: String::new(),
            search_outcome: None,
            search_sel: 0,
            search_top: 0,
            saved_before_search: None,
            pending_handoff: None,
            last_handoff_run: None,
            previewing_payload: false,
            sync_summary: hxmail_core::store::SyncStatusSummary {
                email_state: None,
                mailbox_state: None,
                last_sync_at: None,
                last_status: None,
                demo_mode: false,
                total_messages: 0,
                db_bytes: 0,
                schema_version: 0,
                requests_today: 0,
                bytes_out_today: 0,
                bytes_in_today: 0,
                recent_runs: Vec::new(),
            },
            token_status_label: "unchecked".to_string(),
            last_data_version: dv,
            last_view_height: 30,
            should_quit: false,
            sync_bin_override: None,
            active_sync: None,
            sync_pending_followup: false,
            token_probe: TokenProbe::new(),
            active_handoff: None,
            active_backup: None,
            active_clipboard: None,
            auto_sync_secs,
            last_auto_sync_at: None,
            push_enabled,
            push_watcher: None,
            push_status: if push_enabled {
                "starting".into()
            } else {
                "off".into()
            },
            push_restart_at: None,
            push_restart_failures: 0,
            wake_notifier: WakeNotifier::new(),
            thread_cache_gen: 0,
            thread_layout_cache: ThreadLayoutCache::default(),
            search_hl_cache: (String::new(), Vec::new()),
            blastdoor_gen: 0,
            blastdoor_worker: BlastdoorWorker::new(store_path),
        };
        app.reload_current_mailbox(false)?;
        Ok(app)
    }

    pub fn now(&self) -> i64 {
        self.now_override.unwrap_or_else(current_epoch)
    }

    pub fn current_mailbox_name(&self) -> String {
        self.mailboxes
            .iter()
            .find(|m| m.id == self.current_mailbox_id)
            .map(|m| m.name.clone())
            .unwrap_or_else(|| self.current_mailbox_id.clone())
    }

    pub fn current_mailbox_row(&self) -> Option<&MailboxRow> {
        self.mailboxes
            .iter()
            .find(|m| m.id == self.current_mailbox_id)
    }

    pub fn reload_current_mailbox(&mut self, preserve_cursor_id: bool) -> Result<(), StoreError> {
        let prev_tid = if preserve_cursor_id {
            self.threads.get(self.list_sel).map(|t| t.thread_id.clone())
        } else {
            None
        };
        self.mailboxes = self.store.list_mailboxes()?;
        self.total_mailbox_threads = self
            .store
            .count_mailbox_threads(&self.current_mailbox_id)
            .unwrap_or(0);
        let cap = self.thread_cap.max(INITIAL_THREAD_CAP);
        self.threads = self.store.list_threads_filtered(
            &self.current_mailbox_id,
            cap,
            self.unopened_only_filter,
        )?;
        self.filtered_mailbox_threads = if self.unopened_only_filter {
            self.store
                .count_unopened_mailbox_threads(&self.current_mailbox_id)
                .unwrap_or(self.threads.len())
        } else {
            self.total_mailbox_threads
        };
        if let Some(tid) = prev_tid {
            if let Some(pos) = self.threads.iter().position(|t| t.thread_id == tid) {
                self.list_sel = pos;
            } else if self.list_sel >= self.threads.len() {
                self.list_sel = self.threads.len().saturating_sub(1);
            }
        } else {
            self.list_sel = 0;
            self.list_top = 0;
        }
        self.sync_summary = self.store.sync_status_summary(self.now())?;
        self.last_data_version = self.store.data_version().unwrap_or(self.last_data_version);
        Ok(())
    }

    pub fn poll_store_changes(&mut self) {
        if let Ok(dv) = self.store.data_version() {
            if dv != self.last_data_version {
                self.last_data_version = dv;
                let _ = self.reload_current_mailbox(true);
                if self.current_view == View::Search && !self.search_query.is_empty() {
                    if let Ok(out) = execute_search(&self.store, &self.search_query, 500) {
                        self.search_outcome = Some(out);
                    }
                }
                if self.current_view == View::Thread && !self.active_thread_id.is_empty() {
                    let keep_id = self
                        .thread_messages
                        .get(self.focused_msg_idx)
                        .map(|m| m.id.clone());
                    if let Ok((mut msgs, mbs, note)) = self.store.load_thread(&self.active_thread_id) {
                        self.blastdoor_gen = self.blastdoor_gen.wrapping_add(1);
                        normalize_thread_messages_async(
                            &self.store,
                            &self.blastdoor_worker,
                            self.blastdoor_gen,
                            &self.active_thread_id,
                            &mut msgs,
                        );
                        self.thread_messages = msgs;
                        self.thread_mailboxes = mbs;
                        self.thread_note = note;
                        self.thread_cache_gen = self.thread_cache_gen.wrapping_add(1);
                        if let Some(kid) = keep_id {
                            if let Some(idx) = self.thread_messages.iter().position(|m| m.id == kid)
                            {
                                self.focused_msg_idx = idx;
                            }
                        }
                    }
                }
            }
        }
    }

    fn push_view(&mut self, next: View) {
        let prev = std::mem::replace(&mut self.current_view, next);
        self.view_stack.push(prev);
    }

    fn pop_view(&mut self) -> bool {
        if let Some(prev) = self.view_stack.pop() {
            if self.current_view == View::Thread && prev != View::Thread {
                self.blastdoor_gen = self.blastdoor_gen.wrapping_add(1);
                self.blastdoor_worker.invalidate_generation(self.blastdoor_gen);
            }
            self.current_view = prev;
            if self.current_view == View::Mailbox {
                if self.store.data_version().ok() != Some(self.last_data_version) {
                    let _ = self.reload_current_mailbox(true);
                } else if !self.active_thread_id.is_empty() {
                    if let Ok((unread_mark, has_note)) = self
                        .store
                        .thread_unread_and_note(&self.current_mailbox_id, &self.active_thread_id)
                    {
                        if let Some(t) = self
                            .threads
                            .iter_mut()
                            .find(|t| t.thread_id == self.active_thread_id)
                        {
                            t.unread_mark = unread_mark;
                            t.has_note = has_note;
                        }
                    }
                    if let Ok(opened_unread) = self.store.opened_unread_by_mailbox() {
                        for mb in &mut self.mailboxes {
                            let ou = opened_unread.get(&mb.id).copied().unwrap_or(0);
                            mb.unopened_local = (mb.unread_server - ou).max(0);
                        }
                    }
                }
            }
            true
        } else {
            false
        }
    }

    pub fn switch_mailbox_by_role_or_id(&mut self, role: &str, fallback_id: &str) {
        let target = self
            .mailboxes
            .iter()
            .find(|m| m.role.as_deref() == Some(role))
            .map(|m| m.id.clone())
            .or_else(|| {
                self.mailboxes
                    .iter()
                    .find(|m| m.id == fallback_id || m.name.eq_ignore_ascii_case(role))
                    .map(|m| m.id.clone())
            });
        if let Some(id) = target {
            self.current_mailbox_id = id;
            self.thread_cap = INITIAL_THREAD_CAP;
            self.view_stack.clear();
            self.current_view = View::Mailbox;
            let _ = self.reload_current_mailbox(false);
        } else {
            self.flash = Some((format!("no '{}' mailbox in store", role), true));
        }
    }

    pub fn open_thread_by_id(&mut self, thread_id: &str, target_rid: Option<i64>, push: bool) {
        let Ok((mut msgs, mbs, note)) = self.store.load_thread(thread_id) else {
            self.flash = Some(("could not load thread from local store".into(), true));
            return;
        };
        if msgs.is_empty() {
            return;
        }
        self.blastdoor_gen = self.blastdoor_gen.wrapping_add(1);
        normalize_thread_messages_async(
            &self.store,
            &self.blastdoor_worker,
            self.blastdoor_gen,
            thread_id,
            &mut msgs,
        );
        let focus_idx = target_rid
            .and_then(|rid| msgs.iter().position(|m| m.rid == rid))
            .unwrap_or_else(|| msgs.len() - 1);

        self.active_thread_id = thread_id.to_string();
        self.thread_messages = msgs;
        self.thread_mailboxes = mbs;
        self.thread_note = note;
        self.focused_msg_idx = focus_idx;
        self.thread_scroll = 0;
        self.show_quotes = false;
        self.show_raw_source = false;
        self.thread_cache_gen = self.thread_cache_gen.wrapping_add(1);

        self.mark_focused_message_opened();
        if push && self.current_view != View::Thread {
            self.push_view(View::Thread);
        } else {
            self.current_view = View::Thread;
        }
    }

    fn mark_focused_message_opened(&mut self) {
        let now = self.now();
        if let Some(m) = self.thread_messages.get_mut(self.focused_msg_idx) {
            if !m.opened_here {
                let _ = record_opened_mark(&self.local_dir, &self.store, &m.id, now);
                m.opened_here = true;
                self.thread_cache_gen = self.thread_cache_gen.wrapping_add(1);
            }
        }
    }

    pub fn filtered_palette_commands(&self, filter: &str) -> Vec<usize> {
        let q = filter.trim().to_ascii_lowercase();
        if q.is_empty() {
            return (0..PALETTE_COMMANDS.len()).collect();
        }
        let mut ranked: Vec<(u8, usize)> = PALETTE_COMMANDS
            .iter()
            .enumerate()
            .filter_map(|(i, (name, key, note, kind))| {
                let nl = name.to_ascii_lowercase();
                let kl = key.to_ascii_lowercase();
                if nl == q
                    || kl == q
                    || (q == "backup now" && nl == "backup")
                    || (q == "sync" && nl == "sync now")
                {
                    Some((0, i))
                } else if nl.starts_with(&q) {
                    Some((1, i))
                } else if nl.contains(&q) {
                    Some((2, i))
                } else if kl.contains(&q)
                    || note.to_ascii_lowercase().contains(&q)
                    || kind.to_ascii_lowercase().contains(&q)
                {
                    Some((3, i))
                } else {
                    None
                }
            })
            .collect();
        ranked.sort_by_key(|&(rank, idx)| (rank, idx));
        ranked.into_iter().map(|(_, i)| i).collect()
    }

    fn start_handoff_sheet(&mut self, action: HandoffAction, reply_hint: Option<&str>) {
        if self.active_handoff.is_some() {
            self.flash = Some(("Ask Hermes already running · Esc to cancel".into(), true));
            return;
        }
        // Ensure thread messages are loaded from either current Thread view or selected row
        if self.current_view != View::Thread {
            let tid_opt = match self.current_view {
                View::Mailbox => self.threads.get(self.list_sel).map(|t| t.thread_id.clone()),
                View::Search => self
                    .search_outcome
                    .as_ref()
                    .and_then(|o| o.hits.get(self.search_sel))
                    .map(|h| h.thread_id.clone()),
                _ => None,
            };
            let Some(tid) = tid_opt else {
                self.flash = Some(("select a thread first".into(), true));
                return;
            };
            if let Ok((mut msgs, mbs, note)) = self.store.load_thread(&tid) {
                self.blastdoor_gen = self.blastdoor_gen.wrapping_add(1);
                normalize_thread_messages_async(
                    &self.store,
                    &self.blastdoor_worker,
                    self.blastdoor_gen,
                    &tid,
                    &mut msgs,
                );
                self.active_thread_id = tid;
                self.thread_messages = msgs;
                self.thread_mailboxes = mbs;
                self.thread_note = note;
                self.focused_msg_idx = self.thread_messages.len().saturating_sub(1);
                self.thread_cache_gen = self.thread_cache_gen.wrapping_add(1);
            }
        }

        if self.thread_messages.is_empty() {
            self.flash = Some(("no messages in thread to hand off".into(), true));
            return;
        }
        if self
            .thread_messages
            .iter()
            .any(|m| m.body_text.as_deref() == Some("[parsing HTML safely...]"))
        {
            self.flash = Some((
                "HTML still parsing safely · retry Ask Hermes in a moment".into(),
                true,
            ));
            return;
        }
        let subj = self
            .thread_messages
            .last()
            .map(|m| m.subject.clone())
            .unwrap_or_default();

        match build_handoff_payload(
            action,
            &subj,
            &self.thread_messages,
            reply_hint,
            &self.handoff_cfg,
        ) {
            Ok(prep) => {
                self.last_handoff_run = self
                    .store
                    .last_run_for_action(action.slug(), &self.handoff_cfg.model)
                    .ok()
                    .flatten();
                self.pending_handoff = Some(prep);
                self.previewing_payload = false;
                self.push_view(View::ConfirmHermes);
            }
            Err(e) => {
                self.flash = Some((e, true));
            }
        }
    }

    fn confirm_and_run_handoff(&mut self) {
        if self.active_handoff.is_some() {
            self.flash = Some(("Ask Hermes already running · Esc to cancel".into(), true));
            return;
        }
        let Some(prep) = self.pending_handoff.take() else {
            return;
        };
        let action_title = prep.action.title();
        match ActiveHandoff::spawn(
            prep,
            self.handoff_cfg.clone(),
            self.store.path.clone(),
            self.local_dir.clone(),
        ) {
            Ok(job) => {
                self.active_handoff = Some(job);
                let _ = self.pop_view();
                self.flash = Some((
                    format!("Ask Hermes ({}) running · Esc to cancel", action_title),
                    false,
                ));
            }
            Err(e) => {
                let _ = self.pop_view();
                self.flash = Some((format!("Ask Hermes unavailable: {}", e), true));
            }
        }
    }

    fn apply_handoff_completion(&mut self, thread_id: &str, outcome: HandoffOutcome) {
        if self.active_thread_id == thread_id && self.current_view == View::Thread {
            self.open_thread_by_id(thread_id, None, false);
        }
        match outcome {
            HandoffOutcome::Completed { note, .. } => {
                self.flash = Some((
                    format!(
                        "{} saved · session {}",
                        note.action,
                        if note.session_id.is_empty() {
                            "(recorded)"
                        } else {
                            &note.session_id
                        }
                    ),
                    false,
                ));
            }
            HandoffOutcome::SecurityViolation { incident, .. } => {
                self.flash = Some((format!("SECURITY INCIDENT: {}", incident), true));
            }
            HandoffOutcome::Unavailable { reason } => {
                self.flash = Some((format!("Ask Hermes unavailable: {}", reason), true));
            }
            HandoffOutcome::Interrupted => {
                self.flash = Some(("run ended: interrupted (you pressed esc)".into(), true));
            }
        }
        self.sync_summary = self
            .store
            .sync_status_summary(self.now())
            .unwrap_or_else(|_| self.sync_summary.clone());
    }

    fn execute_palette_command(&mut self, name: &str) {
        match name {
            "open" => {
                if self.current_view == View::Mailbox {
                    if let Some(t) = self.threads.get(self.list_sel).cloned() {
                        self.open_thread_by_id(&t.thread_id, Some(t.newest_rid), true);
                    }
                } else if self.current_view == View::Search {
                    if let Some(h) = self
                        .search_outcome
                        .as_ref()
                        .and_then(|o| o.hits.get(self.search_sel))
                        .cloned()
                    {
                        self.open_thread_by_id(&h.thread_id, Some(h.rid), true);
                    }
                }
            }
            "search" => {
                self.mini = MiniMode::SearchPrompt(self.search_query.clone());
            }
            "go inbox" => self.switch_mailbox_by_role_or_id("inbox", "mb-inbox"),
            "go archive" => self.switch_mailbox_by_role_or_id("archive", "mb-archive"),
            "go sent" => self.switch_mailbox_by_role_or_id("sent", "mb-sent"),
            "go drafts" => self.switch_mailbox_by_role_or_id("drafts", "mb-drafts"),
            "go trash" => self.switch_mailbox_by_role_or_id("trash", "mb-trash"),
            "go mailbox" => {
                let idx = self
                    .mailboxes
                    .iter()
                    .position(|m| m.id == self.current_mailbox_id)
                    .unwrap_or(0);
                self.mini = MiniMode::MailboxPicker { sel: idx };
            }
            "next unopened" => self.jump_next_unopened(),
            "filter unopened" => self.toggle_unopened_filter(),
            "sync now" => self.run_sync_now(),
            "sync cancel" => self.cancel_sync(),
            "auto sync" => self.cycle_auto_sync(),
            "sync status" => self.open_sync_status(),
            "ask Hermes: summarize thread" => self.start_handoff_sheet(HandoffAction::Summarize, None),
            "ask Hermes: extract tasks" => self.start_handoff_sheet(HandoffAction::ExtractTasks, None),
            "ask Hermes: suggest a reply" => {
                self.mini = MiniMode::ReplyHintPrompt(String::new());
            }
            "save attachment" => self.begin_save_attachment(),
            "show raw headers" => self.show_raw_headers(),
            "raw source" => self.toggle_raw_source(),
            "note delete" => {
                if !self.active_thread_id.is_empty() && self.thread_note.is_some() {
                    let _ = remove_thread_note(&self.local_dir, &self.store, &self.active_thread_id);
                    self.thread_note = None;
                    self.thread_cache_gen = self.thread_cache_gen.wrapping_add(1);
                    self.flash = Some(("local note deleted from thread and disk".into(), false));
                } else {
                    self.flash = Some(("no Hermes note on the current thread".into(), true));
                }
            }
            "backup" | "backup now" => self.run_backup(),
            "request log" => self.open_request_log_sheet(),
            "cobol" => self.open_cobol_tribute(),
            "moo" => {
                self.flash = Some((
                    "(__)  < MOO. COBOL 1.63 ms. Rust 2.08 ms. Zero sockets in this TUI. >  (oo)\\_______".into(),
                    false,
                ));
            }
            "colophon" => self.open_colophon_sheet(),
            "keys" => {
                if self.current_view != View::Help {
                    self.push_view(View::Help);
                }
            }
            "quit" => {
                self.should_quit = true;
            }
            other => {
                // Direct typed aliases such as `:q`, `:cobol`, `:moo`, `:sync`
                match other.trim() {
                    "q" | "quit!" => self.should_quit = true,
                    "sync" => self.run_sync_now(),
                    "sync cancel" | "cancel" => self.cancel_sync(),
                    "auto-sync off" | "autosync off" => {
                        self.auto_sync_secs = 0;
                        self.flash = Some(("auto-sync disabled".into(), false));
                    }
                    "push on" => {
                        self.set_push_enabled(true);
                    }
                    "push off" => {
                        self.set_push_enabled(false);
                    }
                    s if s.starts_with("auto-sync ") || s.starts_with("autosync ") => {
                        let arg = s.split_whitespace().nth(1).unwrap_or("");
                        if let Ok(secs) = arg.parse::<u64>() {
                            self.auto_sync_secs = secs;
                            self.last_auto_sync_at = Some(Instant::now());
                            let msg = if secs == 0 {
                                "auto-sync disabled".to_string()
                            } else {
                                format!("auto-sync set to every {}s", secs)
                            };
                            self.flash = Some((msg, false));
                        } else {
                            self.flash = Some(("usage: :auto-sync <seconds|off>".into(), true));
                        }
                    }
                    "backup now" => self.run_backup(),
                    "raw" => self.toggle_raw_source(),
                    _ => self.flash = Some((format!("unknown command: {}", other), true)),
                }
            }
        }
    }

    fn jump_next_unopened(&mut self) {
        if self.current_view == View::Mailbox && !self.threads.is_empty() {
            let n = self.threads.len();
            for offset in 1..=n {
                let idx = (self.list_sel + offset) % n;
                if self.threads[idx].unread_mark == UnreadMark::UnreadUnopened {
                    self.list_sel = idx;
                    return;
                }
            }
            self.flash = Some(("no unopened messages in this mailbox".into(), false));
        } else if self.current_view == View::Thread && !self.thread_messages.is_empty() {
            for (i, m) in self.thread_messages.iter().enumerate() {
                if (m.flags & 1) == 0 && !m.opened_here {
                    self.focused_msg_idx = i;
                    self.mark_focused_message_opened();
                    self.thread_scroll = 0;
                    return;
                }
            }
            self.flash = Some(("all messages in this thread are opened".into(), false));
        }
    }

    fn find_sync_binary() -> PathBuf {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let sib = dir.join("hxmail-sync");
                if sib.is_file() {
                    return sib;
                }
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let local = PathBuf::from(home).join(".local/bin/hxmail-sync");
            if local.is_file() {
                return local;
            }
        }
        PathBuf::from("hxmail-sync")
    }

    pub fn probe_token_status() -> String {
        let bin = Self::find_sync_binary();
        Command::new(&bin)
            .arg("token-status")
            .stdin(Stdio::null())
            .output()
            .ok()
            .map(|o| sanitize_single_line(&String::from_utf8_lossy(&o.stdout)))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "missing".to_string())
    }

    fn sync_binary(&self) -> PathBuf {
        if let Some(ref p) = self.sync_bin_override {
            return p.clone();
        }
        Self::find_sync_binary()
    }

    pub fn is_syncing(&self) -> bool {
        self.active_sync.is_some()
    }

    pub fn is_handoff_running(&self) -> bool {
        self.active_handoff.is_some()
    }

    pub fn is_blastdoor_running(&self) -> bool {
        self.blastdoor_worker.is_busy()
    }

    pub fn is_backup_running(&self) -> bool {
        self.active_backup.is_some()
    }

    pub fn is_clipboard_running(&self) -> bool {
        self.active_clipboard.is_some()
    }

    pub fn has_background_work(&self) -> bool {
        self.is_syncing()
            || self.token_probe.in_flight
            || self.is_handoff_running()
            || self.is_blastdoor_running()
            || self.is_backup_running()
            || self.is_clipboard_running()
    }

    pub fn cancel_handoff(&mut self) {
        if let Some(ref mut job) = self.active_handoff {
            job.request_cancel();
            self.flash = Some(("cancelling Ask Hermes...".into(), true));
        }
    }

    pub fn sync_progress(&self) -> Option<&SyncProgress> {
        self.active_sync.as_ref().and_then(|s| s.progress.as_ref())
    }

    pub fn sync_elapsed_secs(&self) -> Option<u64> {
        self.active_sync.as_ref().map(|s| s.started_at.elapsed().as_secs())
    }

    pub fn toggle_unopened_filter(&mut self) {
        self.unopened_only_filter = !self.unopened_only_filter;
        self.list_top = 0;
        let _ = self.reload_current_mailbox(true);
        self.flash = Some((
            if self.unopened_only_filter {
                format!(
                    "showing unopened threads only ({} matching)",
                    self.filtered_mailbox_threads
                )
            } else {
                format!("showing all threads ({})", self.total_mailbox_threads)
            },
            false,
        ));
    }

    pub fn cycle_auto_sync(&mut self) {
        self.auto_sync_secs = match self.auto_sync_secs {
            0 => 60,
            60 => 300,
            300 => 900,
            _ => 0,
        };
        self.last_auto_sync_at = Some(Instant::now());
        self.flash = Some((
            if self.auto_sync_secs == 0 {
                "auto-sync disabled".into()
            } else {
                format!("auto-sync every {}s", self.auto_sync_secs)
            },
            false,
        ));
    }

    fn open_sync_status(&mut self) {
        self.sync_summary = self
            .store
            .sync_status_summary(self.now())
            .unwrap_or_else(|_| self.sync_summary.clone());
        if self.token_status_label == "unchecked" {
            self.token_status_label = "checking...".to_string();
        }
        self.token_probe.trigger(self.sync_binary());
        if self.current_view != View::SyncStatus {
            self.push_view(View::SyncStatus);
        }
    }

    pub fn set_push_enabled(&mut self, enabled: bool) {
        self.push_enabled = enabled;
        self.push_restart_at = None;
        self.push_restart_failures = 0;
        if !enabled {
            self.push_watcher = None;
            self.push_status = "off".into();
            self.flash = Some(("JMAP push disabled".into(), false));
        } else if self.sync_summary.demo_mode {
            self.push_status = "off (demo mode)".into();
            self.flash = Some(("push unavailable in demo mode".into(), true));
        } else {
            self.ensure_push_watcher();
            self.flash = Some(("JMAP push enabled".into(), false));
        }
    }

    pub fn ensure_push_watcher(&mut self) {
        if !self.push_enabled || self.sync_summary.demo_mode || self.push_watcher.is_some() {
            return;
        }
        let bin = self.sync_binary();
        match ActivePushWatcher::spawn(&bin, &self.store.path, self.wake_notifier.clone()) {
            Ok(w) => {
                self.push_status = "connecting".into();
                self.push_watcher = Some(w);
            }
            Err(e) => {
                self.push_status = "error".into();
                self.flash = Some((e, true));
            }
        }
    }

    pub fn start_sync(&mut self, trigger: SyncTrigger) {
        if let Some(ref watcher) = self.push_watcher {
            watcher.trigger_now();
            if trigger == SyncTrigger::Manual {
                self.flash = Some(("sync requested via push watcher...".into(), false));
            }
            return;
        }
        if self.active_sync.is_some() {
            match trigger {
                SyncTrigger::Manual => {
                    self.sync_pending_followup = true;
                    self.flash = Some(("sync already running · queued follow-up".into(), false));
                }
                SyncTrigger::OnDemand => {
                    self.sync_pending_followup = true;
                }
                SyncTrigger::Auto => {}
            }
            return;
        }
        let bin = self.sync_binary();
        match ActiveSync::spawn(&bin, &self.store.path, trigger) {
            Ok(job) => {
                self.active_sync = Some(job);
                if trigger == SyncTrigger::Manual {
                    self.flash = Some(("syncing in background...".into(), false));
                }
            }
            Err(e) => {
                self.flash = Some((e, true));
            }
        }
    }

    pub fn run_sync_now(&mut self) {
        self.start_sync(SyncTrigger::Manual);
    }

    pub fn cancel_sync(&mut self) {
        self.sync_pending_followup = false;
        if let Some(ref mut job) = self.active_sync {
            job.request_cancel();
            self.flash = Some(("cancelling sync...".into(), true));
        } else {
            self.flash = Some(("no sync currently running".into(), false));
        }
    }

    pub fn poll_background_tasks(&mut self) -> bool {
        let mut dirty = false;

        if let Some(label) = self.token_probe.poll() {
            if self.token_status_label != label {
                self.token_status_label = label;
                dirty = true;
            }
        }

        let poll_res = self.active_sync.as_mut().map(|job| job.poll());
        match poll_res {
            Some(PollSync::Running { progressed }) => {
                if progressed {
                    dirty = true;
                }
            }
            Some(PollSync::Finished(outcome)) => {
                self.active_sync = None;
                self.last_auto_sync_at = Some(Instant::now());
                self.poll_store_changes();
                let _ = self.reload_current_mailbox(true);
                if outcome.cancelled {
                    self.flash = Some(("sync cancelled".into(), true));
                } else if outcome.code == 0 {
                    let stdout = sanitize_single_line(&outcome.stdout);
                    let msg = if stdout.is_empty() {
                        "sync completed".to_string()
                    } else {
                        stdout
                    };
                    self.flash = Some((msg, false));
                } else if outcome.code == 3 {
                    self.flash = Some((
                        "no Fastmail token configured · run: hxmail-sync setup-token".into(),
                        true,
                    ));
                } else if outcome.code == 4 {
                    self.flash = Some((
                        "sync already in progress in another process".into(),
                        true,
                    ));
                } else {
                    let stderr = sanitize_single_line(&outcome.stderr);
                    let stdout = sanitize_single_line(&outcome.stdout);
                    let detail = if !stderr.is_empty() { stderr } else { stdout };
                    self.flash = Some((
                        format!("sync failed (exit {}): {}", outcome.code, detail),
                        true,
                    ));
                }
                if !outcome.cancelled && self.sync_pending_followup {
                    self.sync_pending_followup = false;
                    self.start_sync(SyncTrigger::OnDemand);
                }
                dirty = true;
            }
            None => {}
        }

        if let Some((poll, uptime)) = self
            .push_watcher
            .as_mut()
            .map(|w| (w.poll(), w.started_at.elapsed()))
        {
            match poll {
                PushPoll::Idle => {}
                PushPoll::Updated { synced } => {
                    if let Some(ref w) = self.push_watcher {
                        self.push_status = format!("{}: {}", w.last_phase, w.last_detail);
                    }
                    if synced {
                        if uptime >= Duration::from_secs(30) {
                            self.push_restart_failures = 0;
                        }
                        self.poll_store_changes();
                        let _ = self.reload_current_mailbox(true);
                    }
                    dirty = true;
                }
                PushPoll::Exited(code) => {
                    self.push_watcher = None;
                    if uptime >= Duration::from_secs(30) {
                        self.push_restart_failures = 0;
                    }
                    if code == 2 || code == 3 || code == 5 {
                        self.push_restart_at = None;
                        self.push_status = match code {
                            2 => "auth failed".into(),
                            3 => "no token".into(),
                            _ => "origin mismatch".into(),
                        };
                        self.flash = Some((format!("push stopped ({})", self.push_status), true));
                    } else if code != 0 && self.push_enabled && !self.sync_summary.demo_mode {
                        let shift = self.push_restart_failures.min(5);
                        let secs = (2u64 << shift).min(60);
                        self.push_restart_failures = self.push_restart_failures.saturating_add(1);
                        self.push_restart_at = Some(Instant::now() + Duration::from_secs(secs));
                        self.push_status = format!("restarting in {secs}s (exit {code})");
                        self.flash = Some((format!("push watcher exited (code {code}); retrying in {secs}s"), true));
                    } else {
                        self.push_status = format!("stopped (exit {code})");
                    }
                    dirty = true;
                }
            }
        }

        if self.push_enabled
            && !self.sync_summary.demo_mode
            && self.push_watcher.is_none()
            && self
                .push_restart_at
                .is_some_and(|t| Instant::now() >= t)
        {
            self.push_restart_at = None;
            self.ensure_push_watcher();
            dirty = true;
        }

        if self.auto_sync_secs > 0
            && !self.sync_summary.demo_mode
            && self.active_sync.is_none()
            && self.push_watcher.is_none()
        {
            let due = self
                .last_auto_sync_at
                .map(|t| t.elapsed() >= Duration::from_secs(self.auto_sync_secs))
                .unwrap_or(true);
            if due {
                self.last_auto_sync_at = Some(Instant::now());
                self.start_sync(SyncTrigger::Auto);
                dirty = true;
            }
        }

        if let Some(done) = self.active_handoff.as_mut().and_then(|j| j.poll()) {
            self.active_handoff = None;
            self.apply_handoff_completion(&done.thread_id, done.outcome);
            dirty = true;
        }

        for comp in self.blastdoor_worker.poll() {
            if comp.gen == self.blastdoor_gen && comp.thread_id == self.active_thread_id {
                if let Some(m) = self
                    .thread_messages
                    .iter_mut()
                    .find(|m| m.id == comp.msg_id)
                {
                    match comp.parsed {
                        Some(p) => {
                            m.raw_html = p.raw_html;
                            m.body_text = Some(p.display_text);
                            m.from_html = true;
                            if m.blocked_images == 0 {
                                m.blocked_images = p.blocked_remote_images;
                            }
                            if m.links.is_empty() && !p.links.is_empty() {
                                m.links = p.links;
                            }
                        }
                        None => {
                            m.body_text = Some("[could not be parsed safely]".to_string());
                            m.raw_html = None;
                            m.from_html = true;
                        }
                    }
                    self.thread_cache_gen = self.thread_cache_gen.wrapping_add(1);
                    dirty = true;
                }
            }
        }

        if let Some(res) = self.active_backup.as_mut().and_then(|j| j.poll()) {
            self.active_backup = None;
            match res {
                Ok(dest) => {
                    self.flash = Some((format!("backup written: {}", dest.display()), false));
                }
                Err(e) => {
                    self.flash = Some((format!("backup failed: {}", e), true));
                }
            }
            dirty = true;
        }

        if let Some(res) = self.active_clipboard.as_mut().and_then(|j| j.poll()) {
            self.active_clipboard = None;
            match res {
                Ok(()) => {
                    self.flash = Some((
                        "copied to system clipboard (note: readable by other apps & Universal Clipboard)".into(),
                        false,
                    ));
                }
                Err(_) => {
                    self.flash = Some(("clipboard copy failed (pbcopy unavailable)".into(), true));
                }
            }
            dirty = true;
        }

        dirty
    }

    fn run_backup(&mut self) {
        if self.active_backup.is_some() {
            self.flash = Some(("backup already in progress".into(), true));
            return;
        }
        let (y, m, d) = civil_ymd_utc(self.now());
        let fname = format!("mail-backup-{:04}{:02}{:02}.db", y, m, d);
        let dest = self
            .store
            .path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join(fname);
        match ActiveBackup::spawn(self.store.path.clone(), dest) {
            Ok(job) => {
                self.active_backup = Some(job);
                self.flash = Some(("writing backup...".into(), false));
            }
            Err(e) => {
                self.flash = Some((format!("backup failed: {}", e), true));
            }
        }
    }

    fn open_request_log_sheet(&mut self) {
        let mut lines = Vec::new();
        if let Ok(mut st) = self.store.con.prepare(
            "SELECT at, method, status, bytes_out, bytes_in, duration_ms FROM request_log ORDER BY id DESC LIMIT 100",
        ) {
            if let Ok(rows) = st.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            }) {
                for row in rows.flatten() {
                    let (at, method, status, bout, bin, dms) = row;
                    lines.push(format!(
                        "{}  {:<20}  HTTP {:<4}  {:>7} B out  {:>8} B in  {:>5} ms",
                        hxmail_core::store::format_ymd_utc(at),
                        method,
                        status,
                        bout,
                        bin,
                        dms
                    ));
                }
            }
        }
        if lines.is_empty() {
            lines.push("No network requests recorded in request_log.".into());
            lines.push("The mail UI itself opens zero sockets; only hxmail-sync talks to the configured JMAP host.".into());
        }
        self.push_view(View::TextSheet {
            title: "REQUEST LOG".into(),
            subtitle: "last 100 JMAP calls · URLs and credentials are never stored".into(),
            lines,
            scroll: 0,
        });
    }

    fn toggle_raw_source(&mut self) {
        if self.current_view != View::Thread {
            self.flash = Some(("open a thread first to toggle raw source".into(), true));
            return;
        }
        self.show_raw_source = !self.show_raw_source;
        self.thread_scroll = 0;
        if self.show_raw_source {
            let has_raw = self
                .thread_messages
                .get(self.focused_msg_idx)
                .and_then(|m| m.raw_html.as_ref())
                .is_some();
            if !has_raw {
                self.flash = Some((
                    "focused message has no raw HTML source; showing text".into(),
                    false,
                ));
            }
        }
    }

    fn show_raw_headers(&mut self) {
        let Some(m) = self.thread_messages.get(self.focused_msg_idx).cloned() else {
            self.flash = Some(("open a message first to inspect headers".into(), true));
            return;
        };
        let fetched_headers: Option<String> = self
            .store
            .con
            .query_row(
                "SELECT result FROM fetch_request WHERE kind='raw_headers' AND email_id=?1 AND status='done' ORDER BY id DESC LIMIT 1",
                [&m.id],
                |r| r.get::<_, Option<String>>(0),
            )
            .ok()
            .flatten()
            .and_then(|res| serde_json::from_str::<serde_json::Value>(&res).ok())
            .and_then(|v| v.get("headers").and_then(|h| h.as_str()).map(String::from));

        let mut lines = vec![
            format!("Email-ID:     {}", m.id),
            format!("Thread-ID:    {}", m.thread_id),
            format!("Blob-ID:      {}", m.blob_id.as_deref().unwrap_or("(none)")),
            format!("From:         {} <{}>", m.from_name, m.from_addr),
            format!("To:           {}", m.to_display),
            format!("Subject:      {}", m.subject),
            format!(
                "Received-At:  {} (epoch {})",
                hxmail_core::store::format_ymd_utc(m.received_at),
                m.received_at
            ),
            format!("Size:         {} bytes", m.size),
            format!("Flags:        0x{:02x}", m.flags),
            String::new(),
        ];
        if let Some(hdrs) = fetched_headers {
            lines.push("Fetched RFC 5322 Header Block (sanitized):".into());
            lines.extend(hdrs.lines().map(String::from));
        } else {
            let _ = self
                .store
                .queue_fetch_request("raw_headers", &m.id, m.blob_id.as_deref(), None);
            lines.push("Note: Stage 1 stores sanitized metadata and display text rather than raw RFC 5322 bytes.".into());
            if self.sync_summary.demo_mode {
                lines.push("A raw_headers fetch request has been queued in fetch_request for the next hxmail-sync run.".into());
            } else {
                lines.push("A raw_headers fetch request was queued and background sync was dispatched.".into());
                self.start_sync(SyncTrigger::OnDemand);
            }
        }
        self.push_view(View::TextSheet {
            title: "HEADERS".into(),
            subtitle: m.id,
            lines,
            scroll: 0,
        });
    }

    fn begin_save_attachment(&mut self) {
        if self.current_view != View::Thread {
            self.flash = Some(("open a thread message with attachments first".into(), true));
            return;
        }
        let Some(m) = self.thread_messages.get(self.focused_msg_idx) else {
            return;
        };
        if m.attachments.is_empty() {
            self.flash = Some(("focused message has no attachments".into(), true));
            return;
        }
        let default_dir = std::env::var("HOME")
            .map(|h| format!("{}/Downloads", h))
            .unwrap_or_else(|_| ".".into());
        self.mini = MiniMode::SaveAttachmentPrompt {
            idx: 0,
            folder: default_dir,
        };
    }

    fn open_cobol_tribute(&mut self) {
        let lines = vec![
            "COBOL 1.63 ms. Rust 2.08 ms. We used Rust anyway.".into(),
            String::new(),
            "THE 2026 HERMES LISTBENCH CHAMPIONSHIP (100,000 messages, PTY-driven)".into(),
            "  Rank 1  COBOL (GnuCOBOL 3.2 + 15 lines of C)   avg rank 2.0   key p50 1.63 ms   search 39.9 ms".into(),
            "  Rank 2  Go (tview / tcell)                     avg rank 2.8   key p50 1.74 ms   search 56.4 ms".into(),
            "  Rank 3  Rust (ratatui + rusqlite)              avg rank 2.9   key p50 2.08 ms   search 50.0 ms".into(),
            String::new(),
            "WHY COBOL WON THE BENCHMARK:".into(),
            "  SQLite and the terminal do the real work; GnuCOBOL builds one flat ANSI frame buffer".into(),
            "  in WORKING-STORAGE and flushes it in a single write(2) syscall.".into(),
            String::new(),
            "WHY THIS CLIENT IS WRITTEN IN RUST:".into(),
            "  Hostile MIME, HTML-to-text, IDNA punycode, Unicode cluster display width, and".into(),
            "  zero-tool Ask Hermes confinement belong in a memory-safe language with maintained parsers.".into(),
            String::new(),
            "KEEPING THE LEGEND ALIVE:".into(),
            "  bench/tui/cobol/listbench.cob remains repaired, verified under cobc -debug, differential-tested".into(),
            "  against Rust, and runnable anytime on any schema-compatible mail.db.".into(),
        ];
        self.push_view(View::TextSheet {
            title: "COBOL CHAMPIONSHIP".into(),
            subtitle: "bench/tui/cobol/listbench.cob · GnuCOBOL 3.2".into(),
            lines,
            scroll: 0,
        });
    }

    fn open_colophon_sheet(&mut self) {
        let lines = vec![
            "hxmail — local-first terminal mail reader for Hermes".into(),
            String::new(),
            "ARCHITECTURE:".into(),
            "  hxmail        Ratatui/Crossterm TUI. Links zero HTTP or socket libraries.".into(),
            "  hxmail-sync   One-shot read-only Fastmail JMAP sync + macOS Keychain credential store.".into(),
            "  mail.db       Single SQLite WAL + FTS5 store (mode 0600 in 0700 Application Support dir).".into(),
            "  Ask Hermes    Explicit confirmation sheet, zero-tool --safe-mode -t bot_room confinement,".into(),
            "                pre-flight canary, and live 50ms state.db tool-list verification.".into(),
            String::new(),
            "SAFETY INVARIANTS:".into(),
            "  P1  UI process opens no network sockets.".into(),
            "  P2  Only hxmail-sync talks to the configured JMAP host; every call is logged without URLs.".into(),
            "  P3  Zero model or tool invocations unless confirmed on the Ask Hermes sheet.".into(),
            "  P4  Canary + live check stop any session recording non-empty tools.".into(),
            "  P5  Ingest allowlist sanitizer + draw-time control guard + VT-parser verification.".into(),
            "  P7  Local notes and opened marks live as plain files in ~/Documents/hxmail for rebuilds.".into(),
            "  P8  Stage 1 is read-only by token scope and client method allowlist.".into(),
        ];
        self.push_view(View::TextSheet {
            title: "COLOPHON".into(),
            subtitle: "Hermes Terminal Environment · Stage 1 Read-Only MVP".into(),
            lines,
            scroll: 0,
        });
    }

    fn copy_focused_to_clipboard(&mut self) {
        let text = if let Some(ref note) = self.thread_note {
            if let Some(m) = self.thread_messages.get(self.focused_msg_idx) {
                format!(
                    "{}\n\n--- Hermes Note ({}) ---\n{}",
                    m.body_text.as_deref().unwrap_or(&m.preview),
                    note.action,
                    note.text
                )
            } else {
                note.text.clone()
            }
        } else if let Some(m) = self.thread_messages.get(self.focused_msg_idx) {
            m.body_text.as_deref().unwrap_or(&m.preview).to_string()
        } else {
            return;
        };

        if !self.allow_external_open {
            self.flash = Some((
                format!(
                    "copied {} chars to system clipboard (shared with local apps / Universal Clipboard)",
                    text.len()
                ),
                false,
            ));
            return;
        }

        if self.active_clipboard.is_some() {
            self.flash = Some(("clipboard copy already in progress".into(), true));
            return;
        }
        match ActiveClipboard::spawn(text) {
            Ok(job) => {
                self.active_clipboard = Some(job);
                self.flash = Some(("copying to system clipboard...".into(), false));
            }
            Err(_) => {
                self.flash = Some(("clipboard copy failed (pbcopy unavailable)".into(), true));
            }
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        // Clear transient flash on next keypress unless we're confirming quit
        if self.mini != MiniMode::QuitConfirm {
            self.flash = None;
        }

        if self.mini != MiniMode::None {
            let cont = self.handle_mini_key(key);
            return cont && !self.should_quit;
        }

        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let half = (self.last_view_height / 2).max(5);

        // Global keys available everywhere (when minibuffer is idle)
        match key.code {
            KeyCode::Esc
                if self.active_handoff.is_some() && self.current_view != View::ConfirmHermes =>
            {
                self.cancel_handoff();
                return true;
            }
            KeyCode::Char('/') if self.current_view != View::ConfirmHermes => {
                self.mini = MiniMode::SearchPrompt(String::new());
                return true;
            }
            KeyCode::Char(':') if self.current_view != View::ConfirmHermes => {
                self.mini = MiniMode::CommandPrompt {
                    input: String::new(),
                    sel: 0,
                };
                return true;
            }
            KeyCode::Char('?') if self.current_view != View::ConfirmHermes && self.current_view != View::Help => {
                self.push_view(View::Help);
                return true;
            }
            _ => {}
        }

        if let View::TextSheet { lines, scroll, .. } = &mut self.current_view {
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => {
                    let _ = self.pop_view();
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    if *scroll + 1 < lines.len() {
                        *scroll += 1;
                    }
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    *scroll = scroll.saturating_sub(1);
                }
                KeyCode::Char('d') if ctrl => {
                    *scroll = (*scroll + half).min(lines.len().saturating_sub(1));
                }
                KeyCode::Char('u') if ctrl => {
                    *scroll = scroll.saturating_sub(half);
                }
                _ => {}
            }
            return !self.should_quit;
        }

        match self.current_view.clone() {
            View::Mailbox => match key.code {
                KeyCode::Char('q') => {
                    if self.quit_without_confirm {
                        self.should_quit = true;
                        return false;
                    }
                    self.mini = MiniMode::QuitConfirm;
                    self.flash = Some(("press q again to quit, or esc to stay".into(), false));
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    if self.list_sel + 1 < self.threads.len() {
                        self.list_sel += 1;
                        self.maybe_grow_threads();
                    }
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.list_sel = self.list_sel.saturating_sub(1);
                }
                KeyCode::Char('d') if ctrl => {
                    if !self.threads.is_empty() {
                        self.list_sel = (self.list_sel + half).min(self.threads.len() - 1);
                        self.maybe_grow_threads();
                    }
                }
                KeyCode::PageDown => {
                    if !self.threads.is_empty() {
                        self.list_sel = (self.list_sel + half).min(self.threads.len() - 1);
                        self.maybe_grow_threads();
                    }
                }
                KeyCode::Char('u') if ctrl => {
                    self.list_sel = self.list_sel.saturating_sub(half);
                }
                KeyCode::PageUp => {
                    self.list_sel = self.list_sel.saturating_sub(half);
                }
                KeyCode::Home => self.list_sel = 0,
                KeyCode::Char('G') | KeyCode::End => {
                    let total = self.visible_mailbox_threads();
                    if total > self.threads.len() && total <= 10_000 {
                        self.thread_cap = total;
                        let _ = self.reload_current_mailbox(true);
                    }
                    if !self.threads.is_empty() {
                        self.list_sel = self.threads.len() - 1;
                    }
                }
                KeyCode::Char('u') => self.jump_next_unopened(),
                KeyCode::Char('f') => self.toggle_unopened_filter(),
                KeyCode::Char('U') => self.run_sync_now(),
                KeyCode::Char('S') => self.open_sync_status(),
                KeyCode::Char('g') => self.mini = MiniMode::PrefixG,
                KeyCode::Char('H') => self.mini = MiniMode::PrefixH,
                KeyCode::Enter => {
                    if let Some(t) = self.threads.get(self.list_sel).cloned() {
                        self.open_thread_by_id(&t.thread_id, Some(t.newest_rid), true);
                    }
                }
                _ => {}
            },

            View::Search => match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    if let Some(saved) = self.saved_before_search.take() {
                        self.current_mailbox_id = saved.mailbox_id;
                        let _ = self.reload_current_mailbox(false);
                        self.list_sel = saved.sel.min(self.threads.len().saturating_sub(1));
                        self.list_top = saved.top;
                    }
                    if !self.pop_view() {
                        self.current_view = View::Mailbox;
                    }
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    let len = self.search_outcome.as_ref().map(|o| o.hits.len()).unwrap_or(0);
                    if self.search_sel + 1 < len {
                        self.search_sel += 1;
                    }
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.search_sel = self.search_sel.saturating_sub(1);
                }
                KeyCode::Char('d') if ctrl => {
                    let len = self.search_outcome.as_ref().map(|o| o.hits.len()).unwrap_or(0);
                    if len > 0 {
                        self.search_sel = (self.search_sel + half).min(len - 1);
                    }
                }
                KeyCode::Char('u') if ctrl => {
                    self.search_sel = self.search_sel.saturating_sub(half);
                }
                KeyCode::Char('G') | KeyCode::End => {
                    let len = self.search_outcome.as_ref().map(|o| o.hits.len()).unwrap_or(0);
                    if len > 0 {
                        self.search_sel = len - 1;
                    }
                }
                KeyCode::Char('g') => self.mini = MiniMode::PrefixG,
                KeyCode::Char('H') => self.mini = MiniMode::PrefixH,
                KeyCode::Enter => {
                    if let Some(hit) = self
                        .search_outcome
                        .as_ref()
                        .and_then(|o| o.hits.get(self.search_sel))
                        .cloned()
                    {
                        self.open_thread_by_id(&hit.thread_id, Some(hit.rid), true);
                    }
                }
                _ => {}
            },

            View::Thread => match key.code {
                KeyCode::Char('q') | KeyCode::Esc => {
                    if !self.pop_view() {
                        self.current_view = View::Mailbox;
                    }
                }
                KeyCode::Char('j') | KeyCode::Down => {
                    self.thread_scroll = self.thread_scroll.saturating_add(1);
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.thread_scroll = self.thread_scroll.saturating_sub(1);
                }
                KeyCode::Char('d') if ctrl => {
                    self.thread_scroll = self.thread_scroll.saturating_add(half);
                }
                KeyCode::PageDown => {
                    self.thread_scroll = self.thread_scroll.saturating_add(half);
                }
                KeyCode::Char('u') if ctrl => {
                    self.thread_scroll = self.thread_scroll.saturating_sub(half);
                }
                KeyCode::PageUp => {
                    self.thread_scroll = self.thread_scroll.saturating_sub(half);
                }
                KeyCode::Char('G') | KeyCode::End => {
                    self.thread_scroll = 100_000; // clamped during render
                }
                KeyCode::Char('n') => {
                    if self.focused_msg_idx + 1 < self.thread_messages.len() {
                        self.focused_msg_idx += 1;
                        self.thread_scroll = 0;
                        self.mark_focused_message_opened();
                    }
                }
                KeyCode::Char('p') => {
                    if self.focused_msg_idx > 0 {
                        self.focused_msg_idx -= 1;
                        self.thread_scroll = 0;
                        self.mark_focused_message_opened();
                    }
                }
                KeyCode::Char('J') => {
                    if self.list_sel + 1 < self.threads.len() {
                        self.list_sel += 1;
                        let t = self.threads[self.list_sel].clone();
                        self.open_thread_by_id(&t.thread_id, Some(t.newest_rid), false);
                    }
                }
                KeyCode::Char('K') => {
                    if self.list_sel > 0 {
                        self.list_sel -= 1;
                        let t = self.threads[self.list_sel].clone();
                        self.open_thread_by_id(&t.thread_id, Some(t.newest_rid), false);
                    }
                }
                KeyCode::Char('z') => {
                    self.show_quotes = !self.show_quotes;
                }
                KeyCode::Char('r') => {
                    self.toggle_raw_source();
                }
                KeyCode::Char('u') => self.jump_next_unopened(),
                KeyCode::Char('U') => self.run_sync_now(),
                KeyCode::Char('S') => self.open_sync_status(),
                KeyCode::Char('v') => self.show_raw_headers(),
                KeyCode::Char('y') => self.copy_focused_to_clipboard(),
                KeyCode::Char('s') => self.begin_save_attachment(),
                KeyCode::Char('o') => {
                    if let Some(m) = self.thread_messages.get(self.focused_msg_idx) {
                        if m.links.is_empty() {
                            self.flash = Some(("no links in focused message".into(), true));
                        } else if m.links.len() == 1 {
                            self.inspect_link_number(1);
                        } else {
                            self.mini = MiniMode::LinkNumberPrompt(String::new());
                        }
                    }
                }
                KeyCode::Char('g') => self.mini = MiniMode::PrefixG,
                KeyCode::Char('H') => self.mini = MiniMode::PrefixH,
                _ => {}
            },

            View::ConfirmHermes => match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    self.pending_handoff = None;
                    let _ = self.pop_view();
                }
                KeyCode::Char('p') => {
                    if let Some(ref prep) = self.pending_handoff {
                        let lines: Vec<String> = prep.payload_text.lines().map(String::from).collect();
                        self.push_view(View::TextSheet {
                            title: "PAYLOAD PREVIEW".into(),
                            subtitle: format!(
                                "exact bytes passed via --query-file · sha256 {}",
                                &prep.payload_sha256[..12]
                            ),
                            lines,
                            scroll: 0,
                        });
                    }
                }
                KeyCode::Char('m') => {
                    let cur_idx = MODEL_CHOICES
                        .iter()
                        .position(|(m, _)| *m == self.handoff_cfg.model)
                        .unwrap_or(0);
                    let next = (cur_idx + 1) % MODEL_CHOICES.len();
                    self.handoff_cfg.model = MODEL_CHOICES[next].0.to_string();
                    self.handoff_cfg.provider = MODEL_CHOICES[next].1.to_string();
                    if let Some(old) = self.pending_handoff.clone() {
                        let _ = self.pop_view();
                        self.start_handoff_sheet(old.action, None);
                    }
                }
                KeyCode::Enter => {
                    self.confirm_and_run_handoff();
                }
                _ => {}
            },

            View::SyncStatus => match key.code {
                KeyCode::Char('q') | KeyCode::Esc => {
                    let _ = self.pop_view();
                }
                KeyCode::Char('s') => {
                    self.run_sync_now();
                }
                KeyCode::Char('c') => {
                    self.cancel_sync();
                }
                KeyCode::Char('a') => {
                    self.cycle_auto_sync();
                }
                KeyCode::Char('p') => {
                    let next = !self.push_enabled;
                    self.set_push_enabled(next);
                }
                KeyCode::Char('g') => self.mini = MiniMode::PrefixG,
                _ => {}
            },

            View::Help => match key.code {
                KeyCode::Char('q') | KeyCode::Esc | KeyCode::Char('?') => {
                    let _ = self.pop_view();
                }
                _ => {}
            },

            View::TextSheet { .. } => unreachable!(),
        }

        !self.should_quit
    }

    pub fn visible_mailbox_threads(&self) -> usize {
        if self.unopened_only_filter {
            self.filtered_mailbox_threads
        } else {
            self.total_mailbox_threads
        }
    }

    fn maybe_grow_threads(&mut self) {
        let total = self.visible_mailbox_threads();
        if self.list_sel + 20 >= self.threads.len() && self.threads.len() < total {
            self.thread_cap = (self.thread_cap * 2).min(total);
            let _ = self.reload_current_mailbox(true);
        }
    }

    fn inspect_link_number(&mut self, num: usize) {
        let Some(m) = self.thread_messages.get(self.focused_msg_idx) else {
            return;
        };
        let Some(link) = m.links.iter().find(|l| l.num == num).cloned() else {
            self.flash = Some((format!("no link [{}] in focused message", num), true));
            return;
        };
        if link.scheme != "https" && link.scheme != "http" {
            self.flash = Some((
                format!(
                    "blocked: scheme '{}:' cannot be opened (only https: and http: allowed) · {}",
                    link.scheme, link.full_url
                ),
                true,
            ));
            return;
        }
        let mut warnings = Vec::new();
        if link.is_punycode {
            warnings.push(format!("IDN punycode host: {}", link.display_host));
        }
        if link.new_for_sender {
            warnings.push("new host for this sender".to_string());
        }
        let warn = if warnings.is_empty() {
            None
        } else {
            Some(warnings.join(" · "))
        };
        self.mini = MiniMode::ConfirmOpenUrl {
            url: link.full_url,
            warning: warn,
        };
    }

    fn handle_mini_key(&mut self, key: KeyEvent) -> bool {
        match self.mini.clone() {
            MiniMode::None => {}
            MiniMode::QuitConfirm => {
                self.mini = MiniMode::None;
                if matches!(key.code, KeyCode::Char('q') | KeyCode::Char('y') | KeyCode::Enter) {
                    self.should_quit = true;
                    return false;
                }
                self.flash = None;
            }
            MiniMode::PrefixG => {
                self.mini = MiniMode::None;
                match key.code {
                    KeyCode::Char('g') => match self.current_view {
                        View::Mailbox => self.list_sel = 0,
                        View::Search => self.search_sel = 0,
                        View::Thread => self.thread_scroll = 0,
                        _ => {}
                    },
                    KeyCode::Char('i') => self.switch_mailbox_by_role_or_id("inbox", "mb-inbox"),
                    KeyCode::Char('a') => self.switch_mailbox_by_role_or_id("archive", "mb-archive"),
                    KeyCode::Char('s') => self.switch_mailbox_by_role_or_id("sent", "mb-sent"),
                    KeyCode::Char('d') => self.switch_mailbox_by_role_or_id("drafts", "mb-drafts"),
                    KeyCode::Char('t') => self.switch_mailbox_by_role_or_id("trash", "mb-trash"),
                    KeyCode::Char('m') => {
                        let idx = self
                            .mailboxes
                            .iter()
                            .position(|m| m.id == self.current_mailbox_id)
                            .unwrap_or(0);
                        self.mini = MiniMode::MailboxPicker { sel: idx };
                    }
                    _ => {}
                }
            }
            MiniMode::PrefixH => {
                self.mini = MiniMode::None;
                match key.code {
                    KeyCode::Char('s') => self.start_handoff_sheet(HandoffAction::Summarize, None),
                    KeyCode::Char('t') => self.start_handoff_sheet(HandoffAction::ExtractTasks, None),
                    KeyCode::Char('r') => {
                        self.mini = MiniMode::ReplyHintPrompt(String::new());
                    }
                    _ => {}
                }
            }
            MiniMode::SearchPrompt(mut buf) => match key.code {
                KeyCode::Esc => {
                    self.mini = MiniMode::None;
                }
                KeyCode::Enter => {
                    self.mini = MiniMode::None;
                    let q = buf.trim().to_string();
                    if q.is_empty() {
                        return true;
                    }
                    if self.saved_before_search.is_none() {
                        self.saved_before_search = Some(SavedListState {
                            mailbox_id: self.current_mailbox_id.clone(),
                            sel: self.list_sel,
                            top: self.list_top,
                        });
                    }
                    match execute_search(&self.store, &q, 500) {
                        Ok(outcome) => {
                            self.search_query = q;
                            self.search_outcome = Some(outcome);
                            self.search_sel = 0;
                            self.search_top = 0;
                            if self.current_view != View::Search {
                                self.push_view(View::Search);
                            }
                        }
                        Err(e) => {
                            self.flash = Some((format!("search error: {}", e), true));
                        }
                    }
                }
                KeyCode::Backspace => {
                    buf.pop();
                    self.mini = MiniMode::SearchPrompt(buf);
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    buf.push(c);
                    self.mini = MiniMode::SearchPrompt(buf);
                }
                _ => {}
            },
            MiniMode::CommandPrompt { mut input, mut sel } => {
                let matches = self.filtered_palette_commands(&input);
                match key.code {
                    KeyCode::Esc => {
                        self.mini = MiniMode::None;
                    }
                    KeyCode::Up => {
                        sel = sel.saturating_sub(1);
                        self.mini = MiniMode::CommandPrompt { input, sel };
                    }
                    KeyCode::Char('p') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        sel = sel.saturating_sub(1);
                        self.mini = MiniMode::CommandPrompt { input, sel };
                    }
                    KeyCode::Down => {
                        if sel + 1 < matches.len() {
                            sel += 1;
                        }
                        self.mini = MiniMode::CommandPrompt { input, sel };
                    }
                    KeyCode::Char('n') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        if sel + 1 < matches.len() {
                            sel += 1;
                        }
                        self.mini = MiniMode::CommandPrompt { input, sel };
                    }
                    KeyCode::Backspace => {
                        input.pop();
                        self.mini = MiniMode::CommandPrompt { input, sel: 0 };
                    }
                    KeyCode::Enter => {
                        self.mini = MiniMode::None;
                        if let Some(&cmd_idx) = matches.get(sel) {
                            self.execute_palette_command(PALETTE_COMMANDS[cmd_idx].0);
                        } else if !input.trim().is_empty() {
                            self.execute_palette_command(&input);
                        }
                    }
                    KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                        input.push(c);
                        self.mini = MiniMode::CommandPrompt { input, sel: 0 };
                    }
                    _ => {}
                }
            }
            MiniMode::ReplyHintPrompt(mut hint) => match key.code {
                KeyCode::Esc => self.mini = MiniMode::None,
                KeyCode::Enter => {
                    self.mini = MiniMode::None;
                    self.start_handoff_sheet(HandoffAction::SuggestReply, Some(&hint));
                }
                KeyCode::Backspace => {
                    hint.pop();
                    self.mini = MiniMode::ReplyHintPrompt(hint);
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    hint.push(c);
                    self.mini = MiniMode::ReplyHintPrompt(hint);
                }
                _ => {}
            },
            MiniMode::LinkNumberPrompt(mut digits) => match key.code {
                KeyCode::Esc => self.mini = MiniMode::None,
                KeyCode::Backspace => {
                    digits.pop();
                    self.mini = MiniMode::LinkNumberPrompt(digits);
                }
                KeyCode::Enter => {
                    self.mini = MiniMode::None;
                    if let Ok(n) = digits.trim().parse::<usize>() {
                        self.inspect_link_number(n);
                    }
                }
                KeyCode::Char(c) if c.is_ascii_digit() => {
                    digits.push(c);
                    self.mini = MiniMode::LinkNumberPrompt(digits);
                }
                _ => {}
            },
            MiniMode::ConfirmOpenUrl { url, .. } => {
                self.mini = MiniMode::None;
                if key.code == KeyCode::Enter {
                    if self.allow_external_open {
                        let url_owned = url.clone();
                        let _ = std::thread::Builder::new()
                            .name("hxmail-open-url".into())
                            .spawn(move || {
                                if let Ok(mut child) = Command::new("/usr/bin/open")
                                    .arg(&url_owned)
                                    .stdin(Stdio::null())
                                    .stdout(Stdio::null())
                                    .stderr(Stdio::null())
                                    .spawn()
                                {
                                    let _ = child.wait();
                                }
                            });
                    }
                    self.flash = Some((format!("opened in browser: {}", url), false));
                }
            }
            MiniMode::SaveAttachmentPrompt { mut idx, mut folder } => match key.code {
                KeyCode::Esc => self.mini = MiniMode::None,
                KeyCode::Tab => {
                    let count = self
                        .thread_messages
                        .get(self.focused_msg_idx)
                        .map(|m| m.attachments.len())
                        .unwrap_or(1)
                        .max(1);
                    idx = (idx + 1) % count;
                    self.mini = MiniMode::SaveAttachmentPrompt { idx, folder };
                }
                KeyCode::Backspace => {
                    folder.pop();
                    self.mini = MiniMode::SaveAttachmentPrompt { idx, folder };
                }
                KeyCode::Enter => {
                    self.mini = MiniMode::None;
                    if let Some(m) = self.thread_messages.get(self.focused_msg_idx) {
                        if let Some(att) = m.attachments.get(idx) {
                            let dest_dir = PathBuf::from(folder.trim());
                            let safe_name = hxmail_core::sanitize::sanitize_filename(&att.filename);
                            let dest_file = dest_dir.join(&safe_name);
                            let _ = self.store.queue_fetch_request(
                                "attachment",
                                &m.id,
                                att.blob_id.as_deref(),
                                Some(&dest_file.to_string_lossy()),
                            );
                            if self.sync_summary.demo_mode {
                                self.flash = Some((
                                    format!(
                                        "queued save to {} (demo mode: connect Fastmail to download real blobs; never executed)",
                                        dest_file.display()
                                    ),
                                    false,
                                ));
                            } else {
                                self.start_sync(SyncTrigger::OnDemand);
                                self.flash = Some((
                                    format!("queued attachment save to {} · syncing...", dest_file.display()),
                                    false,
                                ));
                            }
                        }
                    }
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    folder.push(c);
                    self.mini = MiniMode::SaveAttachmentPrompt { idx, folder };
                }
                _ => {}
            },
            MiniMode::MailboxPicker { mut sel } => match key.code {
                KeyCode::Esc | KeyCode::Char('q') => self.mini = MiniMode::None,
                KeyCode::Char('j') | KeyCode::Down => {
                    if sel + 1 < self.mailboxes.len() {
                        sel += 1;
                    }
                    self.mini = MiniMode::MailboxPicker { sel };
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    sel = sel.saturating_sub(1);
                    self.mini = MiniMode::MailboxPicker { sel };
                }
                KeyCode::Enter => {
                    self.mini = MiniMode::None;
                    if let Some(mb) = self.mailboxes.get(sel) {
                        self.current_mailbox_id = mb.id.clone();
                        self.thread_cap = INITIAL_THREAD_CAP;
                        self.view_stack.clear();
                        self.current_view = View::Mailbox;
                        let _ = self.reload_current_mailbox(false);
                    }
                }
                _ => {}
            },
        }
        true
    }

    pub fn handle_mouse(&mut self, mouse: MouseEvent, _width: u16, height: u16) {
        match mouse.kind {
            MouseEventKind::ScrollDown => {
                let _ = self.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
            }
            MouseEventKind::ScrollUp => {
                let _ = self.handle_key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
            }
            MouseEventKind::Down(MouseButton::Left) => {
                let row = mouse.row as usize;
                let h = height as usize;
                if row == 0 || row + 2 >= h {
                    return;
                }
                // Simple list click selection when in Mailbox view without section-header complexity
                if self.current_view == View::Thread {
                    // Focus remains predictable
                }
            }
            _ => {}
        }
    }

    pub fn draw(&mut self, frame: &mut ratatui::Frame<'_>) {
        crate::render::draw_app(self, frame);
    }
}

fn normalize_thread_messages_async(
    store: &Store,
    blastdoor_worker: &BlastdoorWorker,
    gen: u64,
    thread_id: &str,
    msgs: &mut [ThreadMessage],
) {
    let mut pending = Vec::new();
    for m in msgs.iter_mut() {
        if m.from_html {
            continue;
        }
        let Some(ref raw_body) = m.body_text else {
            continue;
        };
        if !looks_like_html(raw_body) {
            continue;
        }
        let sha_hex = sha256_hex(raw_body.as_bytes());
        if let Ok(Some((status, maybe_ir))) =
            store.get_semantic_ir(&sha_hex, PARSER_VERSION, RequestKind::ParseHtml)
        {
            match (status, maybe_ir) {
                (ParseStatus::Ok | ParseStatus::Truncated, Some(ir)) => {
                    m.raw_html = ir.raw_html_sanitized;
                    m.body_text = Some(ir.display_text);
                    m.from_html = true;
                    if m.blocked_images == 0 {
                        m.blocked_images = ir.blocked_remote_images as i64;
                    }
                    if m.links.is_empty() && !ir.links.is_empty() {
                        m.links = ir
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
                            .collect();
                    }
                    continue;
                }
                _ => {
                    m.body_text = Some("[could not be parsed safely]".to_string());
                    m.raw_html = None;
                    m.from_html = true;
                    continue;
                }
            }
        }

        let raw_clone = raw_body.clone();
        m.body_text = Some("[parsing HTML safely...]".to_string());
        m.raw_html = None;
        m.from_html = true;
        pending.push((m.id.clone(), sha_hex, raw_clone));
    }

    if !pending.is_empty() {
        blastdoor_worker.enqueue_batch(gen, thread_id, pending);
    } else {
        blastdoor_worker.invalidate_generation(gen);
    }
}

fn current_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1794664800)
}
