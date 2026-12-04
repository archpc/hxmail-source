//! Exact port of `prototypes/sync/sync.py` onto the v4 `hxmail-core` store.
//!
//! The invariants the prototype proves are preserved literally:
//!
//! * the listing pages by anchor, never by position (`naive_position_paging`
//!   exists only so a test can show that position paging loses mail);
//! * every batch is one `BEGIN IMMEDIATE ... COMMIT` transaction, and the
//!   transaction that stores a batch also advances the sync position;
//! * `cannotCalculateChanges` falls back to `reconcile(refresh = true)`;
//! * a kill between or inside batches leaves a consistent, resumable store.

use crate::jmap::{JmapClient, SessionInfo, SyncError};
use hxmail_core::blastdoor::{
    bound_untrusted_attachments, encode_jmap_body_payload, sha256_hex, BlastdoorClient,
    BlastdoorError, ParseStatus, RequestKind, SemanticEmailIr, PARSER_VERSION,
};
use hxmail_core::mime::AttachmentMeta;
use hxmail_core::sanitize::{sanitize_filename, sanitize_single_line, ExtractedLink};
use hxmail_core::store::{
    EmailIngest, Store, StoreError, SyncProgress, FLAG_ANSWERED, FLAG_DRAFT, FLAG_FLAGGED,
    FLAG_SEEN,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashSet};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_ID_PAGE: usize = 5000;
pub const ANCHOR_FALLBACKS: usize = 20;
pub const LISTING_RESTARTS: usize = 3;

pub const META: [&str; 14] = [
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "messageId",
    "inReplyTo",
    "from",
    "to",
    "subject",
    "hasAttachment",
    "preview",
];
pub const MUTABLE: [&str; 3] = ["id", "mailboxIds", "keywords"];

type MailboxTuple = (String, String, Option<String>, Option<String>, i64);
type FetchRow = (i64, String, String, Option<String>, Option<String>);

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Stats {
    pub fetched: usize,
    pub updated: usize,
    pub destroyed: usize,
    pub listings: usize,
    pub anchor_fallbacks: usize,
}

enum PreparedEmail {
    Update {
        id: String,
        mailbox_ids: Vec<String>,
        flags: i64,
        other_kw: Option<String>,
    },
    Insert {
        id: String,
        blob_id: Option<String>,
        thread_id: String,
        mailbox_ids: Vec<String>,
        received_at: i64,
        size: i64,
        flags: i64,
        other_kw: Option<String>,
        has_att: bool,
        from_name: String,
        from_addr: String,
        to_json: String,
        subject: String,
        preview: String,
        message_id: Option<String>,
        in_reply_to: Option<String>,
        body_text: String,
        raw_html: Option<String>,
        from_html: bool,
        blocked_images: usize,
        attachments: Vec<AttachmentMeta>,
        links: Vec<ExtractedLink>,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct RunSummary {
    pub state: Option<String>,
    pub fetched: usize,
    pub updated: usize,
    pub destroyed: usize,
    pub listings: usize,
    pub anchor_fallbacks: usize,
    pub http: u64,
}

pub struct Engine {
    pub store: Rc<Store>,
    pub client: JmapClient,
    pub blastdoor: BlastdoorClient,
    pub id_page: usize,
    pub naive_position_paging: bool,
    pub bodies: bool,
    pub max_get: usize,
    pub account: Option<String>,
    pub stats: Stats,
    /// Test hook, called inside the transaction immediately before COMMIT.
    pub before_commit: Option<Box<dyn FnMut() -> Result<(), SyncError>>>,
    /// Test hook, called after COMMIT.
    pub after_commit: Option<Box<dyn FnMut() -> Result<(), SyncError>>>,
    /// Optional structured progress callback.
    pub on_progress: Option<Box<dyn FnMut(&SyncProgress)>>,
}

impl Engine {
    pub fn new(store: Rc<Store>, client: JmapClient) -> Self {
        Self {
            store,
            client,
            blastdoor: BlastdoorClient::new_default(),
            id_page: DEFAULT_ID_PAGE,
            naive_position_paging: false,
            bodies: true,
            max_get: 500,
            account: None,
            stats: Stats::default(),
            before_commit: None,
            after_commit: None,
            on_progress: None,
        }
    }

    fn emit_progress(&mut self, phase: &str, detail: &str, done: usize, total: Option<usize>) {
        if let Some(ref mut cb) = self.on_progress {
            cb(&SyncProgress {
                phase: phase.to_string(),
                detail: detail.to_string(),
                done,
                total,
            });
        }
    }

    fn fail_closed_ir(attachments: Vec<AttachmentMeta>) -> SemanticEmailIr {
        SemanticEmailIr {
            display_text: "[could not be parsed safely]".to_string(),
            raw_html_sanitized: None,
            headers_formatted: None,
            from_html: false,
            blocked_remote_images: 0,
            links: Vec::new(),
            attachments,
        }
    }

    fn parse_jmap_isolated(
        &mut self,
        plain_parts: &[String],
        html_parts: &[String],
        attachments: &[AttachmentMeta],
    ) -> Result<SemanticEmailIr, SyncError> {
        let Ok(payload) = encode_jmap_body_payload(plain_parts, html_parts, attachments) else {
            return Ok(Self::fail_closed_ir(bound_untrusted_attachments(
                attachments.to_vec(),
            )));
        };
        let sha_hex = sha256_hex(&payload);
        if let Ok(Some((status, maybe_ir))) =
            self.store
                .get_semantic_ir(&sha_hex, PARSER_VERSION, RequestKind::ParseJmapBody)
        {
            return Ok(match (status, maybe_ir) {
                (ParseStatus::Ok | ParseStatus::Truncated, Some(mut ir)) => {
                    // Server metadata never passed the worker's field caps:
                    // bound it here so the merged IR keeps the invariant.
                    ir.attachments = bound_untrusted_attachments(attachments.to_vec());
                    ir
                }
                _ => Self::fail_closed_ir(bound_untrusted_attachments(attachments.to_vec())),
            });
        }
        match self.blastdoor.request(RequestKind::ParseJmapBody, &payload) {
            Ok((resp, _)) => {
                let _ = self.store.put_semantic_ir(
                    &sha_hex,
                    PARSER_VERSION,
                    RequestKind::ParseJmapBody,
                    resp.status,
                    resp.ir.as_ref(),
                );
                Ok(resp
                    .ir
                    .map(|mut ir| {
                        // Same cap guarantee as the worker for swapped-in
                        // server metadata (see cache-hit branch above).
                        ir.attachments = bound_untrusted_attachments(attachments.to_vec());
                        ir
                    })
                    .unwrap_or_else(|| {
                        Self::fail_closed_ir(bound_untrusted_attachments(attachments.to_vec()))
                    }))
            }
            Err(BlastdoorError::Validation(_)) | Err(BlastdoorError::PayloadTooLarge) => {
                let _ = self.store.put_semantic_ir(
                    &sha_hex,
                    PARSER_VERSION,
                    RequestKind::ParseJmapBody,
                    ParseStatus::ParseFailed,
                    None,
                );
                Ok(Self::fail_closed_ir(bound_untrusted_attachments(
                    attachments.to_vec(),
                )))
            }
            Err(BlastdoorError::WorkerCrashed)
            | Err(BlastdoorError::Timeout(_))
            | Err(BlastdoorError::Io(_)) => {
                let _ = self.store.record_transient_blastdoor_failure(
                    &sha_hex,
                    PARSER_VERSION,
                    RequestKind::ParseJmapBody,
                    Self::now(),
                );
                Ok(Self::fail_closed_ir(bound_untrusted_attachments(
                    attachments.to_vec(),
                )))
            }
            Err(e) => Err(SyncError::Store(StoreError::Io(std::io::Error::other(format!(
                "BlastDoor worker unavailable: {e}"
            ))))),
        }
    }

    fn parse_rfc5322_isolated(&mut self, raw: &[u8]) -> Result<SemanticEmailIr, String> {
        let sha_hex = sha256_hex(raw);
        if let Ok(Some((status, maybe_ir))) =
            self.store
                .get_semantic_ir(&sha_hex, PARSER_VERSION, RequestKind::ParseRfc5322)
        {
            return match (status, maybe_ir) {
                (ParseStatus::Ok | ParseStatus::Truncated, Some(ir)) => Ok(ir),
                _ => Err("message rejected by BlastDoor cache (poison or too large)".into()),
            };
        }
        match self.blastdoor.request(RequestKind::ParseRfc5322, raw) {
            Ok((resp, _)) => {
                let _ = self.store.put_semantic_ir(
                    &sha_hex,
                    PARSER_VERSION,
                    RequestKind::ParseRfc5322,
                    resp.status,
                    resp.ir.as_ref(),
                );
                resp.ir
                    .ok_or_else(|| "BlastDoor failed to parse RFC 5322 message".to_string())
            }
            Err(e @ BlastdoorError::Validation(_)) | Err(e @ BlastdoorError::PayloadTooLarge) => {
                let _ = self.store.put_semantic_ir(
                    &sha_hex,
                    PARSER_VERSION,
                    RequestKind::ParseRfc5322,
                    ParseStatus::ParseFailed,
                    None,
                );
                Err(format!("BlastDoor error: {e}"))
            }
            Err(e @ BlastdoorError::WorkerCrashed)
            | Err(e @ BlastdoorError::Timeout(_))
            | Err(e @ BlastdoorError::Io(_)) => {
                let _ = self.store.record_transient_blastdoor_failure(
                    &sha_hex,
                    PARSER_VERSION,
                    RequestKind::ParseRfc5322,
                    Self::now(),
                );
                Err(format!("BlastDoor error: {e}"))
            }
            Err(e) => Err(format!("BlastDoor unavailable: {e}")),
        }
    }

    /// Re-parse any quarantined `[could not be parsed safely]` bodies when
    /// `PARSER_VERSION` advances or a prior poison entry is cleared.
    pub fn reconcile_quarantined_bodies(&mut self) -> Result<usize, String> {
        let rows: Vec<(i64, String, String)> = {
            let mut st = self
                .store
                .con
                .prepare(
                    "SELECT e.rid, e.id, e.blob_id
                     FROM email e
                     JOIN body b ON b.rid = e.rid
                     WHERE b.text = '[could not be parsed safely]' AND e.blob_id IS NOT NULL
                     LIMIT 32",
                )
                .map_err(|e| e.to_string())?;
            let collected = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(|e| e.to_string())?
                .filter_map(|r| r.ok())
                .collect();
            collected
        };
        let mut recovered = 0usize;
        for (rid, _email_id, blob_id) in rows {
            let Ok(bytes) = self.client.download(&blob_id, "raw.eml") else {
                continue;
            };
            if let Ok(parsed) = self.parse_rfc5322_isolated(&bytes) {
                let _ = self.store.con.execute(
                    "UPDATE body SET text=?1 WHERE rid=?2",
                    rusqlite::params![&parsed.display_text, rid],
                );
                let _ = self.store.con.execute(
                    "INSERT INTO body_meta(rid, from_html, blocked_images) VALUES(?1,?2,?3)
                     ON CONFLICT(rid) DO UPDATE SET from_html=excluded.from_html, blocked_images=excluded.blocked_images",
                    rusqlite::params![rid, if parsed.from_html { 1 } else { 0 }, parsed.blocked_remote_images as i64],
                );
                recovered += 1;
            }
        }
        Ok(recovered)
    }

    fn now() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn tx<F>(&mut self, f: F) -> Result<(), SyncError>
    where
        F: FnOnce(&mut Engine) -> Result<(), SyncError>,
    {
        self.store.con.execute_batch("BEGIN IMMEDIATE")?;
        let outcome = catch_unwind(AssertUnwindSafe(|| f(self)));
        match outcome {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                let _ = self.store.con.execute_batch("ROLLBACK");
                return Err(err);
            }
            Err(payload) => {
                let _ = self.store.con.execute_batch("ROLLBACK");
                std::panic::resume_unwind(payload);
            }
        }
        let hook = catch_unwind(AssertUnwindSafe(|| -> Result<(), SyncError> {
            match self.before_commit.as_mut() {
                Some(cb) => cb(),
                None => Ok(()),
            }
        }));
        match hook {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                let _ = self.store.con.execute_batch("ROLLBACK");
                return Err(err);
            }
            Err(payload) => {
                let _ = self.store.con.execute_batch("ROLLBACK");
                std::panic::resume_unwind(payload);
            }
        }
        if let Err(err) = self.store.con.execute_batch("COMMIT") {
            let _ = self.store.con.execute_batch("ROLLBACK");
            return Err(SyncError::Sql(err));
        }
        if let Some(cb) = self.after_commit.as_mut() {
            cb()?;
        }
        Ok(())
    }

    fn state(&self, kind: &str) -> Result<Option<String>, SyncError> {
        use rusqlite::OptionalExtension;
        Ok(self
            .store
            .con
            .query_row("SELECT state FROM sync_state WHERE type=?1", [kind], |r| {
                r.get(0)
            })
            .optional()?)
    }

    fn set_state(&self, kind: &str, state: &str) -> Result<(), StoreError> {
        self.store.con.execute(
            "INSERT INTO sync_state(type,state,at) VALUES(?1,?2,?3) ON CONFLICT(type) DO UPDATE SET state=excluded.state, at=excluded.at",
            rusqlite::params![kind, state, Self::now()],
        )?;
        Ok(())
    }

    fn email_state(&mut self) -> Result<String, SyncError> {
        let out = self.client.call("Email/get", json!({"ids": []}))?;
        out["state"]
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| SyncError::Protocol("Email/get did not return a state".into()))
    }

    /// Mailbox discovery: a cheap `Mailbox/changes` first, then `Mailbox/get`.
    pub fn sync_mailboxes(&mut self) -> Result<(), SyncError> {
        let state = self.state("Mailbox")?;
        if let Some(state) = state {
            match self
                .client
                .call("Mailbox/changes", json!({"sinceState": state}))
            {
                Ok(ch) => {
                    let empty = ch["created"]
                        .as_array()
                        .map(|a| a.is_empty())
                        .unwrap_or(true)
                        && ch["updated"]
                            .as_array()
                            .map(|a| a.is_empty())
                            .unwrap_or(true)
                        && ch["destroyed"]
                            .as_array()
                            .map(|a| a.is_empty())
                            .unwrap_or(true);
                    if empty && ch["newState"].as_str() == Some(state.as_str()) {
                        return Ok(());
                    }
                }
                Err(SyncError::CannotCalculateChanges) => {}
                Err(err) => return Err(err),
            }
        }
        let got = self.client.call("Mailbox/get", json!({"ids": null}))?;
        let list = got["list"]
            .as_array()
            .cloned()
            .ok_or_else(|| SyncError::Protocol("Mailbox/get returned no list".into()))?;
        let new_state = got["state"]
            .as_str()
            .ok_or_else(|| SyncError::Protocol("Mailbox/get returned no state".into()))?
            .to_string();

        let boxes: Vec<MailboxTuple> = list
            .iter()
            .map(|m| {
                (
                    m["id"].as_str().unwrap_or_default().to_string(),
                    m["name"].as_str().unwrap_or_default().to_string(),
                    m["role"].as_str().map(|s| s.to_string()),
                    m["parentId"].as_str().map(|s| s.to_string()),
                    m["sortOrder"].as_i64().unwrap_or(0),
                )
            })
            .collect();
        self.tx(|e| {
            e.store.put_mailboxes(&boxes)?;
            e.set_state("Mailbox", &new_state)?;
            Ok(())
        })
    }

    fn query_page(
        &mut self,
        args: Value,
    ) -> Result<(Vec<String>, Option<usize>, Option<u64>, Option<String>), SyncError> {
        let q = self.client.call("Email/query", args)?;
        let ids = q["ids"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let echoed_limit = q["limit"].as_u64().map(|n| n.max(1) as usize);
        let total = q["total"].as_u64();
        let query_state = q["queryState"].as_str().map(|s| s.to_string());
        Ok((ids, echoed_limit, total, query_state))
    }

    fn sort_desc() -> Value {
        json!([{"property": "receivedAt", "isAscending": false}])
    }

    /// Every Email id on the server. Anchor paging, with the position variant
    /// kept only as a test knob.
    fn list_ids(&mut self) -> Result<BTreeSet<String>, SyncError> {
        if self.naive_position_paging {
            let mut ids = Vec::new();
            let mut pos = 0usize;
            loop {
                let (page, echoed_limit, _, _) = self.query_page(json!({
                    "sort": Self::sort_desc(),
                    "position": pos,
                    "limit": self.id_page,
                }))?;
                let effective_limit = echoed_limit.unwrap_or(self.id_page).max(1);
                let n = page.len();
                ids.extend(page);
                if n == 0 || n < effective_limit {
                    return Ok(ids.into_iter().collect());
                }
                pos += n;
            }
        }

        for _ in 0..LISTING_RESTARTS {
            let (first_page, first_limit, first_total, _) = self.query_page(json!({
                "sort": Self::sort_desc(),
                "position": 0,
                "limit": self.id_page,
            }))?;
            let mut effective_limit = first_limit.unwrap_or(self.id_page).max(1);
            let mut ids = first_page;
            let mut seen_ids: HashSet<String> = ids.iter().cloned().collect();
            let mut page_len = ids.len();
            let mut restart = false;
            while page_len >= effective_limit && page_len > 0 {
                let mut next: Option<(Vec<String>, Option<usize>)> = None;
                for back in 1..=ANCHOR_FALLBACKS {
                    if ids.len() < back {
                        break;
                    }
                    let anchor = ids[ids.len() - back].clone();
                    match self.query_page(json!({
                        "sort": Self::sort_desc(),
                        "anchor": anchor,
                        "anchorOffset": 1,
                        "limit": self.id_page,
                    })) {
                        Ok((p, lim, _, _)) => {
                            next = Some((p, lim));
                            break;
                        }
                        Err(SyncError::AnchorNotFound) => {
                            self.stats.anchor_fallbacks += 1;
                        }
                        Err(err) => return Err(err),
                    }
                }
                match next {
                    Some((p, lim)) => {
                        if let Some(l) = lim {
                            effective_limit = l.max(1);
                        }
                        let mut new_in_page = 0usize;
                        for id in &p {
                            if seen_ids.insert(id.clone()) {
                                new_in_page += 1;
                            }
                        }
                        if !p.is_empty() && new_in_page == 0 {
                            return Err(SyncError::Protocol(
                                "Email/query anchor pagination made no forward progress".into(),
                            ));
                        }
                        page_len = p.len();
                        ids.extend(p);
                    }
                    None => {
                        restart = true;
                        break;
                    }
                }
            }
            if !restart {
                if let Some(total) = first_total {
                    if (seen_ids.len() as u64) < total && page_len == 0 && !ids.is_empty() {
                        continue;
                    }
                }
                return Ok(ids.into_iter().collect());
            }
        }
        Err(SyncError::Server(
            "could not list the mailbox: anchors kept disappearing".into(),
        ))
    }

    fn get_emails(&mut self, ids: &[String], new: bool) -> Result<Vec<Value>, SyncError> {
        let mut rows = Vec::new();
        for batch in ids.chunks(self.max_get.max(1)) {
            let mut props: Vec<&str> = if new { META.to_vec() } else { MUTABLE.to_vec() };
            if new {
                props.extend_from_slice(&["textBody", "htmlBody", "bodyValues", "attachments"]);
            }
            let mut args = json!({"ids": batch, "properties": props});
            if new && self.bodies {
                args["fetchTextBodyValues"] = Value::Bool(true);
                args["fetchHTMLBodyValues"] = Value::Bool(true);
            }
            let out = self.client.call("Email/get", args)?;
            if let Some(list) = out["list"].as_array() {
                rows.extend(list.iter().cloned());
            }
        }
        Ok(rows)
    }

    fn prepare_emails(&mut self, rows: &[Value]) -> Result<Vec<PreparedEmail>, SyncError> {
        let mut out = Vec::with_capacity(rows.len());
        for e in rows {
            out.push(self.prepare_one_email(e)?);
        }
        Ok(out)
    }

    fn prepare_one_email(&mut self, e: &Value) -> Result<PreparedEmail, SyncError> {
        let id = e["id"]
            .as_str()
            .ok_or_else(|| SyncError::Protocol("Email/get row has no id".into()))?
            .to_string();
        let mailbox_ids: Vec<String> = e["mailboxIds"]
            .as_object()
            .map(|m| {
                m.iter()
                    .filter(|(_, v)| v.as_bool() != Some(false))
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default();
        let (flags, other_kw) = flags_of(e);

        let existing: Option<i64> = {
            use rusqlite::OptionalExtension;
            self.store
                .con
                .query_row("SELECT rid FROM email WHERE id=?1", [&id], |r| r.get(0))
                .optional()?
        };
        if existing.is_some() {
            return Ok(PreparedEmail::Update {
                id,
                mailbox_ids,
                flags,
                other_kw,
            });
        }

        let thread_id = e["threadId"].as_str().unwrap_or_default().to_string();
        let received_at = epoch_from_jmap(e["receivedAt"].as_str().unwrap_or(""));
        let size = e["size"].as_i64().unwrap_or(0);
        let from = e["from"]
            .as_array()
            .and_then(|a| a.first())
            .cloned()
            .unwrap_or_else(|| json!({}));
        let from_name = from["name"].as_str().unwrap_or("").to_string();
        let from_addr = from["email"].as_str().unwrap_or("").to_string();
        let to_json = serde_json::to_string(&e["to"].clone())?;
        let subject = e["subject"].as_str().unwrap_or("").to_string();
        let preview = e["preview"].as_str().unwrap_or("").to_string();
        let message_id = first_string(&e["messageId"]);
        let in_reply_to = first_string(&e["inReplyTo"]);

        let mut plain_parts: Vec<String> = Vec::new();
        let mut html_parts: Vec<String> = Vec::new();
        if self.bodies {
            let mut seen_parts = HashSet::new();
            collect_body_parts(e, "textBody", &mut seen_parts, &mut plain_parts, &mut html_parts);
            collect_body_parts(e, "htmlBody", &mut seen_parts, &mut plain_parts, &mut html_parts);
        }
        let attachments = collect_attachments(e);
        let has_att = e["hasAttachment"].as_bool().unwrap_or(false) || !attachments.is_empty();
        // BlastDoor IPC runs OUTSIDE BEGIN IMMEDIATE so SQLite write locks stay sub-millisecond.
        let parsed = self.parse_jmap_isolated(&plain_parts, &html_parts, &attachments)?;
        let body_text = parsed.display_text;
        let blob_id = e["blobId"].as_str().map(|s| s.to_string());

        Ok(PreparedEmail::Insert {
            id,
            blob_id,
            thread_id,
            mailbox_ids,
            received_at,
            size,
            flags,
            other_kw,
            has_att,
            from_name,
            from_addr,
            to_json,
            subject,
            preview,
            message_id,
            in_reply_to,
            body_text,
            raw_html: parsed.raw_html_sanitized,
            from_html: parsed.from_html,
            blocked_images: parsed.blocked_remote_images,
            attachments: parsed.attachments,
            links: parsed.links,
        })
    }

    fn put_prepared_email(&mut self, p: &PreparedEmail) -> Result<(), SyncError> {
        match p {
            PreparedEmail::Update {
                id,
                mailbox_ids,
                flags,
                other_kw,
            } => {
                let ingest = EmailIngest {
                    id,
                    blob_id: None,
                    thread_id: "",
                    mailbox_ids,
                    received_at: 0,
                    size: 0,
                    flags: *flags,
                    other_kw: other_kw.as_deref(),
                    has_att: false,
                    from_name: "",
                    from_addr: "",
                    to_json: "[]",
                    subject: "",
                    preview: "",
                    message_id: None,
                    in_reply_to: None,
                    body_text: None,
                    raw_html: None,
                    from_html: false,
                    blocked_images: 0,
                    attachments: &[],
                    links: &[],
                };
                self.store.upsert_email(&ingest)?;
                self.stats.updated += 1;
            }
            PreparedEmail::Insert {
                id,
                blob_id,
                thread_id,
                mailbox_ids,
                received_at,
                size,
                flags,
                other_kw,
                has_att,
                from_name,
                from_addr,
                to_json,
                subject,
                preview,
                message_id,
                in_reply_to,
                body_text,
                raw_html,
                from_html,
                blocked_images,
                attachments,
                links,
            } => {
                let ingest = EmailIngest {
                    id,
                    blob_id: blob_id.as_deref(),
                    thread_id,
                    mailbox_ids,
                    received_at: *received_at,
                    size: *size,
                    flags: *flags,
                    other_kw: other_kw.as_deref(),
                    has_att: *has_att,
                    from_name,
                    from_addr,
                    to_json,
                    subject,
                    preview,
                    message_id: message_id.as_deref(),
                    in_reply_to: in_reply_to.as_deref(),
                    body_text: Some(body_text),
                    raw_html: raw_html.as_deref(),
                    from_html: *from_html,
                    blocked_images: *blocked_images,
                    attachments,
                    links,
                };
                self.store.upsert_email(&ingest)?;
                self.stats.fetched += 1;
            }
        }
        Ok(())
    }

    fn drop_email(&mut self, id: &str) -> Result<(), SyncError> {
        if self.store.delete_email_by_id(id)? {
            self.stats.destroyed += 1;
        }
        Ok(())
    }

    /// Replay the change log. One page of changes is one transaction that also
    /// moves the position.
    fn changes(&mut self, mut since: String, final_page: bool) -> Result<String, SyncError> {
        loop {
            let ch = self.client.call(
                "Email/changes",
                json!({"sinceState": since, "maxChanges": self.max_get}),
            )?;
            let created = string_array(&ch["created"]);
            let updated = string_array(&ch["updated"]);
            let destroyed = string_array(&ch["destroyed"]);

            let have: HashSet<String> = if created.is_empty() && updated.is_empty() {
                HashSet::new()
            } else {
                let mut st = self
                    .store
                    .con
                    .prepare_cached("SELECT 1 FROM email WHERE id=?1")?;
                let mut found = HashSet::new();
                for id in created.iter().chain(updated.iter()) {
                    let exists: Option<i64> = rusqlite::OptionalExtension::optional(
                        st.query_row([id], |r| r.get(0)),
                    )?;
                    if exists.is_some() {
                        found.insert(id.clone());
                    }
                }
                found
            };
            let fresh: Vec<String> = created
                .iter()
                .chain(updated.iter())
                .filter(|id| !have.contains(*id))
                .cloned()
                .collect();
            let known: Vec<String> = created
                .iter()
                .chain(updated.iter())
                .filter(|id| have.contains(*id))
                .cloned()
                .collect();

            let mut rows = Vec::new();
            for batch in fresh.chunks(self.max_get.max(1)) {
                rows.extend(self.get_emails(batch, true)?);
            }
            for batch in known.chunks(self.max_get.max(1)) {
                rows.extend(self.get_emails(batch, false)?);
            }
            let new_state = ch["newState"]
                .as_str()
                .ok_or_else(|| SyncError::Protocol("Email/changes returned no newState".into()))?
                .to_string();

            let prepared = self.prepare_emails(&rows)?;
            self.tx(|e| {
                for row in &prepared {
                    e.put_prepared_email(row)?;
                }
                for id in &destroyed {
                    e.drop_email(id)?;
                }
                if final_page {
                    e.set_state("Email", &new_state)?;
                } else {
                    e.store.set_sync_note("reconcile_since", &new_state)?;
                }
                Ok(())
            })?;
            since = new_state;
            if ch["hasMoreChanges"].as_bool() != Some(true) {
                return Ok(since);
            }
        }
    }

    /// The recovery routine used by a first sync and by
    /// `cannotCalculateChanges`. It notes the state, lists every id, fetches
    /// what is missing, optionally refreshes mutable properties, drops what is
    /// gone, and replays changes since the noted state.
    pub fn reconcile(&mut self, refresh: bool) -> Result<(), SyncError> {
        let mut since = match self.store.get_sync_note("reconcile_since")? {
            Some(s) => s,
            None => {
                let state = self.email_state()?;
                self.tx(|e| {
                    e.store.set_sync_note("reconcile_since", &state)?;
                    Ok(())
                })?;
                state
            }
        };

        self.emit_progress("listing", "listing mailbox ids", 0, None);
        self.stats.listings += 1;
        let ids = self.list_ids()?;
        let local: BTreeSet<String> = {
            let mut st = self.store.con.prepare("SELECT id FROM email")?;
            let rows = st.query_map([], |r| r.get::<_, String>(0))?;
            rows.filter_map(|x| x.ok()).collect()
        };

        let missing: Vec<String> = ids.difference(&local).cloned().collect();
        let total_missing = missing.len();
        let mut fetched_missing = 0usize;
        for batch in missing.chunks(self.max_get.max(1)) {
            self.emit_progress(
                "fetching",
                "fetching messages",
                fetched_missing,
                Some(total_missing),
            );
            let rows = self.get_emails(batch, true)?;
            let prepared = self.prepare_emails(&rows)?;
            self.tx(|e| {
                for row in &prepared {
                    e.put_prepared_email(row)?;
                }
                Ok(())
            })?;
            fetched_missing += batch.len();
        }

        if refresh {
            let present: Vec<String> = ids.intersection(&local).cloned().collect();
            for batch in present.chunks(self.max_get.max(1)) {
                let rows = self.get_emails(batch, false)?;
                let prepared = self.prepare_emails(&rows)?;
                self.tx(|e| {
                    for row in &prepared {
                        e.put_prepared_email(row)?;
                    }
                    Ok(())
                })?;
            }
        }

        let gone: Vec<String> = local.difference(&ids).cloned().collect();
        if !gone.is_empty() {
            self.tx(|e| {
                for id in &gone {
                    e.drop_email(id)?;
                }
                Ok(())
            })?;
        }

        since = self.changes(since, false)?;

        self.tx(|e| {
            e.set_state("Email", &since)?;
            e.store.delete_sync_note("reconcile_since")?;
            Ok(())
        })
    }

    fn process_fetch_requests(&mut self) -> Result<(), SyncError> {
        let rows: Vec<FetchRow> = {
            let mut st = self.store.con.prepare(
                "SELECT id, kind, email_id, blob_id, dest_path FROM fetch_request WHERE status='pending' ORDER BY id",
            )?;
            let mapped = st.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?;
            mapped.filter_map(|x| x.ok()).collect()
        };
        let mut reindex_needed = false;
        for (id, kind, email_id, blob_id, dest_path) in rows {
            let outcome = self.do_fetch(&kind, &email_id, blob_id.as_deref(), dest_path.as_deref());
            match outcome {
                Ok(result) => {
                    if kind == "raw_headers" {
                        reindex_needed = true;
                    }
                    self.tx(|e| {
                        e.store.con.execute(
                            "UPDATE fetch_request SET status='done', result=?1, error=NULL WHERE id=?2",
                            rusqlite::params![result, id],
                        )?;
                        Ok(())
                    })?;
                }
                Err(msg) => {
                    self.tx(|e| {
                        e.store.con.execute(
                            "UPDATE fetch_request SET status='error', error=?1 WHERE id=?2",
                            rusqlite::params![sanitize_single_line(&msg), id],
                        )?;
                        Ok(())
                    })?;
                }
            }
        }
        if reindex_needed {
            self.store.reindex()?;
        }
        Ok(())
    }

    fn do_fetch(
        &mut self,
        kind: &str,
        email_id: &str,
        blob_id: Option<&str>,
        dest_path: Option<&str>,
    ) -> Result<String, String> {
        let blob_id = blob_id.ok_or_else(|| "request has no blob id".to_string())?;
        match kind {
            "attachment" => {
                let dest = dest_path.ok_or("attachment request has no destination")?;
                let raw_name = Path::new(dest)
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                let safe_name = sanitize_filename(&raw_name);
                let safe_name = if safe_name.is_empty() {
                    "attachment.bin".to_string()
                } else {
                    safe_name
                };
                let bytes = self
                    .client
                    .download(blob_id, &safe_name)
                    .map_err(|e| e.to_string())?;
                let parent = Path::new(dest)
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                if !parent.is_dir() {
                    return Err("destination directory does not exist".into());
                }
                let target = parent.join(&safe_name);
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create(true).truncate(true).mode(0o600);
                let mut file = opts
                    .open(&target)
                    .map_err(|e| format!("cannot write attachment: {e}"))?;
                use std::io::Write;
                file.write_all(&bytes)
                    .map_err(|e| format!("cannot write attachment: {e}"))?;
                let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600));
                Ok(json!({"path": target.to_string_lossy(), "bytes": bytes.len()}).to_string())
            }
            "raw_headers" => {
                let bytes = self
                    .client
                    .download(blob_id, "raw.eml")
                    .map_err(|e| e.to_string())?;
                let parsed = self.parse_rfc5322_isolated(&bytes)?;
                let safe_headers = parsed.headers_formatted.unwrap_or_default();
                let body = parsed.display_text;
                let body_len = body.len();
                let rid: Option<i64> = {
                    use rusqlite::OptionalExtension;
                    self.store
                        .con
                        .query_row("SELECT rid FROM email WHERE id=?1", [email_id], |r| {
                            r.get(0)
                        })
                        .optional()
                        .map_err(|e| e.to_string())?
                };
                let rid = rid.ok_or_else(|| "no such email".to_string())?;
                let changed = self
                    .store
                    .con
                    .execute(
                        "UPDATE body SET text=?1 WHERE rid=?2",
                        rusqlite::params![&body, rid],
                    )
                    .map_err(|e| e.to_string())?;
                if changed == 0 {
                    self.store
                        .con
                        .execute(
                            "INSERT INTO body(rid,text) VALUES(?1,?2)",
                            rusqlite::params![rid, &body],
                        )
                        .map_err(|e| e.to_string())?;
                }
                self.store
                    .con
                    .execute(
                        "INSERT INTO body_meta(rid, from_html, blocked_images) VALUES(?1,?2,?3)
                         ON CONFLICT(rid) DO UPDATE SET from_html=excluded.from_html, blocked_images=excluded.blocked_images",
                        rusqlite::params![rid, if parsed.from_html { 1 } else { 0 }, parsed.blocked_remote_images as i64],
                    )
                    .map_err(|e| e.to_string())?;
                if let Some(ref raw_html) = parsed.raw_html_sanitized {
                    self.store
                        .con
                        .execute(
                            "INSERT INTO body_raw(rid, text) VALUES(?1,?2)
                             ON CONFLICT(rid) DO UPDATE SET text=excluded.text",
                            rusqlite::params![rid, raw_html],
                        )
                        .map_err(|e| e.to_string())?;
                }
                Ok(json!({"kind": "raw_headers", "chars": body_len, "headers": safe_headers}).to_string())
            }
            other => Err(format!("unknown fetch request kind {other}")),
        }
    }

    /// One complete pass: session, mailboxes, incremental or recovery sync,
    /// pending blob requests, checkpoint, notes.
    pub fn run(&mut self) -> Result<RunSummary, SyncError> {
        self.emit_progress("session", "connecting to Fastmail", 0, None);
        let session = self.client.session()?;
        self.run_with_session(&session)
    }

    /// Execute one sync pass using a pre-discovered [`SessionInfo`], resetting
    /// per-pass counters so a long-lived `watch` coordinator can reuse `Engine`.
    /// Reloads committed `sync_state` from SQLite on every pass.
    pub fn run_with_session(&mut self, session: &SessionInfo) -> Result<RunSummary, SyncError> {
        self.stats = Stats::default();
        self.account = Some(session.account.clone());
        self.max_get = session.max_get.clamp(1, 500);

        self.emit_progress("mailboxes", "syncing mailboxes", 0, None);
        self.sync_mailboxes()?;

        let state = self.state("Email")?;
        let pending_reconcile = self.store.get_sync_note("reconcile_since")?;
        match state {
            None => self.reconcile(false)?,
            Some(_) if pending_reconcile.is_some() => self.reconcile(true)?,
            Some(state) => {
                self.emit_progress("changes", "checking email changes", 0, None);
                match self.changes(state, true) {
                    Ok(_) => {}
                    Err(SyncError::CannotCalculateChanges) => self.reconcile(true)?,
                    Err(err) => return Err(err),
                }
            }
        }

        self.emit_progress("requests", "checking queued fetches", 0, None);
        self.process_fetch_requests()?;
        let _ = self.reconcile_quarantined_bodies();

        let _ = self
            .store
            .prune_semantic_ir_cache(PARSER_VERSION, 100_000);

        // Only checkpoint WAL when we actually wrote or when WAL has accumulated.
        if self.stats.fetched > 0 || self.stats.updated > 0 || self.stats.destroyed > 0 {
            self.store
                .con
                .execute_batch("PRAGMA wal_checkpoint(PASSIVE)")?;
        }
        let total: i64 = self
            .store
            .con
            .query_row("SELECT count(*) FROM email", [], |r| r.get(0))?;
        self.store.set_sync_note("demo_mode", "0")?;
        self.store.set_sync_note(
            "last_status",
            &format!(
                "ok: {} emails, {} fetched, {} updated, {} destroyed, {} listings",
                total,
                self.stats.fetched,
                self.stats.updated,
                self.stats.destroyed,
                self.stats.listings
            ),
        )?;
        self.emit_progress(
            "done",
            &format!(
                "ok: +{} fetched, {} updated",
                self.stats.fetched, self.stats.updated
            ),
            self.stats.fetched + self.stats.updated,
            None,
        );

        Ok(RunSummary {
            state: self.state("Email")?,
            fetched: self.stats.fetched,
            updated: self.stats.updated,
            destroyed: self.stats.destroyed,
            listings: self.stats.listings,
            anchor_fallbacks: self.stats.anchor_fallbacks,
            http: self.client.http_count(),
        })
    }

    pub fn current_state(&self, kind: &str) -> Result<Option<String>, SyncError> {
        self.state(kind)
    }

    pub fn has_pending_fetch_requests(&self) -> Result<bool, SyncError> {
        let count: i64 = self.store.con.query_row(
            "SELECT count(*) FROM fetch_request WHERE status='pending'",
            [],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn refresh_session(&mut self) -> Result<SessionInfo, SyncError> {
        self.client.session()
    }
}

fn string_array(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn first_string(v: &Value) -> Option<String> {
    v.as_array()
        .and_then(|a| a.first())
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
}

fn flags_of(e: &Value) -> (i64, Option<String>) {
    let mut flags = 0i64;
    let mut other: Vec<String> = Vec::new();
    if let Some(map) = e["keywords"].as_object() {
        for (name, value) in map {
            if value.as_bool() == Some(false) {
                continue;
            }
            match name.as_str() {
                "$seen" => flags |= FLAG_SEEN,
                "$flagged" => flags |= FLAG_FLAGGED,
                "$answered" => flags |= FLAG_ANSWERED,
                "$draft" => flags |= FLAG_DRAFT,
                _ => other.push(name.clone()),
            }
        }
    }
    other.sort();
    let other_json = if other.is_empty() {
        None
    } else {
        serde_json::to_string(&other).ok()
    };
    (flags, other_json)
}

fn collect_body_parts(
    e: &Value,
    key: &str,
    seen_parts: &mut HashSet<String>,
    plain_out: &mut Vec<String>,
    html_out: &mut Vec<String>,
) {
    if let Some(parts) = e[key].as_array() {
        for part in parts {
            let part_id = part["partId"].as_str().unwrap_or("");
            if !part_id.is_empty() && !seen_parts.insert(part_id.to_string()) {
                continue;
            }
            let value = e["bodyValues"][part_id]["value"].as_str().unwrap_or("");
            let raw_type = part["type"].as_str().unwrap_or("");
            let base_type = raw_type
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let is_html = match base_type.as_str() {
                "text/html" => true,
                "text/plain" => false,
                "" => key == "htmlBody",
                _ => key == "htmlBody",
            };
            if is_html {
                html_out.push(value.to_string());
            } else {
                plain_out.push(value.to_string());
            }
        }
    }
}

fn collect_attachments(e: &Value) -> Vec<AttachmentMeta> {
    e["attachments"]
        .as_array()
        .map(|list| {
            list.iter()
                .enumerate()
                .map(|(idx, a)| AttachmentMeta {
                    part_id: a["partId"]
                        .as_str()
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| idx.to_string()),
                    blob_id: a["blobId"].as_str().map(|s| s.to_string()),
                    filename: sanitize_filename(a["name"].as_str().unwrap_or("attachment.bin")),
                    mime_type: a["type"]
                        .as_str()
                        .unwrap_or("application/octet-stream")
                        .to_string(),
                    size: a["size"].as_i64().unwrap_or(0),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Parse `2026-09-25T09:35:42Z`. Invalid input becomes 0 rather than a panic:
/// a malformed server timestamp must not take the sync process down.
fn epoch_from_jmap(s: &str) -> i64 {
    if !s.is_ascii() || s.len() < 19 {
        return 0;
    }
    let Some(date) = s.get(..10) else {
        return 0;
    };
    let Some(base) = hxmail_core::store::ymd_to_epoch_utc(date) else {
        return 0;
    };
    let Some(time) = s.get(11..19) else {
        return 0;
    };
    let mut it = time.split(':');
    let (Some(h), Some(m), Some(sec)) = (it.next(), it.next(), it.next()) else {
        return 0;
    };
    let (Ok(h), Ok(m), Ok(sec)) = (h.parse::<i64>(), m.parse::<i64>(), sec.parse::<i64>()) else {
        return 0;
    };
    base + h * 3600 + m * 60 + sec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jmap_timestamps_become_epoch_seconds() {
        assert_eq!(epoch_from_jmap("2026-09-25T09:35:42Z"), 1790328942);
        assert_eq!(epoch_from_jmap("garbage"), 0);
        assert_eq!(epoch_from_jmap("2026-☃☃-14T00:00:00Z"), 0);
        assert_eq!(epoch_from_jmap("2026-09-25T09:35:42.123Z"), 1790328942);
    }

    #[test]
    fn flags_are_the_same_bits_as_the_store() {
        let e = json!({"keywords": {"$seen": true, "$flagged": true, "project-x": true}});
        let (flags, other) = flags_of(&e);
        assert_eq!(flags, FLAG_SEEN | FLAG_FLAGGED);
        assert_eq!(other.as_deref(), Some("[\"project-x\"]"));
    }

    #[test]
    fn collect_body_parts_routes_jmap_text_body_by_mime_type_and_dedups() {
        let email = json!({
            "textBody": [
                {"partId": "p1", "type": "text/html; charset=utf-8"}
            ],
            "htmlBody": [
                {"partId": "p1", "type": "text/html; charset=utf-8"}
            ],
            "bodyValues": {
                "p1": {"value": "<p>HTML only message</p>"}
            }
        });
        let mut seen = HashSet::new();
        let mut plain = Vec::new();
        let mut html = Vec::new();
        collect_body_parts(&email, "textBody", &mut seen, &mut plain, &mut html);
        collect_body_parts(&email, "htmlBody", &mut seen, &mut plain, &mut html);
        assert!(plain.is_empty(), "text/html in textBody must not go to plain_parts");
        assert_eq!(html, vec!["<p>HTML only message</p>"]);

        let mixed = json!({
            "textBody": [
                {"partId": "t1", "type": "text/plain"},
                {"partId": "h1", "type": "text/html"}
            ],
            "htmlBody": [
                {"partId": "h1", "type": "text/html"}
            ],
            "bodyValues": {
                "t1": {"value": "Plain part"},
                "h1": {"value": "<p>Html part</p>"}
            }
        });
        let mut seen2 = HashSet::new();
        let mut plain2 = Vec::new();
        let mut html2 = Vec::new();
        collect_body_parts(&mixed, "textBody", &mut seen2, &mut plain2, &mut html2);
        collect_body_parts(&mixed, "htmlBody", &mut seen2, &mut plain2, &mut html2);
        assert_eq!(plain2, vec!["Plain part"]);
        assert_eq!(html2, vec!["<p>Html part</p>"]);
    }
}
