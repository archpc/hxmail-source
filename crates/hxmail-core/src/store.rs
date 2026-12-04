use crate::blastdoor::{
    decode_ir, encode_ir, validate_ir, ParseStatus, RequestKind, SemanticEmailIr, MAX_OUTPUT_BYTES,
};
use crate::mime::AttachmentMeta;
use crate::sanitize::{sanitize_filename, sanitize_single_line, sanitize_text, ExtractedLink};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const APPLICATION_ID: i32 = 0x484d4c31; // "HML1"
pub const MIN_SUPPORTED_SCHEMA: i32 = 3;
pub const SCHEMA_VERSION: i32 = 5;

pub const FLAG_SEEN: i64 = 1;
pub const FLAG_FLAGGED: i64 = 2;
pub const FLAG_ANSWERED: i64 = 4;
pub const FLAG_DRAFT: i64 = 8;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("store file {0} does not exist")]
    MissingStore(String),
    #[error("store directory {0} is open to group or others; refusing (want mode 0700)")]
    InsecureDirectory(String),
    #[error("store file {0} is open to group or others; refusing (want mode 0600)")]
    InsecureFile(String),
    #[error("store schema version {found} is newer than supported version {supported}")]
    SchemaTooNew { found: i32, supported: i32 },
    #[error("unrecognized database application_id 0x{0:08x}")]
    InvalidApplicationId(i32),
    #[error("database error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailboxRow {
    pub id: String,
    pub name: String,
    pub role: Option<String>,
    pub parent_id: Option<String>,
    pub sort_order: i64,
    pub total_messages: i64,
    pub unread_server: i64,
    pub unopened_local: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnreadMark {
    UnreadUnopened,
    OpenedStillUnread,
    Read,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadSummary {
    pub thread_id: String,
    pub newest_rid: i64,
    pub newest_email_id: String,
    pub received_at: i64,
    pub from_name: String,
    pub from_addr: String,
    pub subject: String,
    pub preview: String,
    pub message_count: usize,
    pub unread_mark: UnreadMark,
    pub flagged: bool,
    pub has_attachment: bool,
    pub has_note: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredLink {
    pub num: usize,
    pub scheme: String,
    pub host: String,
    pub display_host: String,
    pub is_punycode: bool,
    pub path: String,
    pub full_url: String,
    pub new_for_sender: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadMessage {
    pub rid: i64,
    pub id: String,
    pub blob_id: Option<String>,
    pub thread_id: String,
    pub received_at: i64,
    pub size: i64,
    pub flags: i64,
    pub opened_here: bool,
    pub has_att: bool,
    pub from_name: String,
    pub from_addr: String,
    pub to_display: String,
    pub subject: String,
    pub preview: String,
    pub body_text: Option<String>,
    pub raw_html: Option<String>,
    pub from_html: bool,
    pub blocked_images: i64,
    pub attachments: Vec<AttachmentMeta>,
    pub links: Vec<StoredLink>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadNote {
    pub thread_id: String,
    pub action: String,
    pub model: String,
    pub session_id: String,
    pub created_at: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub duration_ms: i64,
    pub end_status: String,
    pub text: String,
    pub file_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunRecord {
    pub id: i64,
    pub action: String,
    pub thread_id: String,
    pub payload_sha256: String,
    pub model: String,
    pub tools: String,
    pub session_id: String,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub end_status: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cost_usd: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncProgress {
    pub phase: String,
    pub detail: String,
    pub done: usize,
    pub total: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncStatusSummary {
    pub email_state: Option<String>,
    pub mailbox_state: Option<String>,
    pub last_sync_at: Option<i64>,
    pub last_status: Option<String>,
    pub demo_mode: bool,
    pub total_messages: i64,
    pub db_bytes: u64,
    pub schema_version: i32,
    pub requests_today: i64,
    pub bytes_out_today: i64,
    pub bytes_in_today: i64,
    pub recent_runs: Vec<RunRecord>,
}

#[derive(Debug, Clone)]
pub struct EmailIngest<'a> {
    pub id: &'a str,
    pub blob_id: Option<&'a str>,
    pub thread_id: &'a str,
    pub mailbox_ids: &'a [String],
    pub received_at: i64,
    pub size: i64,
    pub flags: i64,
    pub other_kw: Option<&'a str>,
    pub has_att: bool,
    pub from_name: &'a str,
    pub from_addr: &'a str,
    pub to_json: &'a str,
    pub subject: &'a str,
    pub preview: &'a str,
    pub message_id: Option<&'a str>,
    pub in_reply_to: Option<&'a str>,
    pub body_text: Option<&'a str>,
    pub raw_html: Option<&'a str>,
    pub from_html: bool,
    pub blocked_images: usize,
    pub attachments: &'a [AttachmentMeta],
    pub links: &'a [ExtractedLink],
}

const PERF_INDEXES_SQL: &str = r#"
CREATE INDEX IF NOT EXISTS em_thread ON email_mailbox(thread_id);
CREATE INDEX IF NOT EXISTS em_mb_thread_unread ON email_mailbox(mailbox_id, thread_id, unread, rid);
CREATE INDEX IF NOT EXISTS email_from_addr_lower ON email(lower(from_addr), rid);
CREATE INDEX IF NOT EXISTS email_order_desc ON email_order(received_at DESC, rid DESC);
CREATE INDEX IF NOT EXISTS email_unread_order ON email(received_at DESC, rid DESC) WHERE (flags & 1) = 0;
CREATE INDEX IF NOT EXISTS email_flagged_order ON email(received_at DESC, rid DESC) WHERE (flags & 2) != 0;
CREATE INDEX IF NOT EXISTS email_att_order ON email(received_at DESC, rid DESC) WHERE has_att != 0;
"#;

const SCHEMA_V4_SQL: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS mailbox (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  role        TEXT,
  parent_id   TEXT,
  sort_order  INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS email (
  rid          INTEGER PRIMARY KEY AUTOINCREMENT,
  id           TEXT NOT NULL UNIQUE,
  blob_id      TEXT,
  thread_id    TEXT NOT NULL,
  received_at  INTEGER NOT NULL,
  size         INTEGER NOT NULL,
  flags        INTEGER NOT NULL DEFAULT 0,
  has_att      INTEGER NOT NULL DEFAULT 0,
  from_name    TEXT,
  from_addr    TEXT,
  to_json      TEXT,
  subject      TEXT,
  preview      TEXT,
  message_id   TEXT,
  in_reply_to  TEXT,
  other_kw     TEXT
);
CREATE INDEX IF NOT EXISTS email_thread ON email(thread_id, received_at);

CREATE TABLE IF NOT EXISTS email_order (
  rid          INTEGER PRIMARY KEY,
  received_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS email_mailbox (
  mailbox_id   TEXT NOT NULL,
  received_at  INTEGER NOT NULL,
  rid          INTEGER NOT NULL,
  thread_id    TEXT NOT NULL,
  unread       INTEGER NOT NULL,
  PRIMARY KEY (mailbox_id, received_at DESC, rid)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS em_rid ON email_mailbox(rid);

CREATE TABLE IF NOT EXISTS body (
  rid   INTEGER PRIMARY KEY,
  text  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS body_raw (
  rid   INTEGER PRIMARY KEY,
  text  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS body_meta (
  rid             INTEGER PRIMARY KEY,
  from_html       INTEGER NOT NULL DEFAULT 0,
  blocked_images  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS part (
  rid       INTEGER NOT NULL,
  idx       INTEGER NOT NULL,
  part_id   TEXT NOT NULL,
  blob_id   TEXT,
  filename  TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  size      INTEGER NOT NULL,
  PRIMARY KEY (rid, idx)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS link (
  rid            INTEGER NOT NULL,
  num            INTEGER NOT NULL,
  scheme         TEXT NOT NULL,
  host           TEXT NOT NULL,
  display_host   TEXT NOT NULL,
  is_punycode    INTEGER NOT NULL DEFAULT 0,
  path           TEXT NOT NULL,
  full_url       TEXT NOT NULL,
  new_for_sender INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (rid, num)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS sender_host (
  sender_addr TEXT NOT NULL,
  host        TEXT NOT NULL,
  first_rid   INTEGER NOT NULL,
  PRIMARY KEY (sender_addr, host)
) WITHOUT ROWID;

CREATE VIRTUAL TABLE IF NOT EXISTS email_fts USING fts5(
  subject, sender, recipients, body,
  content='', contentless_delete=1,
  tokenize='unicode61 remove_diacritics 2'
);

CREATE TRIGGER IF NOT EXISTS email_order_ai AFTER INSERT ON email BEGIN
  INSERT INTO email_order(rid, received_at) VALUES (new.rid, new.received_at);
END;

DROP TRIGGER IF EXISTS email_order_ad;
CREATE TRIGGER email_order_ad AFTER DELETE ON email BEGIN
  DELETE FROM email_order WHERE rid = old.rid;
  DELETE FROM email_fts WHERE rowid = old.rid;
  DELETE FROM body WHERE rid = old.rid;
  DELETE FROM body_raw WHERE rid = old.rid;
  DELETE FROM body_meta WHERE rid = old.rid;
  DELETE FROM part WHERE rid = old.rid;
  DELETE FROM link WHERE rid = old.rid;
  DELETE FROM email_mailbox WHERE rid = old.rid;
END;

CREATE TRIGGER IF NOT EXISTS email_received_at_immutable BEFORE UPDATE OF received_at ON email BEGIN
  SELECT RAISE(ABORT, 'email.received_at is immutable');
END;

CREATE TABLE IF NOT EXISTS sync_state (
  type   TEXT PRIMARY KEY,
  state  TEXT NOT NULL,
  at     INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS sync_note (
  key    TEXT PRIMARY KEY,
  value  TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS request_log (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  at          INTEGER NOT NULL,
  method      TEXT NOT NULL,
  status      INTEGER NOT NULL,
  bytes_out   INTEGER NOT NULL,
  bytes_in    INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS request_log_at ON request_log(at);

CREATE TABLE IF NOT EXISTS fetch_request (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at INTEGER NOT NULL,
  kind       TEXT NOT NULL,
  email_id   TEXT NOT NULL,
  blob_id    TEXT,
  dest_path  TEXT,
  status     TEXT NOT NULL DEFAULT 'pending',
  result     TEXT,
  error      TEXT
);

CREATE TABLE IF NOT EXISTS opened (
  email_id  TEXT PRIMARY KEY,
  opened_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS run (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  action         TEXT NOT NULL,
  thread_id      TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL,
  model          TEXT NOT NULL,
  tools          TEXT NOT NULL,
  session_id     TEXT NOT NULL DEFAULT '',
  started_at     INTEGER NOT NULL,
  ended_at       INTEGER,
  end_status     TEXT NOT NULL DEFAULT 'running',
  input_tokens   INTEGER NOT NULL DEFAULT 0,
  output_tokens  INTEGER NOT NULL DEFAULT 0,
  cost_usd       REAL
);
CREATE INDEX IF NOT EXISTS run_started ON run(started_at DESC);

CREATE TABLE IF NOT EXISTS note (
  thread_id     TEXT PRIMARY KEY,
  action        TEXT NOT NULL,
  model         TEXT NOT NULL,
  session_id    TEXT NOT NULL,
  created_at    INTEGER NOT NULL,
  input_tokens  INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0,
  duration_ms   INTEGER NOT NULL DEFAULT 0,
  end_status    TEXT NOT NULL,
  text          TEXT NOT NULL,
  file_path     TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS outbox (
  seq        INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at INTEGER NOT NULL,
  op         TEXT NOT NULL,
  status     TEXT NOT NULL DEFAULT 'pending',
  error      TEXT
);

CREATE TABLE IF NOT EXISTS semantic_ir_cache (
  content_sha256  TEXT NOT NULL,
  parser_version  INTEGER NOT NULL,
  request_kind    INTEGER NOT NULL,
  status          INTEGER NOT NULL,
  ir_blob         BLOB NOT NULL,
  PRIMARY KEY (content_sha256, parser_version, request_kind)
) WITHOUT ROWID;
"#;

fn exclude_from_time_machine(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        // Binary plist for `true`: "bplist00\x09\x08..."
        const BPLIST_TRUE: &[u8] = &[
            0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x30, 0x30, 0x09, 0x08, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09,
        ];
        if let (Ok(c_path), Ok(c_attr)) = (
            CString::new(path.as_os_str().as_bytes()),
            CString::new("com.apple.metadata:com_apple_backup_excludeItem"),
        ) {
            unsafe {
                let _ = libc::setxattr(
                    c_path.as_ptr(),
                    c_attr.as_ptr(),
                    BPLIST_TRUE.as_ptr() as *const libc::c_void,
                    BPLIST_TRUE.len(),
                    0,
                    0,
                );
            }
        }
    }
}

fn ensure_private_dir_and_file(path: &Path, create: bool) -> Result<(), StoreError> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !dir.exists() && create {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    if dir.exists() {
        let mode = std::fs::metadata(dir)?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(StoreError::InsecureDirectory(dir.display().to_string()));
        }
    }
    if !path.exists() && create {
        let _f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(path)?;
        exclude_from_time_machine(path);
    }
    if path.exists() {
        let fmode = std::fs::metadata(path)?.permissions().mode() & 0o777;
        if fmode & 0o077 != 0 {
            return Err(StoreError::InsecureFile(path.display().to_string()));
        }
    }
    Ok(())
}

fn check_version_handshake(con: &Connection) -> Result<i32, StoreError> {
    let app_id: i32 = con.query_row("PRAGMA application_id", [], |r| r.get(0))?;
    if app_id != 0 && app_id != APPLICATION_ID {
        return Err(StoreError::InvalidApplicationId(app_id));
    }
    let uv: i32 = con.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if uv > SCHEMA_VERSION {
        return Err(StoreError::SchemaTooNew {
            found: uv,
            supported: SCHEMA_VERSION,
        });
    }
    Ok(uv)
}

fn apply_perf_pragmas(con: &Connection) {
    let _ = con.execute_batch(
        "PRAGMA cache_size = -32768;
         PRAGMA temp_store = MEMORY;",
    );
}

pub struct Store {
    pub con: Connection,
    pub path: PathBuf,
    has_v4_tables: bool,
    has_body_raw: bool,
}

impl Store {
    pub fn has_v4_tables(&self) -> bool {
        self.has_v4_tables
    }

    pub fn open_rw(path: &Path) -> Result<Self, StoreError> {
        ensure_private_dir_and_file(path, true)?;
        let con = Connection::open(path)?;
        con.busy_timeout(std::time::Duration::from_millis(5000))?;
        con.set_prepared_statement_cache_capacity(64);
        let _uv = check_version_handshake(&con)?;
        con.execute_batch(SCHEMA_V4_SQL)?;
        con.execute_batch(PERF_INDEXES_SQL)?;
        apply_perf_pragmas(&con);
        con.pragma_update(None, "application_id", APPLICATION_ID)?;
        con.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        exclude_from_time_machine(path);
        Ok(Self {
            con,
            path: path.to_path_buf(),
            has_v4_tables: true,
            has_body_raw: true,
        })
    }

    pub fn open_ui(path: &Path) -> Result<Self, StoreError> {
        if !path.exists() {
            return Err(StoreError::MissingStore(path.display().to_string()));
        }
        ensure_private_dir_and_file(path, false)?;
        let con = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        con.busy_timeout(std::time::Duration::from_millis(250))?;
        con.set_prepared_statement_cache_capacity(64);
        let uv = check_version_handshake(&con)?;
        let mut has_v4 = uv >= 4;
        if uv == 3 || uv == 4 {
            if con.execute_batch(SCHEMA_V4_SQL).is_ok() {
                let _ = con.pragma_update(None, "user_version", SCHEMA_VERSION);
                has_v4 = true;
            }
        }
        let has_body_raw = con
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS body_raw (rid INTEGER PRIMARY KEY, text TEXT NOT NULL);",
            )
            .is_ok();
        let _ = con.execute_batch(PERF_INDEXES_SQL);
        apply_perf_pragmas(&con);
        Ok(Self {
            con,
            path: path.to_path_buf(),
            has_v4_tables: has_v4,
            has_body_raw,
        })
    }

    /// Strictly read-only open for benchmarking or sandboxed inspection of existing stores (v3 or v4).
    pub fn open_ro(path: &Path) -> Result<Self, StoreError> {
        let con = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        con.busy_timeout(std::time::Duration::from_millis(5000))?;
        con.set_prepared_statement_cache_capacity(64);
        apply_perf_pragmas(&con);
        let uv = check_version_handshake(&con)?;
        let has_opened: bool = con
            .query_row(
                "SELECT count(*) > 0 FROM sqlite_master WHERE type='table' AND name='opened'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(false);
        let has_body_raw: bool = con
            .query_row(
                "SELECT count(*) > 0 FROM sqlite_master WHERE type='table' AND name='body_raw'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(false);
        Ok(Self {
            con,
            path: path.to_path_buf(),
            has_v4_tables: uv >= 4 && has_opened,
            has_body_raw,
        })
    }

    pub fn data_version(&self) -> Result<i64, StoreError> {
        Ok(self.con.query_row("PRAGMA data_version", [], |r| r.get(0))?)
    }

    pub fn set_sync_note(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.con.execute(
            "INSERT INTO sync_note(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_sync_note(&self, key: &str) -> Result<Option<String>, StoreError> {
        if !self.has_v4_tables {
            return Ok(None);
        }
        Ok(self
            .con
            .query_row("SELECT value FROM sync_note WHERE key=?1", [key], |r| r.get(0))
            .optional()?)
    }

    pub fn delete_sync_note(&self, key: &str) -> Result<(), StoreError> {
        self.con.execute("DELETE FROM sync_note WHERE key=?1", [key])?;
        Ok(())
    }

    pub fn get_semantic_ir(
        &self,
        content_sha256: &str,
        parser_version: u32,
        request_kind: RequestKind,
    ) -> Result<Option<(ParseStatus, Option<SemanticEmailIr>)>, StoreError> {
        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.get_semantic_ir_at(content_sha256, parser_version, request_kind, now_epoch)
    }

    pub fn get_semantic_ir_at(
        &self,
        content_sha256: &str,
        parser_version: u32,
        request_kind: RequestKind,
        now_epoch: i64,
    ) -> Result<Option<(ParseStatus, Option<SemanticEmailIr>)>, StoreError> {
        let row: Option<(i64, Option<Vec<u8>>)> = self
            .con
            .prepare_cached(
                "SELECT status, CASE WHEN length(ir_blob) <= ?4 THEN ir_blob ELSE NULL END
                 FROM semantic_ir_cache
                 WHERE content_sha256=?1 AND parser_version=?2 AND request_kind=?3",
            )?
            .query_row(
                params![
                    content_sha256,
                    parser_version as i64,
                    request_kind as i64,
                    MAX_OUTPUT_BYTES as i64
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((status_raw, maybe_blob)) = row else {
            return Ok(None);
        };
        let Some(blob) = maybe_blob else {
            return Ok(None);
        };
        let Ok(status_u8) = u8::try_from(status_raw) else {
            return Ok(None);
        };
        let Some(status) = ParseStatus::from_u8(status_u8) else {
            return Ok(None);
        };
        match status {
            ParseStatus::ParseFailed | ParseStatus::RejectedTooLarge => {
                if blob.is_empty() {
                    return Ok(Some((status, None)));
                }
                if status == ParseStatus::ParseFailed
                    && blob.len() == 16
                    && &blob[..4] == b"BDQ1"
                {
                    let next_retry = i64::from_le_bytes(blob[8..16].try_into().unwrap());
                    if now_epoch < next_retry {
                        return Ok(Some((ParseStatus::ParseFailed, None)));
                    }
                    return Ok(None);
                }
                Ok(None)
            }
            ParseStatus::Ok | ParseStatus::Truncated => {
                let Ok(ir) = decode_ir(&blob) else {
                    return Ok(None);
                };
                if validate_ir(&ir).is_err() {
                    return Ok(None);
                }
                Ok(Some((status, Some(ir))))
            }
        }
    }

    /// Record a transient worker failure (crash/timeout/io) with bounded exponential
    /// backoff before escalating to permanent quarantine for this `parser_version`.
    pub fn record_transient_blastdoor_failure(
        &self,
        content_sha256: &str,
        parser_version: u32,
        request_kind: RequestKind,
        now_epoch: i64,
    ) -> Result<(), StoreError> {
        const BACKOFF_SECS: [i64; 3] = [60, 300, 3600];
        let existing: Option<(i64, Vec<u8>)> = self
            .con
            .prepare_cached(
                "SELECT status, ir_blob FROM semantic_ir_cache
                 WHERE content_sha256=?1 AND parser_version=?2 AND request_kind=?3",
            )?
            .query_row(
                params![content_sha256, parser_version as i64, request_kind as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let prev_attempts = match existing {
            Some((st, ref blob))
                if st == ParseStatus::ParseFailed as i64
                    && blob.len() == 16
                    && &blob[..4] == b"BDQ1" =>
            {
                let next_retry = i64::from_le_bytes(blob[8..16].try_into().unwrap());
                if now_epoch < next_retry {
                    // Cooldown has not elapsed; do not escalate attempts prematurely.
                    return Ok(());
                }
                u32::from_le_bytes(blob[4..8].try_into().unwrap())
            }
            Some((st, ref blob))
                if (st == ParseStatus::ParseFailed as i64
                    || st == ParseStatus::RejectedTooLarge as i64)
                    && blob.is_empty() =>
            {
                return Ok(());
            }
            _ => 0,
        };
        let attempts = prev_attempts.saturating_add(1);
        let blob: Vec<u8> = if (attempts as usize) <= BACKOFF_SECS.len() {
            let delay = BACKOFF_SECS[(attempts as usize) - 1];
            let next_retry = now_epoch.saturating_add(delay);
            let mut b = Vec::with_capacity(16);
            b.extend_from_slice(b"BDQ1");
            b.extend_from_slice(&attempts.to_le_bytes());
            b.extend_from_slice(&next_retry.to_le_bytes());
            b
        } else {
            // Escalate to permanent quarantine for this PARSER_VERSION.
            Vec::new()
        };
        self.con
            .prepare_cached(
                "INSERT INTO semantic_ir_cache(content_sha256, parser_version, request_kind, status, ir_blob)
                 VALUES(?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(content_sha256, parser_version, request_kind) DO UPDATE SET
                   status=excluded.status,
                   ir_blob=excluded.ir_blob",
            )?
            .execute(params![
                content_sha256,
                parser_version as i64,
                request_kind as i64,
                ParseStatus::ParseFailed as i64,
                blob
            ])?;
        Ok(())
    }

    pub fn put_semantic_ir(
        &self,
        content_sha256: &str,
        parser_version: u32,
        request_kind: RequestKind,
        status: ParseStatus,
        ir: Option<&SemanticEmailIr>,
    ) -> Result<(), StoreError> {
        let blob = match (status, ir) {
            (ParseStatus::Ok | ParseStatus::Truncated, Some(ir)) => {
                if validate_ir(ir).is_err() {
                    return Ok(());
                }
                encode_ir(ir).unwrap_or_default()
            }
            (ParseStatus::ParseFailed | ParseStatus::RejectedTooLarge, None) => Vec::new(),
            _ => return Ok(()),
        };
        self.con
            .prepare_cached(
                "INSERT INTO semantic_ir_cache(content_sha256, parser_version, request_kind, status, ir_blob)
                 VALUES(?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(content_sha256, parser_version, request_kind) DO UPDATE SET
                   status=excluded.status,
                   ir_blob=excluded.ir_blob",
            )?
            .execute(params![
                content_sha256,
                parser_version as i64,
                request_kind as i64,
                status as i64,
                blob
            ])?;
        Ok(())
    }

    /// Evict stale parser versions and bound total cached IR rows.
    pub fn prune_semantic_ir_cache(
        &self,
        current_parser_version: u32,
        max_entries: usize,
    ) -> Result<usize, StoreError> {
        let mut deleted = self.con.execute(
            "DELETE FROM semantic_ir_cache WHERE parser_version != ?1",
            [current_parser_version as i64],
        )?;
        let count: i64 = self
            .con
            .query_row("SELECT count(*) FROM semantic_ir_cache", [], |r| r.get(0))?;
        if count as usize > max_entries {
            let excess = (count as usize) - max_entries;
            deleted += self.con.execute(
                "DELETE FROM semantic_ir_cache
                 WHERE (content_sha256, parser_version, request_kind) IN (
                     SELECT content_sha256, parser_version, request_kind
                     FROM semantic_ir_cache
                     LIMIT ?1
                 )",
                [excess as i64],
            )?;
        }
        Ok(deleted)
    }

    #[allow(clippy::type_complexity)]
    pub fn put_mailboxes(
        &self,
        boxes: &[(String, String, Option<String>, Option<String>, i64)],
    ) -> Result<(), StoreError> {
        self.con.execute_batch("SAVEPOINT hx_put_mailboxes")?;
        let res = (|| -> Result<(), StoreError> {
            self.con.execute("DELETE FROM mailbox", [])?;
            let mut st = self.con.prepare_cached(
                "INSERT INTO mailbox(id, name, role, parent_id, sort_order) VALUES(?1, ?2, ?3, ?4, ?5)",
            )?;
            for (id, name, role, parent, sort_order) in boxes {
                let clean_name = sanitize_single_line(name);
                st.execute(params![id, clean_name, role, parent, sort_order])?;
            }
            Ok(())
        })();
        match res {
            Ok(()) => {
                self.con.execute_batch("RELEASE hx_put_mailboxes")?;
                Ok(())
            }
            Err(e) => {
                let _ = self
                    .con
                    .execute_batch("ROLLBACK TO hx_put_mailboxes; RELEASE hx_put_mailboxes");
                Err(e)
            }
        }
    }

    fn write_fts_entry(
        con: &Connection,
        rid: i64,
        subject: &str,
        from_name: &str,
        from_addr: &str,
        to_json: &str,
        body: &str,
    ) -> Result<(), StoreError> {
        let mut recipients = String::new();
        if !to_json.is_empty() && to_json != "[]" {
            if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(to_json) {
                for item in arr {
                    let n = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let e = item.get("email").and_then(|v| v.as_str()).unwrap_or("");
                    if !recipients.is_empty() {
                        recipients.push(' ');
                    }
                    recipients.push_str(&sanitize_single_line(n));
                    recipients.push(' ');
                    recipients.push_str(&sanitize_single_line(e));
                }
            }
        }
        let sender = format!("{} {}", from_name, from_addr);
        let mut st = con.prepare_cached(
            "INSERT INTO email_fts(rowid, subject, sender, recipients, body) VALUES(?1, ?2, ?3, ?4, ?5)",
        )?;
        st.execute(params![rid, subject, sender.trim(), recipients.trim(), body])?;
        Ok(())
    }

    pub fn upsert_email(&self, e: &EmailIngest<'_>) -> Result<i64, StoreError> {
        let existing: Option<(i64, i64, String)> = {
            let mut st = self
                .con
                .prepare_cached("SELECT rid, received_at, thread_id FROM email WHERE id=?1")?;
            st.query_row([e.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .optional()?
        };

        let unread = if e.flags & FLAG_SEEN != 0 { 0 } else { 1 };
        let clean_other_kw = e.other_kw.map(sanitize_single_line);
        if let Some((rid, received_at, thread_id)) = existing {
            self.con
                .prepare_cached("UPDATE email SET flags=?1, other_kw=?2 WHERE rid=?3")?
                .execute(params![e.flags, clean_other_kw, rid])?;
            self.con
                .prepare_cached("DELETE FROM email_mailbox WHERE rid=?1")?
                .execute([rid])?;
            let mut st_mb = self.con.prepare_cached(
                "INSERT INTO email_mailbox(mailbox_id, received_at, rid, thread_id, unread) VALUES(?1, ?2, ?3, ?4, ?5)",
            )?;
            for mb in e.mailbox_ids {
                st_mb.execute(params![mb, received_at, rid, &thread_id, unread])?;
            }
            return Ok(rid);
        }

        let clean_from_name = sanitize_single_line(e.from_name);
        let clean_from_addr = sanitize_single_line(e.from_addr);
        let clean_subj = sanitize_single_line(e.subject);
        let clean_prev = sanitize_single_line(e.preview);
        let clean_to_json = sanitize_single_line(e.to_json);
        let clean_msg_id = e.message_id.map(sanitize_single_line);
        let clean_irt = e.in_reply_to.map(sanitize_single_line);
        let clean_body = e.body_text.map(sanitize_text);

        self.con
            .prepare_cached(
                "INSERT INTO email(id, blob_id, thread_id, received_at, size, flags, has_att, from_name, from_addr, to_json, subject, preview, message_id, in_reply_to, other_kw)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            )?
            .execute(params![
                e.id,
                e.blob_id,
                e.thread_id,
                e.received_at,
                e.size,
                e.flags,
                if e.has_att || !e.attachments.is_empty() { 1 } else { 0 },
                clean_from_name,
                clean_from_addr,
                clean_to_json,
                clean_subj,
                clean_prev,
                clean_msg_id,
                clean_irt,
                clean_other_kw,
            ])?;
        let rid = self.con.last_insert_rowid();

        let mut st_mb = self.con.prepare_cached(
            "INSERT INTO email_mailbox(mailbox_id, received_at, rid, thread_id, unread) VALUES(?1, ?2, ?3, ?4, ?5)",
        )?;
        for mb in e.mailbox_ids {
            st_mb.execute(params![mb, e.received_at, rid, e.thread_id, unread])?;
        }

        if let Some(ref text) = clean_body {
            self.con
                .prepare_cached("INSERT INTO body(rid, text) VALUES(?1, ?2)")?
                .execute(params![rid, text])?;
            self.con
                .prepare_cached("INSERT INTO body_meta(rid, from_html, blocked_images) VALUES(?1, ?2, ?3)")?
                .execute(params![rid, if e.from_html { 1 } else { 0 }, e.blocked_images as i64])?;
        }
        if let Some(raw) = e.raw_html {
            if self.has_body_raw {
                let clean_raw = sanitize_text(raw);
                self.con
                    .prepare_cached("INSERT INTO body_raw(rid, text) VALUES(?1, ?2) ON CONFLICT(rid) DO UPDATE SET text=excluded.text")?
                    .execute(params![rid, clean_raw])?;
            }
        }

        if !e.attachments.is_empty() {
            let mut st_part = self.con.prepare_cached(
                "INSERT INTO part(rid, idx, part_id, blob_id, filename, mime_type, size) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for (idx, att) in e.attachments.iter().enumerate() {
                let safe_name = sanitize_filename(&att.filename);
                let safe_mime = sanitize_single_line(&att.mime_type);
                st_part.execute(params![
                    rid,
                    idx as i64,
                    att.part_id,
                    att.blob_id,
                    safe_name,
                    safe_mime,
                    att.size
                ])?;
            }
        }

        if !e.links.is_empty() {
            let sender_key = clean_from_addr.to_lowercase();
            let mut st_sh_sel = self.con.prepare_cached(
                "SELECT first_rid FROM sender_host WHERE sender_addr=?1 AND host=?2",
            )?;
            let mut st_sender_prev = self.con.prepare_cached(
                "SELECT 1 FROM email WHERE lower(from_addr)=?1 AND rid < ?2 LIMIT 1",
            )?;
            let mut st_sh_ins = self.con.prepare_cached(
                "INSERT OR IGNORE INTO sender_host(sender_addr, host, first_rid) VALUES(?1, ?2, ?3)",
            )?;
            let mut st_link = self.con.prepare_cached(
                "INSERT INTO link(rid, num, scheme, host, display_host, is_punycode, path, full_url, new_for_sender)
                 VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            let mut sender_has_prev: Option<bool> = None;
            for link in e.links {
                let mut is_new = false;
                if !link.host.is_empty() && !sender_key.is_empty() {
                    let seen_before: Option<i64> = st_sh_sel
                        .query_row(params![&sender_key, &link.host], |r| r.get(0))
                        .optional()?;
                    if seen_before.is_none() {
                        let has_prev = match sender_has_prev {
                            Some(v) => v,
                            None => {
                                let v = st_sender_prev
                                    .query_row(params![&sender_key, rid], |r| r.get::<_, i64>(0))
                                    .optional()?
                                    .is_some();
                                sender_has_prev = Some(v);
                                v
                            }
                        };
                        is_new = has_prev;
                        st_sh_ins.execute(params![&sender_key, &link.host, rid])?;
                    }
                }
                st_link.execute(params![
                    rid,
                    link.num as i64,
                    link.scheme,
                    link.host,
                    link.display_host,
                    if link.is_punycode { 1 } else { 0 },
                    link.path,
                    link.full_url,
                    if is_new { 1 } else { 0 },
                ])?;
            }
        }

        Self::write_fts_entry(
            &self.con,
            rid,
            &clean_subj,
            &clean_from_name,
            &clean_from_addr,
            e.to_json,
            clean_body.as_deref().unwrap_or(""),
        )?;

        Ok(rid)
    }

    pub fn delete_email_by_id(&self, id: &str) -> Result<bool, StoreError> {
        let rid: Option<i64> = self
            .con
            .query_row("SELECT rid FROM email WHERE id=?1", [id], |r| r.get(0))
            .optional()?;
        if let Some(r) = rid {
            self.con.execute("DELETE FROM email WHERE rid=?1", [r])?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn default_mailbox_id(&self) -> Result<String, StoreError> {
        let mut st = self.con.prepare_cached(
            "SELECT id FROM mailbox ORDER BY CASE WHEN role='inbox' THEN 0 ELSE 1 END, sort_order, name LIMIT 1",
        )?;
        let id: Option<String> = st.query_row([], |r| r.get(0)).optional()?;
        Ok(id.unwrap_or_else(|| "mb-inbox".to_string()))
    }

    pub fn opened_unread_by_mailbox(&self) -> Result<HashMap<String, i64>, StoreError> {
        let mut opened_unread_map: HashMap<String, i64> = HashMap::new();
        if self.has_v4_tables {
            let mut st_ou = self.con.prepare_cached(
                "SELECT em.mailbox_id, count(*)
                 FROM opened o
                 CROSS JOIN email e ON e.id = o.email_id
                 CROSS JOIN email_mailbox em ON em.rid = e.rid
                 WHERE em.unread = 1
                 GROUP BY em.mailbox_id",
            )?;
            for row in st_ou.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
                let (mb_id, cnt) = row?;
                opened_unread_map.insert(mb_id, cnt);
            }
        }
        Ok(opened_unread_map)
    }

    #[allow(clippy::type_complexity)]
    pub fn list_mailboxes(&self) -> Result<Vec<MailboxRow>, StoreError> {
        let mut st = self.con.prepare_cached(
            "SELECT id, name, role, parent_id, sort_order FROM mailbox ORDER BY sort_order, name",
        )?;
        let raw_boxes: Vec<(String, String, Option<String>, Option<String>, i64)> = st
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut counts_map: HashMap<String, (i64, i64)> = HashMap::with_capacity(raw_boxes.len());
        let mut st_counts = self.con.prepare_cached(
            "SELECT mailbox_id, count(*), coalesce(sum(unread), 0) FROM email_mailbox GROUP BY mailbox_id",
        )?;
        for row in st_counts.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
        })? {
            let (mb_id, total, unread) = row?;
            counts_map.insert(mb_id, (total, unread));
        }

        let opened_unread_map = self.opened_unread_by_mailbox()?;

        let mut out = Vec::with_capacity(raw_boxes.len());
        for (id, name, role, parent_id, sort_order) in raw_boxes {
            let (total_messages, unread_server) = counts_map.get(&id).copied().unwrap_or((0, 0));
            let opened_unread = opened_unread_map.get(&id).copied().unwrap_or(0);
            let unopened_local = (unread_server - opened_unread).max(0);
            out.push(MailboxRow {
                id,
                name,
                role,
                parent_id,
                sort_order,
                total_messages,
                unread_server,
                unopened_local,
            });
        }
        Ok(out)
    }

    pub fn count_mailbox_threads(&self, mailbox_id: &str) -> Result<usize, StoreError> {
        let mut st = self.con.prepare_cached(
            "SELECT count(DISTINCT thread_id) FROM email_mailbox WHERE mailbox_id=?1",
        )?;
        let c: i64 = st.query_row([mailbox_id], |r| r.get(0))?;
        Ok(c as usize)
    }

    pub fn count_unopened_mailbox_threads(&self, mailbox_id: &str) -> Result<usize, StoreError> {
        if self.has_v4_tables {
            let mut st = self.con.prepare_cached(
                "SELECT count(DISTINCT m.thread_id)
                 FROM email_mailbox m
                 JOIN email e ON e.rid = m.rid
                 WHERE m.mailbox_id=?1 AND m.unread=1
                   AND NOT EXISTS (SELECT 1 FROM opened o WHERE o.email_id = e.id)",
            )?;
            let c: i64 = st.query_row([mailbox_id], |r| r.get(0))?;
            Ok(c as usize)
        } else {
            let mut st = self.con.prepare_cached(
                "SELECT count(DISTINCT thread_id) FROM email_mailbox WHERE mailbox_id=?1 AND unread=1",
            )?;
            let c: i64 = st.query_row([mailbox_id], |r| r.get(0))?;
            Ok(c as usize)
        }
    }

    pub fn thread_unread_and_note(&self, mailbox_id: &str, thread_id: &str) -> Result<(UnreadMark, bool), StoreError> {
        let mut any_server_unread = false;
        let mut any_unopened = false;
        if self.has_v4_tables {
            let mut st = self.con.prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM opened o WHERE o.email_id = e.id)
                 FROM email_mailbox m
                 JOIN email e ON e.rid = m.rid
                 WHERE m.mailbox_id=?1 AND m.thread_id=?2 AND m.unread=1",
            )?;
            let mut rows = st.query(params![mailbox_id, thread_id])?;
            while let Some(r) = rows.next()? {
                any_server_unread = true;
                let is_opened: i64 = r.get(0)?;
                if is_opened == 0 {
                    any_unopened = true;
                    break;
                }
            }
        } else {
            let mut st = self.con.prepare_cached(
                "SELECT 1 FROM email_mailbox WHERE mailbox_id=?1 AND thread_id=?2 AND unread=1 LIMIT 1",
            )?;
            if st.query_row(params![mailbox_id, thread_id], |_| Ok(())).optional()?.is_some() {
                any_server_unread = true;
                any_unopened = true;
            }
        }
        let unread_mark = if any_unopened {
            UnreadMark::UnreadUnopened
        } else if any_server_unread {
            UnreadMark::OpenedStillUnread
        } else {
            UnreadMark::Read
        };
        let has_note = if self.has_v4_tables {
            self.con
                .prepare_cached("SELECT 1 FROM note WHERE thread_id=?1 LIMIT 1")?
                .query_row([thread_id], |_| Ok(()))
                .optional()?
                .is_some()
        } else {
            false
        };
        Ok((unread_mark, has_note))
    }

    pub fn list_threads(&self, mailbox_id: &str, limit: usize) -> Result<Vec<ThreadSummary>, StoreError> {
        self.list_threads_filtered(mailbox_id, limit, false)
    }

    pub fn list_threads_filtered(
        &self,
        mailbox_id: &str,
        limit: usize,
        unopened_only: bool,
    ) -> Result<Vec<ThreadSummary>, StoreError> {
        let opened_set: HashSet<String> = if self.has_v4_tables {
            let mut so = self.con.prepare_cached("SELECT email_id FROM opened")?;
            let set = so
                .query_map([], |r| r.get::<_, String>(0))?
                .filter_map(|x| x.ok())
                .collect();
            set
        } else {
            HashSet::new()
        };
        let note_threads: HashSet<String> = if self.has_v4_tables {
            let mut sn = self.con.prepare_cached("SELECT thread_id FROM note")?;
            let set = sn
                .query_map([], |r| r.get::<_, String>(0))?
                .filter_map(|x| x.ok())
                .collect();
            set
        } else {
            HashSet::new()
        };

        let unopened_tids: Option<HashSet<String>> = if unopened_only {
            let mut set = HashSet::new();
            let mut su = self.con.prepare_cached(
                "SELECT m.thread_id, e.id
                 FROM email_mailbox m
                 JOIN email e ON e.rid = m.rid
                 WHERE m.mailbox_id=?1 AND m.unread=1",
            )?;
            let mut urows = su.query([mailbox_id])?;
            while let Some(r) = urows.next()? {
                let tid: String = r.get(0)?;
                let eid: String = r.get(1)?;
                if !opened_set.contains(&eid) {
                    set.insert(tid);
                }
            }
            Some(set)
        } else {
            None
        };

        // Walk email_mailbox in clustered PK order (mailbox_id, received_at DESC, rid) to gather newest `limit` distinct threads!
        let mut st = self.con.prepare_cached(
            "SELECT received_at, rid, thread_id, unread FROM email_mailbox WHERE mailbox_id=?1 ORDER BY received_at DESC, rid ASC",
        )?;
        let mut rows = st.query([mailbox_id])?;
        let mut thread_order: Vec<String> = Vec::with_capacity(limit.min(1024));
        // (newest_rid, newest_ts, any_unread_in_mb)
        let mut thread_head: HashMap<String, (i64, i64, bool)> = HashMap::new();

        while let Some(r) = rows.next()? {
            let ts: i64 = r.get(0)?;
            let rid: i64 = r.get(1)?;
            let tid: String = r.get(2)?;
            let unread: i64 = r.get(3)?;
            if let Some(ref allowed) = unopened_tids {
                if !allowed.contains(&tid) {
                    continue;
                }
            }
            if let Some(entry) = thread_head.get_mut(&tid) {
                if unread != 0 {
                    entry.2 = true;
                }
            } else {
                if thread_order.len() >= limit {
                    break;
                }
                thread_order.push(tid.clone());
                thread_head.insert(tid, (rid, ts, unread != 0));
                if let Some(ref allowed) = unopened_tids {
                    if thread_order.len() >= allowed.len() {
                        break;
                    }
                }
            }
        }
        drop(rows);

        let mut st_email = self.con.prepare_cached(
            "SELECT id, flags, has_att, coalesce(from_name, ''), coalesce(from_addr, ''), coalesce(subject, ''), coalesce(preview, '')
             FROM email WHERE rid=?1",
        )?;
        let mut st_tmsgs = self.con.prepare_cached(
            "SELECT id, flags, has_att FROM email WHERE thread_id=?1",
        )?;
        let mut st_mb_unread = self.con.prepare_cached(
            "SELECT e.id FROM email_mailbox m JOIN email e ON e.rid=m.rid WHERE m.mailbox_id=?1 AND m.thread_id=?2 AND m.unread=1",
        )?;
        let mut st_mb_unread_any = self.con.prepare_cached(
            "SELECT 1 FROM email_mailbox WHERE mailbox_id=?1 AND thread_id=?2 AND unread=1 LIMIT 1",
        )?;

        let mut summaries = Vec::with_capacity(thread_order.len());
        for tid in thread_order {
            let &(newest_rid, received_at, _) = &thread_head[&tid];
            let (newest_email_id, _flags, _has_att, from_name, from_addr, subject, preview): (
                String,
                i64,
                i64,
                String,
                String,
                String,
                String,
            ) = st_email.query_row([newest_rid], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?;

            // Aggregate thread message count, flagged, attachment
            let mut msg_count = 0usize;
            let mut any_flagged = false;
            let mut any_att = false;
            let mut trows = st_tmsgs.query([&tid])?;
            while let Some(tr) = trows.next()? {
                let fl: i64 = tr.get(1)?;
                let ha: i64 = tr.get(2)?;
                msg_count += 1;
                if fl & FLAG_FLAGGED != 0 {
                    any_flagged = true;
                }
                if ha != 0 {
                    any_att = true;
                }
            }
            drop(trows);

            // Membership-level unread vs local opened mark (spec §1 & U9)
            let mut any_server_unread = false;
            let mut any_unopened = false;
            if opened_set.is_empty() {
                if st_mb_unread_any
                    .query_row(params![mailbox_id, &tid], |_| Ok(()))
                    .optional()?
                    .is_some()
                {
                    any_server_unread = true;
                    any_unopened = true;
                }
            } else {
                let mut urows = st_mb_unread.query(params![mailbox_id, &tid])?;
                while let Some(ur) = urows.next()? {
                    let eid: String = ur.get(0)?;
                    any_server_unread = true;
                    if !opened_set.contains(&eid) {
                        any_unopened = true;
                        break;
                    }
                }
                drop(urows);
            }

            let unread_mark = if any_unopened {
                UnreadMark::UnreadUnopened
            } else if any_server_unread {
                UnreadMark::OpenedStillUnread
            } else {
                UnreadMark::Read
            };

            let display_from = if !from_name.is_empty() {
                from_name
            } else {
                from_addr.clone()
            };

            summaries.push(ThreadSummary {
                thread_id: tid.clone(),
                newest_rid,
                newest_email_id,
                received_at,
                from_name: display_from,
                from_addr,
                subject,
                preview,
                message_count: msg_count,
                unread_mark,
                flagged: any_flagged,
                has_attachment: any_att,
                has_note: note_threads.contains(&tid),
            });
        }

        Ok(summaries)
    }

    #[allow(clippy::type_complexity)]
    pub fn load_thread(
        &self,
        thread_id: &str,
    ) -> Result<(Vec<ThreadMessage>, Vec<String>, Option<ThreadNote>), StoreError> {
        let mut st = self.con.prepare_cached(
            "SELECT e.rid, e.id, e.blob_id, e.thread_id, e.received_at, e.size, e.flags, e.has_att,
                    coalesce(e.from_name, ''), coalesce(e.from_addr, ''), coalesce(e.to_json, '[]'),
                    coalesce(e.subject, ''), coalesce(e.preview, ''), b.text
             FROM email e LEFT JOIN body b ON b.rid=e.rid
             WHERE e.thread_id=?1
             ORDER BY e.received_at ASC, e.rid ASC",
        )?;

        let raw_msgs: Vec<(
            i64,
            String,
            Option<String>,
            String,
            i64,
            i64,
            i64,
            i64,
            String,
            String,
            String,
            String,
            String,
            Option<String>,
        )> = st
            .query_map([thread_id], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                    r.get(12)?,
                    r.get(13)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut mb_names_set = Vec::new();
        let mut st_mbs = self.con.prepare_cached(
            "SELECT DISTINCT mb.name FROM email_mailbox em JOIN mailbox mb ON mb.id=em.mailbox_id WHERE em.thread_id=?1 ORDER BY mb.sort_order",
        )?;
        for n in st_mbs
            .query_map([thread_id], |r| r.get::<_, String>(0))?
            .flatten()
        {
            if !mb_names_set.contains(&n) {
                mb_names_set.push(n);
            }
        }

        let mut messages = Vec::with_capacity(raw_msgs.len());
        for (
            rid,
            id,
            blob_id,
            tid,
            received_at,
            size,
            flags,
            has_att,
            from_name,
            from_addr,
            to_json,
            subject,
            preview,
            body_text,
        ) in raw_msgs
        {
            let opened_here = if self.has_v4_tables {
                self.con
                    .prepare_cached("SELECT 1 FROM opened WHERE email_id=?1 LIMIT 1")?
                    .query_row([&id], |_| Ok(()))
                    .optional()
                    .unwrap_or(None)
                    .is_some()
            } else {
                false
            };

            let (from_html, blocked_images) = if self.has_v4_tables {
                self.con
                    .prepare_cached("SELECT from_html != 0, blocked_images FROM body_meta WHERE rid=?1")?
                    .query_row([rid], |r| Ok((r.get(0)?, r.get(1)?)))
                    .optional()?
                    .unwrap_or((false, 0))
            } else {
                (false, 0)
            };

            let raw_html = if self.has_body_raw {
                self.con
                    .prepare_cached("SELECT text FROM body_raw WHERE rid=?1")?
                    .query_row([rid], |r| r.get(0))
                    .optional()?
            } else {
                None
            };

            let attachments = if self.has_v4_tables {
                let mut sp = self.con.prepare_cached(
                    "SELECT part_id, blob_id, filename, mime_type, size FROM part WHERE rid=?1 ORDER BY idx ASC",
                )?;
                let v = sp
                    .query_map([rid], |r| {
                        Ok(AttachmentMeta {
                            part_id: r.get(0)?,
                            blob_id: r.get(1)?,
                            filename: r.get(2)?,
                            mime_type: r.get(3)?,
                            size: r.get(4)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                v
            } else {
                Vec::new()
            };

            let links = if self.has_v4_tables {
                let mut sl = self.con.prepare_cached(
                    "SELECT num, scheme, host, display_host, is_punycode, path, full_url, new_for_sender
                     FROM link WHERE rid=?1 ORDER BY num ASC",
                )?;
                let v = sl
                    .query_map([rid], |r| {
                        Ok(StoredLink {
                            num: r.get::<_, i64>(0)? as usize,
                            scheme: r.get(1)?,
                            host: r.get(2)?,
                            display_host: r.get(3)?,
                            is_punycode: r.get::<_, i64>(4)? != 0,
                            path: r.get(5)?,
                            full_url: r.get(6)?,
                            new_for_sender: r.get::<_, i64>(7)? != 0,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                v
            } else {
                Vec::new()
            };

            let to_display = format_recipients_short(&to_json);

            messages.push(ThreadMessage {
                rid,
                id,
                blob_id,
                thread_id: tid,
                received_at,
                size,
                flags,
                opened_here,
                has_att: has_att != 0 || !attachments.is_empty(),
                from_name,
                from_addr,
                to_display,
                subject,
                preview,
                body_text,
                raw_html,
                from_html,
                blocked_images,
                attachments,
                links,
            });
        }

        let note = if self.has_v4_tables {
            self.con
                .query_row(
                    "SELECT thread_id, action, model, session_id, created_at, input_tokens, output_tokens, duration_ms, end_status, text, file_path
                     FROM note WHERE thread_id=?1",
                    [thread_id],
                    |r| {
                        Ok(ThreadNote {
                            thread_id: r.get(0)?,
                            action: r.get(1)?,
                            model: r.get(2)?,
                            session_id: r.get(3)?,
                            created_at: r.get(4)?,
                            input_tokens: r.get(5)?,
                            output_tokens: r.get(6)?,
                            duration_ms: r.get(7)?,
                            end_status: r.get(8)?,
                            text: r.get(9)?,
                            file_path: r.get(10)?,
                        })
                    },
                )
                .optional()?
        } else {
            None
        };

        Ok((messages, mb_names_set, note))
    }

    pub fn mark_opened(&self, email_id: &str, at: i64) -> Result<(), StoreError> {
        if !self.has_v4_tables {
            return Ok(());
        }
        self.con.execute(
            "INSERT INTO opened(email_id, opened_at) VALUES(?1, ?2) ON CONFLICT(email_id) DO NOTHING",
            params![email_id, at],
        )?;
        Ok(())
    }

    pub fn save_note(&self, note: &ThreadNote) -> Result<(), StoreError> {
        let clean_text = sanitize_text(&note.text);
        self.con.execute(
            "INSERT INTO note(thread_id, action, model, session_id, created_at, input_tokens, output_tokens, duration_ms, end_status, text, file_path)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(thread_id) DO UPDATE SET
               action=excluded.action, model=excluded.model, session_id=excluded.session_id,
               created_at=excluded.created_at, input_tokens=excluded.input_tokens, output_tokens=excluded.output_tokens,
               duration_ms=excluded.duration_ms, end_status=excluded.end_status, text=excluded.text, file_path=excluded.file_path",
            params![
                note.thread_id,
                sanitize_single_line(&note.action),
                sanitize_single_line(&note.model),
                sanitize_single_line(&note.session_id),
                note.created_at,
                note.input_tokens,
                note.output_tokens,
                note.duration_ms,
                sanitize_single_line(&note.end_status),
                clean_text,
                note.file_path,
            ],
        )?;
        Ok(())
    }

    pub fn delete_note(&self, thread_id: &str) -> Result<(), StoreError> {
        if self.has_v4_tables {
            self.con
                .execute("DELETE FROM note WHERE thread_id=?1", [thread_id])?;
        }
        Ok(())
    }

    pub fn insert_run_start(
        &self,
        action: &str,
        thread_id: &str,
        payload_sha256: &str,
        model: &str,
        tools: &str,
        started_at: i64,
    ) -> Result<i64, StoreError> {
        self.con.execute(
            "INSERT INTO run(action, thread_id, payload_sha256, model, tools, started_at, end_status)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, 'running')",
            params![action, thread_id, payload_sha256, model, tools, started_at],
        )?;
        Ok(self.con.last_insert_rowid())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_run(
        &self,
        run_id: i64,
        session_id: &str,
        ended_at: i64,
        end_status: &str,
        input_tokens: i64,
        output_tokens: i64,
        cost_usd: Option<f64>,
    ) -> Result<(), StoreError> {
        self.con.execute(
            "UPDATE run SET session_id=?1, ended_at=?2, end_status=?3, input_tokens=?4, output_tokens=?5, cost_usd=?6 WHERE id=?7",
            params![session_id, ended_at, end_status, input_tokens, output_tokens, cost_usd, run_id],
        )?;
        Ok(())
    }

    pub fn last_run_for_action(&self, action: &str, model: &str) -> Result<Option<RunRecord>, StoreError> {
        if !self.has_v4_tables {
            return Ok(None);
        }
        Ok(self
            .con
            .query_row(
                "SELECT id, action, thread_id, payload_sha256, model, tools, session_id, started_at, ended_at, end_status, input_tokens, output_tokens, cost_usd
                 FROM run WHERE action=?1 AND model=?2 AND ended_at IS NOT NULL
                 ORDER BY id DESC LIMIT 1",
                params![action, model],
                |r| {
                    Ok(RunRecord {
                        id: r.get(0)?,
                        action: r.get(1)?,
                        thread_id: r.get(2)?,
                        payload_sha256: r.get(3)?,
                        model: r.get(4)?,
                        tools: r.get(5)?,
                        session_id: r.get(6)?,
                        started_at: r.get(7)?,
                        ended_at: r.get(8)?,
                        end_status: r.get(9)?,
                        input_tokens: r.get(10)?,
                        output_tokens: r.get(11)?,
                        cost_usd: r.get(12)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn log_request(
        &self,
        at: i64,
        method: &str,
        status: i64,
        bytes_out: i64,
        bytes_in: i64,
        duration_ms: i64,
    ) -> Result<(), StoreError> {
        // Never store URLs or tokens; prune logs older than 30 days
        let cutoff = at - 30 * 86400;
        self.con
            .execute("DELETE FROM request_log WHERE at < ?1", [cutoff])?;
        self.con.execute(
            "INSERT INTO request_log(at, method, status, bytes_out, bytes_in, duration_ms) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![at, sanitize_single_line(method), status, bytes_out, bytes_in, duration_ms],
        )?;
        Ok(())
    }

    pub fn queue_fetch_request(
        &self,
        kind: &str,
        email_id: &str,
        blob_id: Option<&str>,
        dest_path: Option<&str>,
    ) -> Result<i64, StoreError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.con.execute(
            "INSERT INTO fetch_request(created_at, kind, email_id, blob_id, dest_path, status)
             VALUES(?1, ?2, ?3, ?4, ?5, 'pending')",
            params![now, kind, email_id, blob_id, dest_path],
        )?;
        Ok(self.con.last_insert_rowid())
    }

    pub fn sync_status_summary(&self, now: i64) -> Result<SyncStatusSummary, StoreError> {
        let email_row: Option<(String, i64)> = self
            .con
            .query_row(
                "SELECT state, at FROM sync_state WHERE type='Email'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let mailbox_state: Option<String> = self
            .con
            .query_row(
                "SELECT state FROM sync_state WHERE type='Mailbox'",
                [],
                |r| r.get(0),
            )
            .optional()?;

        let last_status = self.get_sync_note("last_status")?;
        let demo_mode = self
            .get_sync_note("demo_mode")?
            .map(|v| v == "1" || v == "true")
            .unwrap_or(email_row.is_none());

        let total_messages: i64 = self
            .con
            .query_row("SELECT count(*) FROM email", [], |r| r.get(0))?;
        let db_bytes = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        let schema_version: i32 = self
            .con
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;

        let day_start = now - (now.rem_euclid(86400));
        let (requests_today, bytes_out_today, bytes_in_today) = if self.has_v4_tables {
            self.con.query_row(
                "SELECT count(*), coalesce(sum(bytes_out), 0), coalesce(sum(bytes_in), 0) FROM request_log WHERE at >= ?1",
                [day_start],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?
        } else {
            (0, 0, 0)
        };

        let recent_runs = if self.has_v4_tables {
            let mut sr = self.con.prepare_cached(
                "SELECT id, action, thread_id, payload_sha256, model, tools, session_id, started_at, ended_at, end_status, input_tokens, output_tokens, cost_usd
                 FROM run ORDER BY id DESC LIMIT 8",
            )?;
            let v = sr
                .query_map([], |r| {
                    Ok(RunRecord {
                        id: r.get(0)?,
                        action: r.get(1)?,
                        thread_id: r.get(2)?,
                        payload_sha256: r.get(3)?,
                        model: r.get(4)?,
                        tools: r.get(5)?,
                        session_id: r.get(6)?,
                        started_at: r.get(7)?,
                        ended_at: r.get(8)?,
                        end_status: r.get(9)?,
                        input_tokens: r.get(10)?,
                        output_tokens: r.get(11)?,
                        cost_usd: r.get(12)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            v
        } else {
            Vec::new()
        };

        Ok(SyncStatusSummary {
            email_state: email_row.as_ref().map(|x| x.0.clone()),
            mailbox_state,
            last_sync_at: email_row.map(|x| x.1),
            last_status,
            demo_mode,
            total_messages,
            db_bytes,
            schema_version,
            requests_today,
            bytes_out_today,
            bytes_in_today,
            recent_runs,
        })
    }

    pub fn backup_into(&self, dest: &Path) -> Result<(), StoreError> {
        ensure_private_dir_and_file(dest, true)?;
        if dest.exists() {
            std::fs::remove_file(dest)?;
        }
        let escaped = dest.to_string_lossy().replace('\'', "''");
        self.con
            .execute(&format!("VACUUM INTO '{}'", escaped), [])?;
        std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o600))?;
        Ok(())
    }

    pub fn reindex(&self) -> Result<(), StoreError> {
        let tx = self.con.unchecked_transaction()?;
        tx.execute("DELETE FROM email_fts", [])?;
        {
            let mut st = tx.prepare(
                "SELECT e.rid, coalesce(e.subject, ''), coalesce(e.from_name, ''), coalesce(e.from_addr, ''), coalesce(e.to_json, '[]'), coalesce(b.text, '')
                 FROM email e LEFT JOIN body b ON b.rid=e.rid",
            )?;
            let rows: Vec<(i64, String, String, String, String, String)> = st
                .query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (rid, subj, fnm, fad, toj, txt) in rows {
                Self::write_fts_entry(&tx, rid, &subj, &fnm, &fad, &toj, &txt)?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

fn format_recipients_short(to_json: &str) -> String {
    if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(to_json) {
        let mut names = Vec::new();
        for item in arr {
            let n = sanitize_single_line(item.get("name").and_then(|v| v.as_str()).unwrap_or(""));
            let e = sanitize_single_line(item.get("email").and_then(|v| v.as_str()).unwrap_or(""));
            if !n.is_empty() {
                names.push(n);
            } else if !e.is_empty() {
                names.push(e);
            }
        }
        if !names.is_empty() {
            return names.join(", ");
        }
    }
    "me".to_string()
}

pub fn default_store_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join("Library/Application Support/hxmail")
}

pub fn default_store_path() -> PathBuf {
    default_store_dir().join("mail.db")
}

pub fn civil_ymd_utc(ts: i64) -> (i64, u32, u32) {
    let z = ts.div_euclid(86400) + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m as u32, d as u32)
}

pub fn format_ymd_utc(ts: i64) -> String {
    let (y, m, d) = civil_ymd_utc(ts);
    if y < 0 {
        format!("-{:04}-{:02}-{:02}", -y, m, d)
    } else {
        format!("{:04}-{:02}-{:02}", y, m, d)
    }
}

pub fn ymd_to_epoch_utc(ymd: &str) -> Option<i64> {
    let parts: Vec<&str> = ymd.trim().split('-').collect();
    if parts.len() != 3 {
        return None;
    }
    let y: i64 = parts[0].parse().ok()?;
    let m: i64 = parts[1].parse().ok()?;
    let d: i64 = parts[2].parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Inverse Howard Hinnant days_from_civil
    let yr = y - if m <= 2 { 1 } else { 0 };
    let era = yr.div_euclid(400);
    let yoe = yr - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_0700_dir_0600_file_and_refuses_newer_schema() {
        let base = std::env::temp_dir().join(format!("hxmail-store-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let db = base.join("mail.db");
        assert!(matches!(
            Store::open_rw(&db),
            Err(StoreError::InsecureDirectory(_))
        ));

        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = Store::open_rw(&db).unwrap();
        let fmode = std::fs::metadata(&db).unwrap().permissions().mode() & 0o777;
        assert_eq!(fmode, 0o600);
        drop(store);

        let raw = Connection::open(&db).unwrap();
        raw.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
        drop(raw);
        assert!(matches!(
            Store::open_rw(&db),
            Err(StoreError::SchemaTooNew { .. })
        ));
        assert!(matches!(
            Store::open_ui(&db),
            Err(StoreError::SchemaTooNew { .. })
        ));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn migrates_draft3_store_and_preserves_rowid_uniqueness_and_triggers() {
        let base = std::env::temp_dir().join(format!("hxmail-mig-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let db = base.join("mail.db");

        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let draft3 = std::fs::read_to_string(root.join("prototypes/store/schema.sql")).unwrap();
        let raw = Connection::open(&db).unwrap();
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o600)).unwrap();
        raw.execute_batch(&draft3).unwrap();
        drop(raw);

        let store = Store::open_rw(&db).unwrap();
        store
            .put_mailboxes(&[(
                "mb-inbox".into(),
                "Inbox".into(),
                Some("inbox".into()),
                None,
                0,
            )])
            .unwrap();
        let rid1 = store
            .upsert_email(&EmailIngest {
                id: "M1",
                blob_id: Some("B1"),
                thread_id: "T1",
                mailbox_ids: &["mb-inbox".into()],
                received_at: 1794500000,
                size: 500,
                flags: 0,
                other_kw: None,
                has_att: false,
                from_name: "Dana",
                from_addr: "dana@example.com",
                to_json: "[]",
                subject: "Alpha invoice",
                preview: "First",
                message_id: None,
                in_reply_to: None,
                body_text: Some("Uniquetokenalpha inside body"),
                raw_html: None,
                from_html: false,
                blocked_images: 0,
                attachments: &[],
                links: &[],
            })
            .unwrap();
        assert!(store.delete_email_by_id("M1").unwrap());
        let rid2 = store
            .upsert_email(&EmailIngest {
                id: "M2",
                blob_id: Some("B2"),
                thread_id: "T2",
                mailbox_ids: &["mb-inbox".into()],
                received_at: 1794500010,
                size: 500,
                flags: FLAG_FLAGGED,
                other_kw: None,
                has_att: false,
                from_name: "Dana",
                from_addr: "dana@example.com",
                to_json: "[]",
                subject: "Beta invoice",
                preview: "Second",
                message_id: None,
                in_reply_to: None,
                body_text: Some("Uniquetokenbeta inside body"),
                raw_html: None,
                from_html: false,
                blocked_images: 0,
                attachments: &[],
                links: &[],
            })
            .unwrap();
        assert!(rid2 > rid1, "deleted email rid must never be reused");
        let threads = store.list_threads("mb-inbox", 50).unwrap();
        assert_eq!(threads.len(), 1);
        assert_eq!(threads[0].unread_mark, UnreadMark::UnreadUnopened);
        assert!(threads[0].flagged);

        store.mark_opened("M2", 1794500020).unwrap();
        let threads2 = store.list_threads("mb-inbox", 50).unwrap();
        assert_eq!(threads2[0].unread_mark, UnreadMark::OpenedStillUnread);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn open_ui_refuses_missing_store_without_creating_0644_file() {
        let base = std::env::temp_dir().join(format!("hxmail-openui-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let db = base.join("missing.db");
        let err = match Store::open_ui(&db) {
            Ok(_) => panic!("open_ui on missing db must fail"),
            Err(e) => e,
        };
        assert!(matches!(err, StoreError::MissingStore(_)));
        assert!(!db.exists(), "open_ui must never create a 0644 file");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn stores_and_migrates_body_raw_and_deletes_on_cascade() {
        let base = std::env::temp_dir().join(format!("hxmail-rawbody-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let db = base.join("mail.db");

        let store = Store::open_rw(&db).unwrap();
        store
            .put_mailboxes(&[("mb-inbox".into(), "Inbox".into(), Some("inbox".into()), None, 0)])
            .unwrap();
        let rid = store
            .upsert_email(&EmailIngest {
                id: "RAW1",
                blob_id: None,
                thread_id: "TRAW1",
                mailbox_ids: &["mb-inbox".into()],
                received_at: 1794500000,
                size: 100,
                flags: 0,
                other_kw: None,
                has_att: false,
                from_name: "Sender",
                from_addr: "s@example.com",
                to_json: "[]",
                subject: "HTML mail",
                preview: "Hello",
                message_id: None,
                in_reply_to: None,
                body_text: Some("Hello"),
                raw_html: Some("<p>Hello\x1b]52;c;abc\x07</p>"),
                from_html: true,
                blocked_images: 0,
                attachments: &[],
                links: &[],
            })
            .unwrap();
        let (msgs, _, _) = store.load_thread("TRAW1").unwrap();
        assert_eq!(msgs[0].raw_html.as_deref(), Some("<p>Hello</p>"));
        assert!(store.delete_email_by_id("RAW1").unwrap());
        let cnt: i64 = store
            .con
            .query_row("SELECT count(*) FROM body_raw WHERE rid=?1", [rid], |r| r.get(0))
            .unwrap();
        assert_eq!(cnt, 0);
        drop(store);

        // Simulate an older v4 store missing body_raw: open_ro must work read-only,
        // and open_ui must migrate body_raw non-destructively.
        let raw_con = Connection::open(&db).unwrap();
        raw_con.execute_batch("DROP TABLE body_raw;").unwrap();
        drop(raw_con);
        let ro_store = Store::open_ro(&db).unwrap();
        assert!(!ro_store.has_body_raw);
        let (ro_msgs, _, _) = ro_store.load_thread("TRAW1").unwrap();
        assert!(ro_msgs.is_empty());
        drop(ro_store);

        let ui_store = Store::open_ui(&db).unwrap();
        assert!(ui_store.has_body_raw);
        let _ = std::fs::remove_dir_all(&base);
    }
}
