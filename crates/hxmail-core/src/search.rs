use crate::store::{ymd_to_epoch_utc, Store, StoreError, UnreadMark, FLAG_FLAGGED, FLAG_SEEN};
use rusqlite::types::Value;
use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchQuery {
    pub raw: String,
    pub terms: Vec<String>,
    pub phrases: Vec<String>,
    pub excluded_terms: Vec<String>,
    pub from: Vec<String>,
    pub to: Vec<String>,
    pub subject: Vec<String>,
    pub mailbox_name: Option<String>,
    pub before_ts: Option<i64>,
    pub after_ts: Option<i64>,
    pub unread_only: bool,
    pub unopened_only: bool,
    pub flagged_only: bool,
    pub has_attachment: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub rid: i64,
    pub email_id: String,
    pub thread_id: String,
    pub received_at: i64,
    pub from_name: String,
    pub from_addr: String,
    pub subject: String,
    pub preview: String,
    pub unread_mark: UnreadMark,
    pub flagged: bool,
    pub has_attachment: bool,
    pub has_note: bool,
    pub thread_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchOutcome {
    pub hits: Vec<SearchHit>,
    pub total_matches: usize,
    pub elapsed_ms: f64,
}

fn tokenize_query(raw: &str) -> Vec<(String, bool)> {
    // Returns (token, was_quoted)
    let chars: Vec<char> = raw.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        if chars[i] == '"' {
            i += 1;
            let start = i;
            while i < chars.len() && chars[i] != '"' {
                i += 1;
            }
            let phrase: String = chars[start..i].iter().collect();
            if i < chars.len() && chars[i] == '"' {
                i += 1;
            }
            if !phrase.is_empty() {
                out.push((phrase, true));
            }
            continue;
        }
        let start = i;
        let mut cur = String::new();
        while i < chars.len() && !chars[i].is_whitespace() {
            if chars[i] == '"' {
                // e.g. in:"All Mail"
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    cur.push(chars[i]);
                    i += 1;
                }
                if i < chars.len() && chars[i] == '"' {
                    i += 1;
                }
            } else {
                cur.push(chars[i]);
                i += 1;
            }
        }
        let _ = start;
        if !cur.is_empty() {
            out.push((cur, false));
        }
    }
    out
}

pub fn parse_search_query(raw: &str) -> SearchQuery {
    let mut q = SearchQuery {
        raw: raw.trim().to_string(),
        ..Default::default()
    };
    for (tok, quoted) in tokenize_query(raw) {
        if quoted {
            q.phrases.push(tok);
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        if let Some(val) = tok.strip_prefix("from:").or_else(|| tok.strip_prefix("FROM:")) {
            if !val.is_empty() {
                q.from.push(val.to_string());
            }
        } else if let Some(val) = tok.strip_prefix("to:").or_else(|| tok.strip_prefix("TO:")) {
            if !val.is_empty() {
                q.to.push(val.to_string());
            }
        } else if let Some(val) = tok
            .strip_prefix("subject:")
            .or_else(|| tok.strip_prefix("SUBJECT:"))
        {
            if !val.is_empty() {
                q.subject.push(val.to_string());
            }
        } else if let Some(val) = tok.strip_prefix("in:").or_else(|| tok.strip_prefix("IN:")) {
            if !val.is_empty() {
                q.mailbox_name = Some(val.to_string());
            }
        } else if let Some(val) = tok.strip_prefix("before:").or_else(|| tok.strip_prefix("BEFORE:")) {
            q.before_ts = ymd_to_epoch_utc(val);
        } else if let Some(val) = tok.strip_prefix("after:").or_else(|| tok.strip_prefix("AFTER:")) {
            q.after_ts = ymd_to_epoch_utc(val);
        } else if lower == "is:unread" {
            q.unread_only = true;
        } else if lower == "is:unopened" {
            q.unopened_only = true;
        } else if lower == "is:flagged" || lower == "is:starred" {
            q.flagged_only = true;
        } else if lower == "has:attachment" || lower == "has:att" {
            q.has_attachment = true;
        } else if let Some(neg) = tok.strip_prefix('-') {
            if !neg.is_empty() {
                q.excluded_terms.push(neg.to_string());
            }
        } else {
            q.terms.push(tok);
        }
    }
    q
}

fn quote_fts_token(s: &str) -> String {
    if let Some(stem) = s.strip_suffix('*') {
        let clean: String = stem.chars().filter(|&c| c != '"' && !c.is_control()).collect();
        if !clean.is_empty() {
            return format!("\"{}\"*", clean);
        }
    }
    let clean: String = s.chars().filter(|&c| c != '"' && !c.is_control()).collect();
    format!("\"{}\"", clean)
}

fn build_fts_match_expr(q: &SearchQuery) -> Option<String> {
    let mut pos_parts = Vec::new();
    for t in &q.terms {
        let qt = quote_fts_token(t);
        if qt != "\"\"" {
            pos_parts.push(qt);
        }
    }
    for p in &q.phrases {
        let qp = quote_fts_token(p);
        if qp != "\"\"" {
            pos_parts.push(qp);
        }
    }
    for f in &q.from {
        let qf = quote_fts_token(f);
        if qf != "\"\"" {
            pos_parts.push(format!("sender:{}", qf));
        }
    }
    for t in &q.to {
        let qt = quote_fts_token(t);
        if qt != "\"\"" {
            pos_parts.push(format!("recipients:{}", qt));
        }
    }
    for s in &q.subject {
        let qs = quote_fts_token(s);
        if qs != "\"\"" {
            pos_parts.push(format!("subject:{}", qs));
        }
    }
    if pos_parts.is_empty() {
        return None;
    }
    let mut expr = pos_parts.join(" AND ");
    for neg in &q.excluded_terms {
        let qn = quote_fts_token(neg);
        if qn != "\"\"" {
            expr.push_str(&format!(" NOT {}", qn));
        }
    }
    Some(expr)
}

pub fn execute_search(store: &Store, raw: &str, limit: usize) -> Result<SearchOutcome, StoreError> {
    let t0 = Instant::now();
    let q = parse_search_query(raw);
    if q.raw.is_empty() {
        return Ok(SearchOutcome {
            hits: Vec::new(),
            total_matches: 0,
            elapsed_ms: 0.0,
        });
    }

    let fts_expr = build_fts_match_expr(&q);
    let has_v4 = store.has_v4_tables();

    let needs_email_filter = q.unread_only
        || q.unopened_only
        || q.flagged_only
        || q.has_attachment
        || q.mailbox_name.is_some()
        || (fts_expr.is_none() && !q.excluded_terms.is_empty());

    let use_email_direct = fts_expr.is_none()
        && (q.unread_only || q.unopened_only || q.flagged_only || q.has_attachment);
    let alias = if use_email_direct { "e" } else { "o" };

    let mut params_vec: Vec<Value> = Vec::new();
    let mut where_clauses: Vec<String> = Vec::new();

    let from_sql = if let Some(ref expr) = fts_expr {
        params_vec.push(Value::Text(expr.clone()));
        where_clauses.push(format!("email_fts MATCH ?{}", params_vec.len()));
        if needs_email_filter {
            "FROM email_fts f JOIN email_order o ON o.rid = f.rowid JOIN email e ON e.rid = o.rid"
        } else {
            // Fast path (E2 Candidate A): narrow email_order join only!
            "FROM email_fts f JOIN email_order o ON o.rid = f.rowid"
        }
    } else if use_email_direct {
        "FROM email e"
    } else {
        "FROM email_order o JOIN email e ON e.rid = o.rid"
    };

    if let Some(after) = q.after_ts {
        params_vec.push(Value::Integer(after));
        where_clauses.push(format!("{alias}.received_at >= ?{}", params_vec.len()));
    }
    if let Some(before) = q.before_ts {
        params_vec.push(Value::Integer(before));
        where_clauses.push(format!("{alias}.received_at < ?{}", params_vec.len()));
    }
    if q.unread_only {
        where_clauses.push("(e.flags & 1) = 0".to_string());
    }
    if q.unopened_only {
        if has_v4 {
            where_clauses.push(
                "(e.flags & 1) = 0 AND NOT EXISTS (SELECT 1 FROM opened op WHERE op.email_id = e.id)"
                    .to_string(),
            );
        } else {
            where_clauses.push("(e.flags & 1) = 0".to_string());
        }
    }
    if q.flagged_only {
        where_clauses.push("(e.flags & 2) != 0".to_string());
    }
    if q.has_attachment {
        where_clauses.push("e.has_att != 0".to_string());
    }
    if let Some(ref mb_name) = q.mailbox_name {
        params_vec.push(Value::Text(mb_name.clone()));
        let idx = params_vec.len();
        where_clauses.push(format!(
            "EXISTS (SELECT 1 FROM email_mailbox em JOIN mailbox mb ON mb.id = em.mailbox_id WHERE em.rid = {alias}.rid AND (lower(mb.name) = lower(?{idx}) OR lower(coalesce(mb.role, '')) = lower(?{idx})))"
        ));
    }
    if fts_expr.is_none() {
        for neg in &q.excluded_terms {
            params_vec.push(Value::Text(format!("%{}%", neg)));
            let idx = params_vec.len();
            where_clauses.push(format!(
                "coalesce(e.subject, '') NOT LIKE ?{idx} AND coalesce(e.preview, '') NOT LIKE ?{idx}"
            ));
        }
    }

    let where_sql = if where_clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", where_clauses.join(" AND "))
    };

    let count_sql = if fts_expr.is_some()
        && !needs_email_filter
        && q.after_ts.is_none()
        && q.before_ts.is_none()
    {
        "SELECT count(*) FROM email_fts WHERE email_fts MATCH ?1".to_string()
    } else {
        format!("SELECT count(*) {} {}", from_sql, where_sql)
    };
    let total_matches: i64 = {
        let mut st_cnt = store.con.prepare_cached(&count_sql)?;
        st_cnt.query_row(rusqlite::params_from_iter(params_vec.iter()), |r| r.get(0))?
    };

    let mut page_params = params_vec;
    page_params.push(Value::Integer(limit as i64));
    let opened_expr = if has_v4 {
        "EXISTS (SELECT 1 FROM opened op WHERE op.email_id = e.id)"
    } else {
        "0"
    };
    let note_expr = if has_v4 {
        "EXISTS (SELECT 1 FROM note nt WHERE nt.thread_id = e.thread_id)"
    } else {
        "0"
    };
    let page_sql = format!(
        "WITH page AS (
            SELECT {alias}.rid AS rid {from_sql} {where_sql} ORDER BY {alias}.received_at DESC, {alias}.rid DESC LIMIT ?{lim_idx}
        )
        SELECT e.rid, e.id, e.thread_id, e.received_at, e.flags, e.has_att,
               coalesce(e.from_name, ''), coalesce(e.from_addr, ''),
               coalesce(e.subject, ''), coalesce(e.preview, ''),
               (SELECT count(*) FROM email t WHERE t.thread_id = e.thread_id),
               {opened_expr},
               {note_expr}
        FROM page p
        JOIN email e ON e.rid = p.rid
        ORDER BY e.received_at DESC, e.rid DESC",
        lim_idx = page_params.len()
    );

    let mut st_page = store.con.prepare_cached(&page_sql)?;
    let hits = st_page
        .query_map(rusqlite::params_from_iter(page_params.iter()), |r| {
            let rid: i64 = r.get(0)?;
            let email_id: String = r.get(1)?;
            let thread_id: String = r.get(2)?;
            let received_at: i64 = r.get(3)?;
            let flags: i64 = r.get(4)?;
            let has_att: i64 = r.get(5)?;
            let from_name: String = r.get(6)?;
            let from_addr: String = r.get(7)?;
            let subject: String = r.get(8)?;
            let preview: String = r.get(9)?;
            let tc: i64 = r.get(10)?;
            let is_opened: i64 = r.get(11)?;
            let has_note: i64 = r.get(12)?;

            let unread_mark = if flags & FLAG_SEEN == 0 {
                if is_opened != 0 {
                    UnreadMark::OpenedStillUnread
                } else {
                    UnreadMark::UnreadUnopened
                }
            } else {
                UnreadMark::Read
            };
            Ok(SearchHit {
                rid,
                email_id,
                thread_id,
                received_at,
                from_name: if !from_name.is_empty() {
                    from_name
                } else {
                    from_addr.clone()
                },
                from_addr,
                subject,
                preview,
                unread_mark,
                flagged: flags & FLAG_FLAGGED != 0,
                has_attachment: has_att != 0,
                has_note: has_note != 0,
                thread_count: tc.max(1) as usize,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    Ok(SearchOutcome {
        hits,
        total_matches: total_matches as usize,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::EmailIngest;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn parses_all_documented_search_operators() {
        let q = parse_search_query(
            r#"invoice "corrected totals" -draft from:dana in:"All Mail" after:2026-11-01 before:2026-11-15 is:unread is:flagged has:attachment"#,
        );
        assert_eq!(q.terms, vec!["invoice"]);
        assert_eq!(q.phrases, vec!["corrected totals"]);
        assert_eq!(q.excluded_terms, vec!["draft"]);
        assert_eq!(q.from, vec!["dana"]);
        assert_eq!(q.mailbox_name.as_deref(), Some("All Mail"));
        assert!(q.after_ts.is_some());
        assert!(q.before_ts.is_some());
        assert!(q.unread_only);
        assert!(q.flagged_only);
        assert!(q.has_attachment);
    }

    #[test]
    fn executes_date_ordered_fts_and_filter_queries_accurately() {
        let base = std::env::temp_dir().join(format!("hxmail-search-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = Store::open_rw(&base.join("mail.db")).unwrap();
        store
            .put_mailboxes(&[(
                "mb-inbox".into(),
                "Inbox".into(),
                Some("inbox".into()),
                None,
                0,
            )])
            .unwrap();
        store
            .upsert_email(&EmailIngest {
                id: "E1",
                blob_id: None,
                thread_id: "T1",
                mailbox_ids: &["mb-inbox".into()],
                received_at: 1793500000, // 2026-11-01
                size: 100,
                flags: FLAG_SEEN,
                other_kw: None,
                has_att: true,
                from_name: "Dana Whitfield",
                from_addr: "dana@whitfield.example",
                to_json: "[]",
                subject: "Q3 invoice 1182",
                preview: "Old VAT",
                message_id: None,
                in_reply_to: None,
                body_text: Some("Please find attached the invoice."),
                raw_html: None,
                from_html: false,
                blocked_images: 0,
                attachments: &[],
                links: &[],
            })
            .unwrap();
        store
            .upsert_email(&EmailIngest {
                id: "E2",
                blob_id: None,
                thread_id: "T1",
                mailbox_ids: &["mb-inbox".into()],
                received_at: 1794600000, // 2026-11-13
                size: 100,
                flags: 0,
                other_kw: None,
                has_att: true,
                from_name: "Dana Whitfield",
                from_addr: "dana@whitfield.example",
                to_json: "[]",
                subject: "Q3 invoice 1182: corrected totals",
                preview: "New VAT",
                message_id: None,
                in_reply_to: None,
                body_text: Some("The corrected invoice replaces the earlier draft."),
                raw_html: None,
                from_html: false,
                blocked_images: 0,
                attachments: &[],
                links: &[],
            })
            .unwrap();

        let res = execute_search(&store, "invoice from:dana", 50).unwrap();
        assert_eq!(res.total_matches, 2);
        assert_eq!(res.hits[0].email_id, "E2", "newest must come first");
        assert_eq!(res.hits[1].email_id, "E1");

        let res_unread = execute_search(&store, "invoice is:unread", 50).unwrap();
        assert_eq!(res_unread.total_matches, 1);
        assert_eq!(res_unread.hits[0].email_id, "E2");

        let res_neg = execute_search(&store, "invoice -draft", 50).unwrap();
        assert_eq!(res_neg.total_matches, 1);
        assert_eq!(res_neg.hits[0].email_id, "E1");

        let res_subj = execute_search(&store, "subject:totals", 50).unwrap();
        assert_eq!(res_subj.total_matches, 1);
        assert_eq!(res_subj.hits[0].email_id, "E2");
        let res_subj_body_only = execute_search(&store, "subject:draft", 50).unwrap();
        assert_eq!(res_subj_body_only.total_matches, 0);

        let _ = std::fs::remove_dir_all(&base);
    }
}
