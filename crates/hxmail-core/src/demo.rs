use crate::mime::AttachmentMeta;
use crate::sanitize::extract_links;
use crate::store::{EmailIngest, Store, StoreError, FLAG_ANSWERED, FLAG_FLAGGED, FLAG_SEEN};

#[allow(clippy::type_complexity)]
pub fn seed_demo_store(store: &Store, now: i64) -> Result<(), StoreError> {
    store.set_sync_note("demo_mode", "1")?;
    store.set_sync_note(
        "last_status",
        "DEMO / OFFLINE MODE — synthetic fixture mailbox (no Fastmail token configured)",
    )?;
    store.put_mailboxes(&[
        ("mb-inbox".into(), "Inbox".into(), Some("inbox".into()), None, 0),
        ("mb-archive".into(), "Archive".into(), Some("archive".into()), None, 1),
        ("mb-sent".into(), "Sent".into(), Some("sent".into()), None, 2),
        ("mb-drafts".into(), "Drafts".into(), Some("drafts".into()), None, 3),
        ("mb-trash".into(), "Trash".into(), Some("trash".into()), None, 4),
    ])?;

    let samples: &[(&str, &str, &[&str], i64, i64, &str, &str, &str, &str, &[AttachmentMeta], bool, usize)] = &[
        (
            "DEMO-M01",
            "DEMO-T01",
            &["mb-inbox"],
            now - 172_800,
            FLAG_SEEN | FLAG_ANSWERED,
            "Dana Whitfield",
            "dana@whitfield-books.example",
            "Q3 invoice 1182",
            "Please find attached the invoice for the third quarter. Payment terms are 30 days.\n\nBreakdown: https://whitfield-books.example/invoices/1182\n\nDana",
            &[AttachmentMeta {
                part_id: "1".into(),
                blob_id: Some("B-DEMO-1".into()),
                filename: "invoice-1182.pdf".into(),
                mime_type: "application/pdf".into(),
                size: 82_944,
            }],
            false,
            0,
        ),
        (
            "DEMO-M02",
            "DEMO-T01",
            &["mb-inbox", "mb-sent"],
            now - 170_000,
            FLAG_SEEN,
            "me",
            "me@fixture.example",
            "Re: Q3 invoice 1182",
            "Thanks Dana. The VAT line looks off to me: 23% on the hosting item, should that be 21%?",
            &[],
            false,
            0,
        ),
        (
            "DEMO-M03",
            "DEMO-T01",
            &["mb-inbox"],
            now - 1_800,
            FLAG_FLAGGED, // Unread + Flagged!
            "Dana Whitfield",
            "dana@whitfield-books.example",
            "Q3 invoice 1182: corrected totals",
            "Hi,\n\nthe earlier PDF had the old VAT rate. The attached one replaces it, same invoice number. Totals:\n\n    Hosting, Q3            1,200.00\n    Support hours (6)        540.00\n    VAT 21%                  365.40\n    Total                  2,105.40 EUR\n\nYou can check the breakdown here https://whitfield-books.example/invoices/1182/breakdown and pay through the portal https://pay.whitfield-b00ks.example/portal.\nSorry for the confusion.\n\nDana\n\n> On Thu, me wrote:\n> Thanks Dana. The VAT line looks off to me: 23% on the hosting item, should that be 21%?",
            &[AttachmentMeta {
                part_id: "2".into(),
                blob_id: Some("B-DEMO-2".into()),
                filename: "invoice-1182-corrected.pdf".into(),
                mime_type: "application/pdf".into(),
                size: 86_016,
            }],
            true,
            2,
        ),
        (
            "DEMO-M04",
            "DEMO-T02",
            &["mb-inbox"],
            now - 7_200,
            0, // Unread
            "Build Bot",
            "ci@build.example",
            "[infra] arm64 verification & COBOL championship check",
            "Step 14/14 passed on Apple M5 Pro.\n\nHistorical language benchmark preserved: COBOL 1.63 ms key latency, Rust 2.08 ms. Production mail reader linked with zero HTTP/socket dependencies.",
            &[],
            false,
            0,
        ),
        (
            "DEMO-M05",
            "DEMO-T03",
            &["mb-inbox"],
            now - 90_000,
            0, // Will mark opened locally to demonstrate dim ○!
            "Ines Duarte",
            "ines@duarte.example",
            "Draft agenda for the 19th",
            "Three items so far:\n1. Local SQLite WAL + FTS5 storage layout\n2. Read-only Fastmail JMAP token setup via macOS Keychain\n3. Zero-tool Ask Hermes confinement boundary",
            &[],
            false,
            0,
        ),
        (
            "DEMO-M06",
            "DEMO-T04",
            &["mb-inbox"],
            now - 240_000,
            FLAG_SEEN,
            "Kenji Aoki (青木 健二)",
            "kenji@tokyo.example",
            "漢字と結合文字の表示幅テスト — e\u{0301}clair & CJK alignment",
            "こんにちは。ターミナルでの日本語（全角2セル）と結合アクセント文字（e\u{0301}）の折り返し・列揃え検証用スレッドです。\n\nSee https://tokyo.example/spec for details.",
            &[],
            false,
            0,
        ),
        (
            "DEMO-M07",
            "DEMO-T05",
            &["mb-archive"],
            now - 600_000,
            FLAG_SEEN,
            "Marta Kowalczyk",
            "marta@offsite.example",
            "Lisbon offsite, rooms",
            "I have a hold on six rooms near Cais do Sodre until Friday noon. Archived synthetic thread for offline mailbox switching.",
            &[],
            false,
            0,
        ),
    ];

    for (id, tid, mbs, ts, flags, fnm, fad, subj, body, atts, from_html, blocked_imgs) in samples {
        let links = extract_links(body);
        let mb_vec: Vec<String> = mbs.iter().map(|s| (*s).to_string()).collect();
        let prev: String = body.lines().next().unwrap_or("").chars().take(160).collect();
        store.upsert_email(&EmailIngest {
            id,
            blob_id: Some(&format!("BLOB-{}", id)),
            thread_id: tid,
            mailbox_ids: &mb_vec,
            received_at: *ts,
            size: body.len() as i64 + 512,
            flags: *flags,
            other_kw: None,
            has_att: !atts.is_empty(),
            from_name: fnm,
            from_addr: fad,
            to_json: r#"[{"name":"me","email":"me@fixture.example"}]"#,
            subject: subj,
            preview: &prev,
            message_id: Some(&format!("{}@demo.hxmail", id)),
            in_reply_to: None,
            body_text: Some(body),
            raw_html: None,
            from_html: *from_html,
            blocked_images: *blocked_imgs,
            attachments: atts,
            links: &links,
        })?;
    }

    // Mark DEMO-M05 opened locally so Inbox displays both `●` (unread+unopened) and `○` (opened, still unread on server)
    store.mark_opened("DEMO-M05", now - 3_600)?;
    Ok(())
}
