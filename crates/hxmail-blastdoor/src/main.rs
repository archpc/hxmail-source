use hxmail_core::blastdoor::sandbox::{apply_rlimits, enter_sandbox, scrub_fds};
use hxmail_core::blastdoor::{
    decode_jmap_body_payload, encode_response, encoded_attachment_size, encoded_ir_size,
    encoded_link_size, sha256_bytes, ParseStatus, RequestKind, SemanticEmailIr, WorkerResponse,
    MAX_ATTACHMENTS, MAX_DISPLAY_BYTES, MAX_IPC_FRAME_BYTES, MAX_LINKS, MAX_OUTPUT_BYTES,
    PARSER_VERSION, PROTOCOL_VERSION, READY_BANNER, REQUEST_MAGIC, RESPONSE_HEADER_OVERHEAD,
    RESPONSE_MAGIC,
};
use hxmail_core::mime::{
    format_safe_headers, html_to_text, ingest_jmap_body, looks_like_html, parse_rfc5322,
    AttachmentMeta,
};
use hxmail_core::sanitize::{extract_links, sanitize_text, ExtractedLink};
use std::io::{self, Read, Write};

fn read_request<R: Read>(r: &mut R) -> io::Result<Option<(u64, RequestKind, Vec<u8>)>> {
    let mut hdr = [0u8; 17];
    match r.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let magic = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    if magic != REQUEST_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad request magic"));
    }
    let req_id = u64::from_le_bytes(hdr[4..12].try_into().unwrap());
    let kind = RequestKind::from_u8(hdr[12])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad request kind"))?;
    let len = u32::from_le_bytes(hdr[13..17].try_into().unwrap()) as usize;
    if len > MAX_IPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request payload exceeds MAX_IPC_FRAME_BYTES",
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    Ok(Some((req_id, kind, payload)))
}

fn cap_str_to(s: String, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

fn cap_text(s: String) -> (String, bool) {
    cap_str_to(s, MAX_DISPLAY_BYTES)
}

fn bound_links(links: Vec<ExtractedLink>) -> (Vec<ExtractedLink>, bool) {
    let mut trunc = links.len() > MAX_LINKS;
    let mut out = Vec::with_capacity(links.len().min(MAX_LINKS));
    for l in links.into_iter().take(MAX_LINKS) {
        if l.scheme.len() > 64 || l.host.len() > 1024 || l.display_host.len() > 1024 {
            trunc = true;
            continue;
        }
        if l.path.len() > 4096 || l.full_url.len() > 8192 {
            trunc = true;
            continue;
        }
        // Preserve original l.num so inline [n] markers in display_text never
        // alias a different URL in the link table.
        out.push(l);
    }
    (out, trunc)
}

fn bound_attachments(atts: Vec<AttachmentMeta>) -> (Vec<AttachmentMeta>, bool) {
    let mut trunc = atts.len() > MAX_ATTACHMENTS;
    let mut out = Vec::with_capacity(atts.len().min(MAX_ATTACHMENTS));
    for mut a in atts.into_iter().take(MAX_ATTACHMENTS) {
        let (pid, t1) = cap_str_to(a.part_id, 1024);
        let (fname, t2) = cap_str_to(a.filename, 1024);
        let (mtype, t3) = cap_str_to(a.mime_type, 512);
        a.part_id = pid;
        a.filename = fname;
        a.mime_type = mtype;
        if let Some(bid) = a.blob_id {
            let (b, t4) = cap_str_to(bid, 1024);
            a.blob_id = Some(b);
            trunc |= t4;
        }
        trunc |= t1 | t2 | t3;
        out.push(a);
    }
    (out, trunc)
}

fn handle_request(req_id: u64, kind: RequestKind, payload: Vec<u8>) -> WorkerResponse {
    let content_sha256 = sha256_bytes(&payload);
    match kind {
        RequestKind::ParseHtml => {
            let raw = String::from_utf8_lossy(&payload);
            let (display_text, blocked_remote_images, links) = html_to_text(&raw);
            let (display_text, t1) = cap_text(display_text);
            let (links, t2) = bound_links(links);
            let raw_sanitized = cap_text(sanitize_text(&raw)).0;
            WorkerResponse {
                protocol_version: PROTOCOL_VERSION,
                parser_version: PARSER_VERSION,
                request_id: req_id,
                content_sha256,
                status: if t1 || t2 {
                    ParseStatus::Truncated
                } else {
                    ParseStatus::Ok
                },
                ir: Some(SemanticEmailIr {
                    display_text,
                    raw_html_sanitized: Some(raw_sanitized),
                    headers_formatted: None,
                    from_html: true,
                    blocked_remote_images,
                    links,
                    attachments: Vec::new(),
                }),
            }
        }
        RequestKind::ParsePlain => {
            let raw = String::from_utf8_lossy(&payload);
            if looks_like_html(&raw) {
                let (display_text, blocked_remote_images, links) = html_to_text(&raw);
                let (display_text, t1) = cap_text(display_text);
                let (links, t2) = bound_links(links);
                let raw_sanitized = cap_text(sanitize_text(&raw)).0;
                WorkerResponse {
                    protocol_version: PROTOCOL_VERSION,
                    parser_version: PARSER_VERSION,
                    request_id: req_id,
                    content_sha256,
                    status: if t1 || t2 {
                        ParseStatus::Truncated
                    } else {
                        ParseStatus::Ok
                    },
                    ir: Some(SemanticEmailIr {
                        display_text,
                        raw_html_sanitized: Some(raw_sanitized),
                        headers_formatted: None,
                        from_html: true,
                        blocked_remote_images,
                        links,
                        attachments: Vec::new(),
                    }),
                }
            } else {
                let clean = sanitize_text(&raw);
                let (display_text, t1) = cap_text(clean);
                let (links, t2) = bound_links(extract_links(&display_text));
                WorkerResponse {
                    protocol_version: PROTOCOL_VERSION,
                    parser_version: PARSER_VERSION,
                    request_id: req_id,
                    content_sha256,
                    status: if t1 || t2 {
                        ParseStatus::Truncated
                    } else {
                        ParseStatus::Ok
                    },
                    ir: Some(SemanticEmailIr {
                        display_text,
                        raw_html_sanitized: None,
                        headers_formatted: None,
                        from_html: false,
                        blocked_remote_images: 0,
                        links,
                        attachments: Vec::new(),
                    }),
                }
            }
        }
        RequestKind::ParseRfc5322 => {
            let headers_formatted = cap_str_to(format_safe_headers(&payload), 128 * 1024).0;
            let parsed = parse_rfc5322(&payload);
            if parsed.parse_failed {
                return WorkerResponse {
                    protocol_version: PROTOCOL_VERSION,
                    parser_version: PARSER_VERSION,
                    request_id: req_id,
                    content_sha256,
                    status: ParseStatus::ParseFailed,
                    ir: None,
                };
            }
            let (display_text, t1) = cap_text(parsed.display_text);
            let (links, t2) = bound_links(parsed.links);
            let (attachments, t3) = bound_attachments(parsed.attachments);
            WorkerResponse {
                protocol_version: PROTOCOL_VERSION,
                parser_version: PARSER_VERSION,
                request_id: req_id,
                content_sha256,
                status: if t1 || t2 || t3 {
                    ParseStatus::Truncated
                } else {
                    ParseStatus::Ok
                },
                ir: Some(SemanticEmailIr {
                    display_text,
                    raw_html_sanitized: parsed.raw_html.map(|r| cap_text(r).0),
                    headers_formatted: Some(headers_formatted),
                    from_html: parsed.from_html,
                    blocked_remote_images: parsed.blocked_remote_images,
                    links,
                    attachments,
                }),
            }
        }
        RequestKind::ParseJmapBody => {
            let Ok((plain_parts, html_parts, attachments)) = decode_jmap_body_payload(&payload) else {
                return WorkerResponse {
                    protocol_version: PROTOCOL_VERSION,
                    parser_version: PARSER_VERSION,
                    request_id: req_id,
                    content_sha256,
                    status: ParseStatus::ParseFailed,
                    ir: None,
                };
            };
            let parsed = ingest_jmap_body(&plain_parts, &html_parts, attachments);
            let (display_text, t1) = cap_text(parsed.display_text);
            let (links, t2) = bound_links(parsed.links);
            let (attachments, t3) = bound_attachments(parsed.attachments);
            WorkerResponse {
                protocol_version: PROTOCOL_VERSION,
                parser_version: PARSER_VERSION,
                request_id: req_id,
                content_sha256,
                status: if t1 || t2 || t3 {
                    ParseStatus::Truncated
                } else {
                    ParseStatus::Ok
                },
                ir: Some(SemanticEmailIr {
                    display_text,
                    raw_html_sanitized: parsed.raw_html.map(|r| cap_text(r).0),
                    headers_formatted: None,
                    from_html: parsed.from_html,
                    blocked_remote_images: parsed.blocked_remote_images,
                    links,
                    attachments,
                }),
            }
        }
    }
}

fn fit_ir_to_output_budget(resp: &mut WorkerResponse) {
    let Some(ir) = resp.ir.as_mut() else {
        return;
    };
    let mut total = RESPONSE_HEADER_OVERHEAD.saturating_add(encoded_ir_size(ir));
    if total <= MAX_OUTPUT_BYTES {
        return;
    }
    let mut truncated = false;
    // Drop optional raw_html_sanitized first so display_text and links stay intact.
    if let Some(raw) = ir.raw_html_sanitized.take() {
        total = total.saturating_sub(4 + raw.len());
        truncated = true;
    }
    while total > MAX_OUTPUT_BYTES {
        if let Some(l) = ir.links.pop() {
            total = total.saturating_sub(encoded_link_size(&l));
            truncated = true;
        } else if let Some(a) = ir.attachments.pop() {
            total = total.saturating_sub(encoded_attachment_size(&a));
            truncated = true;
        } else {
            break;
        }
    }
    if truncated && resp.status == ParseStatus::Ok {
        resp.status = ParseStatus::Truncated;
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| std::process::abort()));
    if let Err(e) = scrub_fds() {
        eprintln!("hxmail-blastdoor fd scrub failed: {e}");
        std::process::exit(1);
    }
    if let Err(e) = apply_rlimits() {
        eprintln!("hxmail-blastdoor rlimit failed: {e}");
        std::process::exit(2);
    }
    if let Err(e) = enter_sandbox() {
        eprintln!("hxmail-blastdoor sandbox_init failed: {e}");
        std::process::exit(3);
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut r = stdin.lock();
    let mut w = stdout.lock();

    if w.write_all(READY_BANNER).is_err() || w.flush().is_err() {
        std::process::exit(4);
    }

    loop {
        let (req_id, kind, payload) = match read_request(&mut r) {
            Ok(Some(req)) => req,
            Ok(None) => break,
            Err(e) => {
                eprintln!("hxmail-blastdoor ipc read error: {e}");
                std::process::exit(5);
            }
        };
        let mut resp = handle_request(req_id, kind, payload);
        fit_ir_to_output_budget(&mut resp);
        let Ok(encoded) = encode_response(&resp) else {
            let fail = WorkerResponse {
                protocol_version: PROTOCOL_VERSION,
                parser_version: PARSER_VERSION,
                request_id: req_id,
                content_sha256: resp.content_sha256,
                status: ParseStatus::RejectedTooLarge,
                ir: None,
            };
            let Ok(fallback_enc) = encode_response(&fail) else {
                std::process::exit(6);
            };
            let mut hdr = [0u8; 8];
            hdr[0..4].copy_from_slice(&RESPONSE_MAGIC.to_le_bytes());
            hdr[4..8].copy_from_slice(&(fallback_enc.len() as u32).to_le_bytes());
            if w.write_all(&hdr).is_err() || w.write_all(&fallback_enc).is_err() || w.flush().is_err() {
                break;
            }
            continue;
        };
        let mut hdr = [0u8; 8];
        hdr[0..4].copy_from_slice(&RESPONSE_MAGIC.to_le_bytes());
        hdr[4..8].copy_from_slice(&(encoded.len() as u32).to_le_bytes());
        if w.write_all(&hdr).is_err() || w.write_all(&encoded).is_err() || w.flush().is_err() {
            break;
        }
    }
}
