#![cfg_attr(target_arch = "wasm32", allow(dead_code))]

//! Short Expiring `/connect/XXXXX-XXXXX-XXXXX` Address Request Links & E2E-Encrypted Inbox.
//!
//! Security invariants:
//! - Tokens use 15 CSPRNG Base62 (`0-9A-Za-z`) chars formatted as `XXXXX-XXXXX-XXXXX` (~89.3 bits)
//!   with unbiased rejection sampling (`byte < 248`, `248 = 4 * 62`).
//! - Strict 90-day TTL (`7_776_000` seconds); expired tokens return HTTP 410 Gone.
//! - Recipient responses are end-to-end encrypted in the browser to the requester's ECDH P-256
//!   public JWK (`inboxPubKeyJwk`); the Honeypot server stores ONLY opaque ciphertext in the inbox.
//! - Optional external webhooks undergo strict SSRF validation (`tag40::validate_tag40_webhook_url`),
//!   server-side `tag40` checksum verification, and redirect blocking (`3xx` rejected).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::mcp::{
    contains_forbidden_secret_field_decoded, is_valid_evm_addr, is_valid_fort1_bech32m,
    is_valid_forts3_addr, verify_vault_credentials, TABLE_MCP,
};
use crate::ses::{is_email_verified_for_vault, is_valid_email};
use crate::tag40::{
    decode_fort1_bech32m, decode_tag40_base36, format_unix_s_iso8601, validate_tag40_webhook_url,
};
use crate::{
    db, forward_http_with_timeout, get_random_bytes, is_valid_json_object, json_err_body,
    json_get_raw, json_get_str, json_get_u64, parse_json_string_array, prefixed,
    push_json_escaped, push_u64, push_u64_padded15, server_now_ms,
};

#[cfg(target_arch = "wasm32")]
use wasi::http::types::ResponseOutparam;

pub(crate) const CONNECT_TTL_MS: u64 = 90 * 24 * 60 * 60 * 1000; // 90 days = 7_776_000_000 ms
pub(crate) const MAX_CONNECT_BATCH: usize = 50;
pub(crate) const MAX_CONNECT_ITEMS: usize = 16;
pub(crate) const MAX_CONNECT_CREATE_BODY: usize = 256 * 1024;
pub(crate) const MAX_CONNECT_RESPOND_BODY: usize = 64 * 1024;
const MAX_CONNECT_CIPHERTEXT_BYTES: usize = 32 * 1024;
const MAX_CONNECT_USER_DATA_BYTES: usize = 4096;
const WEBHOOK_TIMEOUT_MS: u64 = 8_000;
const WEBHOOK_MAX_RESP_BYTES: usize = 16 * 1024;

const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Generates a 15-character Base62 CSPRNG token formatted as `XXXXX-XXXXX-XXXXX` (~89.3 bits entropy).
pub(crate) fn generate_connect_token() -> Option<String> {
    let mut chars = [0u8; 15];
    let mut filled = 0usize;
    for _ in 0..8 {
        let rnd = get_random_bytes(32);
        if rnd.is_empty() {
            return None;
        }
        for b in rnd {
            // Rejection-sample < 248 (= 4 * 62) to eliminate modulo bias completely.
            if b < 248 {
                chars[filled] = BASE62[(b % 62) as usize];
                filled += 1;
                if filled == 15 {
                    break;
                }
            }
        }
        if filled == 15 {
            break;
        }
    }
    if filled != 15 {
        return None;
    }
    let mut out = String::with_capacity(17);
    for i in 0..15 {
        if i == 5 || i == 10 {
            out.push('-');
        }
        out.push(chars[i] as char);
    }
    Some(out)
}

/// Validates exact `XXXXX-XXXXX-XXXXX` format (15 Base62 chars in 3 hyphenated groups of 5).
pub(crate) fn is_valid_connect_token(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 17 || b[5] != b'-' || b[11] != b'-' {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if i == 5 || i == 11 {
            continue;
        }
        if !ch.is_ascii_alphanumeric() {
            return false;
        }
    }
    true
}

/// Splits a top-level JSON array `[elem0, elem1, ...]` into raw element slices without allocations
/// per byte, respecting string escapes and nested `{}`/`[]` depth.
pub(crate) fn split_json_array_elements(raw: &str) -> Option<Vec<&str>> {
    let t = raw.trim();
    if !t.starts_with('[') || !t.ends_with(']') {
        return None;
    }
    let inner = &t[1..t.len() - 1];
    let bytes = inner.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() {
        return Some(out);
    }

    let mut elem_start = i;
    let mut depth = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        let c = bytes[i];
        if in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > 32 {
                    return None;
                }
            }
            b'}' | b']' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
            }
            b',' if depth == 0 => {
                let slice = inner[elem_start..i].trim();
                if slice.is_empty() {
                    return None;
                }
                out.push(slice);
                elem_start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if in_str || depth != 0 {
        return None;
    }
    let last = inner[elem_start..].trim();
    if last.is_empty() {
        return None;
    }
    out.push(last);
    Some(out)
}

fn sanitize_text(raw: &str, max_len: usize) -> Result<String, &'static str> {
    if raw.contains('\0') {
        return Err("text must not contain NUL bytes");
    }
    let mut out = String::new();
    let mut last_ws = true;
    for ch in raw.chars() {
        let c = if (ch as u32) < 0x20 || ch == '\x7f' {
            ' '
        } else {
            ch
        };
        if c.is_whitespace() {
            if !last_ws && !out.is_empty() {
                out.push(' ');
                last_ws = true;
            }
        } else {
            out.push(c);
            last_ws = false;
        }
    }
    let trimmed = out.trim();
    if trimmed.len() > max_len {
        return Err("text exceeds maximum allowed length");
    }
    Ok(trimmed.to_string())
}

fn is_b64url_str(s: &str, min_len: usize, max_len: usize) -> bool {
    s.len() >= min_len
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Strictly validates a public ECDH P-256 JWK (`kty: "EC"`, `crv: "P-256"`, `x`, `y`, and NO private `"d"`!).
pub(crate) fn validate_and_canonicalize_p256_public_jwk(raw: &str) -> Result<String, &'static str> {
    let t = raw.trim();
    if t.len() > 1024 || !is_valid_json_object(t) {
        return Err("inboxPubKeyJwk must be a valid JSON object");
    }
    if json_get_raw(t, "d").is_some() || contains_forbidden_secret_field_decoded(t) {
        return Err("private key material ('d') is strictly prohibited in inboxPubKeyJwk");
    }
    let kty = json_get_str(t, "kty").ok_or("inboxPubKeyJwk missing kty")?;
    let crv = json_get_str(t, "crv").ok_or("inboxPubKeyJwk missing crv")?;
    let x = json_get_str(t, "x").ok_or("inboxPubKeyJwk missing x")?;
    let y = json_get_str(t, "y").ok_or("inboxPubKeyJwk missing y")?;
    if kty != "EC" || crv != "P-256" {
        return Err("inboxPubKeyJwk must be EC P-256");
    }
    if !is_b64url_str(&x, 42, 44) || !is_b64url_str(&y, 42, 44) {
        return Err("inboxPubKeyJwk x/y coordinates must be valid base64url P-256 coordinates");
    }
    let mut out = String::from(r#"{"kty":"EC","crv":"P-256","x":""#);
    out.push_str(&x);
    out.push_str(r#"","y":""#);
    out.push_str(&y);
    out.push_str(r#""}"#);
    Ok(out)
}

/// Validates and canonicalizes an `AddressRequestItem[]` JSON array (1..=16 items).
pub(crate) fn validate_and_canonicalize_items(raw: &str) -> Result<String, &'static str> {
    if contains_forbidden_secret_field_decoded(raw) {
        return Err("forbidden secret field in request items");
    }
    let elems = split_json_array_elements(raw).ok_or("items must be a valid JSON array")?;
    if elems.is_empty() || elems.len() > MAX_CONNECT_ITEMS {
        return Err("items must contain 1..=16 requested address items");
    }
    let mut out = String::from("[");
    for (idx, elem) in elems.iter().enumerate() {
        if !is_valid_json_object(elem) {
            return Err("each item must be a JSON object");
        }
        let kind = json_get_str(elem, "kind").ok_or("item missing kind")?;
        if kind != "evm" && kind != "fortitude_native" && kind != "fortitude_tag40" {
            return Err("item kind must be evm, fortitude_native, or fortitude_tag40");
        }
        let id = match json_get_str(elem, "id") {
            Some(s) if !s.trim().is_empty() && s.trim().len() <= 64 => {
                sanitize_text(&s, 64)?
            }
            _ => {
                let mut gen = String::from("item_");
                push_u64(&mut gen, (idx + 1) as u64);
                gen
            }
        };
        let chain_id = json_get_u64(elem, "chainId").or_else(|| json_get_u64(elem, "chain_id"));
        let contract = json_get_str(elem, "contract")
            .or_else(|| json_get_str(elem, "contract_address"))
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        if kind == "fortitude_tag40" {
            let cid = chain_id.ok_or("fortitude_tag40 item requires chainId (4314 or 4134)")?;
            if cid != 4314 && cid != 4134 {
                return Err("fortitude_tag40 item chainId must be 4314 or 4134");
            }
            let caddr = contract.as_deref().ok_or("fortitude_tag40 item requires contract")?;
            if !is_valid_fort1_bech32m(caddr) {
                return Err("fortitude_tag40 item contract must be a valid Bech32m fort1... address");
            }
        } else if kind == "fortitude_native" {
            if let Some(cid) = chain_id {
                if cid != 4314 && cid != 4134 {
                    return Err("fortitude_native item chainId must be 4314 or 4134");
                }
            }
        } else if let Some(ref caddr) = contract {
            if !is_valid_evm_addr(caddr) {
                return Err("evm item contract must be a valid 0x... address");
            }
        }

        let chain_name = match json_get_str(elem, "chainName")
            .or_else(|| json_get_str(elem, "chain_name"))
        {
            Some(s) if !s.trim().is_empty() => Some(sanitize_text(&s, 64)?),
            _ => None,
        };
        let token_symbol = match json_get_str(elem, "tokenSymbol")
            .or_else(|| json_get_str(elem, "token_symbol"))
        {
            Some(s) if !s.trim().is_empty() => Some(sanitize_text(&s, 32)?),
            _ => None,
        };
        let label = match json_get_str(elem, "label") {
            Some(s) if !s.trim().is_empty() => Some(sanitize_text(&s, 120)?),
            _ => None,
        };
        let amount = match json_get_str(elem, "amount") {
            Some(s) if !s.trim().is_empty() => Some(sanitize_text(&s, 64)?),
            _ => None,
        };

        if idx > 0 {
            out.push(',');
        }
        out.push_str(r#"{"id":""#);
        push_json_escaped(&mut out, &id);
        out.push_str(r#"","kind":""#);
        out.push_str(&kind);
        out.push('"');
        if let Some(cid) = chain_id {
            out.push_str(r#","chainId":"#);
            push_u64(&mut out, cid);
        }
        if let Some(ref cn) = chain_name {
            out.push_str(r#","chainName":""#);
            push_json_escaped(&mut out, cn);
            out.push('"');
        }
        if let Some(ref caddr) = contract {
            out.push_str(r#","contract":""#);
            push_json_escaped(&mut out, caddr);
            out.push('"');
        }
        if let Some(ref sym) = token_symbol {
            out.push_str(r#","tokenSymbol":""#);
            push_json_escaped(&mut out, sym);
            out.push('"');
        }
        if let Some(ref lbl) = label {
            out.push_str(r#","label":""#);
            push_json_escaped(&mut out, lbl);
            out.push('"');
        }
        if let Some(ref amt) = amount {
            out.push_str(r#","amount":""#);
            push_json_escaped(&mut out, amt);
            out.push('"');
        }
        out.push('}');
    }
    out.push(']');
    Ok(out)
}

/// Loads a `CONNECT#<token>` record and verifies `requesterVaultId == expected_vault_id`.
pub(crate) fn load_connect_record_owned(
    token: &str,
    expected_vault_id: &str,
) -> Result<String, (u16, &'static str)> {
    let key = db::KeyValue {
        pk: prefixed("CONNECT#", token),
        sk: None,
    };
    let item = match db::get_item(TABLE_MCP, &key, true) {
        Ok(Some(it)) => it,
        Ok(None) => return Err((404, "connect request not found")),
        Err(_) => return Err((503, "connect store unavailable")),
    };
    let owner = json_get_str(&item.attributes_json, "requesterVaultId").unwrap_or_default();
    if owner != expected_vault_id {
        return Err((403, "connect request does not belong to this vault"));
    }
    Ok(item.attributes_json)
}

fn extract_https_host(url: &str) -> String {
    let rest = url.strip_prefix("https://").unwrap_or(url);
    let authority = rest.split(&['/', '?', '#'][..]).next().unwrap_or(rest);
    authority
        .split(':')
        .next()
        .unwrap_or(authority)
        .to_ascii_lowercase()
}

pub(crate) fn connect_create_batch_inner(body_str: &str) -> (u16, String) {
    if !is_valid_json_object(body_str.trim()) {
        return (400, json_err_body("invalid JSON body"));
    }
    let vid = json_get_str(body_str, "vaultId");
    let tok = json_get_str(body_str, "authToken");
    let (vault_id, _) = match verify_vault_credentials(vid.as_deref(), tok.as_deref()) {
        Ok(v) => v,
        Err((st, msg)) => return (st, json_err_body(msg)),
    };

    let Some(pub_jwk_raw) = json_get_raw(body_str, "inboxPubKeyJwk") else {
        return (400, json_err_body("inboxPubKeyJwk is required"));
    };
    let inbox_jwk_canon = match validate_and_canonicalize_p256_public_jwk(pub_jwk_raw) {
        Ok(j) => j,
        Err(msg) => return (400, json_err_body(msg)),
    };

    let requester_name = match json_get_str(body_str, "requesterName") {
        Some(s) if !s.trim().is_empty() => match sanitize_text(&s, 80) {
            Ok(v) if !v.is_empty() => v,
            Ok(_) => String::from("Honeypot User"),
            Err(msg) => return (400, json_err_body(msg)),
        },
        _ => String::from("Honeypot User"),
    };

    // Authoritatively check verified email status on server (never trust client-supplied boolean!).
    let requester_email_verified = match json_get_str(body_str, "requesterEmail") {
        Some(ref em) if is_valid_email(em) => is_email_verified_for_vault(&vault_id, em),
        _ => false,
    };

    let default_webhook = match json_get_str(body_str, "webhookUrl")
        .or_else(|| json_get_str(body_str, "webhook_url"))
    {
        Some(ref w) if !w.trim().is_empty() => match validate_tag40_webhook_url(w) {
            Ok(v) => Some(v),
            Err(msg) => return (400, json_err_body(msg)),
        },
        _ => None,
    };

    let Some(raw_reqs) = json_get_raw(body_str, "requests") else {
        return (400, json_err_body("requests array is required"));
    };
    let Some(req_elems) = split_json_array_elements(raw_reqs) else {
        return (400, json_err_body("requests must be a valid JSON array"));
    };
    if req_elems.is_empty() || req_elems.len() > MAX_CONNECT_BATCH {
        return (
            400,
            json_err_body("requests batch must contain 1..=50 recipient requests"),
        );
    }

    let now_ms = server_now_ms();
    let expires_at_ms = now_ms.saturating_add(CONNECT_TTL_MS);
    let ttl_epoch_s = (expires_at_ms / 1000).saturating_add(3600);

    // Pre-validate EVERY entry in the batch before persisting anything (all-or-nothing validation).
    struct ValidatedEntry {
        contact_name: String,
        note: Option<String>,
        items_json: String,
        webhook_url: Option<String>,
        webhook_host: Option<String>,
        user_data: Option<String>,
    }
    let mut validated: Vec<ValidatedEntry> = Vec::with_capacity(req_elems.len());
    for elem in &req_elems {
        if !is_valid_json_object(elem) {
            return (400, json_err_body("each request in batch must be a JSON object"));
        }
        let contact_name = match json_get_str(elem, "contactName")
            .or_else(|| json_get_str(elem, "contact_name"))
        {
            Some(s) if !s.trim().is_empty() => match sanitize_text(&s, 100) {
                Ok(v) if !v.is_empty() => v,
                _ => return (400, json_err_body("contactName is required (1..=100 chars)")),
            },
            _ => return (400, json_err_body("contactName is required (1..=100 chars)")),
        };
        let note = match json_get_str(elem, "note") {
            Some(s) if !s.trim().is_empty() => match sanitize_text(&s, 400) {
                Ok(v) => Some(v),
                Err(msg) => return (400, json_err_body(msg)),
            },
            _ => None,
        };
        let Some(items_raw) = json_get_raw(elem, "items") else {
            return (400, json_err_body("each request requires an items array"));
        };
        let items_json = match validate_and_canonicalize_items(items_raw) {
            Ok(j) => j,
            Err(msg) => return (400, json_err_body(msg)),
        };
        let (webhook_url, webhook_host) = match json_get_str(elem, "webhookUrl")
            .or_else(|| json_get_str(elem, "webhook_url"))
        {
            Some(ref w) if !w.trim().is_empty() => match validate_tag40_webhook_url(w) {
                Ok(v) => {
                    let h = extract_https_host(&v);
                    (Some(v), Some(h))
                }
                Err(msg) => return (400, json_err_body(msg)),
            },
            _ => match default_webhook {
                Some(ref d) => (Some(d.clone()), Some(extract_https_host(d))),
                None => (None, None),
            },
        };
        let user_data = match json_get_str(elem, "userData")
            .or_else(|| json_get_str(elem, "user_data"))
        {
            Some(ud) => {
                if ud.contains('\0') || ud.len() > MAX_CONNECT_USER_DATA_BYTES {
                    return (400, json_err_body("userData must be <= 4096 bytes without NUL"));
                }
                Some(ud)
            }
            None => None,
        };
        validated.push(ValidatedEntry {
            contact_name,
            note,
            items_json,
            webhook_url,
            webhook_host,
            user_data,
        });
    }

    let mut out = String::from(r#"{"ok":true,"requests":["#);
    for (idx, entry) in validated.iter().enumerate() {
        let Some(token) = generate_connect_token() else {
            return (500, json_err_body("entropy unavailable"));
        };

        let mut doc = String::with_capacity(entry.items_json.len() + 512);
        doc.push_str(r#"{"token":""#);
        doc.push_str(&token);
        doc.push_str(r#"","requesterVaultId":""#);
        push_json_escaped(&mut doc, &vault_id);
        doc.push_str(r#"","requesterName":""#);
        push_json_escaped(&mut doc, &requester_name);
        doc.push_str(r#"","requesterEmailVerified":"#);
        doc.push_str(if requester_email_verified { "true" } else { "false" });
        doc.push_str(r#","contactName":""#);
        push_json_escaped(&mut doc, &entry.contact_name);
        doc.push('"');
        if let Some(ref n) = entry.note {
            doc.push_str(r#","note":""#);
            push_json_escaped(&mut doc, n);
            doc.push('"');
        }
        doc.push_str(r#","items":"#);
        doc.push_str(&entry.items_json);
        doc.push_str(r#","inboxPubKeyJwk":"#);
        doc.push_str(&inbox_jwk_canon);
        if let Some(ref wurl) = entry.webhook_url {
            doc.push_str(r#","webhookUrl":""#);
            push_json_escaped(&mut doc, wurl);
            doc.push('"');
        }
        if let Some(ref whost) = entry.webhook_host {
            doc.push_str(r#","webhookHost":""#);
            push_json_escaped(&mut doc, whost);
            doc.push('"');
        }
        if let Some(ref ud) = entry.user_data {
            doc.push_str(r#","userData":""#);
            push_json_escaped(&mut doc, ud);
            doc.push('"');
        }
        doc.push_str(r#","status":"pending","createdAtMs":"#);
        push_u64(&mut doc, now_ms);
        doc.push_str(r#","expiresAtMs":"#);
        push_u64(&mut doc, expires_at_ms);
        doc.push_str(r#","ttlEpochS":"#);
        push_u64(&mut doc, ttl_epoch_s);
        doc.push('}');

        let item = db::Item {
            pk: prefixed("CONNECT#", &token),
            sk: None,
            attributes_json: doc,
        };
        if db::put_item(TABLE_MCP, &item).is_err() {
            return (500, json_err_body("failed to persist connect request"));
        }

        if idx > 0 {
            out.push(',');
        }
        out.push_str(r#"{"index":"#);
        push_u64(&mut out, idx as u64);
        out.push_str(r#","contactName":""#);
        push_json_escaped(&mut out, &entry.contact_name);
        out.push_str(r#"","token":""#);
        out.push_str(&token);
        out.push_str(r#"","url":"https://honeypot.grexie.com/connect/"#);
        out.push_str(&token);
        out.push_str(r#"","expiresAtMs":"#);
        push_u64(&mut out, expires_at_ms);
        out.push('}');
    }
    out.push_str("]}");
    (200, out)
}

/// Public `GET /api/connect/<token>` — returns ONLY the public request descriptor (zero vault IDs / secrets).
/// Returns HTTP 410 Gone if the 90-day TTL has elapsed.
pub(crate) fn connect_get_inner(token: &str) -> (u16, String) {
    let tok = token.trim();
    if !is_valid_connect_token(tok) {
        return (400, json_err_body("invalid connect link token"));
    }
    let key = db::KeyValue {
        pk: prefixed("CONNECT#", tok),
        sk: None,
    };
    let item = match db::get_item(TABLE_MCP, &key, true) {
        Ok(Some(it)) => it,
        Ok(None) => return (404, json_err_body("address request link not found")),
        Err(_) => return (503, json_err_body("connect store unavailable")),
    };
    let doc = &item.attributes_json;
    let now_ms = server_now_ms();
    let expires_at_ms = json_get_u64(doc, "expiresAtMs").unwrap_or(0);
    if now_ms > expires_at_ms {
        let mut resp = String::from(r#"{"error":"This address request link has expired.","status":"expired","token":""#);
        resp.push_str(tok);
        resp.push_str(r#"","expiresAtMs":"#);
        push_u64(&mut resp, expires_at_ms);
        resp.push('}');
        return (410, resp);
    }

    let req_name = json_get_str(doc, "requesterName").unwrap_or_default();
    let req_email_verified = json_get_raw(doc, "requesterEmailVerified").map(|s| s.trim()) == Some("true");
    let contact_name = json_get_str(doc, "contactName").unwrap_or_default();
    let note = json_get_str(doc, "note");
    let items_raw = json_get_raw(doc, "items").unwrap_or("[]");
    let jwk_raw = json_get_raw(doc, "inboxPubKeyJwk").unwrap_or("{}");
    let webhook_host = json_get_str(doc, "webhookHost");
    let webhook_url = json_get_str(doc, "webhookUrl");
    let user_data = json_get_str(doc, "userData");
    let status = json_get_str(doc, "status").unwrap_or_else(|| String::from("pending"));

    let mut out = String::with_capacity(doc.len() + 64);
    out.push_str(r#"{"token":""#);
    out.push_str(tok);
    out.push_str(r#"","requesterName":""#);
    push_json_escaped(&mut out, &req_name);
    out.push_str(r#"","requesterEmailVerified":"#);
    out.push_str(if req_email_verified { "true" } else { "false" });
    out.push_str(r#","contactName":""#);
    push_json_escaped(&mut out, &contact_name);
    out.push('"');
    if let Some(ref n) = note {
        out.push_str(r#","note":""#);
        push_json_escaped(&mut out, n);
        out.push('"');
    }
    out.push_str(r#","items":"#);
    out.push_str(items_raw);
    out.push_str(r#","inboxPubKeyJwk":"#);
    out.push_str(jwk_raw);
    if let Some(ref wh) = webhook_host {
        out.push_str(r#","webhookHost":""#);
        push_json_escaped(&mut out, wh);
        out.push('"');
    }
    if let Some(ref wu) = webhook_url {
        out.push_str(r#","webhookUrl":""#);
        push_json_escaped(&mut out, wu);
        out.push('"');
    }
    if let Some(ref ud) = user_data {
        out.push_str(r#","userData":""#);
        push_json_escaped(&mut out, ud);
        out.push('"');
    }
    out.push_str(r#","expiresAtMs":"#);
    push_u64(&mut out, expires_at_ms);
    out.push_str(r#","status":""#);
    push_json_escaped(&mut out, &status);
    out.push_str(r#""}"#);
    (200, out)
}

fn validate_encrypted_envelope(raw: &str) -> Result<String, &'static str> {
    let t = raw.trim();
    if t.len() > MAX_CONNECT_CIPHERTEXT_BYTES || !is_valid_json_object(t) {
        return Err("encryptedPayload must be a bounded JSON object (<= 32 KiB)");
    }
    if contains_forbidden_secret_field_decoded(t) {
        return Err("forbidden secret field in encryptedPayload");
    }
    let v = json_get_u64(t, "v").ok_or("encryptedPayload missing version")?;
    if v != 1 {
        return Err("unsupported encryptedPayload version");
    }
    let alg = json_get_str(t, "alg").ok_or("encryptedPayload missing alg")?;
    if alg != "ECDH-P256-HKDF-SHA256-AES256GCM" {
        return Err("unsupported encryptedPayload alg");
    }
    let epk_raw = json_get_raw(t, "epk").ok_or("encryptedPayload missing epk")?;
    let epk_canon = validate_and_canonicalize_p256_public_jwk(epk_raw)?;
    let iv = json_get_str(t, "iv").ok_or("encryptedPayload missing iv")?;
    let ct = json_get_str(t, "ct").ok_or("encryptedPayload missing ct")?;
    if !is_b64url_str(&iv, 16, 24) {
        return Err("encryptedPayload iv must be base64url 12-byte IV");
    }
    if !is_b64url_str(&ct, 22, 42_000) {
        return Err("encryptedPayload ct must be non-empty base64url ciphertext");
    }
    let mut out = String::with_capacity(epk_canon.len() + iv.len() + ct.len() + 96);
    out.push_str(r#"{"v":1,"alg":"ECDH-P256-HKDF-SHA256-AES256GCM","epk":"#);
    out.push_str(&epk_canon);
    out.push_str(r#","iv":""#);
    out.push_str(&iv);
    out.push_str(r#"","ct":""#);
    out.push_str(&ct);
    out.push_str(r#""}"#);
    Ok(out)
}

fn validate_and_build_webhook_items(raw: &str) -> Result<String, &'static str> {
    let elems = split_json_array_elements(raw).ok_or("webhookItems must be a JSON array")?;
    if elems.is_empty() || elems.len() > MAX_CONNECT_ITEMS {
        return Err("webhookItems must contain 1..=16 approved items");
    }
    let mut out = String::from("[");
    for (idx, elem) in elems.iter().enumerate() {
        if !is_valid_json_object(elem) {
            return Err("invalid webhookItem object");
        }
        let kind = json_get_str(elem, "kind").ok_or("webhookItem missing kind")?;
        let id = json_get_str(elem, "id").unwrap_or_default();
        if idx > 0 {
            out.push(',');
        }
        out.push_str(r#"{"id":""#);
        push_json_escaped(&mut out, &id);
        out.push_str(r#"","kind":""#);
        push_json_escaped(&mut out, &kind);
        out.push('"');
        if kind == "evm" {
            let addr = json_get_str(elem, "address").ok_or("evm webhookItem missing address")?;
            if !is_valid_evm_addr(&addr) {
                return Err("invalid EVM address in webhookItem");
            }
            out.push_str(r#","address":""#);
            push_json_escaped(&mut out, addr.trim());
            out.push('"');
        } else if kind == "fortitude_native" {
            let f3 = json_get_str(elem, "forts3").ok_or("fortitude_native webhookItem missing forts3")?;
            if !is_valid_forts3_addr(&f3) {
                return Err("invalid forts3 address in webhookItem");
            }
            out.push_str(r#","forts3":""#);
            push_json_escaped(&mut out, f3.trim());
            out.push('"');
        } else if kind == "fortitude_tag40" {
            let cid = json_get_u64(elem, "chainId")
                .or_else(|| json_get_u64(elem, "chain_id"))
                .ok_or("fortitude_tag40 webhookItem missing chainId")?;
            if cid != 4314 && cid != 4134 {
                return Err("unsupported chainId in fortitude_tag40 webhookItem");
            }
            let contract = json_get_str(elem, "contract")
                .ok_or("fortitude_tag40 webhookItem missing contract")?;
            let contract_l = contract.trim().to_ascii_lowercase();
            let contract_bytes = decode_fort1_bech32m(&contract_l)
                .ok_or("invalid fort1 contract address in webhookItem")?;
            let t40 = json_get_str(elem, "tag40").ok_or("fortitude_tag40 webhookItem missing tag40")?;
            let decoded = decode_tag40_base36(&t40, cid, &contract_bytes)
                .map_err(|_| "tag40 checksum mismatch in webhookItem")?;
            if decoded[..32].iter().all(|&b| b == 0) {
                return Err("zero sentinel tag40 rejected in webhookItem");
            }
            out.push_str(r#","chain_id":"#);
            push_u64(&mut out, cid);
            out.push_str(r#","contract":""#);
            push_json_escaped(&mut out, &contract_l);
            out.push_str(r#"","tag40":""#);
            push_json_escaped(&mut out, &t40.trim().to_ascii_lowercase());
            out.push('"');
        } else {
            return Err("unsupported webhookItem kind");
        }
        out.push('}');
    }
    out.push(']');
    Ok(out)
}

pub(crate) fn connect_respond_inner(token: &str, body_str: &str) -> (u16, String) {
    let tok = token.trim();
    if !is_valid_connect_token(tok) {
        return (400, json_err_body("invalid connect link token"));
    }
    if !is_valid_json_object(body_str.trim()) {
        return (400, json_err_body("invalid JSON body"));
    }
    let action = json_get_str(body_str, "action").unwrap_or_default();
    if action != "approve" && action != "reject" {
        return (400, json_err_body("action must be 'approve' or 'reject'"));
    }

    let key = db::KeyValue {
        pk: prefixed("CONNECT#", tok),
        sk: None,
    };
    let item = match db::get_item(TABLE_MCP, &key, true) {
        Ok(Some(it)) => it,
        Ok(None) => return (404, json_err_body("address request link not found")),
        Err(_) => return (503, json_err_body("connect store unavailable")),
    };
    let doc = &item.attributes_json;
    let now_ms = server_now_ms();
    let expires_at_ms = json_get_u64(doc, "expiresAtMs").unwrap_or(0);
    if now_ms > expires_at_ms {
        return (410, json_err_body("This address request link has expired."));
    }
    let cur_status = json_get_str(doc, "status").unwrap_or_default();
    if cur_status != "pending" {
        return (409, json_err_body("This address request has already been responded to."));
    }

    let requester_vault_id = json_get_str(doc, "requesterVaultId").unwrap_or_default();
    if requester_vault_id.is_empty() {
        return (500, json_err_body("corrupted connect record"));
    }

    let new_status = if action == "approve" { "approved" } else { "rejected" };
    let enc_canon = if action == "approve" {
        let Some(enc_raw) = json_get_raw(body_str, "encryptedPayload") else {
            return (400, json_err_body("encryptedPayload is required for approval"));
        };
        match validate_encrypted_envelope(enc_raw) {
            Ok(e) => Some(e),
            Err(msg) => return (400, json_err_body(msg)),
        }
    } else {
        None
    };

    // Optional server-side SSRF-checked webhook delivery if configured on the request & approved
    let mut webhook_delivered: Option<bool> = None;
    let mut webhook_status: Option<u16> = None;
    let mut webhook_error: Option<String> = None;
    if action == "approve" {
        if let Some(wh_url) = json_get_str(doc, "webhookUrl") {
            if let Some(wh_items_raw) = json_get_raw(body_str, "webhookItems") {
                match validate_tag40_webhook_url(&wh_url) {
                    Ok(validated_wh) => match validate_and_build_webhook_items(wh_items_raw) {
                        Ok(items_json) => {
                            let approved_at = format_unix_s_iso8601(now_ms / 1000);
                            let ud = json_get_str(doc, "userData");
                            let mut payload = String::with_capacity(items_json.len() + 256);
                            payload.push_str(r#"{"event":"fortitude.connect.approved","version":1,"token":""#);
                            payload.push_str(tok);
                            payload.push_str(r#"","items":"#);
                            payload.push_str(&items_json);
                            if let Some(ref u) = ud {
                                payload.push_str(r#","user_data":""#);
                                push_json_escaped(&mut payload, u);
                                payload.push('"');
                            }
                            payload.push_str(r#","approved_at":""#);
                            payload.push_str(&approved_at);
                            payload.push_str(r#""}"#);
                            let hdrs = [
                                ("content-type", "application/json"),
                                ("accept", "application/json, */*;q=0.1"),
                            ];
                            match forward_http_with_timeout(
                                "POST",
                                &validated_wh,
                                Some(payload.as_bytes()),
                                &hdrs,
                                WEBHOOK_MAX_RESP_BYTES,
                                Some(WEBHOOK_TIMEOUT_MS),
                            ) {
                                Ok((st, _)) if (200..300).contains(&st) => {
                                    webhook_delivered = Some(true);
                                    webhook_status = Some(st);
                                }
                                Ok((st, _)) if (300..400).contains(&st) => {
                                    webhook_delivered = Some(false);
                                    webhook_status = Some(st);
                                    webhook_error = Some(String::from("webhook redirects are blocked"));
                                }
                                Ok((st, _)) => {
                                    webhook_delivered = Some(false);
                                    webhook_status = Some(st);
                                    webhook_error = Some(String::from("webhook returned non-2xx status"));
                                }
                                Err(e) => {
                                    webhook_delivered = Some(false);
                                    webhook_error = Some(String::from(e));
                                }
                            }
                        }
                        Err(msg) => return (400, json_err_body(msg)),
                    },
                    Err(msg) => {
                        webhook_delivered = Some(false);
                        webhook_error = Some(String::from(msg));
                    }
                }
            }
        }
    }

    // Store ciphertext-only entry in requester's inbox (zero plaintext addresses on server!)
    let mut sk = String::with_capacity(15 + 1 + 17);
    push_u64_padded15(&mut sk, now_ms);
    sk.push('#');
    sk.push_str(tok);

    let ttl_epoch_s = (now_ms / 1000).saturating_add(CONNECT_TTL_MS / 1000).saturating_add(3600);
    let mut inbox_doc = String::with_capacity(enc_canon.as_ref().map(|s| s.len()).unwrap_or(0) + 160);
    inbox_doc.push_str(r#"{"token":""#);
    inbox_doc.push_str(tok);
    inbox_doc.push_str(r#"","status":""#);
    inbox_doc.push_str(new_status);
    inbox_doc.push_str(r#"","respondedAtMs":"#);
    push_u64(&mut inbox_doc, now_ms);
    if let Some(ref enc) = enc_canon {
        inbox_doc.push_str(r#","encryptedPayload":"#);
        inbox_doc.push_str(enc);
    }
    inbox_doc.push_str(r#","ttlEpochS":"#);
    push_u64(&mut inbox_doc, ttl_epoch_s);
    inbox_doc.push('}');

    // Update CONNECT#<token> status to approved/rejected
    let updated_connect_doc = replace_connect_status(doc, new_status, now_ms);

    let put_inbox = db::put_item(
        TABLE_MCP,
        &db::Item {
            pk: prefixed("CONNECT_INBOX#", &requester_vault_id),
            sk: Some(sk),
            attributes_json: inbox_doc,
        },
    );
    let put_conn = db::put_item(
        TABLE_MCP,
        &db::Item {
            pk: key.pk,
            sk: None,
            attributes_json: updated_connect_doc,
        },
    );
    if put_inbox.is_err() || put_conn.is_err() {
        return (500, json_err_body("failed to persist connect response"));
    }

    let mut out = String::from(r#"{"ok":true,"status":""#);
    out.push_str(new_status);
    out.push('"');
    if let Some(wd) = webhook_delivered {
        out.push_str(r#","webhookDelivered":"#);
        out.push_str(if wd { "true" } else { "false" });
    }
    if let Some(ws) = webhook_status {
        out.push_str(r#","webhookStatus":"#);
        push_u64(&mut out, ws as u64);
    }
    if let Some(ref we) = webhook_error {
        out.push_str(r#","webhookError":""#);
        push_json_escaped(&mut out, we);
        out.push('"');
    }
    out.push('}');
    (200, out)
}

fn replace_connect_status(doc: &str, new_status: &str, responded_at_ms: u64) -> String {
    let needle = r#""status":"pending""#;
    if let Some(pos) = doc.find(needle) {
        let mut out = String::with_capacity(doc.len() + 48);
        out.push_str(&doc[..pos]);
        out.push_str(r#""status":""#);
        out.push_str(new_status);
        out.push_str(r#"","respondedAtMs":"#);
        push_u64(&mut out, responded_at_ms);
        out.push_str(&doc[pos + needle.len()..]);
        out
    } else {
        doc.to_string()
    }
}

pub(crate) fn connect_inbox_inner(body_str: &str) -> (u16, String) {
    if !is_valid_json_object(body_str.trim()) {
        return (400, json_err_body("invalid JSON body"));
    }
    let vid = json_get_str(body_str, "vaultId");
    let tok = json_get_str(body_str, "authToken");
    let (vault_id, _) = match verify_vault_credentials(vid.as_deref(), tok.as_deref()) {
        Ok(v) => v,
        Err((st, msg)) => return (st, json_err_body(msg)),
    };

    let page = match db::query_page(&db::QueryPageRequest {
        table: TABLE_MCP.to_string(),
        pk: prefixed("CONNECT_INBOX#", &vault_id),
        sk_prefix: None,
        after_sk: None,
        limit: Some(100),
        consistent_read: true,
    }) {
        Ok(p) => p,
        Err(_) => return (503, json_err_body("inbox store unavailable")),
    };

    let mut out = String::from(r#"{"ok":true,"entries":["#);
    for (idx, it) in page.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let sk = it.sk.as_deref().unwrap_or("");
        let doc = it.attributes_json.trim();
        if doc.starts_with('{') && doc.ends_with('}') {
            out.push_str(r#"{"sk":""#);
            push_json_escaped(&mut out, sk);
            out.push_str(r#"","#);
            out.push_str(&doc[1..]);
        } else {
            out.push_str(r#"{"sk":""#);
            push_json_escaped(&mut out, sk);
            out.push_str(r#""}"#);
        }
    }
    out.push_str("]}");
    (200, out)
}

pub(crate) fn connect_inbox_ack_inner(body_str: &str) -> (u16, String) {
    if !is_valid_json_object(body_str.trim()) {
        return (400, json_err_body("invalid JSON body"));
    }
    let vid = json_get_str(body_str, "vaultId");
    let tok = json_get_str(body_str, "authToken");
    let (vault_id, _) = match verify_vault_credentials(vid.as_deref(), tok.as_deref()) {
        Ok(v) => v,
        Err((st, msg)) => return (st, json_err_body(msg)),
    };
    let Some(sks_raw) = json_get_raw(body_str, "sks") else {
        return (400, json_err_body("sks array is required"));
    };
    let sks = parse_json_string_array(sks_raw);
    if sks.len() > 100 {
        return (400, json_err_body("sks must contain at most 100 entries"));
    }
    let pk = prefixed("CONNECT_INBOX#", &vault_id);
    let mut deleted = 0u64;
    for sk in sks {
        if sk.is_empty() || sk.len() > 128 {
            continue;
        }
        if db::delete_item(
            TABLE_MCP,
            &db::KeyValue {
                pk: pk.clone(),
                sk: Some(sk),
            },
        )
        .is_ok()
        {
            deleted += 1;
        }
    }
    let mut out = String::from(r#"{"ok":true,"deleted":"#);
    push_u64(&mut out, deleted);
    out.push('}');
    (200, out)
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn handle_connect_get(token: &str, out: ResponseOutparam) {
    let (st, resp) = connect_get_inner(token);
    crate::send_bytes(
        out,
        st,
        "application/json; charset=utf-8",
        "no-store",
        resp.as_bytes(),
        false,
    );
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn handle_connect_create_batch(body_str: &str, out: ResponseOutparam) {
    let (st, resp) = connect_create_batch_inner(body_str);
    crate::send_bytes(
        out,
        st,
        "application/json; charset=utf-8",
        "no-store",
        resp.as_bytes(),
        false,
    );
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn handle_connect_respond(token: &str, body_str: &str, out: ResponseOutparam) {
    let (st, resp) = connect_respond_inner(token, body_str);
    crate::send_bytes(
        out,
        st,
        "application/json; charset=utf-8",
        "no-store",
        resp.as_bytes(),
        false,
    );
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn handle_connect_inbox(body_str: &str, out: ResponseOutparam) {
    let (st, resp) = connect_inbox_inner(body_str);
    crate::send_bytes(
        out,
        st,
        "application/json; charset=utf-8",
        "no-store",
        resp.as_bytes(),
        false,
    );
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn handle_connect_inbox_ack(body_str: &str, out: ResponseOutparam) {
    let (st, resp) = connect_inbox_ack_inner(body_str);
    crate::send_bytes(
        out,
        st,
        "application/json; charset=utf-8",
        "no-store",
        resp.as_bytes(),
        false,
    );
}
