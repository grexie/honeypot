#![cfg_attr(target_arch = "wasm32", allow(dead_code))]

//! Pure-Rust `#![no_std]` AWS SigV4 SES v2 transactional email client & verified-email
//! management (`noreply@grexie.com`) for Honeypot Wallet.
//!
//! Zero external crate dependencies: implements RFC 2104 HMAC-SHA256, AWS Signature Version 4
//! over `/v2/email/outbound-emails`, strict email verification (link + 6-digit code), zero
//! plaintext email persistence at rest (only SHA-256 hashes stored in `solid:db`), and
//! per-vault rate limiting + deduplication.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::connect::{
    is_valid_connect_token, load_connect_record_owned, split_json_array_elements,
};
use crate::mcp::{verify_vault_credentials, TABLE_MCP};
use crate::tag40::bytes_to_hex_lower;
use crate::{
    ct_eq_ascii_hex, db, forward_http_with_timeout, get_random_bytes, is_valid_json_object,
    json_err_body, json_get_raw, json_get_str, json_get_u64, prefixed, push_json_escaped,
    push_u64, push_url_encoded, read_env_var, server_now_ms, sha256_bytes, sha256_hex,
};

#[cfg(target_arch = "wasm32")]
use wasi::http::types::ResponseOutparam;

pub(crate) const MAX_EMAIL_BODY: usize = 64 * 1024;
const EMAIL_VERIFY_TTL_MS: u64 = 24 * 60 * 60 * 1000; // 24 hours
const EMAIL_VERIFY_DEDUP_MS: u64 = 60 * 1000; // 60 seconds
const EMAIL_VERIFY_MAX_PER_HOUR: u64 = 5;
const EMAIL_SEND_MAX_PER_HOUR: u64 = 50;
const EMAIL_SEND_MAX_PER_DAY: u64 = 200;
const EMAIL_SEND_DEDUP_MS: u64 = 60 * 1000; // 60 seconds per (vaultId, recipientEmail)
const MAX_EMAIL_SEND_BATCH: usize = 50;
const MAX_VERIFIED_EMAILS_PER_VAULT: usize = 16;
const SES_TIMEOUT_MS: u64 = 8_000;
const SES_MAX_RESP_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub(crate) struct SesConfig {
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<String>,
    pub session_token: Option<String>,
    pub region: String,
    pub from_noreply: String,
}

impl SesConfig {
    pub(crate) fn from_env() -> Self {
        let access_key_id = read_env_var("AWS_ACCESS_KEY_ID").filter(|s| !s.trim().is_empty());
        let secret_access_key =
            read_env_var("AWS_SECRET_ACCESS_KEY").filter(|s| !s.trim().is_empty());
        let session_token = read_env_var("AWS_SESSION_TOKEN").filter(|s| !s.trim().is_empty());
        let region = read_env_var("AWS_REGION")
            .filter(|s| {
                let t = s.trim();
                !t.is_empty()
                    && t.len() <= 32
                    && t.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            .unwrap_or_else(|| String::from("eu-west-2"));
        let from_noreply = read_env_var("SES_FROM_NOREPLY")
            .filter(|s| !s.trim().is_empty() && !s.contains('\r') && !s.contains('\n'))
            .unwrap_or_else(|| String::from("Honeypot Wallet <noreply@grexie.com>"));
        Self {
            access_key_id,
            secret_access_key,
            session_token,
            region,
            from_noreply,
        }
    }

    pub(crate) fn is_configured(&self) -> bool {
        self.access_key_id.is_some() && self.secret_access_key.is_some()
    }
}

/// RFC 2104 HMAC-SHA256 over pure-Rust `sha256_bytes`.
pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256_bytes(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + msg.len());
    for b in k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = sha256_bytes(&inner);

    let mut outer = [0u8; 96];
    for i in 0..64 {
        outer[i] = k_block[i] ^ 0x5c;
    }
    outer[64..96].copy_from_slice(&inner_hash);
    sha256_bytes(&outer)
}

fn push_2dig(out: &mut String, n: u64) {
    out.push((b'0' + ((n / 10) % 10) as u8) as char);
    out.push((b'0' + (n % 10) as u8) as char);
}

fn push_4dig(out: &mut String, n: u64) {
    out.push((b'0' + ((n / 1000) % 10) as u8) as char);
    out.push((b'0' + ((n / 100) % 10) as u8) as char);
    out.push((b'0' + ((n / 10) % 10) as u8) as char);
    out.push((b'0' + (n % 10) as u8) as char);
}

/// Converts Unix epoch seconds into `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` for AWS SigV4.
pub(crate) fn format_amz_timestamps(unix_s: u64) -> (String, String) {
    let days = (unix_s / 86_400) as i64;
    let rem = unix_s % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    // Howard Hinnant civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (if m <= 2 { y + 1 } else { y }) as u64;

    let mut date_stamp = String::with_capacity(8);
    push_4dig(&mut date_stamp, year);
    push_2dig(&mut date_stamp, m);
    push_2dig(&mut date_stamp, d);

    let mut amz_date = String::with_capacity(16);
    amz_date.push_str(&date_stamp);
    amz_date.push('T');
    push_2dig(&mut amz_date, hour);
    push_2dig(&mut amz_date, minute);
    push_2dig(&mut amz_date, second);
    amz_date.push('Z');
    (date_stamp, amz_date)
}

pub(crate) fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn normalize_email(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

pub(crate) fn is_valid_email(raw: &str) -> bool {
    let s = raw.trim();
    if s.len() < 5 || s.len() > 254 {
        return false;
    }
    if s.bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'<' | b'>' | b'"' | b'\\' | b',' | b';'))
    {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return false;
    }
    if domain.is_empty()
        || domain.len() > 253
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return false;
    }
    let mut label_count = 0usize;
    let mut last_label = "";
    for label in domain.split('.') {
        label_count += 1;
        last_label = label;
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    label_count >= 2 && last_label.len() >= 2 && last_label.bytes().all(|b| b.is_ascii_alphabetic())
}

pub(crate) fn email_hash_hex(email: &str) -> String {
    let norm = normalize_email(email);
    sha256_hex(norm.as_bytes())
}

fn sanitize_single_line(raw: &str, max_len: usize) -> String {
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
        if out.len() >= max_len {
            break;
        }
    }
    out.trim().to_string()
}

pub(crate) struct SignedSesRequest {
    pub url: String,
    pub host: String,
    pub payload_hash: String,
    pub amz_date: String,
    pub authorization: String,
    pub session_token: Option<String>,
    pub body: Vec<u8>,
}

pub(crate) fn build_ses_v2_signed_request(
    cfg: &SesConfig,
    from: &str,
    to: &[&str],
    reply_to: Option<&str>,
    subject: &str,
    text_body: &str,
    html_body: &str,
    unix_s: u64,
) -> Result<SignedSesRequest, String> {
    let (Some(ak), Some(sk)) = (
        cfg.access_key_id.as_deref(),
        cfg.secret_access_key.as_deref(),
    ) else {
        return Err(String::from("AWS SES credentials are not configured"));
    };

    let mut host = String::with_capacity(20 + cfg.region.len());
    host.push_str("email.");
    host.push_str(&cfg.region);
    host.push_str(".amazonaws.com");
    let canonical_uri = "/v2/email/outbound-emails";

    let mut url = String::with_capacity(8 + host.len() + canonical_uri.len());
    url.push_str("https://");
    url.push_str(&host);
    url.push_str(canonical_uri);

    // Build SES v2 Simple JSON body
    let mut json_body = String::with_capacity(text_body.len() + html_body.len() + 512);
    json_body.push_str(r#"{"FromEmailAddress":""#);
    push_json_escaped(&mut json_body, from);
    json_body.push_str(r#"","Destination":{"ToAddresses":["#);
    for (idx, addr) in to.iter().enumerate() {
        if idx > 0 {
            json_body.push(',');
        }
        json_body.push('"');
        push_json_escaped(&mut json_body, addr.trim());
        json_body.push('"');
    }
    json_body.push_str(r#"]}"#);
    if let Some(rt) = reply_to.map(str::trim).filter(|s| !s.is_empty()) {
        json_body.push_str(r#","ReplyToAddresses":[""#);
        push_json_escaped(&mut json_body, rt);
        json_body.push_str(r#""]"#);
    }
    json_body.push_str(r#","Content":{"Simple":{"Subject":{"Data":""#);
    push_json_escaped(&mut json_body, subject);
    json_body.push_str(r#"","Charset":"UTF-8"},"Body":{"Text":{"Data":""#);
    push_json_escaped(&mut json_body, text_body);
    json_body.push_str(r#"","Charset":"UTF-8"},"Html":{"Data":""#);
    push_json_escaped(&mut json_body, html_body);
    json_body.push_str(r#"","Charset":"UTF-8"}}}}}"#);

    let body_bytes = json_body.into_bytes();
    let (date_stamp, amz_date) = format_amz_timestamps(unix_s);
    let payload_hash = sha256_hex(&body_bytes);

    let mut canonical_headers = String::with_capacity(256);
    canonical_headers.push_str("content-type:application/json\nhost:");
    canonical_headers.push_str(&host);
    canonical_headers.push_str("\nx-amz-content-sha256:");
    canonical_headers.push_str(&payload_hash);
    canonical_headers.push_str("\nx-amz-date:");
    canonical_headers.push_str(&amz_date);
    canonical_headers.push('\n');

    let mut signed_headers = String::from("content-type;host;x-amz-content-sha256;x-amz-date");
    if let Some(ref tok) = cfg.session_token {
        canonical_headers.push_str("x-amz-security-token:");
        canonical_headers.push_str(tok);
        canonical_headers.push('\n');
        signed_headers.push_str(";x-amz-security-token");
    }

    let mut canonical_request = String::with_capacity(canonical_headers.len() + 160);
    canonical_request.push_str("POST\n");
    canonical_request.push_str(canonical_uri);
    canonical_request.push_str("\n\n");
    canonical_request.push_str(&canonical_headers);
    canonical_request.push('\n');
    canonical_request.push_str(&signed_headers);
    canonical_request.push('\n');
    canonical_request.push_str(&payload_hash);

    let mut credential_scope = String::with_capacity(32 + cfg.region.len());
    credential_scope.push_str(&date_stamp);
    credential_scope.push('/');
    credential_scope.push_str(&cfg.region);
    credential_scope.push_str("/ses/aws4_request");

    let canonical_hash = sha256_hex(canonical_request.as_bytes());
    let mut string_to_sign = String::with_capacity(160);
    string_to_sign.push_str("AWS4-HMAC-SHA256\n");
    string_to_sign.push_str(&amz_date);
    string_to_sign.push('\n');
    string_to_sign.push_str(&credential_scope);
    string_to_sign.push('\n');
    string_to_sign.push_str(&canonical_hash);

    let mut aws4_sk = String::with_capacity(4 + sk.len());
    aws4_sk.push_str("AWS4");
    aws4_sk.push_str(sk);
    let k_date = hmac_sha256(aws4_sk.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, cfg.region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"ses");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig_bytes = hmac_sha256(&k_signing, string_to_sign.as_bytes());
    let signature = bytes_to_hex_lower(&sig_bytes);

    let mut authorization = String::with_capacity(200);
    authorization.push_str("AWS4-HMAC-SHA256 Credential=");
    authorization.push_str(ak);
    authorization.push('/');
    authorization.push_str(&credential_scope);
    authorization.push_str(", SignedHeaders=");
    authorization.push_str(&signed_headers);
    authorization.push_str(", Signature=");
    authorization.push_str(&signature);

    Ok(SignedSesRequest {
        url,
        host,
        payload_hash,
        amz_date,
        authorization,
        session_token: cfg.session_token.clone(),
        body: body_bytes,
    })
}

pub(crate) fn send_ses_v2(
    cfg: &SesConfig,
    from: &str,
    to: &[&str],
    reply_to: Option<&str>,
    subject: &str,
    text_body: &str,
    html_body: &str,
) -> Result<String, String> {
    let signed = build_ses_v2_signed_request(
        cfg,
        from,
        to,
        reply_to,
        subject,
        text_body,
        html_body,
        server_now_ms() / 1000,
    )?;

    let mut hdrs: Vec<(&str, &str)> = Vec::with_capacity(6);
    hdrs.push(("content-type", "application/json"));
    hdrs.push(("host", &signed.host));
    hdrs.push(("x-amz-content-sha256", &signed.payload_hash));
    hdrs.push(("x-amz-date", &signed.amz_date));
    hdrs.push(("authorization", &signed.authorization));
    if let Some(ref tok) = signed.session_token {
        hdrs.push(("x-amz-security-token", tok.as_str()));
    }

    let (status, resp_bytes) = forward_http_with_timeout(
        "POST",
        &signed.url,
        Some(&signed.body),
        &hdrs,
        SES_MAX_RESP_BYTES,
        Some(SES_TIMEOUT_MS),
    )
    .map_err(|e| String::from(e))?;

    let resp_str = core::str::from_utf8(&resp_bytes).unwrap_or("");
    if (200..300).contains(&status) {
        let msg_id = json_get_str(resp_str, "MessageId").unwrap_or_else(|| String::from("sent"));
        Ok(msg_id)
    } else {
        let err_msg = json_get_str(resp_str, "message")
            .or_else(|| json_get_str(resp_str, "Message"))
            .unwrap_or_else(|| String::from("AWS SES rejected email request"));
        let mut out = String::from("AWS SES error (");
        push_u64(&mut out, status as u64);
        out.push_str("): ");
        out.push_str(&err_msg);
        Err(out)
    }
}

/// Checks if `email` (after lowercase trim + SHA-256) matches the stored verified email hash for `vault_id`.
fn load_verified_emails_for_vault(vault_id: &str) -> Vec<(String, u64)> {
    let key = db::KeyValue {
        pk: prefixed("EMAIL_VERIFIED#", vault_id),
        sk: None,
    };
    let Ok(Some(item)) = db::get_item(TABLE_MCP, &key, true) else {
        return Vec::new();
    };
    let doc = &item.attributes_json;
    let mut out: Vec<(String, u64)> = Vec::new();
    if let Some(arr_raw) = json_get_raw(doc, "emails") {
        if let Some(elems) = split_json_array_elements(arr_raw) {
            for elem in elems {
                if let Some(eh) = json_get_str(&elem, "emailHash").filter(|s| !s.is_empty()) {
                    let vat = json_get_u64(&elem, "verifiedAtMs").unwrap_or(0);
                    if !out.iter().any(|(existing, _)| ct_eq_ascii_hex(existing, &eh)) {
                        out.push((eh, vat));
                    }
                }
            }
        }
    }
    // Backward compatibility with legacy single-email `EMAIL_VERIFIED#<vaultId>` items
    if let Some(legacy_eh) = json_get_str(doc, "emailHash").filter(|s| !s.is_empty()) {
        let vat = json_get_u64(doc, "verifiedAtMs").unwrap_or(0);
        if !out.iter().any(|(existing, _)| ct_eq_ascii_hex(existing, &legacy_eh)) {
            out.push((legacy_eh, vat));
        }
    }
    out
}

fn push_verified_emails_json_array(out: &mut String, list: &[(String, u64)]) {
    out.push('[');
    for (idx, (eh, vat)) in list.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(r#"{"emailHash":""#);
        push_json_escaped(out, eh);
        out.push_str(r#"","verifiedAtMs":"#);
        push_u64(out, *vat);
        out.push('}');
    }
    out.push(']');
}

fn save_verified_emails_for_vault(vault_id: &str, list: &[(String, u64)]) -> Result<(), ()> {
    let key = db::KeyValue {
        pk: prefixed("EMAIL_VERIFIED#", vault_id),
        sk: None,
    };
    if list.is_empty() {
        let _ = db::delete_item(TABLE_MCP, &key);
        return Ok(());
    }
    let (latest_eh, latest_vat) = list.last().unwrap();
    let mut doc = String::from(r#"{"emailHash":""#);
    push_json_escaped(&mut doc, latest_eh);
    doc.push_str(r#"","verifiedAtMs":"#);
    push_u64(&mut doc, *latest_vat);
    doc.push_str(r#","emails":"#);
    push_verified_emails_json_array(&mut doc, list);
    doc.push('}');
    db::put_item(
        TABLE_MCP,
        &db::Item {
            pk: key.pk,
            sk: None,
            attributes_json: doc,
        },
    )
    .map_err(|_| ())
}

pub(crate) fn is_email_verified_for_vault(vault_id: &str, email: &str) -> bool {
    if !is_valid_email(email) {
        return false;
    }
    let list = load_verified_emails_for_vault(vault_id);
    if list.is_empty() {
        return false;
    }
    let want_hash = email_hash_hex(email);
    list.iter()
        .any(|(stored_hash, _)| ct_eq_ascii_hex(stored_hash, &want_hash))
}

fn check_and_bump_rate_bucket(
    pk: &str,
    limit: u64,
    ttl_epoch_s: u64,
) -> Result<(), &'static str> {
    let key = db::KeyValue {
        pk: pk.to_string(),
        sk: None,
    };
    let cur = match db::get_item(TABLE_MCP, &key, true) {
        Ok(Some(it)) => json_get_u64(&it.attributes_json, "count").unwrap_or(0),
        Ok(None) => 0,
        Err(_) => return Err("rate limit store unavailable"),
    };
    if cur >= limit {
        return Err("rate limit exceeded");
    }
    let mut doc = String::from(r#"{"count":"#);
    push_u64(&mut doc, cur.saturating_add(1));
    doc.push_str(r#","ttlEpochS":"#);
    push_u64(&mut doc, ttl_epoch_s);
    doc.push('}');
    let _ = db::put_item(
        TABLE_MCP,
        &db::Item {
            pk: pk.to_string(),
            sk: None,
            attributes_json: doc,
        },
    );
    Ok(())
}

fn check_dedup_window(pk: &str, window_ms: u64, now_ms: u64) -> bool {
    let key = db::KeyValue {
        pk: pk.to_string(),
        sk: None,
    };
    if let Ok(Some(it)) = db::get_item(TABLE_MCP, &key, true) {
        let exp = json_get_u64(&it.attributes_json, "expiresAtMs").unwrap_or(0);
        if now_ms < exp {
            return true;
        }
    }
    let exp_ms = now_ms.saturating_add(window_ms);
    let mut doc = String::from(r#"{"expiresAtMs":"#);
    push_u64(&mut doc, exp_ms);
    doc.push_str(r#","ttlEpochS":"#);
    push_u64(&mut doc, (exp_ms / 1000).saturating_add(120));
    doc.push('}');
    let _ = db::put_item(
        TABLE_MCP,
        &db::Item {
            pk: pk.to_string(),
            sk: None,
            attributes_json: doc,
        },
    );
    false
}

fn clear_dedup_window(pk: &str) {
    let _ = db::delete_item(
        TABLE_MCP,
        &db::KeyValue {
            pk: pk.to_string(),
            sk: None,
        },
    );
}

fn generate_six_digit_code() -> Option<String> {
    let rnd = get_random_bytes(4);
    if rnd.len() != 4 {
        return None;
    }
    let n = u32::from_be_bytes([rnd[0], rnd[1], rnd[2], rnd[3]]) % 1_000_000;
    let mut out = String::with_capacity(6);
    let mut div = 100_000u32;
    for _ in 0..6 {
        out.push((b'0' + ((n / div) % 10) as u8) as char);
        div /= 10;
    }
    Some(out)
}

pub(crate) fn email_status_inner(body_str: &str) -> (u16, String) {
    if !is_valid_json_object(body_str.trim()) {
        return (400, json_err_body("invalid JSON body"));
    }
    let vid = json_get_str(body_str, "vaultId");
    let tok = json_get_str(body_str, "authToken");
    let (vault_id, _) = match verify_vault_credentials(vid.as_deref(), tok.as_deref()) {
        Ok(v) => v,
        Err((st, msg)) => return (st, json_err_body(msg)),
    };
    let cfg = SesConfig::from_env();
    let check_email = json_get_str(body_str, "email");
    let list = load_verified_emails_for_vault(&vault_id);
    let has_verified_email = !list.is_empty();
    let mut verified = false;
    let mut verified_at_ms: Option<u64> = None;
    let mut verified_email_hash: Option<String> = None;

    if let Some(ref em) = check_email {
        if is_valid_email(em) {
            let want = email_hash_hex(em);
            if let Some((eh, vat)) = list.iter().find(|(h, _)| ct_eq_ascii_hex(h, &want)) {
                verified = true;
                verified_email_hash = Some(eh.clone());
                verified_at_ms = Some(*vat);
            }
        }
    } else if let Some((eh, vat)) = list.last() {
        verified = true;
        verified_email_hash = Some(eh.clone());
        verified_at_ms = Some(*vat);
    }

    let mut out = String::from(r#"{"ok":true,"verified":"#);
    out.push_str(if verified { "true" } else { "false" });
    out.push_str(r#","hasVerifiedEmail":"#);
    out.push_str(if has_verified_email { "true" } else { "false" });
    out.push_str(r#","sesConfigured":"#);
    out.push_str(if cfg.is_configured() { "true" } else { "false" });
    if let Some(v) = verified_at_ms {
        out.push_str(r#","verifiedAtMs":"#);
        push_u64(&mut out, v);
    }
    if let Some(ref eh) = verified_email_hash {
        out.push_str(r#","emailHash":""#);
        push_json_escaped(&mut out, eh);
        out.push('"');
    }
    out.push_str(r#","verifiedEmails":"#);
    push_verified_emails_json_array(&mut out, &list);
    out.push('}');
    (200, out)
}

pub(crate) fn email_verify_start_inner(body_str: &str) -> (u16, String) {
    if !is_valid_json_object(body_str.trim()) {
        return (400, json_err_body("invalid JSON body"));
    }
    let vid = json_get_str(body_str, "vaultId");
    let tok = json_get_str(body_str, "authToken");
    let (vault_id, _) = match verify_vault_credentials(vid.as_deref(), tok.as_deref()) {
        Ok(v) => v,
        Err((st, msg)) => return (st, json_err_body(msg)),
    };
    let Some(raw_email) = json_get_str(body_str, "email") else {
        return (400, json_err_body("email is required"));
    };
    if !is_valid_email(&raw_email) {
        return (400, json_err_body("invalid email address"));
    }
    let email = normalize_email(&raw_email);
    let display_name = json_get_str(body_str, "displayName")
        .map(|s| sanitize_single_line(&s, 80))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| String::from("there"));

    let cfg = SesConfig::from_env();
    if !cfg.is_configured() {
        return (
            503,
            json_err_body("Email sending is not configured on this server (missing AWS SES credentials)."),
        );
    }

    let now_ms = server_now_ms();
    let email_hash = email_hash_hex(&email);
    let existing_verified = load_verified_emails_for_vault(&vault_id);
    if existing_verified.len() >= MAX_VERIFIED_EMAILS_PER_VAULT
        && !existing_verified
            .iter()
            .any(|(eh, _)| ct_eq_ascii_hex(eh, &email_hash))
    {
        return (
            400,
            json_err_body("Maximum 16 verified sender emails per vault. Unlink one before adding another."),
        );
    }
    let mut dedup_pk = String::from("EMAIL_VERIFY_DEDUP#");
    dedup_pk.push_str(&vault_id);
    dedup_pk.push('#');
    dedup_pk.push_str(&email_hash);
    if check_dedup_window(&dedup_pk, EMAIL_VERIFY_DEDUP_MS, now_ms) {
        return (
            429,
            json_err_body("Verification email recently sent. Please wait 60 seconds before requesting another."),
        );
    }

    let hour_bucket = (now_ms / 1000) / 3600;
    let mut rate_pk = String::from("EMAIL_RATE_VERIFY#");
    rate_pk.push_str(&vault_id);
    rate_pk.push('#');
    push_u64(&mut rate_pk, hour_bucket);
    if check_and_bump_rate_bucket(
        &rate_pk,
        EMAIL_VERIFY_MAX_PER_HOUR,
        (hour_bucket.saturating_add(2)).saturating_mul(3600),
    )
    .is_err()
    {
        clear_dedup_window(&dedup_pk);
        return (
            429,
            json_err_body("Too many email verification attempts this hour. Please try again later."),
        );
    }

    let tok_bytes = get_random_bytes(24);
    let Some(code) = generate_six_digit_code() else {
        clear_dedup_window(&dedup_pk);
        return (500, json_err_body("entropy unavailable"));
    };
    if tok_bytes.len() != 24 {
        clear_dedup_window(&dedup_pk);
        return (500, json_err_body("entropy unavailable"));
    }
    let raw_token = prefixed("emv_", &bytes_to_hex_lower(&tok_bytes));
    let token_hash = sha256_hex(raw_token.as_bytes());
    let mut code_preimage = String::with_capacity(vault_id.len() + email_hash.len() + 16);
    code_preimage.push_str(&vault_id);
    code_preimage.push(':');
    code_preimage.push_str(&email_hash);
    code_preimage.push(':');
    code_preimage.push_str(&code);
    let code_hash = sha256_hex(code_preimage.as_bytes());

    let expires_at_ms = now_ms.saturating_add(EMAIL_VERIFY_TTL_MS);
    let ttl_epoch_s = (expires_at_ms / 1000).saturating_add(3600);

    // Store ONLY cryptographic hashes at rest — zero plaintext email stored in solid:db!
    let mut doc = String::from(r#"{"vaultId":""#);
    push_json_escaped(&mut doc, &vault_id);
    doc.push_str(r#"","emailHash":""#);
    doc.push_str(&email_hash);
    doc.push_str(r#"","tokenHash":""#);
    doc.push_str(&token_hash);
    doc.push_str(r#"","codeHash":""#);
    doc.push_str(&code_hash);
    doc.push_str(r#"","expiresAtMs":"#);
    push_u64(&mut doc, expires_at_ms);
    doc.push_str(r#","used":false,"ttlEpochS":"#);
    push_u64(&mut doc, ttl_epoch_s);
    doc.push('}');

    let tok_item = db::Item {
        pk: prefixed("EMAIL_VERIFY_TOK#", &token_hash),
        sk: None,
        attributes_json: doc.clone(),
    };
    let mut per_email_code_pk = String::from("EMAIL_VERIFY_CODE#");
    per_email_code_pk.push_str(&vault_id);
    per_email_code_pk.push('#');
    per_email_code_pk.push_str(&email_hash);
    let per_email_code_item = db::Item {
        pk: per_email_code_pk,
        sk: None,
        attributes_json: doc.clone(),
    };
    let code_item = db::Item {
        pk: prefixed("EMAIL_VERIFY_CODE#", &vault_id),
        sk: None,
        attributes_json: doc,
    };
    if db::put_item(TABLE_MCP, &tok_item).is_err()
        || db::put_item(TABLE_MCP, &per_email_code_item).is_err()
        || db::put_item(TABLE_MCP, &code_item).is_err()
    {
        clear_dedup_window(&dedup_pk);
        return (500, json_err_body("failed to persist verification challenge"));
    }

    let mut verify_url = String::from("https://honeypot.grexie.com/?action=verify-email&token=");
    push_url_encoded(&mut verify_url, &raw_token);

    let subject = "Verify your email address for Honeypot Wallet";
    let mut text = String::with_capacity(512);
    text.push_str("Hi ");
    text.push_str(&display_name);
    text.push_str(",\n\nVerify your email address for Honeypot Wallet by opening this link:\n\n");
    text.push_str(&verify_url);
    text.push_str("\n\nOr enter this 6-digit verification code in Honeypot:\n\n    ");
    text.push_str(&code);
    text.push_str("\n\nThis verification expires in 24 hours. If you did not request this, you can safely ignore this message.\n\n— Honeypot Wallet\nhttps://honeypot.grexie.com");

    let safe_name = html_escape(&display_name);
    let safe_url = html_escape(&verify_url);
    let mut html = String::with_capacity(1400);
    html.push_str("<!doctype html><html><body style=\"margin:0;padding:32px 16px;background:#f7f4ec;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:#1d1d1f;\"><div style=\"max-width:520px;margin:0 auto;background:#ffffff;border-radius:18px;padding:32px 28px;border:1px solid #ece5d5;\"><h1 style=\"margin:0 0 12px;font-size:21px;font-weight:700;color:#1d1d1f;\">Verify your Honeypot email</h1><p style=\"margin:0 0 18px;font-size:15px;line-height:1.55;color:#424245;\">Hi ");
    html.push_str(&safe_name);
    html.push_str(", confirm this email address to send Fortitude &amp; EVM address requests directly from your Honeypot Wallet.</p><p style=\"margin:0 0 22px;\"><a href=\"");
    html.push_str(&safe_url);
    html.push_str("\" style=\"display:inline-block;padding:12px 22px;border-radius:999px;background:#f5a623;color:#160e02;text-decoration:none;font-size:15px;font-weight:700;\">Verify Email Address</a></p><div style=\"margin:0 0 20px;padding:14px 18px;border-radius:12px;background:#fbf7ed;border:1px solid #f0e2be;text-align:center;\"><div style=\"font-size:12px;color:#6e6e73;margin-bottom:4px;\">Or enter this 6-digit code in Honeypot</div><div style=\"font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:28px;font-weight:700;letter-spacing:0.22em;color:#1d1d1f;\">");
    html.push_str(&code);
    html.push_str("</div></div><p style=\"margin:0 0 8px;font-size:12px;color:#86868b;\">Expires in 24 hours. Direct link:</p><p style=\"margin:0 0 18px;font-size:12px;word-break:break-all;color:#9340ff;\">");
    html.push_str(&safe_url);
    html.push_str("</p><hr style=\"border:none;border-top:1px solid #ece5d5;margin:18px 0 12px;\"><p style=\"margin:0;font-size:12px;color:#86868b;\">Sent by Honeypot Wallet &middot; <a href=\"https://honeypot.grexie.com\" style=\"color:#86868b;\">honeypot.grexie.com</a></p></div></body></html>");

    if let Err(err) = send_ses_v2(
        &cfg,
        &cfg.from_noreply,
        &[email.as_str()],
        None,
        subject,
        &text,
        &html,
    ) {
        clear_dedup_window(&dedup_pk);
        return (502, json_err_body(&err));
    }

    let mut out = String::from(r#"{"ok":true,"sent":true,"expiresAtMs":"#);
    push_u64(&mut out, expires_at_ms);
    out.push('}');
    (200, out)
}

pub(crate) fn email_verify_confirm_inner(body_str: &str) -> (u16, String) {
    if !is_valid_json_object(body_str.trim()) {
        return (400, json_err_body("invalid JSON body"));
    }
    let now_ms = server_now_ms();
    let link_token = json_get_str(body_str, "token").filter(|t| !t.trim().is_empty());

    let (vault_id, email_hash, tok_hash_opt) = if let Some(raw_tok) = link_token {
        let trimmed = raw_tok.trim();
        if !trimmed.starts_with("emv_") || trimmed.len() != 52 {
            return (400, json_err_body("invalid verification token"));
        }
        // Optional vault authentication: when the unlocked wallet submits `vaultId` + `authToken`
        // alongside the link token, verify ownership BEFORE burning the token and support idempotent
        // confirmation if the link was already clicked/prefetched for this same vault.
        let authed_vid = {
            let vid_in = json_get_str(body_str, "vaultId");
            let auth_in = json_get_str(body_str, "authToken");
            if vid_in.is_some() || auth_in.is_some() {
                match verify_vault_credentials(vid_in.as_deref(), auth_in.as_deref()) {
                    Ok((v, _)) => Some(v),
                    Err((st, msg)) => return (st, json_err_body(msg)),
                }
            } else {
                None
            }
        };
        let tok_hash = sha256_hex(trimmed.as_bytes());
        let key = db::KeyValue {
            pk: prefixed("EMAIL_VERIFY_TOK#", &tok_hash),
            sk: None,
        };
        let item = match db::get_item(TABLE_MCP, &key, true) {
            Ok(Some(it)) => it,
            Ok(None) => {
                if let Some(ref avid) = authed_vid {
                    let list = load_verified_emails_for_vault(avid);
                    if let Some((sh, vat)) = list.last() {
                        let mut out = String::from(
                            r#"{"ok":true,"verified":true,"alreadyVerified":true,"verifiedAtMs":"#,
                        );
                        push_u64(&mut out, *vat);
                        out.push_str(r#","emailHash":""#);
                        push_json_escaped(&mut out, sh);
                        out.push_str(r#"","verifiedEmails":"#);
                        push_verified_emails_json_array(&mut out, &list);
                        out.push('}');
                        return (200, out);
                    }
                }
                return (404, json_err_body("verification link is invalid or already used"));
            }
            Err(_) => return (503, json_err_body("verification store unavailable")),
        };
        let doc = &item.attributes_json;
        if json_get_raw(doc, "used").map(|s| s.trim()) == Some("true") {
            return (409, json_err_body("verification link has already been used"));
        }
        let exp = json_get_u64(doc, "expiresAtMs").unwrap_or(0);
        if now_ms > exp {
            let _ = db::delete_item(TABLE_MCP, &key);
            return (410, json_err_body("verification link has expired"));
        }
        let Some(vid) = json_get_str(doc, "vaultId") else {
            return (500, json_err_body("corrupted verification record"));
        };
        if let Some(ref avid) = authed_vid {
            if avid != &vid {
                return (
                    403,
                    json_err_body(
                        "This verification link belongs to a different Honeypot vault. Sign in with the vault that requested it.",
                    ),
                );
            }
        }
        let Some(eh) = json_get_str(doc, "emailHash") else {
            return (500, json_err_body("corrupted verification record"));
        };
        (vid, eh, Some(tok_hash))
    } else {
        // Vault-authenticated 6-digit code confirmation
        let vid_in = json_get_str(body_str, "vaultId");
        let auth_in = json_get_str(body_str, "authToken");
        let (vid, _) = match verify_vault_credentials(vid_in.as_deref(), auth_in.as_deref()) {
            Ok(v) => v,
            Err((st, msg)) => return (st, json_err_body(msg)),
        };
        let Some(raw_email) = json_get_str(body_str, "email") else {
            return (400, json_err_body("email is required"));
        };
        if !is_valid_email(&raw_email) {
            return (400, json_err_body("invalid email address"));
        }
        let Some(raw_code) = json_get_str(body_str, "code") else {
            return (400, json_err_body("6-digit verification code is required"));
        };
        let code = raw_code.trim();
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return (400, json_err_body("verification code must be 6 digits"));
        }
        let want_eh = email_hash_hex(&raw_email);

        let mut per_email_pk = String::from("EMAIL_VERIFY_CODE#");
        per_email_pk.push_str(&vid);
        per_email_pk.push('#');
        per_email_pk.push_str(&want_eh);
        let per_email_key = db::KeyValue {
            pk: per_email_pk,
            sk: None,
        };
        let legacy_key = db::KeyValue {
            pk: prefixed("EMAIL_VERIFY_CODE#", &vid),
            sk: None,
        };
        let item_opt = match db::get_item(TABLE_MCP, &per_email_key, true) {
            Ok(Some(it)) => Some(it),
            Ok(None) => match db::get_item(TABLE_MCP, &legacy_key, true) {
                Ok(v) => v,
                Err(_) => return (503, json_err_body("verification store unavailable")),
            },
            Err(_) => return (503, json_err_body("verification store unavailable")),
        };
        let Some(item) = item_opt else {
            // Idempotent fallback: if the user already clicked the email link in another tab,
            // pending code items were consumed while `EMAIL_VERIFIED#` holds this exact emailHash.
            let list = load_verified_emails_for_vault(&vid);
            if let Some((sh, vat)) = list.iter().find(|(h, _)| ct_eq_ascii_hex(h, &want_eh)) {
                let mut out = String::from(
                    r#"{"ok":true,"verified":true,"alreadyVerified":true,"verifiedAtMs":"#,
                );
                push_u64(&mut out, *vat);
                out.push_str(r#","emailHash":""#);
                push_json_escaped(&mut out, sh);
                out.push_str(r#"","verifiedEmails":"#);
                push_verified_emails_json_array(&mut out, &list);
                out.push('}');
                return (200, out);
            }
            return (404, json_err_body("no pending email verification found"));
        };
        let key = per_email_key;
        let doc = &item.attributes_json;
        if json_get_raw(doc, "used").map(|s| s.trim()) == Some("true") {
            return (409, json_err_body("verification code has already been used"));
        }
        let exp = json_get_u64(doc, "expiresAtMs").unwrap_or(0);
        if now_ms > exp {
            let _ = db::delete_item(TABLE_MCP, &key);
            return (410, json_err_body("verification code has expired"));
        }
        let Some(stored_eh) = json_get_str(doc, "emailHash") else {
            return (500, json_err_body("corrupted verification record"));
        };
        let Some(stored_ch) = json_get_str(doc, "codeHash") else {
            return (500, json_err_body("corrupted verification record"));
        };
        let mut preimage = String::with_capacity(vid.len() + want_eh.len() + 16);
        preimage.push_str(&vid);
        preimage.push(':');
        preimage.push_str(&want_eh);
        preimage.push(':');
        preimage.push_str(code);
        let want_ch = sha256_hex(preimage.as_bytes());
        if !ct_eq_ascii_hex(&stored_eh, &want_eh) || !ct_eq_ascii_hex(&stored_ch, &want_ch) {
            return (400, json_err_body("incorrect verification code or email"));
        }
        let tok_hash = json_get_str(doc, "tokenHash");
        (vid, stored_eh, tok_hash)
    };

    // Append/upsert verified email hash for vault (preserving any previously verified emails!)
    let mut verified_list = load_verified_emails_for_vault(&vault_id);
    if let Some(entry) = verified_list
        .iter_mut()
        .find(|(eh, _)| ct_eq_ascii_hex(eh, &email_hash))
    {
        entry.1 = now_ms;
    } else {
        if verified_list.len() >= MAX_VERIFIED_EMAILS_PER_VAULT {
            return (
                400,
                json_err_body("Maximum 16 verified sender emails per vault. Unlink one before adding another."),
            );
        }
        verified_list.push((email_hash.clone(), now_ms));
    }

    if save_verified_emails_for_vault(&vault_id, &verified_list).is_err() {
        return (500, json_err_body("failed to save verified email"));
    }

    if let Some(th) = tok_hash_opt {
        let _ = db::delete_item(
            TABLE_MCP,
            &db::KeyValue {
                pk: prefixed("EMAIL_VERIFY_TOK#", &th),
                sk: None,
            },
        );
    }
    let mut per_email_code_pk = String::from("EMAIL_VERIFY_CODE#");
    per_email_code_pk.push_str(&vault_id);
    per_email_code_pk.push('#');
    per_email_code_pk.push_str(&email_hash);
    let _ = db::delete_item(
        TABLE_MCP,
        &db::KeyValue {
            pk: per_email_code_pk,
            sk: None,
        },
    );
    let _ = db::delete_item(
        TABLE_MCP,
        &db::KeyValue {
            pk: prefixed("EMAIL_VERIFY_CODE#", &vault_id),
            sk: None,
        },
    );

    let mut out = String::from(r#"{"ok":true,"verified":true,"verifiedAtMs":"#);
    push_u64(&mut out, now_ms);
    out.push_str(r#","emailHash":""#);
    push_json_escaped(&mut out, &email_hash);
    out.push_str(r#"","verifiedEmails":"#);
    push_verified_emails_json_array(&mut out, &verified_list);
    out.push('}');
    (200, out)
}

pub(crate) fn email_unlink_inner(body_str: &str) -> (u16, String) {
    if !is_valid_json_object(body_str.trim()) {
        return (400, json_err_body("invalid JSON body"));
    }
    let vid = json_get_str(body_str, "vaultId");
    let tok = json_get_str(body_str, "authToken");
    let (vault_id, _) = match verify_vault_credentials(vid.as_deref(), tok.as_deref()) {
        Ok(v) => v,
        Err((st, msg)) => return (st, json_err_body(msg)),
    };

    let target_hash = if let Some(em) = json_get_str(body_str, "email").filter(|s| !s.trim().is_empty()) {
        if !is_valid_email(&em) {
            return (400, json_err_body("invalid email address"));
        }
        Some(email_hash_hex(&em))
    } else {
        json_get_str(body_str, "emailHash")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    };

    let remaining = if let Some(ref th) = target_hash {
        let mut list = load_verified_emails_for_vault(&vault_id);
        list.retain(|(eh, _)| !ct_eq_ascii_hex(eh, th));
        if save_verified_emails_for_vault(&vault_id, &list).is_err() {
            return (500, json_err_body("failed to update verified emails"));
        }
        let mut per_email_code_pk = String::from("EMAIL_VERIFY_CODE#");
        per_email_code_pk.push_str(&vault_id);
        per_email_code_pk.push('#');
        per_email_code_pk.push_str(th);
        let _ = db::delete_item(
            TABLE_MCP,
            &db::KeyValue {
                pk: per_email_code_pk,
                sk: None,
            },
        );
        list
    } else {
        let _ = db::delete_item(
            TABLE_MCP,
            &db::KeyValue {
                pk: prefixed("EMAIL_VERIFIED#", &vault_id),
                sk: None,
            },
        );
        let _ = db::delete_item(
            TABLE_MCP,
            &db::KeyValue {
                pk: prefixed("EMAIL_VERIFY_CODE#", &vault_id),
                sk: None,
            },
        );
        Vec::new()
    };

    let mut out = String::from(r#"{"ok":true,"verified":"#);
    out.push_str(if remaining.is_empty() { "false" } else { "true" });
    out.push_str(r#","remainingCount":"#);
    push_u64(&mut out, remaining.len() as u64);
    out.push_str(r#","verifiedEmails":"#);
    push_verified_emails_json_array(&mut out, &remaining);
    out.push('}');
    (200, out)
}

fn describe_request_item_plain(item_raw: &str) -> String {
    let kind = json_get_str(item_raw, "kind").unwrap_or_default();
    let label = json_get_str(item_raw, "label").unwrap_or_default();
    let symbol = json_get_str(item_raw, "tokenSymbol")
        .or_else(|| json_get_str(item_raw, "token_symbol"))
        .unwrap_or_default();
    let amount = json_get_str(item_raw, "amount").unwrap_or_default();
    let chain_name = json_get_str(item_raw, "chainName")
        .or_else(|| json_get_str(item_raw, "chain_name"))
        .unwrap_or_default();
    let contract = json_get_str(item_raw, "contract").unwrap_or_default();
    let chain_id = json_get_u64(item_raw, "chainId").or_else(|| json_get_u64(item_raw, "chain_id"));

    let mut line = String::with_capacity(128);
    if !label.is_empty() {
        line.push_str(&label);
    } else if kind == "evm" {
        line.push_str(if symbol.is_empty() {
            "EVM Address (0x...)"
        } else {
            &symbol
        });
    } else if kind == "fortitude_native" {
        line.push_str("Fortitude Native FORT (forts3:)");
    } else {
        line.push_str("Fortitude Contract Tag40 (ft1...)");
    }

    if !amount.is_empty() {
        line.push_str(" — ");
        line.push_str(&amount);
    }
    if !symbol.is_empty() && !line.contains(&symbol) {
        line.push_str(" [");
        line.push_str(&symbol);
        line.push(']');
    }
    if !chain_name.is_empty() {
        line.push_str(" (");
        line.push_str(&chain_name);
        line.push(')');
    } else if let Some(cid) = chain_id {
        line.push_str(" (Chain ");
        push_u64(&mut line, cid);
        line.push(')');
    }
    if !contract.is_empty() {
        line.push_str(" · Contract ");
        line.push_str(&contract);
    }
    line
}

fn extract_bare_email_addr(from_header: &str) -> &str {
    let trimmed = from_header.trim();
    if let (Some(lt), Some(gt)) = (trimmed.rfind('<'), trimmed.rfind('>')) {
        if lt < gt {
            return trimmed[lt + 1..gt].trim();
        }
    }
    trimmed
}

fn format_from_with_display_name(display_name: &str, base_from: &str) -> String {
    let addr = extract_bare_email_addr(base_from);
    let mut clean = String::with_capacity(display_name.len().min(72));
    let mut last_ws = true;
    for ch in display_name.chars() {
        if clean.len() >= 72 {
            break;
        }
        // RFC 5322 quoted-string safe printable ASCII only (strip quotes/backslashes/angle brackets/controls)
        if ch.is_ascii_control() || matches!(ch, '"' | '\\' | '<' | '>') {
            continue;
        }
        if !ch.is_ascii() {
            continue;
        }
        if ch.is_ascii_whitespace() {
            if !last_ws && !clean.is_empty() {
                clean.push(' ');
                last_ws = true;
            }
        } else {
            clean.push(ch);
            last_ws = false;
        }
    }
    let clean = clean.trim();
    if clean.is_empty() || addr.is_empty() {
        return base_from.to_string();
    }
    let mut out = String::with_capacity(clean.len() + addr.len() + 6);
    out.push('"');
    out.push_str(clean);
    out.push_str("\" <");
    out.push_str(addr);
    out.push('>');
    out
}

fn send_single_address_request_email(
    cfg: &SesConfig,
    vault_id: &str,
    sender_email: &str,
    sender_name_override: Option<&str>,
    token: &str,
    recipient_email_raw: &str,
    now_ms: u64,
) -> Result<String, (u16, String)> {
    if !is_valid_connect_token(token) {
        return Err((400, String::from("invalid connect token format")));
    }
    if !is_valid_email(recipient_email_raw) {
        return Err((400, String::from("invalid recipient email address")));
    }
    let recipient_email = normalize_email(recipient_email_raw);

    // Load authoritative CONNECT#<token> record and verify ownership!
    let rec = load_connect_record_owned(token, vault_id).map_err(|(st, msg)| (st, String::from(msg)))?;
    let exp_ms = json_get_u64(&rec, "expiresAtMs").unwrap_or(0);
    if now_ms > exp_ms {
        return Err((410, String::from("connect link has expired")));
    }

    // Per-(vaultId, recipientEmail) 60s dedup
    let recip_hash = email_hash_hex(&recipient_email);
    let mut dedup_pk = String::from("EMAIL_DEDUP#");
    dedup_pk.push_str(vault_id);
    dedup_pk.push('#');
    dedup_pk.push_str(&recip_hash);
    if check_dedup_window(&dedup_pk, EMAIL_SEND_DEDUP_MS, now_ms) {
        return Err((
            429,
            String::from("An address request email was recently sent to this recipient; wait 60s."),
        ));
    }

    // Per-vault hourly (50/hr) and daily (200/day) rate limits
    let hour_bucket = (now_ms / 1000) / 3600;
    let day_bucket = (now_ms / 1000) / 86_400;
    let mut hr_pk = String::from("EMAIL_RATE_SEND_HR#");
    hr_pk.push_str(vault_id);
    hr_pk.push('#');
    push_u64(&mut hr_pk, hour_bucket);
    if check_and_bump_rate_bucket(
        &hr_pk,
        EMAIL_SEND_MAX_PER_HOUR,
        (hour_bucket.saturating_add(2)).saturating_mul(3600),
    )
    .is_err()
    {
        clear_dedup_window(&dedup_pk);
        return Err((429, String::from("Hourly email send limit (50/hour) exceeded.")));
    }

    let mut day_pk = String::from("EMAIL_RATE_SEND_DAY#");
    day_pk.push_str(vault_id);
    day_pk.push('#');
    push_u64(&mut day_pk, day_bucket);
    if check_and_bump_rate_bucket(
        &day_pk,
        EMAIL_SEND_MAX_PER_DAY,
        (day_bucket.saturating_add(2)).saturating_mul(86_400),
    )
    .is_err()
    {
        clear_dedup_window(&dedup_pk);
        return Err((429, String::from("Daily email send limit (200/day) exceeded.")));
    }

    let requester_name = sender_name_override
        .map(|s| sanitize_single_line(s, 80))
        .filter(|s| !s.is_empty())
        .or_else(|| json_get_str(&rec, "requesterName").filter(|s| !s.is_empty()))
        .unwrap_or_else(|| String::from("A Honeypot user"));
    let contact_name = json_get_str(&rec, "contactName")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| String::from("there"));
    let note = json_get_str(&rec, "note").unwrap_or_default();
    let items_raw = json_get_raw(&rec, "items").unwrap_or("[]");
    let item_elems = split_json_array_elements(items_raw).unwrap_or_default();

    let mut connect_url = String::from("https://honeypot.grexie.com/connect/");
    connect_url.push_str(token);

    let mut subject = String::with_capacity(requester_name.len() + 48);
    subject.push_str(&requester_name);
    subject.push_str(" requested your wallet address via Honeypot");

    let mut text = String::with_capacity(1024);
    text.push_str("Hi ");
    text.push_str(&contact_name);
    text.push_str(",\n\n");
    text.push_str(&requester_name);
    text.push_str(" (");
    text.push_str(sender_email);
    text.push_str(") is requesting the following wallet address(es) via Honeypot Wallet:\n\n");
    for elem in &item_elems {
        text.push_str("  • ");
        text.push_str(&describe_request_item_plain(elem));
        text.push('\n');
    }
    if !note.is_empty() {
        text.push_str("\nNote: ");
        text.push_str(&note);
        text.push('\n');
    }
    text.push_str("\nReview and choose which address(es) to share using your Honeypot Wallet:\n\n");
    text.push_str(&connect_url);
    text.push_str("\n\nYour approved addresses are end-to-end encrypted directly to the requester's Passkey vault. This link expires in 90 days.\n\n— Honeypot Wallet\nhttps://honeypot.grexie.com");

    let safe_req = html_escape(&requester_name);
    let safe_sender = html_escape(sender_email);
    let safe_contact = html_escape(&contact_name);
    let safe_url = html_escape(&connect_url);

    let mut html = String::with_capacity(2048);
    html.push_str("<!doctype html><html><body style=\"margin:0;padding:32px 16px;background:#f7f4ec;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:#1d1d1f;\"><div style=\"max-width:560px;margin:0 auto;background:#ffffff;border-radius:18px;padding:32px 28px;border:1px solid #ece5d5;\"><h1 style=\"margin:0 0 12px;font-size:20px;font-weight:700;color:#1d1d1f;\">Address request from ");
    html.push_str(&safe_req);
    html.push_str("</h1><p style=\"margin:0 0 16px;font-size:15px;line-height:1.55;color:#424245;\">Hi ");
    html.push_str(&safe_contact);
    html.push_str(", <strong>");
    html.push_str(&safe_req);
    html.push_str("</strong> (");
    html.push_str(&safe_sender);
    html.push_str(") requested the following wallet address(es):</p><ul style=\"margin:0 0 18px;padding:14px 18px 14px 32px;border-radius:12px;background:#fbf7ed;border:1px solid #f0e2be;font-size:14px;line-height:1.6;color:#1d1d1f;\">");
    for elem in &item_elems {
        html.push_str("<li style=\"margin:4px 0;\">");
        html.push_str(&html_escape(&describe_request_item_plain(elem)));
        html.push_str("</li>");
    }
    html.push_str("</ul>");
    if !note.is_empty() {
        html.push_str("<p style=\"margin:0 0 18px;padding:10px 14px;border-left:3px solid #9340ff;background:#f7f3ff;font-size:14px;color:#3b2d5c;\">");
        html.push_str(&html_escape(&note));
        html.push_str("</p>");
    }
    html.push_str("<p style=\"margin:0 0 22px;\"><a href=\"");
    html.push_str(&safe_url);
    html.push_str("\" style=\"display:inline-block;padding:12px 24px;border-radius:999px;background:#f5a623;color:#160e02;text-decoration:none;font-size:15px;font-weight:700;\">Review &amp; Approve in Honeypot</a></p><p style=\"margin:0 0 8px;font-size:12px;color:#86868b;\">Or open this link directly (expires in 90 days):</p><p style=\"margin:0 0 18px;font-size:12px;word-break:break-all;color:#9340ff;\">");
    html.push_str(&safe_url);
    html.push_str("</p><p style=\"margin:0;font-size:12px;color:#6e6e73;\">You choose exactly which items to share. Approved addresses are end-to-end encrypted directly to the requester&apos;s Passkey vault.</p><hr style=\"border:none;border-top:1px solid #ece5d5;margin:18px 0 12px;\"><p style=\"margin:0;font-size:12px;color:#86868b;\">Sent via Honeypot Wallet &middot; Reply directly to reach ");
    html.push_str(&safe_sender);
    html.push_str("</p></div></body></html>");

    let from_header = if requester_name == "A Honeypot user" {
        cfg.from_noreply.clone()
    } else {
        format_from_with_display_name(&requester_name, &cfg.from_noreply)
    };

    match send_ses_v2(
        cfg,
        &from_header,
        &[recipient_email.as_str()],
        Some(sender_email),
        &subject,
        &text,
        &html,
    ) {
        Ok(msg_id) => Ok(msg_id),
        Err(err) => {
            clear_dedup_window(&dedup_pk);
            Err((502, err))
        }
    }
}

pub(crate) fn email_send_request_inner(body_str: &str) -> (u16, String) {
    if !is_valid_json_object(body_str.trim()) {
        return (400, json_err_body("invalid JSON body"));
    }
    let vid = json_get_str(body_str, "vaultId");
    let tok = json_get_str(body_str, "authToken");
    let (vault_id, _) = match verify_vault_credentials(vid.as_deref(), tok.as_deref()) {
        Ok(v) => v,
        Err((st, msg)) => return (st, json_err_body(msg)),
    };
    let Some(sender_email_raw) = json_get_str(body_str, "senderEmail") else {
        return (400, json_err_body("senderEmail is required"));
    };
    if !is_valid_email(&sender_email_raw) {
        return (400, json_err_body("invalid senderEmail"));
    }
    let sender_email = normalize_email(&sender_email_raw);
    if !is_email_verified_for_vault(&vault_id, &sender_email) {
        return (
            403,
            json_err_body("Sender email is not verified for this Honeypot vault. Verify your email first."),
        );
    }
    let cfg = SesConfig::from_env();
    if !cfg.is_configured() {
        return (
            503,
            json_err_body("Email sending is not configured on this server (missing AWS SES credentials)."),
        );
    }
    let Some(connect_token) = json_get_str(body_str, "token") else {
        return (400, json_err_body("token is required"));
    };
    let Some(recipient_email) = json_get_str(body_str, "recipientEmail") else {
        return (400, json_err_body("recipientEmail is required"));
    };
    let sender_name = json_get_str(body_str, "senderName");
    let now_ms = server_now_ms();

    match send_single_address_request_email(
        &cfg,
        &vault_id,
        &sender_email,
        sender_name.as_deref(),
        connect_token.trim(),
        &recipient_email,
        now_ms,
    ) {
        Ok(msg_id) => {
            let mut out = String::from(r#"{"ok":true,"sent":true,"messageId":""#);
            push_json_escaped(&mut out, &msg_id);
            out.push_str(r#""}"#);
            (200, out)
        }
        Err((st, msg)) => (st, json_err_body(&msg)),
    }
}

pub(crate) fn email_send_request_batch_inner(body_str: &str) -> (u16, String) {
    if !is_valid_json_object(body_str.trim()) {
        return (400, json_err_body("invalid JSON body"));
    }
    let vid = json_get_str(body_str, "vaultId");
    let tok = json_get_str(body_str, "authToken");
    let (vault_id, _) = match verify_vault_credentials(vid.as_deref(), tok.as_deref()) {
        Ok(v) => v,
        Err((st, msg)) => return (st, json_err_body(msg)),
    };
    let Some(sender_email_raw) = json_get_str(body_str, "senderEmail") else {
        return (400, json_err_body("senderEmail is required"));
    };
    if !is_valid_email(&sender_email_raw) {
        return (400, json_err_body("invalid senderEmail"));
    }
    let sender_email = normalize_email(&sender_email_raw);
    if !is_email_verified_for_vault(&vault_id, &sender_email) {
        return (
            403,
            json_err_body("Sender email is not verified for this Honeypot vault. Verify your email first."),
        );
    }
    let cfg = SesConfig::from_env();
    if !cfg.is_configured() {
        return (
            503,
            json_err_body("Email sending is not configured on this server (missing AWS SES credentials)."),
        );
    }
    let Some(raw_arr) = json_get_raw(body_str, "requests") else {
        return (400, json_err_body("requests array is required"));
    };
    let Some(elems) = split_json_array_elements(raw_arr) else {
        return (400, json_err_body("requests must be a valid JSON array"));
    };
    if elems.is_empty() || elems.len() > MAX_EMAIL_SEND_BATCH {
        return (400, json_err_body("requests batch must contain 1..=50 recipients"));
    }

    let sender_name = json_get_str(body_str, "senderName");
    let now_ms = server_now_ms();
    let mut sent_count = 0u64;
    let mut out = String::from(r#"{"ok":true,"results":["#);
    for (idx, elem) in elems.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let ctok = json_get_str(elem, "token").unwrap_or_default();
        let remail = json_get_str(elem, "recipientEmail").unwrap_or_default();
        out.push_str(r#"{"token":""#);
        push_json_escaped(&mut out, ctok.trim());
        out.push_str(r#"","ok":"#);
        match send_single_address_request_email(
            &cfg,
            &vault_id,
            &sender_email,
            sender_name.as_deref(),
            ctok.trim(),
            &remail,
            now_ms,
        ) {
            Ok(msg_id) => {
                sent_count += 1;
                out.push_str(r#"true,"messageId":""#);
                push_json_escaped(&mut out, &msg_id);
                out.push_str(r#""}"#);
            }
            Err((_, err)) => {
                out.push_str(r#"false,"error":""#);
                push_json_escaped(&mut out, &err);
                out.push_str(r#""}"#);
            }
        }
    }
    out.push_str(r#"],"sentCount":"#);
    push_u64(&mut out, sent_count);
    out.push('}');
    (200, out)
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn handle_email_status(body_str: &str, out: ResponseOutparam) {
    let (st, resp) = email_status_inner(body_str);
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
pub(crate) fn handle_email_verify_start(body_str: &str, out: ResponseOutparam) {
    let (st, resp) = email_verify_start_inner(body_str);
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
pub(crate) fn handle_email_verify_confirm(body_str: &str, out: ResponseOutparam) {
    let (st, resp) = email_verify_confirm_inner(body_str);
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
pub(crate) fn handle_email_unlink(body_str: &str, out: ResponseOutparam) {
    let (st, resp) = email_unlink_inner(body_str);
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
pub(crate) fn handle_email_send_request(body_str: &str, out: ResponseOutparam) {
    let (st, resp) = email_send_request_inner(body_str);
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
pub(crate) fn handle_email_send_request_batch(body_str: &str, out: ResponseOutparam) {
    let (st, resp) = email_send_request_batch_inner(body_str);
    crate::send_bytes(
        out,
        st,
        "application/json; charset=utf-8",
        "no-store",
        resp.as_bytes(),
        false,
    );
}
