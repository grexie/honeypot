#![no_std]

//! Honeypot — "A pot to store your honey"
//! Ultra-compact `#![no_std]` closed-source Solid Hosted WASI Preview 2 server (zero `core::fmt`).

extern crate alloc;

use alloc::alloc::{GlobalAlloc, Layout};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use wasi::http::outgoing_handler;
use wasi::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingRequest, OutgoingResponse,
    ResponseOutparam, Scheme,
};

wit_bindgen::generate!({
    path: "wit/db.wit",
    world: "db-host",
});

use solid::db::store as db;

struct BumpAlloc<const N: usize> {
    heap: UnsafeCell<[u8; N]>,
    offset: UnsafeCell<usize>,
}

unsafe impl<const N: usize> Sync for BumpAlloc<N> {}

impl<const N: usize> BumpAlloc<N> {
    #[inline]
    unsafe fn reset(&self) {
        *self.offset.get() = 0;
    }
}

unsafe impl<const N: usize> GlobalAlloc for BumpAlloc<N> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let off = &mut *self.offset.get();
        let align = layout.align().max(8);
        let start = (*off + align - 1) & !(align - 1);
        let end = start.saturating_add(layout.size());
        if end > N {
            return core::ptr::null_mut();
        }
        *off = end;
        (*self.heap.get()).as_mut_ptr().add(start)
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static ALLOC: BumpAlloc<{ 12 * 1024 * 1024 }> = BumpAlloc {
    heap: UnsafeCell::new([0u8; 12 * 1024 * 1024]),
    offset: UnsafeCell::new(0),
};

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[no_mangle]
pub unsafe extern "C" fn cabi_realloc(
    old_ptr: *mut u8,
    old_size: usize,
    align: usize,
    new_size: usize,
) -> *mut u8 {
    use alloc::alloc::{alloc, realloc};
    if new_size == 0 {
        return align as *mut u8;
    }
    let layout = Layout::from_size_align_unchecked(new_size, align.max(1));
    if old_size == 0 {
        alloc(layout)
    } else {
        let old_layout = Layout::from_size_align_unchecked(old_size, align.max(1));
        realloc(old_ptr, old_layout, new_size)
    }
}

#[allow(suspicious_runtime_symbol_definitions)]
#[no_mangle]
pub unsafe extern "C" fn memcmp(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    for i in 0..n {
        let a = *s1.add(i);
        let b = *s2.add(i);
        if a != b {
            return (a as i32) - (b as i32);
        }
    }
    0
}

const INDEX_HTML: &[u8] = include_bytes!("../web/dist/index.html");
const ASSETS_S3_HOST: &str = "grexie-honeypot-public-013969385921-eu-west-1.s3.eu-west-1.amazonaws.com";
const FORTITUDE_DEFAULT_RPC: &str = "https://rpc.testnet.fortitude.grexie.com";
const TABLE_VAULTS: &str = "honeypot_vaults";
const TABLE_WC: &str = "honeypot_wc";
const MAX_REQ_BODY: usize = 512 * 1024;

struct HoneypotServer;

wasi::http::proxy::export!(HoneypotServer);

impl wasi::exports::http::incoming_handler::Guest for HoneypotServer {
    fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
        unsafe { ALLOC.reset() };

        let method = request.method();
        let raw_path = request.path_with_query().unwrap_or_else(|| "/".to_string());
        let path = raw_path.split('?').next().unwrap_or("/");

        if path == "/healthz" {
            let u = db::usage();
            let mut s = String::from(
                r#"{"status":"ok","service":"honeypot","tagline":"A pot to store your honey","version":"1.2.0","fortitude_protocol":"v0.5.0-koalabear","closed_source":true,"runtime":"solid-hosted-wasip2","solid_db":{"rcu":"#,
            );
            push_u64(&mut s, u.rcu_consumed as u64);
            s.push_str(r#","wcu":"#);
            push_u64(&mut s, u.wcu_consumed as u64);
            s.push_str(r#","storage_bytes":"#);
            push_u64(&mut s, u.storage_bytes);
            s.push_str("}}");
            send_bytes(response_out, 200, "application/json; charset=utf-8", "no-store", s.as_bytes(), false);
            return;
        }

        if path.starts_with("/_solid/ws/") {
            handle_ws(path, &request, response_out);
            return;
        }

        if path.starts_with("/api/") {
            if matches!(method, Method::Options) {
                if is_wc_relay_path(path) {
                    send_wc_bytes(response_out, 204, "text/plain", b"");
                } else {
                    send_bytes(response_out, 204, "text/plain", "no-store", b"", false);
                }
                return;
            }
            if matches!(method, Method::Get) && path == "/api/icon" {
                handle_icon_proxy(&raw_path, response_out);
                return;
            }
            let body = read_incoming_body(&request, MAX_REQ_BODY);
            let body_str = core::str::from_utf8(&body).unwrap_or("");
            match (method, path) {
                (Method::Post, "/api/vault/put") => handle_vault_put(body_str, response_out),
                (Method::Post, "/api/vault/get") => handle_vault_get(body_str, response_out),
                (Method::Post, "/api/vault/delete") => handle_vault_delete(body_str, response_out),
                (Method::Post, "/api/wc/publish") => handle_wc_publish(body_str, response_out),
                (Method::Post, "/api/wc/poll") => handle_wc_poll(body_str, response_out),
                (Method::Post, "/api/wc/ack") => handle_wc_ack(body_str, response_out),
                (Method::Post, "/api/rpc") => handle_evm_rpc(body_str, response_out),
                (Method::Post, "/api/fortitude") => handle_fortitude_rpc(body_str, response_out),
                (Method::Post, "/api/swap/quote") => handle_swap_quote(body_str, response_out),
                (Method::Post, "/api/bridge/status") => handle_bridge_status(body_str, response_out),
                (Method::Post, "/api/prices") => handle_prices(body_str, response_out),
                _ => send_err(response_out, 404, "unknown api route"),
            }
            return;
        }

        let is_head = matches!(method, Method::Head);
        if !matches!(method, Method::Get | Method::Head) {
            send_bytes(response_out, 405, "text/plain; charset=utf-8", "no-store", b"Method Not Allowed", is_head);
            return;
        }
        serve_static(path, is_head, response_out);
    }
}

fn serve_static(path: &str, is_head: bool, out: ResponseOutparam) {
    if path.contains("..") || path.contains('\0') || path.contains('\\') {
        send_bytes(out, 400, "text/plain; charset=utf-8", "no-store", b"Bad Request", is_head);
        return;
    }
    let trimmed = path.trim_start_matches('/').trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "index.html" || !trimmed.contains('.') {
        send_bytes(out, 200, "text/html; charset=utf-8", "no-cache", INDEX_HTML, is_head);
        return;
    }
    let mut url = String::from("http://");
    url.push_str(ASSETS_S3_HOST);
    url.push('/');
    url.push_str(trimmed);
    match forward_http("GET", &url, None, &[]) {
        Ok((200, bytes)) => {
            let cc = if trimmed.starts_with("assets/") {
                "public, max-age=31536000, immutable"
            } else {
                "public, max-age=86400"
            };
            send_bytes(out, 200, content_type_for(trimmed), cc, &bytes, is_head);
        }
        Ok((status, _)) => send_bytes(out, status, "text/plain; charset=utf-8", "no-store", b"Not Found", is_head),
        Err(_) => send_bytes(out, 502, "text/plain; charset=utf-8", "no-store", b"Asset origin unavailable", is_head),
    }
}

fn content_type_for(path: &str) -> &'static str {
    if path.ends_with(".js") || path.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".json") || path.ends_with(".webmanifest") {
        "application/json; charset=utf-8"
    } else if path.ends_with(".ico") {
        "image/x-icon"
    } else if path.ends_with(".webp") {
        "image/webp"
    } else if path.ends_with(".wasm") {
        "application/wasm"
    } else if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

fn validate_id(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b':')
}

fn prefixed(p: &str, v: &str) -> String {
    let mut s = String::with_capacity(p.len() + v.len());
    s.push_str(p);
    s.push_str(v);
    s
}

fn handle_vault_put(body: &str, out: ResponseOutparam) {
    let Some(vault_id) = json_get_str(body, "vaultId") else {
        send_err(out, 400, "missing vaultId");
        return;
    };
    let Some(auth_hash) = json_get_str(body, "authHash") else {
        send_err(out, 400, "missing authHash");
        return;
    };
    let Some(envelope_raw) = json_get_raw(body, "envelope") else {
        send_err(out, 400, "missing envelope");
        return;
    };
    if !validate_id(&vault_id, 128) || auth_hash.len() != 64 {
        send_err(out, 400, "invalid vaultId or authHash");
        return;
    }

    let cred_id = json_get_str(body, "credentialId");
    let seed_fp = json_get_str(body, "seedFingerprint");
    let auth_token = json_get_str(body, "authToken");
    let updated_at = json_get_u64(body, "updatedAt").unwrap_or(0);

    let pk = prefixed("VAULT#", &vault_id);
    let key = db::KeyValue { pk: pk.clone(), sk: Some("LATEST".to_string()) };

    if let Ok(Some(existing)) = db::get_item(TABLE_VAULTS, &key, true) {
        if let Some(stored_hash) = json_get_str(&existing.attributes_json, "authHash") {
            let ok = auth_token
                .as_deref()
                .map(|t| sha256_hex(t.as_bytes()).eq_ignore_ascii_case(&stored_hash))
                .unwrap_or(false);
            if !ok {
                send_err(out, 403, "vault auth verification failed");
                return;
            }
        }
    }

    let mut doc = String::from(r#"{"vaultId":""#);
    push_json_escaped(&mut doc, &vault_id);
    doc.push_str(r#"","credentialId":"#);
    push_opt_json_str(&mut doc, cred_id.as_deref());
    doc.push_str(r#","seedFingerprint":"#);
    push_opt_json_str(&mut doc, seed_fp.as_deref());
    doc.push_str(r#","authHash":""#);
    push_json_escaped(&mut doc, &auth_hash);
    doc.push_str(r#"","envelope":"#);
    doc.push_str(envelope_raw);
    doc.push_str(r#","updatedAt":"#);
    push_u64(&mut doc, updated_at);
    doc.push('}');

    if let Err(e) = db::put_item(
        TABLE_VAULTS,
        &db::Item { pk, sk: Some("LATEST".to_string()), attributes_json: doc },
    ) {
        send_err(out, 500, &e);
        return;
    }

    let mut idx_doc = String::from(r#"{"vaultId":""#);
    push_json_escaped(&mut idx_doc, &vault_id);
    idx_doc.push_str(r#"","updatedAt":"#);
    push_u64(&mut idx_doc, updated_at);
    idx_doc.push('}');

    if let Some(cid) = cred_id.as_deref() {
        if validate_id(cid, 256) {
            let _ = db::put_item(
                TABLE_VAULTS,
                &db::Item {
                    pk: prefixed("CRED#", cid),
                    sk: Some("VAULT".to_string()),
                    attributes_json: idx_doc.clone(),
                },
            );
        }
    }

    if let Some(fp) = seed_fp.as_deref() {
        if validate_id(fp, 128) {
            let _ = db::put_item(
                TABLE_VAULTS,
                &db::Item {
                    pk: prefixed("SEEDFP#", fp),
                    sk: Some("VAULT".to_string()),
                    attributes_json: idx_doc,
                },
            );
        }
    }

    let mut resp = String::from(r#"{"ok":true,"vaultId":""#);
    push_json_escaped(&mut resp, &vault_id);
    resp.push_str(r#"","updatedAt":"#);
    push_u64(&mut resp, updated_at);
    resp.push_str(r#","storage":"solid:db"}"#);
    send_bytes(out, 200, "application/json; charset=utf-8", "no-store", resp.as_bytes(), false);
}

fn handle_vault_get(body: &str, out: ResponseOutparam) {
    let mut vid = json_get_str(body, "vaultId").filter(|s| validate_id(s, 128));

    if vid.is_none() {
        if let Some(cid) = json_get_str(body, "credentialId").filter(|s| validate_id(s, 256)) {
            let key = db::KeyValue { pk: prefixed("CRED#", &cid), sk: Some("VAULT".to_string()) };
            if let Ok(Some(item)) = db::get_item(TABLE_VAULTS, &key, true) {
                vid = json_get_str(&item.attributes_json, "vaultId");
            }
        }
    }

    if vid.is_none() {
        if let Some(fp) = json_get_str(body, "seedFingerprint").filter(|s| validate_id(s, 128)) {
            let key = db::KeyValue { pk: prefixed("SEEDFP#", &fp), sk: Some("VAULT".to_string()) };
            if let Ok(Some(item)) = db::get_item(TABLE_VAULTS, &key, true) {
                vid = json_get_str(&item.attributes_json, "vaultId");
            }
        }
    }

    let Some(resolved) = vid else {
        send_bytes(out, 200, "application/json; charset=utf-8", "no-store", br#"{"found":false}"#, false);
        return;
    };

    let key = db::KeyValue { pk: prefixed("VAULT#", &resolved), sk: Some("LATEST".to_string()) };
    match db::get_item(TABLE_VAULTS, &key, true) {
        Ok(Some(item)) => {
            let doc = &item.attributes_json;
            let cid = json_get_raw(doc, "credentialId").unwrap_or("null");
            let fp = json_get_raw(doc, "seedFingerprint").unwrap_or("null");
            let env = json_get_raw(doc, "envelope").unwrap_or("{}");
            let upd = json_get_u64(doc, "updatedAt").unwrap_or(0);
            let mut resp = String::from(r#"{"found":true,"vault":{"vaultId":""#);
            push_json_escaped(&mut resp, &resolved);
            resp.push_str(r#"","credentialId":"#);
            resp.push_str(cid);
            resp.push_str(r#","seedFingerprint":"#);
            resp.push_str(fp);
            resp.push_str(r#","envelope":"#);
            resp.push_str(env);
            resp.push_str(r#","updatedAt":"#);
            push_u64(&mut resp, upd);
            resp.push_str("}}");
            send_bytes(out, 200, "application/json; charset=utf-8", "no-store", resp.as_bytes(), false);
        }
        Ok(None) => send_bytes(out, 200, "application/json; charset=utf-8", "no-store", br#"{"found":false}"#, false),
        Err(e) => send_err(out, 500, &e),
    }
}

fn handle_vault_delete(body: &str, out: ResponseOutparam) {
    let Some(vid) = json_get_str(body, "vaultId").filter(|s| validate_id(s, 128)) else {
        send_err(out, 400, "invalid vaultId");
        return;
    };
    let Some(tok) = json_get_str(body, "authToken") else {
        send_err(out, 400, "missing authToken");
        return;
    };
    let key = db::KeyValue { pk: prefixed("VAULT#", &vid), sk: Some("LATEST".to_string()) };
    let Ok(Some(existing)) = db::get_item(TABLE_VAULTS, &key, true) else {
        send_bytes(out, 200, "application/json; charset=utf-8", "no-store", br#"{"ok":true,"deleted":false}"#, false);
        return;
    };
    let stored_hash = json_get_str(&existing.attributes_json, "authHash").unwrap_or_default();
    if !sha256_hex(tok.as_bytes()).eq_ignore_ascii_case(&stored_hash) {
        send_err(out, 403, "vault auth verification failed");
        return;
    }
    let _ = db::delete_item(TABLE_VAULTS, &key);
    if let Some(cid) = json_get_str(&existing.attributes_json, "credentialId") {
        let _ = db::delete_item(
            TABLE_VAULTS,
            &db::KeyValue { pk: prefixed("CRED#", &cid), sk: Some("VAULT".to_string()) },
        );
    }
    send_bytes(out, 200, "application/json; charset=utf-8", "no-store", br#"{"ok":true,"deleted":true}"#, false);
}

fn is_wc_relay_path(path: &str) -> bool {
    matches!(path, "/api/wc/publish" | "/api/wc/poll" | "/api/wc/ack")
}

fn handle_wc_publish(body: &str, out: ResponseOutparam) {
    let Some(topic) = json_get_str(body, "topic").filter(|s| validate_id(s, 128)) else {
        send_wc_err(out, 400, "invalid topic");
        return;
    };
    let Some(id) = json_get_str(body, "id").filter(|s| validate_id(s, 64)) else {
        send_wc_err(out, 400, "invalid id");
        return;
    };
    let sender = json_get_str(body, "sender").unwrap_or_default();
    let Some(ct) = json_get_str(body, "ciphertext") else {
        send_wc_err(out, 400, "missing ciphertext");
        return;
    };
    if ct.len() > 131_072 {
        send_wc_err(out, 400, "ciphertext too large");
        return;
    }
    let ts = json_get_u64(body, "ts").unwrap_or(0);
    let mut sk = String::with_capacity(16 + id.len());
    push_u64_padded15(&mut sk, ts);
    sk.push('#');
    sk.push_str(&id);

    let mut attrs = String::from(r#"{"id":""#);
    push_json_escaped(&mut attrs, &id);
    attrs.push_str(r#"","topic":""#);
    push_json_escaped(&mut attrs, &topic);
    attrs.push_str(r#"","sender":""#);
    push_json_escaped(&mut attrs, &sender);
    attrs.push_str(r#"","ciphertext":""#);
    push_json_escaped(&mut attrs, &ct);
    attrs.push_str(r#"","ts":"#);
    push_u64(&mut attrs, ts);
    attrs.push_str(r#","sk":""#);
    push_json_escaped(&mut attrs, &sk);
    attrs.push_str(r#""}"#);

    match db::put_item(
        TABLE_WC,
        &db::Item { pk: prefixed("WC#", &topic), sk: Some(sk.clone()), attributes_json: attrs },
    ) {
        Ok(()) => {
            let mut resp = String::from(r#"{"ok":true,"sk":""#);
            push_json_escaped(&mut resp, &sk);
            resp.push_str(r#""}"#);
            send_wc_bytes(out, 200, "application/json; charset=utf-8", resp.as_bytes());
        }
        Err(e) => send_wc_err(out, 500, &e),
    }
}

fn handle_wc_poll(body: &str, out: ResponseOutparam) {
    let Some(topic) = json_get_str(body, "topic").filter(|s| validate_id(s, 128)) else {
        send_wc_err(out, 400, "invalid topic");
        return;
    };
    let after = json_get_str(body, "afterSk").unwrap_or_default();
    let limit = json_get_u64(body, "limit").unwrap_or(50).clamp(1, 100) as u32;
    let q = db::QueryPageRequest {
        table: TABLE_WC.to_string(),
        pk: prefixed("WC#", &topic),
        sk_prefix: None,
        after_sk: if after.is_empty() { None } else { Some(after.clone()) },
        limit: Some(limit),
        consistent_read: true,
    };
    match db::query_page(&q) {
        Ok(res) => {
            let mut resp = String::from(r#"{"messages":["#);
            let mut first = true;
            for it in res.items {
                let sk = it.sk.unwrap_or_default();
                if !after.is_empty() && sk.as_str() <= after.as_str() {
                    continue;
                }
                if !first {
                    resp.push(',');
                }
                first = false;
                resp.push_str(&it.attributes_json);
            }
            resp.push(']');
            if let Some(next_sk) = res.next_sk {
                resp.push_str(r#","nextSk":""#);
                push_json_escaped(&mut resp, &next_sk);
                resp.push('"');
            }
            resp.push('}');
            send_wc_bytes(out, 200, "application/json; charset=utf-8", resp.as_bytes());
        }
        Err(e) => send_wc_err(out, 500, &e),
    }
}

fn handle_wc_ack(body: &str, out: ResponseOutparam) {
    let Some(topic) = json_get_str(body, "topic").filter(|s| validate_id(s, 128)) else {
        send_wc_err(out, 400, "invalid topic");
        return;
    };
    let pk = prefixed("WC#", &topic);
    if let Some(arr) = json_get_raw(body, "sks") {
        for sk in parse_json_string_array(arr).into_iter().take(25) {
            let _ = db::delete_item(TABLE_WC, &db::KeyValue { pk: pk.clone(), sk: Some(sk) });
        }
    }
    send_wc_bytes(out, 200, "application/json; charset=utf-8", br#"{"ok":true}"#);
}

fn handle_ws(path: &str, request: &IncomingRequest, out: ResponseOutparam) {
    if path == "/_solid/ws/connect" || path == "/_solid/ws/disconnect" {
        send_bytes(out, 200, "application/json", "no-store", b"", false);
        return;
    }
    if path == "/_solid/ws/message" {
        let body = read_incoming_body(request, 64 * 1024);
        let headers = Fields::new();
        let _ = headers.set(&"content-type".to_string(), &[b"application/json; charset=utf-8".to_vec()]);
        let _ = headers.set(&"x-solid-ws-broadcast".to_string(), &[b"true".to_vec()]);
        send_raw_with_headers(out, 200, headers, &body, false);
        return;
    }
    send_bytes(out, 404, "text/plain", "no-store", b"unknown ws hook", false);
}

fn default_evm_rpcs(chain_id: u64) -> &'static [&'static str] {
    match chain_id {
        1 => &["https://ethereum-rpc.publicnode.com", "https://eth.llamarpc.com"],
        56 => &["https://bsc-rpc.publicnode.com", "https://bsc-dataseed.binance.org"],
        8453 => &["https://base-rpc.publicnode.com", "https://mainnet.base.org"],
        137 => &["https://polygon-bor-rpc.publicnode.com", "https://polygon-rpc.com"],
        42161 => &["https://arbitrum-one-rpc.publicnode.com", "https://arb1.arbitrum.io/rpc"],
        10 => &["https://optimism-rpc.publicnode.com", "https://mainnet.optimism.io"],
        43114 => &["https://avalanche-c-chain-rpc.publicnode.com", "https://api.avax.network/ext/bc/C/rpc"],
        11155111 => &["https://ethereum-sepolia-rpc.publicnode.com", "https://rpc.sepolia.org"],
        84532 => &["https://base-sepolia-rpc.publicnode.com", "https://sepolia.base.org"],
        80002 => &["https://polygon-amoy-bor-rpc.publicnode.com", "https://rpc-amoy.polygon.technology"],
        97 => &["https://bsc-testnet-rpc.publicnode.com"],
        _ => &[],
    }
}

fn is_safe_https(url: &str) -> bool {
    if !url.starts_with("https://") || url.len() > 512 {
        return false;
    }
    let host = url["https://".len()..]
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("");
    let lower = host.to_ascii_lowercase();
    !lower.is_empty()
        && lower != "localhost"
        && !lower.ends_with(".local")
        && !lower.ends_with(".internal")
        && !lower.starts_with("127.")
        && !lower.starts_with("10.")
        && !lower.starts_with("192.168.")
        && !lower.starts_with("169.254.")
}

fn handle_evm_rpc(body: &str, out: ResponseOutparam) {
    let chain_id = json_get_u64(body, "chainId").unwrap_or(1);
    let Some(payload_raw) = json_get_raw(body, "payload") else {
        send_err(out, 400, "missing payload");
        return;
    };
    let mut urls: Vec<String> = Vec::new();
    if let Some(custom) = json_get_str(body, "rpcUrl") {
        if is_safe_https(&custom) {
            urls.push(custom);
        }
    }
    for u in default_evm_rpcs(chain_id) {
        if !urls.iter().any(|x| x == u) {
            urls.push((*u).to_string());
        }
    }
    if urls.is_empty() {
        send_err(out, 400, "no RPC endpoint for chainId");
        return;
    }
    for u in urls.iter().take(2) {
        if let Ok((st, resp)) =
            forward_http("POST", u, Some(payload_raw.as_bytes()), &[("content-type", "application/json")])
        {
            if (200..300).contains(&st) && !resp.is_empty() {
                send_bytes(out, 200, "application/json; charset=utf-8", "no-store", &resp, false);
                return;
            }
        }
    }
    send_err(out, 502, "upstream RPC unavailable");
}

fn handle_fortitude_rpc(body: &str, out: ResponseOutparam) {
    let Some(path) = json_get_str(body, "path") else {
        send_err(out, 400, "missing path");
        return;
    };
    if !path.starts_with('/') || path.contains("..") {
        send_err(out, 400, "invalid path");
        return;
    }
    let base = json_get_str(body, "rpcUrl")
        .filter(|u| is_safe_https(u))
        .unwrap_or_else(|| FORTITUDE_DEFAULT_RPC.to_string());
    let mut full = String::from(base.trim_end_matches('/'));
    full.push_str(&path);
    let method = json_get_str(body, "method").unwrap_or_else(|| "GET".to_string());
    let json_body_raw = json_get_raw(body, "body");
    let raw_body_str = if json_body_raw.is_none() {
        json_get_str(body, "rawBody")
    } else {
        None
    };

    let send_payload: Option<&[u8]> = if let Some(r) = json_body_raw {
        if r == "null" { None } else { Some(r.as_bytes()) }
    } else if let Some(ref s) = raw_body_str {
        Some(s.as_bytes())
    } else {
        None
    };

    let hdrs: &[(&str, &str)] = if send_payload.is_some() {
        &[("content-type", "application/json")]
    } else {
        &[]
    };
    match forward_http(&method, &full, send_payload, hdrs) {
        Ok((st, bytes)) => send_bytes(out, st, "application/json; charset=utf-8", "no-store", &bytes, false),
        Err(e) => send_err(out, 502, e),
    }
}

fn handle_swap_quote(body: &str, out: ResponseOutparam) {
    let from_chain = json_get_u64(body, "fromChain").unwrap_or(1);
    let to_chain = json_get_u64(body, "toChain").unwrap_or(from_chain);
    let (Some(from_tok), Some(to_tok), Some(from_amt), Some(from_addr)) = (
        json_get_str(body, "fromToken"),
        json_get_str(body, "toToken"),
        json_get_str(body, "fromAmount"),
        json_get_str(body, "fromAddress"),
    ) else {
        send_err(out, 400, "missing quote params");
        return;
    };
    let slip = json_get_raw(body, "slippage").unwrap_or("0.005");
    let mut url = String::from("https://li.quest/v1/quote?fromChain=");
    push_u64(&mut url, from_chain);
    url.push_str("&toChain=");
    push_u64(&mut url, to_chain);
    url.push_str("&fromToken=");
    push_url_encoded(&mut url, &from_tok);
    url.push_str("&toToken=");
    push_url_encoded(&mut url, &to_tok);
    url.push_str("&fromAmount=");
    push_url_encoded(&mut url, &from_amt);
    url.push_str("&fromAddress=");
    push_url_encoded(&mut url, &from_addr);
    url.push_str("&slippage=");
    url.push_str(slip);
    url.push_str("&integrator=honeypot");
    match forward_http("GET", &url, None, &[("accept", "application/json")]) {
        Ok((st, bytes)) => send_bytes(out, st, "application/json; charset=utf-8", "no-store", &bytes, false),
        Err(e) => send_err(out, 502, e),
    }
}

fn handle_bridge_status(body: &str, out: ResponseOutparam) {
    let Some(tx_hash) = json_get_str(body, "txHash") else {
        send_err(out, 400, "missing txHash");
        return;
    };
    let from_chain = json_get_u64(body, "fromChain").unwrap_or(1);
    let to_chain = json_get_u64(body, "toChain").unwrap_or(1);
    let mut url = String::from("https://li.quest/v1/status?txHash=");
    push_url_encoded(&mut url, &tx_hash);
    url.push_str("&fromChain=");
    push_u64(&mut url, from_chain);
    url.push_str("&toChain=");
    push_u64(&mut url, to_chain);
    if let Some(b) = json_get_str(body, "bridge") {
        url.push_str("&bridge=");
        push_url_encoded(&mut url, &b);
    }
    match forward_http("GET", &url, None, &[("accept", "application/json")]) {
        Ok((st, bytes)) => send_bytes(out, st, "application/json; charset=utf-8", "no-store", &bytes, false),
        Err(e) => send_err(out, 502, e),
    }
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hi = (b[i + 1] as char).to_digit(16);
            let lo = (b[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        } else if b[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_default()
}

fn sniff_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 4 {
        return None;
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        return Some("image/x-icon");
    }
    // Check UTF-8 SVG (skipping leading whitespace / XML prolog)
    if let Ok(head) = core::str::from_utf8(&bytes[..bytes.len().min(256)]) {
        let t = head.trim_start();
        if t.starts_with("<svg") || (t.starts_with("<?xml") && t.contains("<svg")) {
            return Some("image/svg+xml");
        }
    }
    None
}

fn handle_icon_proxy(raw_path: &str, out: ResponseOutparam) {
    let query = raw_path.split_once('?').map(|(_, q)| q).unwrap_or("");
    let mut target: Option<String> = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "url" {
                target = Some(url_decode(v));
                break;
            }
        }
    }
    let Some(url) = target else {
        send_err(out, 400, "missing url");
        return;
    };
    if url.len() > 512 || !is_safe_https(&url) {
        send_err(out, 400, "invalid icon url");
        return;
    }
    match forward_http("GET", &url, None, &[("accept", "image/*")]) {
        Ok((st, bytes)) if (200..300).contains(&st) && !bytes.is_empty() && bytes.len() <= 262_144 => {
            if let Some(mime) = sniff_image_mime(&bytes) {
                send_bytes(out, 200, mime, "public, max-age=86400", &bytes, false);
            } else {
                send_err(out, 404, "not an image");
            }
        }
        _ => send_err(out, 404, "icon not found"),
    }
}

fn handle_prices(body: &str, out: ResponseOutparam) {
    let Some(arr) = json_get_raw(body, "coins") else {
        send_err(out, 400, "missing coins");
        return;
    };
    let coins = parse_json_string_array(arr);
    if coins.is_empty() || coins.len() > 60 {
        send_err(out, 400, "invalid coins");
        return;
    }
    let mut url = String::from("https://coins.llama.fi/prices/current/");
    for (i, c) in coins.iter().enumerate() {
        if i > 0 {
            url.push(',');
        }
        push_url_encoded(&mut url, c);
    }
    match forward_http("GET", &url, None, &[("accept", "application/json")]) {
        Ok((st, bytes)) => send_bytes(out, st, "application/json; charset=utf-8", "public, max-age=30", &bytes, false),
        Err(e) => send_err(out, 502, e),
    }
}

fn forward_http(
    method_str: &str,
    url: &str,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
) -> Result<(u16, Vec<u8>), &'static str> {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        (Scheme::Https, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (Scheme::Http, r)
    } else {
        return Err("unsupported scheme");
    };
    let (authority, pq) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    let headers = Fields::new();
    let _ = headers.set(&"user-agent".to_string(), &[b"HoneypotWallet/1.0".to_vec()]);
    for (k, v) in extra_headers {
        let _ = headers.set(&k.to_string(), &[v.as_bytes().to_vec()]);
    }
    if let Some(b) = body {
        let _ = headers.set(&"content-length".to_string(), &[u64_to_bytes(b.len() as u64)]);
    }

    let req = OutgoingRequest::new(headers);
    let m = match method_str {
        "POST" => Method::Post,
        "PUT" => Method::Put,
        "DELETE" => Method::Delete,
        "HEAD" => Method::Head,
        _ => Method::Get,
    };
    let _ = req.set_method(&m);
    let _ = req.set_scheme(Some(&scheme));
    let _ = req.set_authority(Some(authority));
    let _ = req.set_path_with_query(Some(pq));

    let ob = if body.is_some() {
        Some(req.body().map_err(|_| "outgoing body err")?)
    } else {
        None
    };

    let fut = outgoing_handler::handle(req, None).map_err(|_| "egress denied")?;

    if let (Some(b), Some(ob)) = (body, ob) {
        {
            let stream = ob.write().map_err(|_| "outgoing stream err")?;
            for chunk in b.chunks(4096) {
                stream.blocking_write_and_flush(chunk).map_err(|_| "outgoing write err")?;
            }
        }
        OutgoingBody::finish(ob, None).map_err(|_| "outgoing finish err")?;
    }

    fut.subscribe().block();
    let incoming = fut
        .get()
        .ok_or("missing response")?
        .map_err(|_| "response consumed")?
        .map_err(|_| "egress failed")?;

    let status = incoming.status();
    let mut out_bytes = Vec::with_capacity(if pq.ends_with(".wasm") { 1_600_000 } else { 8192 });
    if let Ok(in_body) = incoming.consume() {
        if let Ok(stream) = in_body.stream() {
            loop {
                match stream.blocking_read(16384) {
                    Ok(chunk) if !chunk.is_empty() => {
                        if out_bytes.len() + chunk.len() > 3_000_000 {
                            break;
                        }
                        out_bytes.extend_from_slice(&chunk);
                    }
                    _ => break,
                }
            }
        }
    }
    Ok((status, out_bytes))
}

fn find_json_value_start(json: &str, key: &str) -> Option<usize> {
    let bytes = json.as_bytes();
    let kb = key.as_bytes();
    let mut i = 0;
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
        if c == b'{' || c == b'[' {
            depth += 1;
            i += 1;
            continue;
        }
        if c == b'}' || c == b']' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if c == b'"' {
            let end_q = i + 1 + kb.len();
            if depth == 1 && end_q < bytes.len() && bytes[end_q] == b'"' && &bytes[i + 1..end_q] == kb {
                let mut j = end_q + 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    return Some(j);
                }
            }
            in_str = true;
            i += 1;
            continue;
        }
        i += 1;
    }
    None
}

fn json_get_raw<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let start = find_json_value_start(json, key)?;
    let bytes = json.as_bytes();
    if start >= bytes.len() {
        return None;
    }
    let first = bytes[start];
    if first == b'"' {
        let mut i = start + 1;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                return Some(&json[start..=i]);
            }
            i += 1;
        }
        return None;
    }
    if first == b'{' || first == b'[' {
        let mut i = start;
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
            if c == b'"' {
                in_str = true;
            } else if c == b'{' || c == b'[' {
                depth += 1;
            } else if c == b'}' || c == b']' {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&json[start..=i]);
                }
            }
            i += 1;
        }
        return None;
    }
    let mut i = start;
    while i < bytes.len() && !matches!(bytes[i], b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t') {
        i += 1;
    }
    Some(&json[start..i])
}

fn json_unescape_str(raw: &str) -> Option<String> {
    let inner = raw.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn json_get_str(json: &str, key: &str) -> Option<String> {
    let raw = json_get_raw(json, key)?;
    if raw == "null" {
        return None;
    }
    json_unescape_str(raw)
}

fn json_get_u64(json: &str, key: &str) -> Option<u64> {
    let raw = json_get_raw(json, key)?.trim_matches('"');
    let mut val = 0u64;
    if raw.is_empty() {
        return None;
    }
    for b in raw.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(val)
}

fn parse_json_string_array(arr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = arr.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    if let Some(s) = json_unescape_str(&arr[start..=i]) {
                        out.push(s);
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

fn push_json_escaped(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
}

fn push_opt_json_str(out: &mut String, opt: Option<&str>) {
    match opt {
        Some(v) => {
            out.push('"');
            push_json_escaped(out, v);
            out.push('"');
        }
        None => out.push_str("null"),
    }
}

fn push_u64(out: &mut String, n: u64) {
    let bytes = u64_to_bytes(n);
    for b in bytes {
        out.push(b as char);
    }
}

fn push_u64_padded15(out: &mut String, n: u64) {
    let bytes = u64_to_bytes(n);
    for _ in bytes.len()..15 {
        out.push('0');
    }
    for b in bytes {
        out.push(b as char);
    }
}

fn read_incoming_body(request: &IncomingRequest, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let Ok(in_body) = request.consume() else {
        return out;
    };
    let Ok(stream) = in_body.stream() else {
        return out;
    };
    loop {
        match stream.blocking_read(8192) {
            Ok(chunk) if !chunk.is_empty() => {
                let rem = max_bytes.saturating_sub(out.len());
                if rem == 0 {
                    break;
                }
                let take = chunk.len().min(rem);
                out.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    break;
                }
            }
            _ => break,
        }
    }
    out
}

fn send_err(out: ResponseOutparam, status: u16, msg: &str) {
    let mut body = String::from(r#"{"error":""#);
    push_json_escaped(&mut body, msg);
    body.push_str(r#""}"#);
    send_bytes(out, status, "application/json; charset=utf-8", "no-store", body.as_bytes(), false);
}

fn send_wc_err(out: ResponseOutparam, status: u16, msg: &str) {
    let mut body = String::from(r#"{"error":""#);
    push_json_escaped(&mut body, msg);
    body.push_str(r#""}"#);
    send_wc_bytes(out, status, "application/json; charset=utf-8", body.as_bytes());
}

/// Anonymous, credential-free CORS strictly for the encrypted WalletConnect relay routes
/// (`/api/wc/publish`, `/api/wc/poll`, `/api/wc/ack` and their `OPTIONS` preflights).
/// Never emits `Access-Control-Allow-Credentials`.
fn send_wc_bytes(out: ResponseOutparam, status: u16, content_type: &str, body: &[u8]) {
    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[content_type.as_bytes().to_vec()]);
    let _ = headers.set(&"content-length".to_string(), &[u64_to_bytes(body.len() as u64)]);
    let _ = headers.set(&"cache-control".to_string(), &[b"no-store".to_vec()]);
    let _ = headers.set(&"access-control-allow-origin".to_string(), &[b"*".to_vec()]);
    let _ = headers.set(&"access-control-allow-methods".to_string(), &[b"POST, OPTIONS".to_vec()]);
    let _ = headers.set(&"access-control-allow-headers".to_string(), &[b"Content-Type".to_vec()]);
    let _ = headers.set(&"access-control-max-age".to_string(), &[b"86400".to_vec()]);
    send_raw_with_headers(out, status, headers, body, false);
}

fn send_bytes(
    out: ResponseOutparam,
    status: u16,
    content_type: &str,
    cache_control: &str,
    body: &[u8],
    is_head: bool,
) {
    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[content_type.as_bytes().to_vec()]);
    let _ = headers.set(&"content-length".to_string(), &[u64_to_bytes(body.len() as u64)]);
    let _ = headers.set(&"cache-control".to_string(), &[cache_control.as_bytes().to_vec()]);
    send_raw_with_headers(out, status, headers, body, is_head);
}

fn send_raw_with_headers(
    out: ResponseOutparam,
    status: u16,
    headers: Fields,
    body: &[u8],
    is_head: bool,
) {
    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let ob = resp.body().expect("outgoing body");
    ResponseOutparam::set(out, Ok(resp));
    if !is_head && !body.is_empty() {
        if let Ok(stream) = ob.write() {
            for chunk in body.chunks(4096) {
                if stream.blocking_write_and_flush(chunk).is_err() {
                    break;
                }
            }
            drop(stream);
        }
    }
    let _ = OutgoingBody::finish(ob, None);
}

fn u64_to_bytes(mut n: u64) -> Vec<u8> {
    if n == 0 {
        return alloc::vec![b'0'];
    }
    let mut buf = [0u8; 20];
    let mut i = 20;
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    buf[i..].to_vec()
}

fn push_url_encoded(out: &mut String, input: &str) {
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_nibble(b >> 4));
            out.push(hex_nibble(b & 0x0f));
        }
    }
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        _ => (b'A' + (n - 10)) as char,
    }
}

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut hex = String::with_capacity(64);
    for word in h {
        for byte in word.to_be_bytes() {
            hex.push(hex_nibble(byte >> 4).to_ascii_lowercase());
            hex.push(hex_nibble(byte & 0x0f).to_ascii_lowercase());
        }
    }
    hex
}
