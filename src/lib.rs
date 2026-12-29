#![no_std]

//! Honeypot — "A pot to store your honey"
//! Ultra-compact `#![no_std]` closed-source Solid Hosted WASI Preview 2 server (zero `core::fmt`).

extern crate alloc;

use alloc::alloc::{GlobalAlloc, Layout};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use wasi::clocks::wall_clock;
use wasi::filesystem::preopens;
use wasi::filesystem::types::{DescriptorFlags, OpenFlags, PathFlags};
use wasi::http::outgoing_handler;
use wasi::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingRequest, OutgoingResponse,
    ResponseOutparam, Scheme,
};
use wasi::io::streams::StreamError;
use wasi::random::random as wasi_random;

mod mcp;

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
include!(concat!(env!("OUT_DIR"), "/embedded_dist.rs"));
const FORTITUDE_DEFAULT_RPC: &str = "https://rpc.testnet-maranaia.fortitude.grexie.com";
const TABLE_VAULTS: &str = "honeypot_vaults";
const TABLE_SESSIONS: &str = "honeypot_sessions";
const TABLE_WC: &str = "honeypot_wc";
const MAX_REQ_BODY: usize = 2 * 1024 * 1024;
const MAX_VAULT_BODY: usize = 128 * 1024;
const MAX_SESSION_BODY: usize = 4 * 1024;
const MAX_WC_BODY: usize = 256 * 1024;
const MAX_WC_CIPHERTEXT: usize = 240 * 1024;
const MAX_STATIC_RESP: usize = 3_000_000;
const MAX_RPC_RESP: usize = 4 * 1024 * 1024;
const MAX_ICON_RESP: usize = 262_144;

struct HoneypotServer;

wasi::http::proxy::export!(HoneypotServer);

impl wasi::exports::http::incoming_handler::Guest for HoneypotServer {
    fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
        unsafe { ALLOC.reset() };

        let method = request.method();
        let raw_path = request.path_with_query().unwrap_or_else(|| "/".to_string());
        let path = raw_path.split('?').next().unwrap_or("/");

        if path == "/healthz" {
            send_bytes(
                response_out,
                200,
                "application/json; charset=utf-8",
                "no-store",
                br#"{"status":"ok","service":"honeypot","tagline":"A pot to store your honey","version":"1.3.0","fortitude_protocol":"v0.8.3-koalabear-v14","closed_source":true,"runtime":"solid-hosted-wasip2"}"#,
                false,
            );
            return;
        }

        if path.starts_with("/_solid/ws/") {
            handle_ws(path, &request, response_out);
            return;
        }

        if mcp::is_mcp_route(path) {
            mcp::handle(&method, path, &raw_path, &request, response_out);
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
            if matches!(method, Method::Get) {
                if let Some(addr) = path.strip_prefix("/api/fortscan/sources/") {
                    handle_fortscan_sources_proxy(addr, response_out);
                    return;
                }
            }
            let body_cap = if is_wc_relay_path(path) {
                MAX_WC_BODY
            } else if path.starts_with("/api/session/") {
                MAX_SESSION_BODY
            } else if path.starts_with("/api/vault/") {
                MAX_VAULT_BODY
            } else {
                MAX_REQ_BODY
            };
            let body = match read_incoming_body_checked(&request, body_cap) {
                Ok(b) => b,
                Err(()) => {
                    if is_wc_relay_path(path) {
                        send_wc_err(response_out, 413, "payload too large");
                    } else {
                        send_err(response_out, 413, "payload too large");
                    }
                    return;
                }
            };
            let Ok(body_str) = core::str::from_utf8(&body) else {
                if is_wc_relay_path(path) {
                    send_wc_err(response_out, 400, "invalid utf-8 body");
                } else {
                    send_err(response_out, 400, "invalid utf-8 body");
                }
                return;
            };
            match (method, path) {
                (Method::Post, "/api/vault/put") => handle_vault_put(body_str, response_out),
                (Method::Post, "/api/vault/get") => handle_vault_get(body_str, response_out),
                (Method::Post, "/api/vault/delete") => handle_vault_delete(body_str, response_out),
                (Method::Post, "/api/session/create") => handle_session_create(body_str, response_out),
                (Method::Post, "/api/session/resume") => handle_session_resume(body_str, response_out),
                (Method::Post, "/api/session/revoke") => handle_session_revoke(body_str, response_out),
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
        let accepts_gzip = request
            .headers()
            .get(&"accept-encoding".to_string())
            .iter()
            .any(|v| core::str::from_utf8(v).map(|s| s.contains("gzip")).unwrap_or(false));
        let has_version_query = raw_path.contains("?v=") || raw_path.contains("&v=");
        serve_static(path, is_head, accepts_gzip, has_version_query, response_out);
    }
}

fn is_allowed_static_extension(path: &str) -> bool {
    // Strictly allow non-HTML/non-SVG static assets only ([HP-03]); index.html is served from embedded INDEX_HTML.
    path.ends_with(".js")
        || path.ends_with(".mjs")
        || path.ends_with(".css")
        || path.ends_with(".png")
        || path.ends_with(".jpg")
        || path.ends_with(".jpeg")
        || path.ends_with(".ico")
        || path.ends_with(".webp")
        || path.ends_with(".wasm")
        || path.ends_with(".json")
        || path.ends_with(".webmanifest")
        || path.ends_with(".woff2")
        || path.ends_with(".ttf")
}

fn read_embedded_public_file(rel_path: &str) -> Option<Vec<u8>> {
    let dirs = preopens::get_directories();
    for (dir, mount_path) in dirs {
        let m = mount_path.trim_matches('/');
        if m != "public" {
            continue;
        }
        let Ok(file) = dir.open_at(
            PathFlags::empty(),
            rel_path,
            OpenFlags::empty(),
            DescriptorFlags::READ,
        ) else {
            return None;
        };
        let cap = match file.stat() {
            Ok(st) => {
                if st.size > MAX_STATIC_RESP as u64 {
                    return None;
                }
                st.size as usize
            }
            Err(_) => 8192,
        };
        let mut out = Vec::with_capacity(cap);
        let mut offset: u64 = 0;
        loop {
            match file.read(65_536, offset) {
                Ok((chunk, eof)) => {
                    if !chunk.is_empty() {
                        if out.len().saturating_add(chunk.len()) > MAX_STATIC_RESP {
                            return None;
                        }
                        offset = offset.saturating_add(chunk.len() as u64);
                        out.extend_from_slice(&chunk);
                    }
                    if eof || chunk.is_empty() {
                        break;
                    }
                }
                Err(_) => return None,
            }
        }
        return Some(out);
    }
    None
}

fn serve_static(
    path: &str,
    is_head: bool,
    accepts_gzip: bool,
    has_version_query: bool,
    out: ResponseOutparam,
) {
    if path.contains("..")
        || path.contains('\0')
        || path.contains('\\')
        || path.starts_with("//")
        || path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        send_bytes(out, 400, "text/plain; charset=utf-8", "no-store", b"Bad Request", is_head);
        return;
    }
    let trimmed = path.trim_start_matches('/').trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "index.html" || !trimmed.contains('.') {
        send_bytes(out, 200, "text/html; charset=utf-8", "no-cache", INDEX_HTML, is_head);
        return;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'))
        || !is_allowed_static_extension(trimmed)
    {
        send_bytes(out, 404, "text/plain; charset=utf-8", "no-store", b"Not Found", is_head);
        return;
    }
    let cc = if trimmed.starts_with("assets/") || (trimmed.ends_with(".wasm") && has_version_query) {
        "public, max-age=31536000, immutable"
    } else if trimmed.ends_with(".wasm") {
        "no-cache"
    } else {
        "public, max-age=86400"
    };

    // 1. Serve all built frontend dist assets (`assets/*`, `fort_zk.wasm`, `logo.png`, icons, social cards)
    // directly from the immutable `.solid` component (`include_bytes!`) for instant 1ms serving and zero S3 drift.
    if accepts_gzip {
        if let Some(gz_bytes) = lookup_embedded_dist_gz(trimmed) {
            send_bytes_gzip(out, 200, content_type_for(trimmed), cc, gz_bytes, is_head);
            return;
        }
    }
    if let Some(bytes) = lookup_embedded_dist(trimmed) {
        send_bytes(out, 200, content_type_for(trimmed), cc, bytes, is_head);
        return;
    }

    // 2. Fallback to embedded readonly `/public` VFS if mounted.
    if let Some(bytes) = read_embedded_public_file(trimmed) {
        send_bytes(out, 200, content_type_for(trimmed), cc, &bytes, is_head);
        return;
    }

    // 3. `[M5]` Strict fail-closed static serving: all verified build assets are embedded at
    //    compile time via `build.rs`; never proxy unverified remote S3 JS/WASM onto same-origin!
    send_bytes(out, 404, "text/plain; charset=utf-8", "no-store", b"Not Found", is_head);
}

fn content_type_for(path: &str) -> &'static str {
    if path.ends_with(".js") || path.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".jpg") || path.ends_with(".jpeg") {
        "image/jpeg"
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

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn ct_eq_ascii_hex(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..ab.len() {
        diff |= ab[i].to_ascii_lowercase() ^ bb[i].to_ascii_lowercase();
    }
    diff == 0
}

fn verify_vault_auth(stored_doc: &str, auth_token: Option<&str>) -> Result<bool, &'static str> {
    let Some(stored_hash) = json_get_str(stored_doc, "authHash") else {
        return Err("corrupt vault auth record");
    };
    if !is_valid_sha256_hex(&stored_hash) {
        return Err("corrupt vault auth record");
    }
    let Some(tok) = auth_token.filter(|t| !t.is_empty()) else {
        return Ok(false);
    };
    Ok(ct_eq_ascii_hex(&sha256_hex(tok.as_bytes()), &stored_hash))
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(hex_nibble(b >> 4));
        s.push(hex_nibble(b & 0x0f));
    }
    s
}

fn db_write_err_response(err: &str) -> (u16, &'static str) {
    if err.contains("RateLimited") || err.contains("WCU/s") || err.contains("quota") {
        (429, "vault write rate limited, please retry")
    } else if err.contains("ItemTooLarge") || err.contains("exceeds max_item_bytes") {
        (413, "vault exceeds maximum storage item size")
    } else {
        (500, "vault storage error")
    }
}

fn estimate_item_bytes(pk: &str, sk: Option<&str>, attrs: &str) -> usize {
    pk.len() + sk.map(|s| s.len()).unwrap_or(0) + attrs.len()
}

fn verify_index_overwrite_auth(
    idx_pk: String,
    target_vault_id: &str,
    auth_token: Option<&str>,
    prev_auth_token: Option<&str>,
) -> Result<bool, (u16, &'static str)> {
    let idx_key = db::KeyValue { pk: idx_pk, sk: Some("VAULT".to_string()) };
    let existing_idx = match db::get_item(TABLE_VAULTS, &idx_key, true) {
        Ok(v) => v,
        Err(_) => return Err((500, "vault storage error")),
    };
    let Some(idx_item) = existing_idx else {
        return Ok(false);
    };
    let Some(existing_vid) = json_get_str(&idx_item.attributes_json, "vaultId") else {
        return Err((403, "vault index ownership check failed"));
    };
    if existing_vid == target_vault_id {
        return Ok(true);
    }
    let old_key = db::KeyValue { pk: prefixed("VAULT#", &existing_vid), sk: Some("LATEST".to_string()) };
    let old_vault = match db::get_item(TABLE_VAULTS, &old_key, true) {
        Ok(v) => v,
        Err(_) => return Err((500, "vault storage error")),
    };
    let Some(old_item) = old_vault else {
        return Ok(false);
    };
    let ok_cur = verify_vault_auth(&old_item.attributes_json, auth_token)
        .map_err(|_| (403, "vault auth record invalid"))?;
    let ok_prev = if !ok_cur && prev_auth_token.is_some() {
        verify_vault_auth(&old_item.attributes_json, prev_auth_token)
            .map_err(|_| (403, "vault auth record invalid"))?
    } else {
        false
    };
    if !ok_cur && !ok_prev {
        return Err((403, "index already bound to another vault"));
    }
    Ok(false)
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
    if !validate_id(&vault_id, 128) || !is_valid_sha256_hex(&auth_hash) {
        send_err(out, 400, "invalid vaultId or authHash");
        return;
    }
    if !is_valid_json_object(envelope_raw) {
        send_err(out, 400, "invalid envelope json");
        return;
    }

    let cred_id = json_get_str(body, "credentialId");
    let seed_fp = json_get_str(body, "seedFingerprint");
    let Some(auth_token) = json_get_str(body, "authToken").filter(|t| !t.is_empty()) else {
        send_err(out, 401, "missing authToken");
        return;
    };
    // Always bind authToken to authHash on BOTH initial creation and updates ([HP-02]).
    if !ct_eq_ascii_hex(&sha256_hex(auth_token.as_bytes()), &auth_hash) {
        send_err(out, 403, "authToken does not match authHash");
        return;
    }
    let prev_auth_token = json_get_str(body, "previousAuthToken");
    let updated_at = json_get_u64(body, "updatedAt").unwrap_or(0);

    let pk = prefixed("VAULT#", &vault_id);
    let key = db::KeyValue { pk: pk.clone(), sk: Some("LATEST".to_string()) };

    let mut old_cred_id: Option<String> = None;
    let mut old_seed_fp: Option<String> = None;
    match db::get_item(TABLE_VAULTS, &key, true) {
        Ok(Some(existing)) => {
            let ok_cur = match verify_vault_auth(&existing.attributes_json, Some(&auth_token)) {
                Ok(v) => v,
                Err(msg) => {
                    send_err(out, 403, msg);
                    return;
                }
            };
            let ok_prev = if !ok_cur && prev_auth_token.is_some() {
                match verify_vault_auth(&existing.attributes_json, prev_auth_token.as_deref()) {
                    Ok(v) => v,
                    Err(msg) => {
                        send_err(out, 403, msg);
                        return;
                    }
                }
            } else {
                false
            };
            if !ok_cur && !ok_prev {
                send_err(out, 403, "vault auth verification failed");
                return;
            }
            old_cred_id = json_get_str(&existing.attributes_json, "credentialId");
            old_seed_fp = json_get_str(&existing.attributes_json, "seedFingerprint");
        }
        Ok(None) => {}
        Err(_) => {
            send_err(out, 500, "vault storage error");
            return;
        }
    }

    let mut cred_idx_already_bound = false;
    if let Some(cid) = cred_id.as_deref() {
        if !validate_id(cid, 256) {
            send_err(out, 400, "invalid credentialId");
            return;
        }
        match verify_index_overwrite_auth(
            prefixed("CRED#", cid),
            &vault_id,
            Some(&auth_token),
            prev_auth_token.as_deref(),
        ) {
            Ok(already) => cred_idx_already_bound = already,
            Err((st, msg)) => {
                send_err(out, st, msg);
                return;
            }
        }
    }

    let mut fp_idx_already_bound = false;
    if let Some(fp) = seed_fp.as_deref() {
        if !validate_id(fp, 128) {
            send_err(out, 400, "invalid seedFingerprint");
            return;
        }
        match verify_index_overwrite_auth(
            prefixed("SEEDFP#", fp),
            &vault_id,
            Some(&auth_token),
            prev_auth_token.as_deref(),
        ) {
            Ok(already) => fp_idx_already_bound = already,
            Err((st, msg)) => {
                send_err(out, st, msg);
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

    let mut idx_doc = String::from(r#"{"vaultId":""#);
    push_json_escaped(&mut idx_doc, &vault_id);
    idx_doc.push_str(r#"","updatedAt":"#);
    push_u64(&mut idx_doc, updated_at);
    idx_doc.push('}');

    let vault_item = db::Item {
        pk,
        sk: Some("LATEST".to_string()),
        attributes_json: doc,
    };

    // Only touch CRED# / SEEDFP# index rows when they are missing, changed, or rotated.
    // On routine vault updates (accounts, names, tokens, activeAccountId), index bindings
    // are unchanged, so a single 1x-WCU put_item avoids Starter tier's 10 WCU burst ceiling
    // that 2x-WCU multi-item transact_write hits above ~3 KiB.
    let mut extra_ops: Vec<db::WriteOp> = Vec::with_capacity(4);
    if let Some(cid) = cred_id.as_deref() {
        if !cred_idx_already_bound {
            extra_ops.push(db::WriteOp::Put(db::Item {
                pk: prefixed("CRED#", cid),
                sk: Some("VAULT".to_string()),
                attributes_json: idx_doc.clone(),
            }));
        }
    }
    if let Some(prev_cid) = old_cred_id.as_deref() {
        if cred_id.as_deref() != Some(prev_cid) && validate_id(prev_cid, 256) {
            let old_idx_key = db::KeyValue {
                pk: prefixed("CRED#", prev_cid),
                sk: Some("VAULT".to_string()),
            };
            if let Ok(Some(item)) = db::get_item(TABLE_VAULTS, &old_idx_key, true) {
                if json_get_str(&item.attributes_json, "vaultId").as_deref() == Some(vault_id.as_str()) {
                    extra_ops.push(db::WriteOp::Delete(old_idx_key));
                }
            }
        }
    }

    if let Some(fp) = seed_fp.as_deref() {
        if !fp_idx_already_bound {
            extra_ops.push(db::WriteOp::Put(db::Item {
                pk: prefixed("SEEDFP#", fp),
                sk: Some("VAULT".to_string()),
                attributes_json: idx_doc,
            }));
        }
    }
    if let Some(prev_fp) = old_seed_fp.as_deref() {
        if seed_fp.as_deref() != Some(prev_fp) && validate_id(prev_fp, 128) {
            let old_idx_key = db::KeyValue {
                pk: prefixed("SEEDFP#", prev_fp),
                sk: Some("VAULT".to_string()),
            };
            if let Ok(Some(item)) = db::get_item(TABLE_VAULTS, &old_idx_key, true) {
                if json_get_str(&item.attributes_json, "vaultId").as_deref() == Some(vault_id.as_str()) {
                    extra_ops.push(db::WriteOp::Delete(old_idx_key));
                }
            }
        }
    }

    if extra_ops.is_empty() {
        if let Err(err) = db::put_item(TABLE_VAULTS, &vault_item) {
            let (st, msg) = db_write_err_response(&err);
            send_err(out, st, msg);
            return;
        }
    } else {
        // Estimate DynamoDB TransactWriteItems 2x WCU cost; stay atomic whenever <= 10 WCU,
        // and fall back to sequential 1x put_item/delete_item when rebinding/creating large vaults.
        let vault_bytes = estimate_item_bytes(
            &vault_item.pk,
            vault_item.sk.as_deref(),
            &vault_item.attributes_json,
        );
        let mut est_tx_wcu = vault_bytes.max(1).div_ceil(1024).saturating_mul(2);
        for op in &extra_ops {
            match op {
                db::WriteOp::Put(it) => {
                    let b = estimate_item_bytes(&it.pk, it.sk.as_deref(), &it.attributes_json);
                    est_tx_wcu = est_tx_wcu.saturating_add(b.max(1).div_ceil(1024).saturating_mul(2));
                }
                db::WriteOp::Delete(_) => {
                    est_tx_wcu = est_tx_wcu.saturating_add(2);
                }
            }
        }
        if est_tx_wcu <= 10 {
            let mut ops: Vec<db::TransactItem> = Vec::with_capacity(1 + extra_ops.len());
            ops.push(db::TransactItem {
                table: TABLE_VAULTS.to_string(),
                op: db::WriteOp::Put(vault_item),
            });
            for op in extra_ops {
                ops.push(db::TransactItem {
                    table: TABLE_VAULTS.to_string(),
                    op,
                });
            }
            if let Err(err) = db::transact_write(&ops) {
                let (st, msg) = db_write_err_response(&err);
                send_err(out, st, msg);
                return;
            }
        } else {
            if let Err(err) = db::put_item(TABLE_VAULTS, &vault_item) {
                let (st, msg) = db_write_err_response(&err);
                send_err(out, st, msg);
                return;
            }
            for op in extra_ops {
                let res = match op {
                    db::WriteOp::Put(it) => db::put_item(TABLE_VAULTS, &it),
                    db::WriteOp::Delete(k) => db::delete_item(TABLE_VAULTS, &k),
                };
                if let Err(err) = res {
                    let (st, msg) = db_write_err_response(&err);
                    send_err(out, st, msg);
                    return;
                }
            }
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
    let Some(auth_token) = json_get_str(body, "authToken").filter(|t| !t.is_empty()) else {
        send_err(out, 403, "vault not found or unauthorized");
        return;
    };

    let mut vid = json_get_str(body, "vaultId").filter(|s| validate_id(s, 128));

    if vid.is_none() {
        if let Some(cid) = json_get_str(body, "credentialId").filter(|s| validate_id(s, 256)) {
            let key = db::KeyValue { pk: prefixed("CRED#", &cid), sk: Some("VAULT".to_string()) };
            match db::get_item(TABLE_VAULTS, &key, true) {
                Ok(Some(item)) => vid = json_get_str(&item.attributes_json, "vaultId"),
                Ok(None) => {}
                Err(_) => {
                    send_err(out, 500, "vault storage error");
                    return;
                }
            }
        }
    }

    if vid.is_none() {
        if let Some(fp) = json_get_str(body, "seedFingerprint").filter(|s| validate_id(s, 128)) {
            let key = db::KeyValue { pk: prefixed("SEEDFP#", &fp), sk: Some("VAULT".to_string()) };
            match db::get_item(TABLE_VAULTS, &key, true) {
                Ok(Some(item)) => vid = json_get_str(&item.attributes_json, "vaultId"),
                Ok(None) => {}
                Err(_) => {
                    send_err(out, 500, "vault storage error");
                    return;
                }
            }
        }
    }

    // Uniform 403 response for absent vault/index vs unauthorized authToken to eliminate existence oracle ([HP-02]).
    let Some(resolved) = vid else {
        send_err(out, 403, "vault not found or unauthorized");
        return;
    };

    let key = db::KeyValue { pk: prefixed("VAULT#", &resolved), sk: Some("LATEST".to_string()) };
    match db::get_item(TABLE_VAULTS, &key, true) {
        Ok(Some(item)) => {
            match verify_vault_auth(&item.attributes_json, Some(&auth_token)) {
                Ok(true) => {}
                Ok(false) | Err(_) => {
                    send_err(out, 403, "vault not found or unauthorized");
                    return;
                }
            }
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
        Ok(None) => send_err(out, 403, "vault not found or unauthorized"),
        Err(_) => send_err(out, 500, "vault storage error"),
    }
}

fn handle_vault_delete(body: &str, out: ResponseOutparam) {
    let Some(vid) = json_get_str(body, "vaultId").filter(|s| validate_id(s, 128)) else {
        send_err(out, 400, "invalid vaultId");
        return;
    };
    let Some(tok) = json_get_str(body, "authToken").filter(|t| !t.is_empty()) else {
        send_err(out, 403, "vault not found or unauthorized");
        return;
    };
    let key = db::KeyValue { pk: prefixed("VAULT#", &vid), sk: Some("LATEST".to_string()) };
    let existing = match db::get_item(TABLE_VAULTS, &key, true) {
        Ok(Some(item)) => item,
        Ok(None) => {
            send_err(out, 403, "vault not found or unauthorized");
            return;
        }
        Err(_) => {
            send_err(out, 500, "vault storage error");
            return;
        }
    };
    match verify_vault_auth(&existing.attributes_json, Some(&tok)) {
        Ok(true) => {}
        Ok(false) | Err(_) => {
            send_err(out, 403, "vault not found or unauthorized");
            return;
        }
    }
    let mut ops: Vec<db::TransactItem> = Vec::with_capacity(3);
    ops.push(db::TransactItem {
        table: TABLE_VAULTS.to_string(),
        op: db::WriteOp::Delete(key),
    });
    if let Some(cid) = json_get_str(&existing.attributes_json, "credentialId") {
        if validate_id(&cid, 256) {
            let idx_key = db::KeyValue { pk: prefixed("CRED#", &cid), sk: Some("VAULT".to_string()) };
            if let Ok(Some(item)) = db::get_item(TABLE_VAULTS, &idx_key, true) {
                if json_get_str(&item.attributes_json, "vaultId").as_deref() == Some(vid.as_str()) {
                    ops.push(db::TransactItem {
                        table: TABLE_VAULTS.to_string(),
                        op: db::WriteOp::Delete(idx_key),
                    });
                }
            }
        }
    }
    if let Some(fp) = json_get_str(&existing.attributes_json, "seedFingerprint") {
        if validate_id(&fp, 128) {
            let idx_key = db::KeyValue { pk: prefixed("SEEDFP#", &fp), sk: Some("VAULT".to_string()) };
            if let Ok(Some(item)) = db::get_item(TABLE_VAULTS, &idx_key, true) {
                if json_get_str(&item.attributes_json, "vaultId").as_deref() == Some(vid.as_str()) {
                    ops.push(db::TransactItem {
                        table: TABLE_VAULTS.to_string(),
                        op: db::WriteOp::Delete(idx_key),
                    });
                }
            }
        }
    }
    if db::transact_write(&ops).is_err() {
        send_err(out, 500, "vault storage error");
        return;
    }
    send_bytes(out, 200, "application/json; charset=utf-8", "no-store", br#"{"ok":true,"deleted":true}"#, false);
}

/// Mints a short-lived split-key browser session bound to an unlocked passkey vault.
/// The server generates a CSPRNG `sessionToken` (only its SHA-256 hash is stored) and a
/// server-held `wrapSecret` (never persisted in `sessionStorage`), so neither `sessionStorage`
/// alone nor the server alone ever possesses the raw vault encryption key.
fn handle_session_create(body: &str, out: ResponseOutparam) {
    let Some(vault_id) = json_get_str(body, "vaultId").filter(|s| validate_id(s, 128)) else {
        send_err(out, 400, "invalid vaultId");
        return;
    };
    let Some(auth_token) = json_get_str(body, "authToken").filter(|t| !t.is_empty()) else {
        send_err(out, 403, "unauthorized");
        return;
    };
    let key = db::KeyValue { pk: prefixed("VAULT#", &vault_id), sk: Some("LATEST".to_string()) };
    let existing = match db::get_item(TABLE_VAULTS, &key, true) {
        Ok(Some(item)) => item,
        Ok(None) => {
            send_err(out, 403, "unauthorized");
            return;
        }
        Err(_) => {
            send_err(out, 500, "vault storage error");
            return;
        }
    };
    match verify_vault_auth(&existing.attributes_json, Some(&auth_token)) {
        Ok(true) => {}
        Ok(false) | Err(_) => {
            send_err(out, 403, "unauthorized");
            return;
        }
    }

    let ttl_secs = json_get_u64(body, "ttlSeconds").unwrap_or(900).clamp(60, 7200);
    let now_ms = server_now_ms();
    let expires_at = now_ms.saturating_add(ttl_secs.saturating_mul(1000));

    let sid_bytes = wasi_random::get_random_bytes(16);
    let tok_bytes = wasi_random::get_random_bytes(32);
    let wrap_bytes = wasi_random::get_random_bytes(32);
    if sid_bytes.len() != 16 || tok_bytes.len() != 32 || wrap_bytes.len() != 32 {
        send_err(out, 500, "entropy source unavailable");
        return;
    }
    let session_id = bytes_to_hex(&sid_bytes);
    let session_token = bytes_to_hex(&tok_bytes);
    let wrap_secret = bytes_to_hex(&wrap_bytes);
    let token_hash = sha256_hex(session_token.as_bytes());

    let mut doc = String::from(r#"{"vaultId":""#);
    push_json_escaped(&mut doc, &vault_id);
    doc.push_str(r#"","tokenHash":""#);
    doc.push_str(&token_hash);
    doc.push_str(r#"","wrapSecret":""#);
    doc.push_str(&wrap_secret);
    doc.push_str(r#"","ttlSeconds":"#);
    push_u64(&mut doc, ttl_secs);
    doc.push_str(r#","expiresAt":"#);
    push_u64(&mut doc, expires_at);
    doc.push_str(r#","updatedAt":"#);
    push_u64(&mut doc, now_ms);
    doc.push('}');

    let sess_item = db::Item {
        pk: prefixed("SESS#", &session_id),
        sk: Some("ACTIVE".to_string()),
        attributes_json: doc,
    };
    if let Err(err) = db::put_item(TABLE_SESSIONS, &sess_item) {
        let (st, msg) = db_write_err_response(&err);
        send_err(out, st, msg);
        return;
    }

    let mut resp = String::from(r#"{"ok":true,"sessionId":""#);
    resp.push_str(&session_id);
    resp.push_str(r#"","sessionToken":""#);
    resp.push_str(&session_token);
    resp.push_str(r#"","wrapSecret":""#);
    resp.push_str(&wrap_secret);
    resp.push_str(r#"","expiresAt":"#);
    push_u64(&mut resp, expires_at);
    resp.push('}');
    send_bytes(out, 200, "application/json; charset=utf-8", "no-store", resp.as_bytes(), false);
}

/// Verifies a `sessionStorage` token against `solid:db` and returns the server-held `wrapSecret`
/// needed to unwrap the tab's encrypted passkey session envelope without re-prompting WebAuthn.
fn handle_session_resume(body: &str, out: ResponseOutparam) {
    let Some(session_id) = json_get_str(body, "sessionId").filter(|s| validate_id(s, 64)) else {
        send_err(out, 403, "session expired or invalid");
        return;
    };
    let Some(session_token) = json_get_str(body, "sessionToken").filter(|t| !t.is_empty() && t.len() <= 128) else {
        send_err(out, 403, "session expired or invalid");
        return;
    };
    let sess_key = db::KeyValue {
        pk: prefixed("SESS#", &session_id),
        sk: Some("ACTIVE".to_string()),
    };
    let item = match db::get_item(TABLE_SESSIONS, &sess_key, true) {
        Ok(Some(it)) => it,
        Ok(None) => {
            send_err(out, 403, "session expired or invalid");
            return;
        }
        Err(_) => {
            send_err(out, 500, "session storage error");
            return;
        }
    };
    let doc = &item.attributes_json;
    let Some(stored_hash) = json_get_str(doc, "tokenHash").filter(|h| is_valid_sha256_hex(h)) else {
        send_err(out, 403, "session expired or invalid");
        return;
    };
    if !ct_eq_ascii_hex(&sha256_hex(session_token.as_bytes()), &stored_hash) {
        send_err(out, 403, "session expired or invalid");
        return;
    }
    let Some(vault_id) = json_get_str(doc, "vaultId").filter(|s| validate_id(s, 128)) else {
        send_err(out, 403, "session expired or invalid");
        return;
    };
    let Some(wrap_secret) = json_get_str(doc, "wrapSecret").filter(|s| is_valid_sha256_hex(s)) else {
        send_err(out, 403, "session expired or invalid");
        return;
    };
    let now_ms = server_now_ms();
    let mut expires_at = json_get_u64(doc, "expiresAt").unwrap_or(0);
    if now_ms >= expires_at {
        let _ = db::delete_item(TABLE_SESSIONS, &sess_key);
        send_err(out, 403, "session expired or invalid");
        return;
    }

    // Slide expiry forward at most once per minute to conserve WCU while keeping active tabs alive.
    let ttl_secs = json_get_u64(doc, "ttlSeconds").unwrap_or(900).clamp(60, 7200);
    let updated_at = json_get_u64(doc, "updatedAt").unwrap_or(0);
    if now_ms.saturating_sub(updated_at) >= 60_000 {
        let new_exp = now_ms.saturating_add(ttl_secs.saturating_mul(1000));
        let mut refreshed = String::from(r#"{"vaultId":""#);
        push_json_escaped(&mut refreshed, &vault_id);
        refreshed.push_str(r#"","tokenHash":""#);
        refreshed.push_str(&stored_hash);
        refreshed.push_str(r#"","wrapSecret":""#);
        refreshed.push_str(&wrap_secret);
        refreshed.push_str(r#"","ttlSeconds":"#);
        push_u64(&mut refreshed, ttl_secs);
        refreshed.push_str(r#","expiresAt":"#);
        push_u64(&mut refreshed, new_exp);
        refreshed.push_str(r#","updatedAt":"#);
        push_u64(&mut refreshed, now_ms);
        refreshed.push('}');
        let _ = db::put_item(
            TABLE_SESSIONS,
            &db::Item {
                pk: sess_key.pk,
                sk: sess_key.sk,
                attributes_json: refreshed,
            },
        );
        expires_at = new_exp;
    }

    let mut resp = String::from(r#"{"ok":true,"vaultId":""#);
    push_json_escaped(&mut resp, &vault_id);
    resp.push_str(r#"","wrapSecret":""#);
    resp.push_str(&wrap_secret);
    resp.push_str(r#"","expiresAt":"#);
    push_u64(&mut resp, expires_at);
    resp.push('}');
    send_bytes(out, 200, "application/json; charset=utf-8", "no-store", resp.as_bytes(), false);
}

/// Immediately destroys a server-side session wrapping secret on lock/logout.
fn handle_session_revoke(body: &str, out: ResponseOutparam) {
    let Some(session_id) = json_get_str(body, "sessionId").filter(|s| validate_id(s, 64)) else {
        send_bytes(out, 200, "application/json; charset=utf-8", "no-store", br#"{"ok":true,"revoked":false}"#, false);
        return;
    };
    let Some(session_token) = json_get_str(body, "sessionToken").filter(|t| !t.is_empty() && t.len() <= 128) else {
        send_bytes(out, 200, "application/json; charset=utf-8", "no-store", br#"{"ok":true,"revoked":false}"#, false);
        return;
    };
    let sess_key = db::KeyValue {
        pk: prefixed("SESS#", &session_id),
        sk: Some("ACTIVE".to_string()),
    };
    let mut revoked = false;
    if let Ok(Some(item)) = db::get_item(TABLE_SESSIONS, &sess_key, true) {
        if let Some(stored_hash) = json_get_str(&item.attributes_json, "tokenHash").filter(|h| is_valid_sha256_hex(h)) {
            if ct_eq_ascii_hex(&sha256_hex(session_token.as_bytes()), &stored_hash) {
                if db::delete_item(TABLE_SESSIONS, &sess_key).is_ok() {
                    revoked = true;
                }
            }
        }
    }
    let body_bytes: &[u8] = if revoked {
        br#"{"ok":true,"revoked":true}"#
    } else {
        br#"{"ok":true,"revoked":false}"#
    };
    send_bytes(out, 200, "application/json; charset=utf-8", "no-store", body_bytes, false);
}

fn is_wc_relay_path(path: &str) -> bool {
    matches!(path, "/api/wc/publish" | "/api/wc/poll" | "/api/wc/ack")
}

fn server_now_ms() -> u64 {
    let dt = wall_clock::now();
    dt.seconds.saturating_mul(1000).saturating_add((dt.nanoseconds / 1_000_000) as u64)
}

/// Verifies topic-scoped relay auth token (HKDF-SHA256 derived from topic key).
/// On first publish (`allow_register = true`), binds `SHA-256(auth)` to `WCAUTH#<topic>`.
fn verify_or_register_wc_auth(
    topic: &str,
    auth: &str,
    allow_register: bool,
) -> Result<bool, (u16, &'static str)> {
    if !is_valid_sha256_hex(auth) {
        return Err((401, "invalid relay auth"));
    }
    let auth_key = db::KeyValue {
        pk: prefixed("WCAUTH#", topic),
        sk: Some("META".to_string()),
    };
    let existing = match db::get_item(TABLE_WC, &auth_key, true) {
        Ok(v) => v,
        Err(_) => return Err((500, "relay storage error")),
    };
    let computed_hash = sha256_hex(auth.as_bytes());
    if let Some(item) = existing {
        let Some(stored_hash) = json_get_str(&item.attributes_json, "authHash") else {
            return Err((403, "relay auth record invalid"));
        };
        if !is_valid_sha256_hex(&stored_hash) {
            return Err((403, "relay auth record invalid"));
        }
        if !ct_eq_ascii_hex(&computed_hash, &stored_hash) {
            return Err((403, "relay auth verification failed"));
        }
        return Ok(true);
    }
    if !allow_register {
        return Ok(false);
    }
    let mut doc = String::from(r#"{"authHash":""#);
    doc.push_str(&computed_hash);
    doc.push_str(r#""}"#);
    if db::put_item(
        TABLE_WC,
        &db::Item {
            pk: auth_key.pk,
            sk: auth_key.sk,
            attributes_json: doc,
        },
    )
    .is_err()
    {
        return Err((500, "relay storage error"));
    }
    Ok(true)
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
    let Some(auth) = json_get_str(body, "auth") else {
        send_wc_err(out, 401, "missing relay auth");
        return;
    };
    if let Err((st, msg)) = verify_or_register_wc_auth(&topic, &auth, true) {
        send_wc_err(out, st, msg);
        return;
    }
    let sender = json_get_str(body, "sender").unwrap_or_default();
    if sender.len() > 128 {
        send_wc_err(out, 400, "invalid sender");
        return;
    }
    let Some(ct) = json_get_str(body, "ciphertext") else {
        send_wc_err(out, 400, "missing ciphertext");
        return;
    };
    if ct.len() > MAX_WC_CIPHERTEXT {
        send_wc_err(out, 413, "ciphertext too large");
        return;
    }
    // Always stamp sort key with server-side WASI wall clock (never trust client `ts`)
    let ts = server_now_ms();
    let mut sk = String::with_capacity(16 + id.len());
    push_u64_padded15(&mut sk, ts);
    sk.push('#');
    sk.push_str(&id);

    let pk = prefixed("WC#", &topic);
    let item_key = db::KeyValue { pk: pk.clone(), sk: Some(sk.clone()) };
    match db::get_item(TABLE_WC, &item_key, true) {
        Ok(Some(_)) => {
            send_wc_err(out, 409, "duplicate message");
            return;
        }
        Ok(None) => {}
        Err(_) => {
            send_wc_err(out, 500, "relay storage error");
            return;
        }
    }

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
        &db::Item { pk, sk: Some(sk.clone()), attributes_json: attrs },
    ) {
        Ok(()) => {
            let mut resp = String::from(r#"{"ok":true,"sk":""#);
            push_json_escaped(&mut resp, &sk);
            resp.push_str(r#""}"#);
            send_wc_bytes(out, 200, "application/json; charset=utf-8", resp.as_bytes());
        }
        Err(_) => send_wc_err(out, 500, "relay storage error"),
    }
}

fn handle_wc_poll(body: &str, out: ResponseOutparam) {
    let Some(topic) = json_get_str(body, "topic").filter(|s| validate_id(s, 128)) else {
        send_wc_err(out, 400, "invalid topic");
        return;
    };
    let Some(auth) = json_get_str(body, "auth") else {
        send_wc_err(out, 401, "missing relay auth");
        return;
    };
    match verify_or_register_wc_auth(&topic, &auth, false) {
        Ok(true) => {}
        Ok(false) => {
            send_wc_bytes(out, 200, "application/json; charset=utf-8", br#"{"messages":[]}"#);
            return;
        }
        Err((st, msg)) => {
            send_wc_err(out, st, msg);
            return;
        }
    }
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
        Err(_) => send_wc_err(out, 500, "relay storage error"),
    }
}

fn handle_wc_ack(body: &str, out: ResponseOutparam) {
    let Some(topic) = json_get_str(body, "topic").filter(|s| validate_id(s, 128)) else {
        send_wc_err(out, 400, "invalid topic");
        return;
    };
    let Some(auth) = json_get_str(body, "auth") else {
        send_wc_err(out, 401, "missing relay auth");
        return;
    };
    match verify_or_register_wc_auth(&topic, &auth, false) {
        Ok(true) => {}
        Ok(false) => {
            send_wc_err(out, 403, "relay auth verification failed");
            return;
        }
        Err((st, msg)) => {
            send_wc_err(out, st, msg);
            return;
        }
    }
    let pk = prefixed("WC#", &topic);
    if let Some(arr) = json_get_raw(body, "sks") {
        for sk in parse_json_string_array(arr).into_iter().take(25) {
            let _ = db::delete_item(TABLE_WC, &db::KeyValue { pk: pk.clone(), sk: Some(sk) });
        }
    }
    send_wc_bytes(out, 200, "application/json; charset=utf-8", br#"{"ok":true}"#);
}

fn handle_ws(path: &str, _request: &IncomingRequest, out: ResponseOutparam) {
    if path == "/_solid/ws/connect" || path == "/_solid/ws/disconnect" {
        send_bytes(out, 200, "application/json", "no-store", b"", false);
        return;
    }
    if path == "/_solid/ws/message" {
        // Never broadcast raw frames globally across clients; clients use authenticated /api/wc/poll.
        send_bytes(out, 200, "application/json; charset=utf-8", "no-store", br#"{"ok":true}"#, false);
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

struct ParsedHttpsUrl<'a> {
    authority: &'a str,
    host_lower: String,
    path_with_query: String,
    has_tail: bool,
}

/// Unified strict HTTPS URL parser shared between `is_safe_https`, `/api/fortitude`, `/api/icon`,
/// and `forward_http` so authority splitting and validation can never diverge (`[HP-01]`).
fn parse_safe_https_url(url: &str, max_len: usize) -> Option<ParsedHttpsUrl<'_>> {
    if !url.starts_with("https://") || url.len() > max_len {
        return None;
    }
    if url.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'\\') {
        return None;
    }
    let rest = &url["https://".len()..];
    let (authority, tail) = match rest.find(&['/', '?', '#'][..]) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('[')
        || authority.contains(']')
    {
        return None;
    }
    let host = match authority.split_once(':') {
        Some((h, port)) => {
            if port != "443" {
                return None;
            }
            h
        }
        None => authority,
    };
    let lower = host.to_ascii_lowercase();
    if lower.is_empty()
        || lower.len() > 253
        || lower.starts_with('.')
        || lower.ends_with('.')
        || lower.contains("..")
        || !lower.contains('.')
    {
        return None;
    }
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".localdomain")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
    {
        return None;
    }
    let mut last_label = "";
    for label in lower.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
        last_label = label;
    }
    // Reject all IPv4, octal, hex, and integer IP literals by requiring an alphabetic/punycode TLD.
    let valid_tld = (last_label.len() >= 2 && last_label.bytes().all(|b| b.is_ascii_lowercase()))
        || (last_label.starts_with("xn--") && last_label.len() > 4);
    if !valid_tld {
        return None;
    }
    let pq_no_frag = tail.split('#').next().unwrap_or("");
    let path_with_query = if pq_no_frag.is_empty() {
        String::from("/")
    } else if pq_no_frag.starts_with('/') {
        pq_no_frag.to_string()
    } else {
        let mut s = String::with_capacity(pq_no_frag.len() + 1);
        s.push('/');
        s.push_str(pq_no_frag);
        s
    };
    let has_tail = !tail.is_empty() && tail != "/";
    Some(ParsedHttpsUrl {
        authority,
        host_lower: lower,
        path_with_query,
        has_tail,
    })
}

fn is_safe_https(url: &str) -> bool {
    parse_safe_https_url(url, 512).is_some()
}

fn is_allowed_icon_host(host_lower: &str) -> bool {
    matches!(
        host_lower,
        "raw.githubusercontent.com"
            | "assets.coingecko.com"
            | "fortitude.grexie.com"
            | "grexie.com"
            | "cdn.jsdelivr.net"
            | "tokens.1inch.io"
    )
}

fn is_valid_price_coin_key(coin: &str) -> bool {
    coin.len() >= 2
        && coin.len() <= 80
        && coin
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'))
}

fn is_allowed_fortitude_path(path: &str) -> bool {
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains("..")
        || path.contains('\\')
        || path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return false;
    }
    path == "/status"
        || path == "/notes"
        || path.starts_with("/notes?")
        || path.starts_with("/notes/epoch/")
        || path == "/call"
        || path == "/tx"
        || path == "/faucet"
        || path == "/faucet/info"
        || path == "/supply"
        || path == "/protocol-params"
        || path == "/validators"
        || path == "/logs"
        || path.starts_with("/logs?")
        || path.starts_with("/code/")
        || path.starts_with("/proof/")
        || path.starts_with("/finality/")
        || path.starts_with("/account/")
        || path.starts_with("/note-path/")
        || path.starts_with("/nullifier/")
        || path.starts_with("/tx-status/")
        || path.starts_with("/receipt/")
        || path.starts_with("/block/")
        || path.starts_with("/block-header/")
        || path.starts_with("/storage/")
}

/// Validates slippage decimal string strictly in [0.0001, 0.5] using exact fixed-point scaling (10^6).
fn is_valid_slippage(s: &str) -> bool {
    if s.is_empty() || s.len() > 12 {
        return false;
    }
    let mut parts = s.split('.');
    let whole_str = parts.next().unwrap_or("");
    let frac_str = parts.next();
    if parts.next().is_some() {
        return false;
    }
    if whole_str.is_empty() && frac_str.map_or(true, |f| f.is_empty()) {
        return false;
    }
    if !whole_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut whole: u64 = 0;
    for b in whole_str.bytes() {
        whole = match whole.checked_mul(10).and_then(|v| v.checked_add((b - b'0') as u64)) {
            Some(v) => v,
            None => return false,
        };
    }
    let mut frac_scaled: u64 = 0;
    if let Some(fs) = frac_str {
        if fs.is_empty() || !fs.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let mut scale: u64 = 100_000;
        for b in fs.bytes() {
            let d = (b - b'0') as u64;
            if scale > 0 {
                frac_scaled += d * scale;
                scale /= 10;
            }
        }
    }
    let Some(total_micro) = whole.checked_mul(1_000_000).and_then(|v| v.checked_add(frac_scaled)) else {
        return false;
    };
    (100..=500_000).contains(&total_micro)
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
        if let Ok((st, resp)) = forward_http(
            "POST",
            u,
            Some(payload_raw.as_bytes()),
            &[("content-type", "application/json")],
            MAX_RPC_RESP,
        ) {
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
    if !is_allowed_fortitude_path(&path) {
        send_err(out, 400, "disallowed fortitude rpc path");
        return;
    }
    let method = json_get_str(body, "method").unwrap_or_else(|| "GET".to_string());
    if method != "GET" && method != "POST" {
        send_err(out, 405, "disallowed rpc method");
        return;
    }
    // Reject any rpcUrl base carrying a path, query, or fragment ([HP-01]).
    let base = match json_get_str(body, "rpcUrl") {
        Some(raw) => {
            let trimmed = raw.trim().trim_end_matches('/');
            match parse_safe_https_url(trimmed, 512) {
                Some(p) if !p.has_tail => trimmed.to_string(),
                _ => {
                    send_err(out, 400, "invalid fortitude rpcUrl base");
                    return;
                }
            }
        }
        None => FORTITUDE_DEFAULT_RPC.to_string(),
    };
    let mut full = String::with_capacity(base.len() + path.len());
    full.push_str(&base);
    full.push_str(&path);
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
    match forward_http(&method, &full, send_payload, hdrs, MAX_RPC_RESP) {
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
    let slip = json_get_raw(body, "slippage").unwrap_or("0.005").trim_matches('"');
    if !is_valid_slippage(slip) {
        send_err(out, 400, "invalid slippage");
        return;
    }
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
    match forward_http("GET", &url, None, &[("accept", "application/json")], MAX_RPC_RESP) {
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
    match forward_http("GET", &url, None, &[("accept", "application/json")], MAX_RPC_RESP) {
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
    None
}

fn handle_fortscan_sources_proxy(addr: &str, out: ResponseOutparam) {
    let clean = addr.trim();
    if !mcp::is_valid_fort1_bech32m(clean) {
        send_err(out, 400, "invalid Fortitude contract address");
        return;
    }
    let mut url = String::from("https://fortscan.grexie.com/api/v1/sources/");
    url.push_str(clean);
    match forward_http(
        "GET",
        &url,
        None,
        &[("accept", "application/json")],
        2 * 1024 * 1024,
    ) {
        Ok((st, bytes)) => {
            let cc = if (200..300).contains(&st) {
                "public, max-age=60"
            } else {
                "no-store"
            };
            send_bytes(out, st, "application/json; charset=utf-8", cc, &bytes, false);
        }
        Err(e) => send_err(out, 502, e),
    }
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
    let Some(parsed_icon) = parse_safe_https_url(&url, 512) else {
        send_err(out, 400, "invalid icon url");
        return;
    };
    if !is_allowed_icon_host(&parsed_icon.host_lower) {
        send_err(out, 403, "disallowed icon host");
        return;
    }
    match forward_http(
        "GET",
        &url,
        None,
        &[("accept", "image/png,image/jpeg,image/webp,image/gif,image/x-icon")],
        MAX_ICON_RESP,
    ) {
        Ok((st, bytes)) if (200..300).contains(&st) && !bytes.is_empty() && bytes.len() <= MAX_ICON_RESP => {
            if let Some(mime) = sniff_image_mime(&bytes) {
                let headers = Fields::new();
                let _ = headers.set(&"content-type".to_string(), &[mime.as_bytes().to_vec()]);
                let _ = headers.set(&"content-length".to_string(), &[u64_to_bytes(bytes.len() as u64)]);
                let _ = headers.set(&"cache-control".to_string(), &[b"public, max-age=86400".to_vec()]);
                let _ = headers.set(
                    &"content-security-policy".to_string(),
                    &[b"default-src 'none'; sandbox".to_vec()],
                );
                let _ = headers.set(&"x-content-type-options".to_string(), &[b"nosniff".to_vec()]);
                let _ = headers.set(&"content-disposition".to_string(), &[b"attachment".to_vec()]);
                send_raw_with_headers(out, 200, headers, &bytes, false);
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
    if coins.is_empty() || coins.len() > 60 || !coins.iter().all(|c| is_valid_price_coin_key(c)) {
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
    match forward_http("GET", &url, None, &[("accept", "application/json")], MAX_RPC_RESP) {
        Ok((st, bytes)) => send_bytes(out, st, "application/json; charset=utf-8", "public, max-age=30", &bytes, false),
        Err(e) => send_err(out, 502, e),
    }
}

fn forward_http(
    method_str: &str,
    url: &str,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
    max_resp_bytes: usize,
) -> Result<(u16, Vec<u8>), &'static str> {
    let parsed = parse_safe_https_url(url, 4096).ok_or("invalid https url")?;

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
    req.set_method(&m).map_err(|_| "invalid method")?;
    req.set_scheme(Some(&Scheme::Https)).map_err(|_| "invalid scheme")?;
    req.set_authority(Some(parsed.authority)).map_err(|_| "invalid authority")?;
    req.set_path_with_query(Some(&parsed.path_with_query))
        .map_err(|_| "invalid path")?;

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
    let mut out_bytes = Vec::with_capacity(if parsed.path_with_query.ends_with(".wasm") {
        1_600_000
    } else {
        8192
    });
    let in_body = incoming.consume().map_err(|_| "upstream body consume failed")?;
    let stream = in_body.stream().map_err(|_| "upstream stream open failed")?;
    loop {
        match stream.blocking_read(16384) {
            Ok(chunk) => {
                if !chunk.is_empty() {
                    if out_bytes.len().saturating_add(chunk.len()) > max_resp_bytes {
                        // Fail closed with 502 instead of silently serving truncated 200 OK ([HP-03], [HP-12]).
                        return Err("upstream response too large");
                    }
                    out_bytes.extend_from_slice(&chunk);
                }
            }
            Err(StreamError::Closed) => break,
            Err(StreamError::LastOperationFailed(_)) => return Err("upstream stream read failed"),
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

struct JsonValidator<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JsonValidator<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n') {
            self.i += 1;
        }
    }

    fn parse_string(&mut self) -> bool {
        if self.i >= self.b.len() || self.b[self.i] != b'"' {
            return false;
        }
        self.i += 1;
        while self.i < self.b.len() {
            let c = self.b[self.i];
            if c < 0x20 {
                return false;
            }
            if c == b'\\' {
                if self.i + 1 >= self.b.len() {
                    return false;
                }
                let next = self.b[self.i + 1];
                if next == b'u' {
                    if self.i + 5 >= self.b.len()
                        || !self.b[self.i + 2..self.i + 6]
                            .iter()
                            .all(|x| x.is_ascii_hexdigit())
                    {
                        return false;
                    }
                    self.i += 6;
                    continue;
                }
                if !matches!(next, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') {
                    return false;
                }
                self.i += 2;
                continue;
            }
            if c == b'"' {
                self.i += 1;
                return true;
            }
            self.i += 1;
        }
        false
    }

    fn parse_number(&mut self) -> bool {
        if self.i < self.b.len() && self.b[self.i] == b'-' {
            self.i += 1;
        }
        if self.i >= self.b.len() {
            return false;
        }
        if self.b[self.i] == b'0' {
            self.i += 1;
        } else if self.b[self.i].is_ascii_digit() {
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
        } else {
            return false;
        }
        if self.i < self.b.len() && self.b[self.i] == b'.' {
            self.i += 1;
            if self.i >= self.b.len() || !self.b[self.i].is_ascii_digit() {
                return false;
            }
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
        }
        if self.i < self.b.len() && matches!(self.b[self.i], b'e' | b'E') {
            self.i += 1;
            if self.i < self.b.len() && matches!(self.b[self.i], b'+' | b'-') {
                self.i += 1;
            }
            if self.i >= self.b.len() || !self.b[self.i].is_ascii_digit() {
                return false;
            }
            while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                self.i += 1;
            }
        }
        true
    }

    fn parse_value(&mut self, depth: usize) -> bool {
        if depth > 32 {
            return false;
        }
        self.skip_ws();
        if self.i >= self.b.len() {
            return false;
        }
        match self.b[self.i] {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            b't' => {
                if self.b[self.i..].starts_with(b"true") {
                    self.i += 4;
                    true
                } else {
                    false
                }
            }
            b'f' => {
                if self.b[self.i..].starts_with(b"false") {
                    self.i += 5;
                    true
                } else {
                    false
                }
            }
            b'n' => {
                if self.b[self.i..].starts_with(b"null") {
                    self.i += 4;
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    fn parse_array(&mut self, depth: usize) -> bool {
        if depth > 32 || self.i >= self.b.len() || self.b[self.i] != b'[' {
            return false;
        }
        self.i += 1;
        self.skip_ws();
        if self.i < self.b.len() && self.b[self.i] == b']' {
            self.i += 1;
            return true;
        }
        loop {
            if !self.parse_value(depth) {
                return false;
            }
            self.skip_ws();
            if self.i >= self.b.len() {
                return false;
            }
            match self.b[self.i] {
                b',' => {
                    self.i += 1;
                }
                b']' => {
                    self.i += 1;
                    return true;
                }
                _ => return false,
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> bool {
        if depth > 32 || self.i >= self.b.len() || self.b[self.i] != b'{' {
            return false;
        }
        self.i += 1;
        self.skip_ws();
        if self.i < self.b.len() && self.b[self.i] == b'}' {
            self.i += 1;
            return true;
        }
        loop {
            self.skip_ws();
            if !self.parse_string() {
                return false;
            }
            self.skip_ws();
            if self.i >= self.b.len() || self.b[self.i] != b':' {
                return false;
            }
            self.i += 1;
            if !self.parse_value(depth) {
                return false;
            }
            self.skip_ws();
            if self.i >= self.b.len() {
                return false;
            }
            match self.b[self.i] {
                b',' => {
                    self.i += 1;
                }
                b'}' => {
                    self.i += 1;
                    return true;
                }
                _ => return false,
            }
        }
    }
}

/// Strict RFC 8259 JSON object syntax validator (`[HP-02]`), rejecting unquoted keys,
/// trailing commas, malformed escapes, leading-zero numbers, and trailing garbage.
fn is_valid_json_object(raw: &str) -> bool {
    let mut v = JsonValidator {
        b: raw.as_bytes(),
        i: 0,
    };
    v.skip_ws();
    if !v.parse_object(0) {
        return false;
    }
    v.skip_ws();
    v.i == v.b.len()
}

fn parse_hex4(chars: &mut core::str::Chars<'_>) -> Option<u16> {
    let mut v = 0u16;
    for _ in 0..4 {
        let d = chars.next()?.to_digit(16)? as u16;
        v = (v << 4) | d;
    }
    Some(v)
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
                'b' => out.push('\x08'),
                'f' => out.push('\x0c'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let u1 = parse_hex4(&mut chars)?;
                    if (0xD800..=0xDBFF).contains(&u1) {
                        if chars.next()? != '\\' || chars.next()? != 'u' {
                            return None;
                        }
                        let u2 = parse_hex4(&mut chars)?;
                        if !(0xDC00..=0xDFFF).contains(&u2) {
                            return None;
                        }
                        let cp = 0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                        out.push(char::from_u32(cp)?);
                    } else if (0xDC00..=0xDFFF).contains(&u1) {
                        return None;
                    } else {
                        out.push(char::from_u32(u1 as u32)?);
                    }
                }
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
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let b = c as u8;
                out.push_str("\\u00");
                out.push(hex_nibble(b >> 4).to_ascii_lowercase());
                out.push(hex_nibble(b & 0x0f).to_ascii_lowercase());
            }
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

fn read_incoming_body_checked(request: &IncomingRequest, max_bytes: usize) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    let Ok(in_body) = request.consume() else {
        return Ok(out);
    };
    let Ok(stream) = in_body.stream() else {
        return Ok(out);
    };
    loop {
        match stream.blocking_read(8192) {
            Ok(chunk) if !chunk.is_empty() => {
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(());
                }
                out.extend_from_slice(&chunk);
            }
            _ => break,
        }
    }
    Ok(out)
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

fn send_bytes_gzip(
    out: ResponseOutparam,
    status: u16,
    content_type: &str,
    cache_control: &str,
    body: &[u8],
    is_head: bool,
) {
    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[content_type.as_bytes().to_vec()]);
    let _ = headers.set(&"content-encoding".to_string(), &[b"gzip".to_vec()]);
    let _ = headers.set(&"vary".to_string(), &[b"Accept-Encoding".to_vec()]);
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
    if !headers.has(&"content-security-policy".to_string()) {
        let _ = headers.set(
            &"content-security-policy".to_string(),
            &[b"default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' wss://honeypot.grexie.com https://fortscan.grexie.com https://fortscan.grexie.dev https://grants.fortitude.grexie.com https://*.fortitude.grexie.com; font-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'".to_vec()],
        );
    }
    if !headers.has(&"x-frame-options".to_string()) {
        let _ = headers.set(&"x-frame-options".to_string(), &[b"DENY".to_vec()]);
    }
    if !headers.has(&"x-content-type-options".to_string()) {
        let _ = headers.set(&"x-content-type-options".to_string(), &[b"nosniff".to_vec()]);
    }
    if !headers.has(&"referrer-policy".to_string()) {
        let _ = headers.set(&"referrer-policy".to_string(), &[b"no-referrer".to_vec()]);
    }
    if !headers.has(&"strict-transport-security".to_string()) {
        let _ = headers.set(
            &"strict-transport-security".to_string(),
            &[b"max-age=31536000; includeSubDomains".to_vec()],
        );
    }
    if !headers.has(&"permissions-policy".to_string()) {
        let _ = headers.set(
            &"permissions-policy".to_string(),
            &[b"camera=(), microphone=(), geolocation=()".to_vec()],
        );
    }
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

/// Zero-copy streaming SHA-256 over `&[u8]` (zero heap message copy so verifying 1.44 MiB
/// `fort_zk.wasm` uses zero extra BumpAlloc heap beyond the 64-byte hex output — `[HP-03]`).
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
    #[inline]
    fn compress(h: &mut [u32; 8], chunk: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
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

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let chunks = data.chunks_exact(64);
    let rem = chunks.remainder();
    for chunk in chunks {
        compress(&mut h, chunk);
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_pad_len = if rem.len() < 56 { 64 } else { 128 };
    pad[total_pad_len - 8..total_pad_len].copy_from_slice(&bit_len.to_be_bytes());
    compress(&mut h, &pad[..64]);
    if total_pad_len == 128 {
        compress(&mut h, &pad[64..128]);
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
