#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

//! Honeypot — "A pot to store your honey"
//! Ultra-compact `#![no_std]` Solid WASI Preview 2 server (zero `core::fmt`).

extern crate alloc;

use alloc::alloc::{GlobalAlloc, Layout};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::UnsafeCell;
#[cfg(target_arch = "wasm32")]
use wasi::cli::environment;
#[cfg(target_arch = "wasm32")]
use wasi::clocks::wall_clock;
#[cfg(target_arch = "wasm32")]
use wasi::filesystem::preopens;
#[cfg(target_arch = "wasm32")]
use wasi::filesystem::types::{DescriptorFlags, OpenFlags, PathFlags};
#[cfg(target_arch = "wasm32")]
use wasi::http::outgoing_handler;
#[cfg(target_arch = "wasm32")]
use wasi::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingRequest, OutgoingResponse,
    RequestOptions, ResponseOutparam, Scheme,
};
#[cfg(target_arch = "wasm32")]
use wasi::io::streams::StreamError;
#[cfg(target_arch = "wasm32")]
use wasi::random::random as wasi_random;

mod connect;
mod mcp;
mod ses;
mod tag40;

#[cfg(target_arch = "wasm32")]
wit_bindgen::generate!({
    path: "wit/db.wit",
    world: "db-host",
});

#[cfg(target_arch = "wasm32")]
use solid::db::store as db;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod db {
    use alloc::string::String;
    use alloc::vec::Vec;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct KeyValue {
        pub pk: String,
        pub sk: Option<String>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Item {
        pub pk: String,
        pub sk: Option<String>,
        pub attributes_json: String,
    }

    #[derive(Clone, Debug)]
    pub enum WriteOp {
        Put(Item),
        Delete(KeyValue),
    }

    #[derive(Clone, Debug)]
    pub struct TransactItem {
        pub table: String,
        pub op: WriteOp,
    }

    #[derive(Clone, Debug)]
    pub struct QueryPageRequest {
        pub table: String,
        pub pk: String,
        pub sk_prefix: Option<String>,
        pub after_sk: Option<String>,
        pub limit: Option<u32>,
        pub consistent_read: bool,
    }

    #[derive(Clone, Debug)]
    pub struct QueryPageResult {
        pub items: Vec<Item>,
        pub scanned_bytes: u64,
        pub next_sk: Option<String>,
    }

    type StoreMap = BTreeMap<(String, String, String), String>;

    std::thread_local! {
        static MOCK_DB: RefCell<StoreMap> = RefCell::new(BTreeMap::new());
    }

    pub fn mock_clear() {
        MOCK_DB.with(|m| m.borrow_mut().clear());
    }

    pub fn get_item(table: &str, key: &KeyValue, _consistent: bool) -> Result<Option<Item>, String> {
        let sk_s = key.sk.clone().unwrap_or_default();
        MOCK_DB.with(|m| {
            let map = m.borrow();
            Ok(map
                .get(&(table.to_string(), key.pk.clone(), sk_s))
                .map(|attrs| Item {
                    pk: key.pk.clone(),
                    sk: key.sk.clone(),
                    attributes_json: attrs.clone(),
                }))
        })
    }

    pub fn put_item(table: &str, item: &Item) -> Result<(), String> {
        let sk_s = item.sk.clone().unwrap_or_default();
        MOCK_DB.with(|m| {
            m.borrow_mut().insert(
                (table.to_string(), item.pk.clone(), sk_s),
                item.attributes_json.clone(),
            );
        });
        Ok(())
    }

    pub fn delete_item(table: &str, key: &KeyValue) -> Result<(), String> {
        let sk_s = key.sk.clone().unwrap_or_default();
        MOCK_DB.with(|m| {
            m.borrow_mut()
                .remove(&(table.to_string(), key.pk.clone(), sk_s));
        });
        Ok(())
    }

    pub fn query_page(req: &QueryPageRequest) -> Result<QueryPageResult, String> {
        MOCK_DB.with(|m| {
            let map = m.borrow();
            let mut items = Vec::new();
            let limit = req.limit.unwrap_or(100) as usize;
            let mut next_sk = None;
            for ((t, pk, sk), attrs) in map.iter() {
                if t != &req.table || pk != &req.pk {
                    continue;
                }
                if let Some(ref pfx) = req.sk_prefix {
                    if !sk.starts_with(pfx.as_str()) {
                        continue;
                    }
                }
                if let Some(ref after) = req.after_sk {
                    if sk.as_str() <= after.as_str() {
                        continue;
                    }
                }
                if items.len() >= limit {
                    next_sk = items.last().and_then(|it: &Item| it.sk.clone());
                    break;
                }
                items.push(Item {
                    pk: pk.clone(),
                    sk: if sk.is_empty() { None } else { Some(sk.clone()) },
                    attributes_json: attrs.clone(),
                });
            }
            Ok(QueryPageResult {
                items,
                scanned_bytes: 0,
                next_sk,
            })
        })
    }

    pub fn transact_write(ops: &[TransactItem]) -> Result<(), String> {
        let mut seen = std::collections::BTreeSet::new();
        for ti in ops {
            let key = match &ti.op {
                WriteOp::Put(it) => (ti.table.clone(), it.pk.clone(), it.sk.clone().unwrap_or_default()),
                WriteOp::Delete(k) => (ti.table.clone(), k.pk.clone(), k.sk.clone().unwrap_or_default()),
            };
            if !seen.insert(key) {
                return Err(String::from("TransactionCanceledException: duplicate key in transact_write"));
            }
        }
        for ti in ops {
            match &ti.op {
                WriteOp::Put(it) => put_item(&ti.table, it)?,
                WriteOp::Delete(k) => delete_item(&ti.table, k)?,
            }
        }
        Ok(())
    }
}

/// Freeing address-ordered coalescing allocator over a fixed static heap (`WALLET-013`).
/// Eliminates the single-request OOM trap of `BumpAlloc` when streaming multi-MiB HTTP
/// requests/responses while remaining 100% `#![no_std]` with zero external dependencies.
#[repr(C, align(16))]
struct AlignedBuf<const N: usize>([u8; N]);

#[repr(C)]
#[derive(Clone, Copy)]
struct FreeNode {
    size: u64,
    next: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AllocMeta {
    block_start: u64,
    block_size: u64,
}

const ALLOC_NO_NEXT: u64 = u64::MAX;
const ALLOC_HDR_SIZE: usize = 16;
const ALLOC_MIN_SPLIT: usize = 32;

pub struct FreeListAlloc<const N: usize> {
    heap: UnsafeCell<AlignedBuf<N>>,
    head: UnsafeCell<u64>,
    initialized: UnsafeCell<bool>,
}

unsafe impl<const N: usize> Sync for FreeListAlloc<N> {}

impl<const N: usize> FreeListAlloc<N> {
    pub const fn new() -> Self {
        Self {
            heap: UnsafeCell::new(AlignedBuf([0u8; N])),
            head: UnsafeCell::new(0),
            initialized: UnsafeCell::new(false),
        }
    }

    #[inline]
    unsafe fn base(&self) -> *mut u8 {
        (*self.heap.get()).0.as_mut_ptr()
    }

    #[inline]
    unsafe fn read_node(&self, off: usize) -> FreeNode {
        core::ptr::read_unaligned(self.base().add(off) as *const FreeNode)
    }

    #[inline]
    unsafe fn write_node(&self, off: usize, node: FreeNode) {
        core::ptr::write_unaligned(self.base().add(off) as *mut FreeNode, node);
    }

    #[inline]
    unsafe fn ensure_init(&self) {
        if !*self.initialized.get() {
            self.reset();
        }
    }

    #[inline]
    pub unsafe fn reset(&self) {
        let usable = N & !15usize;
        if usable >= ALLOC_MIN_SPLIT {
            self.write_node(
                0,
                FreeNode {
                    size: usable as u64,
                    next: ALLOC_NO_NEXT,
                },
            );
            *self.head.get() = 0;
        } else {
            *self.head.get() = ALLOC_NO_NEXT;
        }
        *self.initialized.get() = true;
    }
}

unsafe impl<const N: usize> GlobalAlloc for FreeListAlloc<N> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.ensure_init();
        let req_size = layout.size().max(1);
        let align = layout.align().max(ALLOC_HDR_SIZE);
        let base_addr = self.base() as usize;

        let mut prev: u64 = ALLOC_NO_NEXT;
        let mut cur: u64 = *self.head.get();

        while cur != ALLOC_NO_NEXT {
            let cur_off = cur as usize;
            let node = self.read_node(cur_off);
            let bsize = node.size as usize;

            let min_user_addr = match base_addr.checked_add(cur_off).and_then(|a| a.checked_add(ALLOC_HDR_SIZE)) {
                Some(a) => a,
                None => return core::ptr::null_mut(),
            };
            let rem = min_user_addr % align;
            let aligned_user_addr = if rem == 0 {
                min_user_addr
            } else {
                match min_user_addr.checked_add(align - rem) {
                    Some(a) => a,
                    None => return core::ptr::null_mut(),
                }
            };
            let user_off = aligned_user_addr - base_addr;
            let raw_end = match user_off.checked_add(req_size) {
                Some(e) => e,
                None => return core::ptr::null_mut(),
            };
            let end_off = match raw_end.checked_add(15) {
                Some(v) => v & !15usize,
                None => return core::ptr::null_mut(),
            };
            let needed = end_off - cur_off;

            if bsize >= needed {
                let leftover = bsize - needed;
                let (alloc_size, next_after_prev) = if leftover >= ALLOC_MIN_SPLIT {
                    let split_off = cur_off + needed;
                    self.write_node(
                        split_off,
                        FreeNode {
                            size: leftover as u64,
                            next: node.next,
                        },
                    );
                    (needed, split_off as u64)
                } else {
                    (bsize, node.next)
                };

                if prev == ALLOC_NO_NEXT {
                    *self.head.get() = next_after_prev;
                } else {
                    let mut pnode = self.read_node(prev as usize);
                    pnode.next = next_after_prev;
                    self.write_node(prev as usize, pnode);
                }

                let meta_off = user_off - ALLOC_HDR_SIZE;
                core::ptr::write_unaligned(
                    self.base().add(meta_off) as *mut AllocMeta,
                    AllocMeta {
                        block_start: cur_off as u64,
                        block_size: alloc_size as u64,
                    },
                );
                return self.base().add(user_off);
            }

            prev = cur;
            cur = node.next;
        }
        core::ptr::null_mut()
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let base_addr = self.base() as usize;
        let ptr_addr = ptr as usize;
        if ptr_addr < base_addr + ALLOC_HDR_SIZE || ptr_addr >= base_addr + N {
            return;
        }
        let meta = core::ptr::read_unaligned(ptr.sub(ALLOC_HDR_SIZE) as *const AllocMeta);
        let blk_start = meta.block_start as usize;
        let blk_size = meta.block_size as usize;
        if blk_size < ALLOC_HDR_SIZE || blk_start + blk_size > N {
            return;
        }

        let mut prev: u64 = ALLOC_NO_NEXT;
        let mut cur: u64 = *self.head.get();
        while cur != ALLOC_NO_NEXT && (cur as usize) < blk_start {
            prev = cur;
            cur = self.read_node(cur as usize).next;
        }

        // Coalesce with `cur` (next free block) if immediately adjacent
        let mut new_start = blk_start;
        let mut new_size = blk_size;
        let mut new_next = cur;

        if cur != ALLOC_NO_NEXT && new_start + new_size == cur as usize {
            let cnode = self.read_node(cur as usize);
            new_size += cnode.size as usize;
            new_next = cnode.next;
        }

        // Coalesce with `prev` if immediately adjacent
        if prev != ALLOC_NO_NEXT {
            let p_off = prev as usize;
            let pnode = self.read_node(p_off);
            if p_off + (pnode.size as usize) == new_start {
                new_start = p_off;
                new_size += pnode.size as usize;
                self.write_node(
                    new_start,
                    FreeNode {
                        size: new_size as u64,
                        next: new_next,
                    },
                );
                return;
            }
            self.write_node(
                new_start,
                FreeNode {
                    size: new_size as u64,
                    next: new_next,
                },
            );
            let mut updated_prev = pnode;
            updated_prev.next = new_start as u64;
            self.write_node(p_off, updated_prev);
        } else {
            self.write_node(
                new_start,
                FreeNode {
                    size: new_size as u64,
                    next: new_next,
                },
            );
            *self.head.get() = new_start as u64;
        }
    }
}

#[cfg(target_arch = "wasm32")]
#[global_allocator]
static ALLOC: FreeListAlloc<{ 12 * 1024 * 1024 }> = FreeListAlloc::new();

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[cfg(target_arch = "wasm32")]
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

#[cfg(target_arch = "wasm32")]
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
#[cfg(target_arch = "wasm32")]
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
const MAX_RPC_RESP: usize = 3 * 1024 * 1024;
const MAX_ICON_RESP: usize = 262_144;
const MAX_SESSION_SLIDE_SECS: u64 = 3600; // 60 min max inactivity TTL
const MAX_SESSION_ABS_TTL_MS: u64 = 8 * 3_600 * 1000; // 8-hour hard absolute lifetime (WALLET-012)
const WC_MSG_TTL_MS: u64 = 10 * 60 * 1000; // 10-minute relay message TTL (WALLET-016)
const WC_SUB_TTL_MS: u64 = 30 * 60 * 1000; // 30-minute WS topic subscription TTL
const WC_SUB_REFRESH_THRESHOLD_MS: u64 = 25 * 60 * 1000; // Refresh TTL when <25m remaining
const MAX_WC_MESSAGES_PER_TOPIC: usize = 64;
const MAX_WC_SUBSCRIBERS_PER_TOPIC: usize = 16;
const MAX_WC_TOPICS_PER_CONN: usize = 32;
const MAX_WC_TOPICS_PER_SUBSCRIBE_FRAME: usize = 16;
const MAX_WS_FANOUT_BATCH: usize = 12;
const MAX_WS_FANOUT_DURATION_MS: u64 = 2_000;
const MAX_WS_PRUNE_OPS_PER_FRAME: usize = 16;
const MAX_WS_SUBSCRIBE_PER_CONN_PER_MIN: u64 = 30;
const MAX_WS_PING_PER_CONN_PER_MIN: u64 = 20;
const MAX_WS_PUSH_RESP_BYTES: usize = 4 * 1024;
const WS_PUSH_TIMEOUT_MS: u64 = 350;
const MAX_WS_BACKLOG_RESP_BYTES: usize = 384 * 1024;
const MAX_WC_PUBLISH_PER_MIN: u64 = 60;
const MAX_WC_GLOBAL_PUBLISH_PER_MIN: u64 = 600;
const MAX_TAG40_DELIVER_BODY: usize = 16 * 1024;
const MAX_TAG40_USER_DATA_BYTES: usize = 4096;
const MAX_WEBHOOK_RESP_BYTES: usize = 16 * 1024;
const WEBHOOK_DELIVER_TIMEOUT_MS: u64 = 8_000;
const MAX_TAG40_DELIVER_PER_IP_PER_MIN: u64 = 30;
const MAX_TAG40_DELIVER_ANON_PER_MIN: u64 = 10;
const MAX_RPC_PER_IP_PER_MIN: u64 = 300;
const MAX_RPC_ANON_PER_MIN: u64 = 60;
const MAX_SWAP_QUOTE_PER_IP_PER_MIN: u64 = 60;
const MAX_SWAP_QUOTE_ANON_PER_MIN: u64 = 15;
const MAX_BRIDGE_STATUS_PER_IP_PER_MIN: u64 = 60;
const MAX_BRIDGE_STATUS_ANON_PER_MIN: u64 = 15;
const MAX_PRICES_PER_IP_PER_MIN: u64 = 120;
const MAX_PRICES_ANON_PER_MIN: u64 = 30;
const MAX_ICON_PER_IP_PER_MIN: u64 = 120;
const MAX_ICON_ANON_PER_MIN: u64 = 30;
const MAX_GITHUB_RATIONALE_PER_IP_PER_MIN: u64 = 30;
const MAX_GITHUB_RATIONALE_ANON_PER_MIN: u64 = 10;
const MAX_GITHUB_RATIONALE_BODY: usize = 4 * 1024;
const MAX_GITHUB_RATIONALE_BYTES: usize = 256 * 1024;
const GITHUB_RATIONALE_TIMEOUT_MS: u64 = 8_000;

#[cfg(target_arch = "wasm32")]
struct HoneypotServer;

#[cfg(target_arch = "wasm32")]
wasi::http::proxy::export!(HoneypotServer);

#[cfg(target_arch = "wasm32")]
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
                br#"{"status":"ok","service":"honeypot","tagline":"A pot to store your honey","version":"0.9.0","fortitude_protocol":"v0.9.5-koalabear-v18","license":"MIT OR Apache-2.0","runtime":"solid-wasip2"}"#,
                false,
            );
            return;
        }

        if path.starts_with("/_solid/ws/") {
            // WALLET-004: Strict HTTP method enforcement on internal Solid VNet WS lifecycle hooks (POST only).
            if !matches!(method, Method::Post) {
                let headers = Fields::new();
                let _ = headers.set(&"content-type".to_string(), &[b"application/json; charset=utf-8".to_vec()]);
                let _ = headers.set(&"cache-control".to_string(), &[b"no-store".to_vec()]);
                let _ = headers.set(&"allow".to_string(), &[b"POST".to_vec()]);
                let body = br#"{"error":"method not allowed"}"#;
                let _ = headers.set(&"content-length".to_string(), &[u64_to_bytes(body.len() as u64)]);
                send_raw_with_headers(response_out, 405, headers, body, matches!(method, Method::Head));
                return;
            }
            handle_ws(path, &raw_path, &request, response_out);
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
                let icon_client_ip = extract_client_ip_trusted(&request);
                handle_icon_proxy(&raw_path, icon_client_ip.as_deref(), response_out);
                return;
            }
            if matches!(method, Method::Get) {
                if let Some(addr) = path.strip_prefix("/api/fortscan/sources/") {
                    handle_fortscan_sources_proxy(addr, &raw_path, response_out);
                    return;
                }
                if let Some(tok) = path.strip_prefix("/api/connect/") {
                    if !tok.is_empty() && !tok.contains('/') {
                        connect::handle_connect_get(tok, response_out);
                        return;
                    }
                }
            }
            let body_cap = if is_wc_relay_path(path) {
                MAX_WC_BODY
            } else if path.starts_with("/api/session/") {
                MAX_SESSION_BODY
            } else if path.starts_with("/api/vault/") {
                MAX_VAULT_BODY
            } else if path == "/api/tag40/deliver" {
                MAX_TAG40_DELIVER_BODY
            } else if path == "/api/connect/create-batch" {
                connect::MAX_CONNECT_CREATE_BODY
            } else if path.starts_with("/api/connect/") {
                connect::MAX_CONNECT_RESPOND_BODY
            } else if path.starts_with("/api/email/") {
                ses::MAX_EMAIL_BODY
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
            if matches!(method, Method::Post) && path == "/api/fortitude" {
                handle_fortitude_rpc_bytes(&body, response_out);
                return;
            }
            let Ok(body_str) = core::str::from_utf8(&body) else {
                if is_wc_relay_path(path) {
                    send_wc_err(response_out, 400, "invalid utf-8 body");
                } else {
                    send_err(response_out, 400, "invalid utf-8 body");
                }
                return;
            };
            let client_ip = extract_client_ip_trusted(&request);
            match (method, path) {
                (Method::Post, "/api/vault/put") => handle_vault_put(body_str, client_ip.as_deref(), response_out),
                (Method::Post, "/api/vault/get") => handle_vault_get(body_str, response_out),
                (Method::Post, "/api/vault/delete") => handle_vault_delete(body_str, response_out),
                (Method::Post, "/api/session/create") => handle_session_create(body_str, response_out),
                (Method::Post, "/api/session/resume") => handle_session_resume(body_str, response_out),
                (Method::Post, "/api/session/revoke") => handle_session_revoke(body_str, response_out),
                (Method::Post, "/api/wc/publish") => handle_wc_publish(body_str, client_ip.as_deref(), response_out),
                (Method::Post, "/api/wc/poll") => handle_wc_poll(body_str, response_out),
                (Method::Post, "/api/wc/ack") => handle_wc_ack(body_str, response_out),
                (Method::Post, "/api/rpc") => handle_evm_rpc(body_str, client_ip.as_deref(), response_out),
                (Method::Post, "/api/fortitude") => handle_fortitude_rpc(body_str, response_out),
                (Method::Post, "/api/swap/quote") => handle_swap_quote(body_str, client_ip.as_deref(), response_out),
                (Method::Post, "/api/bridge/status") => handle_bridge_status(body_str, client_ip.as_deref(), response_out),
                (Method::Post, "/api/prices") => handle_prices(body_str, client_ip.as_deref(), response_out),
                (Method::Post, "/api/github/rationale") => {
                    handle_github_rationale(body_str, client_ip.as_deref(), response_out)
                }
                (Method::Post, "/api/tag40/deliver") => {
                    handle_tag40_deliver(body_str, client_ip.as_deref(), response_out)
                }
                (Method::Post, "/api/connect/create-batch") => {
                    connect::handle_connect_create_batch(body_str, response_out)
                }
                (Method::Post, "/api/connect/inbox") => {
                    connect::handle_connect_inbox(body_str, response_out)
                }
                (Method::Post, "/api/connect/inbox/ack") => {
                    connect::handle_connect_inbox_ack(body_str, response_out)
                }
                (Method::Post, "/api/email/status") => {
                    ses::handle_email_status(body_str, response_out)
                }
                (Method::Post, "/api/email/verify/start") => {
                    ses::handle_email_verify_start(body_str, response_out)
                }
                (Method::Post, "/api/email/verify/confirm") => {
                    ses::handle_email_verify_confirm(body_str, response_out)
                }
                (Method::Post, "/api/email/unlink") => {
                    ses::handle_email_unlink(body_str, response_out)
                }
                (Method::Post, "/api/email/send-request") => {
                    ses::handle_email_send_request(body_str, response_out)
                }
                (Method::Post, "/api/email/send-request-batch") => {
                    ses::handle_email_send_request_batch(body_str, response_out)
                }
                (Method::Post, p) if p.starts_with("/api/connect/") && p.ends_with("/respond") => {
                    let tok = &p["/api/connect/".len()..p.len() - "/respond".len()];
                    connect::handle_connect_respond(tok, body_str, response_out)
                }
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
        serve_static(path, &raw_path, is_head, accepts_gzip, has_version_query, response_out);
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

#[cfg(target_arch = "wasm32")]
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

#[cfg(target_arch = "wasm32")]
fn serve_static(
    path: &str,
    raw_path: &str,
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
    if trimmed.is_empty()
        || trimmed == "index.html"
        || trimmed == "connect"
        || trimmed.starts_with("connect/")
        || !trimmed.contains('.')
    {
        send_html_for_path(out, raw_path, 200, "no-cache", INDEX_HTML, is_head);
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

/// Exact-case constant-time byte comparison (used for case-sensitive Base64URL PKCE S256 — `WALLET-009`).
pub(crate) fn ct_eq_bytes(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..ab.len() {
        diff |= ab[i] ^ bb[i];
    }
    diff == 0
}

fn json_err_body(msg: &str) -> String {
    let mut body = String::from(r#"{"error":""#);
    push_json_escaped(&mut body, msg);
    body.push_str(r#""}"#);
    body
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

const MAX_NEW_VAULTS_PER_IP_PER_HOUR: u64 = 20;
const MAX_NEW_VAULTS_ANON_PER_HOUR: u64 = 60;
const MAX_WC_NEW_AUTH_PER_IP_PER_HOUR: u64 = 60;
const MAX_WC_NEW_AUTH_ANON_PER_HOUR: u64 = 180;
const MAX_WC_PUBLISH_PER_IP_PER_MIN: u64 = 120;
const WCAUTH_TTL_MS: u64 = 86_400_000;
const WCAUTH_REFRESH_THRESHOLD_MS: u64 = WCAUTH_TTL_MS - 15 * 60 * 1000;

#[cfg(target_arch = "wasm32")]
fn extract_client_ip_trusted(request: &IncomingRequest) -> Option<String> {
    let hdrs = request.headers();
    let vals = hdrs.get(&"x-solid-client-ip".to_string());
    vals.first()
        .and_then(|b| core::str::from_utf8(b).ok())
        .map(|s| s.split(',').next().unwrap_or(s).trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= 64)
}

fn check_ip_or_anon_rate_limit(
    table: &str,
    prefix: &str,
    bucket: u64,
    client_ip: Option<&str>,
    max_per_ip: u64,
    max_anon: u64,
    ttl_seconds: u64,
    err_msg: &'static str,
) -> Result<(), (u16, &'static str)> {
    let (pk, limit) = match client_ip.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(ip) => {
            let h = sha256_hex(ip.as_bytes());
            let mut k = String::from(prefix);
            k.push_str("IP#");
            k.push_str(&h[..16]);
            k.push('#');
            push_u64(&mut k, bucket);
            (k, max_per_ip)
        }
        None => {
            let mut k = String::from(prefix);
            k.push_str("ANON#");
            push_u64(&mut k, bucket);
            (k, max_anon)
        }
    };
    let key = db::KeyValue { pk: pk.clone(), sk: Some("CNT".to_string()) };
    let prev = match db::get_item(table, &key, false) {
        Ok(Some(it)) => json_get_u64(&it.attributes_json, "count").unwrap_or(0),
        Ok(None) => 0,
        Err(_) => return Ok(()),
    };
    let next = prev.saturating_add(1);
    if next > limit {
        return Err((429, err_msg));
    }
    let ttl_epoch_s = (server_now_ms() / 1000).saturating_add(ttl_seconds);
    let mut doc = String::from(r#"{"count":"#);
    push_u64(&mut doc, next);
    doc.push_str(r#","ttlEpochS":"#);
    push_u64(&mut doc, ttl_epoch_s);
    doc.push('}');
    let _ = db::put_item(
        table,
        &db::Item { pk, sk: Some("CNT".to_string()), attributes_json: doc },
    );
    Ok(())
}

pub(crate) fn vault_put_inner(body: &str) -> (u16, String) {
    vault_put_inner_with_ip(body, None)
}

pub(crate) fn vault_put_inner_with_ip(body: &str, client_ip: Option<&str>) -> (u16, String) {
    let Some(vault_id) = json_get_str(body, "vaultId") else {
        return (400, json_err_body("missing vaultId"));
    };
    let Some(auth_hash) = json_get_str(body, "authHash") else {
        return (400, json_err_body("missing authHash"));
    };
    let Some(envelope_raw) = json_get_raw(body, "envelope") else {
        return (400, json_err_body("missing envelope"));
    };
    if !validate_id(&vault_id, 128) || !is_valid_sha256_hex(&auth_hash) {
        return (400, json_err_body("invalid vaultId or authHash"));
    }
    if !is_valid_json_object(envelope_raw) {
        return (400, json_err_body("invalid envelope json"));
    }

    let cred_id = json_get_str(body, "credentialId");
    let seed_fp = json_get_str(body, "seedFingerprint");
    if let Some(fp) = seed_fp.as_deref() {
        if !validate_id(fp, 128) {
            return (400, json_err_body("invalid seedFingerprint"));
        }
    }
    let Some(auth_token) = json_get_str(body, "authToken").filter(|t| !t.is_empty()) else {
        return (401, json_err_body("missing authToken"));
    };
    // Always bind authToken to authHash on BOTH initial creation and updates ([HP-02]).
    if !ct_eq_ascii_hex(&sha256_hex(auth_token.as_bytes()), &auth_hash) {
        return (403, json_err_body("authToken does not match authHash"));
    }
    let prev_auth_token = json_get_str(body, "previousAuthToken");
    let updated_at = json_get_u64(body, "updatedAt").unwrap_or(0);
    let expected_updated_at = json_get_u64(body, "expectedUpdatedAt");

    let pk = prefixed("VAULT#", &vault_id);
    let key = db::KeyValue { pk: pk.clone(), sk: Some("LATEST".to_string()) };

    let mut old_cred_id: Option<String> = None;
    match db::get_item(TABLE_VAULTS, &key, true) {
        Ok(Some(existing)) => {
            let ok_cur = match verify_vault_auth(&existing.attributes_json, Some(&auth_token)) {
                Ok(v) => v,
                Err(msg) => return (403, json_err_body(msg)),
            };
            let ok_prev = if !ok_cur && prev_auth_token.is_some() {
                match verify_vault_auth(&existing.attributes_json, prev_auth_token.as_deref()) {
                    Ok(v) => v,
                    Err(msg) => return (403, json_err_body(msg)),
                }
            } else {
                false
            };
            if !ok_cur && !ok_prev {
                return (403, json_err_body("vault auth verification failed"));
            }
            // Enforce monotonic `updatedAt` + optimistic `expectedUpdatedAt` CAS check so stale tabs
            // never silently clobber newer contacts, claims, or edits (`WALLET-012`).
            let existing_updated_at = json_get_u64(&existing.attributes_json, "updatedAt").unwrap_or(0);
            if existing_updated_at > 0 {
                if updated_at <= existing_updated_at {
                    return (409, json_err_body("stale vault update: refresh before saving"));
                }
                if let Some(exp) = expected_updated_at {
                    if exp != existing_updated_at {
                        return (409, json_err_body("stale vault update: refresh before saving"));
                    }
                }
            }
            old_cred_id = json_get_str(&existing.attributes_json, "credentialId");
        }
        Ok(None) => {
            // WALLET-003: Throttle new vault creations per trusted IP (and strict fallback anon bucket).
            let hour_bucket = server_now_ms() / 3_600_000;
            if let Err((st, msg)) = check_ip_or_anon_rate_limit(
                TABLE_VAULTS,
                "VAULT_NEW_RL#",
                hour_bucket,
                client_ip,
                MAX_NEW_VAULTS_PER_IP_PER_HOUR,
                MAX_NEW_VAULTS_ANON_PER_HOUR,
                7200,
                "too many new vaults created; retry later",
            ) {
                return (st, json_err_body(msg));
            }
        }
        Err(_) => return (500, json_err_body("vault storage error")),
    }

    let mut cred_idx_already_bound = false;
    if let Some(cid) = cred_id.as_deref() {
        if !validate_id(cid, 256) {
            return (400, json_err_body("invalid credentialId"));
        }
        match verify_index_overwrite_auth(
            prefixed("CRED#", cid),
            &vault_id,
            Some(&auth_token),
            prev_auth_token.as_deref(),
        ) {
            Ok(already) => cred_idx_already_bound = already,
            Err((st, msg)) => return (st, json_err_body(msg)),
        }
    }

    // NOTE (`WALLET-010`): Never enforce global `SEEDFP#` exclusivity or write `SEEDFP#` locks,
    // so users who lose a Passkey and restore their 24-word seed with a fresh Passkey can always
    // back up their new vault without hitting permanent 403 `index already bound to another vault`.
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

    let mut extra_ops: Vec<db::WriteOp> = Vec::with_capacity(2);
    if let Some(cid) = cred_id.as_deref() {
        if !cred_idx_already_bound {
            extra_ops.push(db::WriteOp::Put(db::Item {
                pk: prefixed("CRED#", cid),
                sk: Some("VAULT".to_string()),
                attributes_json: idx_doc,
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

    if extra_ops.is_empty() {
        if let Err(err) = db::put_item(TABLE_VAULTS, &vault_item) {
            let (st, msg) = db_write_err_response(&err);
            return (st, json_err_body(msg));
        }
    } else {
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
                return (st, json_err_body(msg));
            }
        } else {
            if let Err(err) = db::put_item(TABLE_VAULTS, &vault_item) {
                let (st, msg) = db_write_err_response(&err);
                return (st, json_err_body(msg));
            }
            for op in extra_ops {
                let res = match op {
                    db::WriteOp::Put(it) => db::put_item(TABLE_VAULTS, &it),
                    db::WriteOp::Delete(k) => db::delete_item(TABLE_VAULTS, &k),
                };
                if let Err(err) = res {
                    let (st, msg) = db_write_err_response(&err);
                    return (st, json_err_body(msg));
                }
            }
        }
    }

    let mut resp = String::from(r#"{"ok":true,"vaultId":""#);
    push_json_escaped(&mut resp, &vault_id);
    resp.push_str(r#"","updatedAt":"#);
    push_u64(&mut resp, updated_at);
    resp.push_str(r#","storage":"solid:db"}"#);
    (200, resp)
}

#[cfg(target_arch = "wasm32")]
fn handle_vault_put(body: &str, client_ip: Option<&str>, out: ResponseOutparam) {
    let (st, resp) = vault_put_inner_with_ip(body, client_ip);
    send_bytes(out, st, "application/json; charset=utf-8", "no-store", resp.as_bytes(), false);
}

pub(crate) fn vault_get_inner(body: &str) -> (u16, String) {
    let Some(auth_token) = json_get_str(body, "authToken").filter(|t| !t.is_empty()) else {
        return (403, json_err_body("vault not found or unauthorized"));
    };

    let mut vid = json_get_str(body, "vaultId").filter(|s| validate_id(s, 128));

    if vid.is_none() {
        if let Some(cid) = json_get_str(body, "credentialId").filter(|s| validate_id(s, 256)) {
            let key = db::KeyValue { pk: prefixed("CRED#", &cid), sk: Some("VAULT".to_string()) };
            match db::get_item(TABLE_VAULTS, &key, true) {
                Ok(Some(item)) => vid = json_get_str(&item.attributes_json, "vaultId"),
                Ok(None) => {}
                Err(_) => return (500, json_err_body("vault storage error")),
            }
        }
    }

    // Uniform 403 response for absent vault/index vs unauthorized authToken to eliminate existence oracle ([HP-02]).
    let Some(resolved) = vid else {
        return (403, json_err_body("vault not found or unauthorized"));
    };

    let key = db::KeyValue { pk: prefixed("VAULT#", &resolved), sk: Some("LATEST".to_string()) };
    match db::get_item(TABLE_VAULTS, &key, true) {
        Ok(Some(item)) => {
            match verify_vault_auth(&item.attributes_json, Some(&auth_token)) {
                Ok(true) => {}
                Ok(false) | Err(_) => {
                    return (403, json_err_body("vault not found or unauthorized"));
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
            (200, resp)
        }
        Ok(None) => (403, json_err_body("vault not found or unauthorized")),
        Err(_) => (500, json_err_body("vault storage error")),
    }
}

#[cfg(target_arch = "wasm32")]
fn handle_vault_get(body: &str, out: ResponseOutparam) {
    let (st, resp) = vault_get_inner(body);
    send_bytes(out, st, "application/json; charset=utf-8", "no-store", resp.as_bytes(), false);
}

pub(crate) fn vault_delete_inner(body: &str) -> (u16, String) {
    let Some(vid) = json_get_str(body, "vaultId").filter(|s| validate_id(s, 128)) else {
        return (400, json_err_body("invalid vaultId"));
    };
    let Some(tok) = json_get_str(body, "authToken").filter(|t| !t.is_empty()) else {
        return (403, json_err_body("vault not found or unauthorized"));
    };
    let key = db::KeyValue { pk: prefixed("VAULT#", &vid), sk: Some("LATEST".to_string()) };
    let existing = match db::get_item(TABLE_VAULTS, &key, true) {
        Ok(Some(item)) => item,
        Ok(None) => return (403, json_err_body("vault not found or unauthorized")),
        Err(_) => return (500, json_err_body("vault storage error")),
    };
    match verify_vault_auth(&existing.attributes_json, Some(&tok)) {
        Ok(true) => {}
        Ok(false) | Err(_) => return (403, json_err_body("vault not found or unauthorized")),
    }
    let mut ops: Vec<db::TransactItem> = Vec::with_capacity(2);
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
    if db::transact_write(&ops).is_err() {
        return (500, json_err_body("vault storage error"));
    }
    // Also clean up any legacy SEEDFP# row if present, plus any MCP profile/tokens for this vault.
    if let Some(fp) = json_get_str(&existing.attributes_json, "seedFingerprint") {
        if validate_id(&fp, 128) {
            let idx_key = db::KeyValue { pk: prefixed("SEEDFP#", &fp), sk: Some("VAULT".to_string()) };
            if let Ok(Some(item)) = db::get_item(TABLE_VAULTS, &idx_key, true) {
                if json_get_str(&item.attributes_json, "vaultId").as_deref() == Some(vid.as_str()) {
                    let _ = db::delete_item(TABLE_VAULTS, &idx_key);
                }
            }
        }
    }
    mcp::revoke_all_mcp_for_vault(&vid);
    (200, String::from(r#"{"ok":true,"deleted":true}"#))
}

#[cfg(target_arch = "wasm32")]
fn handle_vault_delete(body: &str, out: ResponseOutparam) {
    let (st, resp) = vault_delete_inner(body);
    send_bytes(out, st, "application/json; charset=utf-8", "no-store", resp.as_bytes(), false);
}

/// Mints a short-lived split-key browser session bound to an unlocked vault (`WALLET-012`).
/// Binds an immutable `maxExpiresAt` (8h hard ceiling) AND `vaultAuthHash` so Passkey rebind
/// or vault deletion immediately invalidates every active session.
pub(crate) fn session_create_inner(body: &str) -> (u16, String) {
    let Some(vault_id) = json_get_str(body, "vaultId").filter(|s| validate_id(s, 128)) else {
        return (400, json_err_body("invalid vaultId"));
    };
    let Some(auth_token) = json_get_str(body, "authToken").filter(|t| !t.is_empty()) else {
        return (403, json_err_body("unauthorized"));
    };
    let key = db::KeyValue { pk: prefixed("VAULT#", &vault_id), sk: Some("LATEST".to_string()) };
    let existing = match db::get_item(TABLE_VAULTS, &key, true) {
        Ok(Some(item)) => item,
        Ok(None) => return (403, json_err_body("unauthorized")),
        Err(_) => return (500, json_err_body("vault storage error")),
    };
    match verify_vault_auth(&existing.attributes_json, Some(&auth_token)) {
        Ok(true) => {}
        Ok(false) | Err(_) => return (403, json_err_body("unauthorized")),
    }
    let Some(vault_auth_hash) = json_get_str(&existing.attributes_json, "authHash")
        .filter(|h| is_valid_sha256_hex(h))
    else {
        return (403, json_err_body("unauthorized"));
    };

    let ttl_secs = json_get_u64(body, "ttlSeconds")
        .unwrap_or(900)
        .clamp(60, MAX_SESSION_SLIDE_SECS);
    let now_ms = server_now_ms();
    let max_expires_at = now_ms.saturating_add(MAX_SESSION_ABS_TTL_MS);
    let expires_at = now_ms
        .saturating_add(ttl_secs.saturating_mul(1000))
        .min(max_expires_at);

    let sid_bytes = get_random_bytes(16);
    let tok_bytes = get_random_bytes(32);
    let wrap_bytes = get_random_bytes(32);
    if sid_bytes.len() != 16 || tok_bytes.len() != 32 || wrap_bytes.len() != 32 {
        return (500, json_err_body("entropy source unavailable"));
    }
    let session_id = bytes_to_hex(&sid_bytes);
    let session_token = bytes_to_hex(&tok_bytes);
    let wrap_secret = bytes_to_hex(&wrap_bytes);
    let token_hash = sha256_hex(session_token.as_bytes());

    let mut doc = String::from(r#"{"vaultId":""#);
    push_json_escaped(&mut doc, &vault_id);
    doc.push_str(r#"","vaultAuthHash":""#);
    doc.push_str(&vault_auth_hash);
    doc.push_str(r#"","tokenHash":""#);
    doc.push_str(&token_hash);
    doc.push_str(r#"","wrapSecret":""#);
    doc.push_str(&wrap_secret);
    doc.push_str(r#"","ttlSeconds":"#);
    push_u64(&mut doc, ttl_secs);
    doc.push_str(r#","createdAt":"#);
    push_u64(&mut doc, now_ms);
    doc.push_str(r#","expiresAt":"#);
    push_u64(&mut doc, expires_at);
    doc.push_str(r#","maxExpiresAt":"#);
    push_u64(&mut doc, max_expires_at);
    doc.push_str(r#","updatedAt":"#);
    push_u64(&mut doc, now_ms);
    doc.push_str(r#","ttlEpochS":"#);
    push_u64(&mut doc, expires_at.div_ceil(1000));
    doc.push('}');

    let sess_item = db::Item {
        pk: prefixed("SESS#", &session_id),
        sk: Some("ACTIVE".to_string()),
        attributes_json: doc,
    };
    if let Err(err) = db::put_item(TABLE_SESSIONS, &sess_item) {
        let (st, msg) = db_write_err_response(&err);
        return (st, json_err_body(msg));
    }

    let mut resp = String::from(r#"{"ok":true,"sessionId":""#);
    resp.push_str(&session_id);
    resp.push_str(r#"","sessionToken":""#);
    resp.push_str(&session_token);
    resp.push_str(r#"","wrapSecret":""#);
    resp.push_str(&wrap_secret);
    resp.push_str(r#"","expiresAt":"#);
    push_u64(&mut resp, expires_at);
    resp.push_str(r#","maxExpiresAt":"#);
    push_u64(&mut resp, max_expires_at);
    resp.push('}');
    (200, resp)
}

#[cfg(target_arch = "wasm32")]
fn handle_session_create(body: &str, out: ResponseOutparam) {
    let (st, resp) = session_create_inner(body);
    send_bytes(out, st, "application/json; charset=utf-8", "no-store", resp.as_bytes(), false);
}

/// Verifies a `sessionStorage` token against `solid:db`, enforces `maxExpiresAt`, and checks
/// that `VAULT#<vaultId>` still exists with the exact same `authHash` (`WALLET-012`).
pub(crate) fn session_resume_inner(body: &str) -> (u16, String) {
    let Some(session_id) = json_get_str(body, "sessionId").filter(|s| validate_id(s, 64)) else {
        return (403, json_err_body("session expired or invalid"));
    };
    let Some(session_token) = json_get_str(body, "sessionToken").filter(|t| !t.is_empty() && t.len() <= 128) else {
        return (403, json_err_body("session expired or invalid"));
    };
    let sess_key = db::KeyValue {
        pk: prefixed("SESS#", &session_id),
        sk: Some("ACTIVE".to_string()),
    };
    let item = match db::get_item(TABLE_SESSIONS, &sess_key, true) {
        Ok(Some(it)) => it,
        Ok(None) => return (403, json_err_body("session expired or invalid")),
        Err(_) => return (500, json_err_body("session storage error")),
    };
    let doc = &item.attributes_json;
    let Some(stored_hash) = json_get_str(doc, "tokenHash").filter(|h| is_valid_sha256_hex(h)) else {
        return (403, json_err_body("session expired or invalid"));
    };
    if !ct_eq_ascii_hex(&sha256_hex(session_token.as_bytes()), &stored_hash) {
        return (403, json_err_body("session expired or invalid"));
    }
    let Some(vault_id) = json_get_str(doc, "vaultId").filter(|s| validate_id(s, 128)) else {
        return (403, json_err_body("session expired or invalid"));
    };
    let Some(wrap_secret) = json_get_str(doc, "wrapSecret").filter(|s| is_valid_sha256_hex(s)) else {
        return (403, json_err_body("session expired or invalid"));
    };
    let now_ms = server_now_ms();
    let mut expires_at = json_get_u64(doc, "expiresAt").unwrap_or(0);
    let created_at = json_get_u64(doc, "createdAt").unwrap_or(0);
    let max_expires_at = json_get_u64(doc, "maxExpiresAt")
        .unwrap_or_else(|| created_at.saturating_add(MAX_SESSION_ABS_TTL_MS));
    if now_ms >= expires_at || now_ms >= max_expires_at {
        let _ = db::delete_item(TABLE_SESSIONS, &sess_key);
        return (403, json_err_body("session expired or invalid"));
    }

    // Verify vault still exists and has not rotated its Passkey / authHash (`WALLET-012`).
    let vault_key = db::KeyValue {
        pk: prefixed("VAULT#", &vault_id),
        sk: Some("LATEST".to_string()),
    };
    let live_vault = match db::get_item(TABLE_VAULTS, &vault_key, true) {
        Ok(Some(v)) => v,
        Ok(None) => {
            let _ = db::delete_item(TABLE_SESSIONS, &sess_key);
            return (403, json_err_body("session expired or invalid"));
        }
        Err(_) => return (500, json_err_body("session storage error")),
    };
    let Some(live_auth_hash) = json_get_str(&live_vault.attributes_json, "authHash")
        .filter(|h| is_valid_sha256_hex(h))
    else {
        let _ = db::delete_item(TABLE_SESSIONS, &sess_key);
        return (403, json_err_body("session expired or invalid"));
    };
    let Some(sess_vault_auth_hash) = json_get_str(doc, "vaultAuthHash")
        .filter(|h| is_valid_sha256_hex(h))
    else {
        let _ = db::delete_item(TABLE_SESSIONS, &sess_key);
        return (403, json_err_body("session expired or invalid"));
    };
    if !ct_eq_ascii_hex(&live_auth_hash, &sess_vault_auth_hash) {
        let _ = db::delete_item(TABLE_SESSIONS, &sess_key);
        return (403, json_err_body("session expired or invalid"));
    }

    // Slide expiry forward at most once per minute, strictly bounded by `maxExpiresAt`.
    let ttl_secs = json_get_u64(doc, "ttlSeconds")
        .unwrap_or(900)
        .clamp(60, MAX_SESSION_SLIDE_SECS);
    let updated_at = json_get_u64(doc, "updatedAt").unwrap_or(0);
    if now_ms.saturating_sub(updated_at) >= 60_000 {
        let new_exp = now_ms
            .saturating_add(ttl_secs.saturating_mul(1000))
            .min(max_expires_at);
        let mut refreshed = String::from(r#"{"vaultId":""#);
        push_json_escaped(&mut refreshed, &vault_id);
        refreshed.push_str(r#"","vaultAuthHash":""#);
        refreshed.push_str(&sess_vault_auth_hash);
        refreshed.push_str(r#"","tokenHash":""#);
        refreshed.push_str(&stored_hash);
        refreshed.push_str(r#"","wrapSecret":""#);
        refreshed.push_str(&wrap_secret);
        refreshed.push_str(r#"","ttlSeconds":"#);
        push_u64(&mut refreshed, ttl_secs);
        refreshed.push_str(r#","createdAt":"#);
        push_u64(&mut refreshed, created_at);
        refreshed.push_str(r#","expiresAt":"#);
        push_u64(&mut refreshed, new_exp);
        refreshed.push_str(r#","maxExpiresAt":"#);
        push_u64(&mut refreshed, max_expires_at);
        refreshed.push_str(r#","updatedAt":"#);
        push_u64(&mut refreshed, now_ms);
        refreshed.push_str(r#","ttlEpochS":"#);
        push_u64(&mut refreshed, new_exp.div_ceil(1000));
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
    resp.push_str(r#","maxExpiresAt":"#);
    push_u64(&mut resp, max_expires_at);
    resp.push('}');
    (200, resp)
}

#[cfg(target_arch = "wasm32")]
fn handle_session_resume(body: &str, out: ResponseOutparam) {
    let (st, resp) = session_resume_inner(body);
    send_bytes(out, st, "application/json; charset=utf-8", "no-store", resp.as_bytes(), false);
}

pub(crate) fn session_revoke_inner(body: &str) -> (u16, String) {
    let Some(session_id) = json_get_str(body, "sessionId").filter(|s| validate_id(s, 64)) else {
        return (200, String::from(r#"{"ok":true,"revoked":false}"#));
    };
    let Some(session_token) = json_get_str(body, "sessionToken").filter(|t| !t.is_empty() && t.len() <= 128) else {
        return (200, String::from(r#"{"ok":true,"revoked":false}"#));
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
    let body_str = if revoked {
        r#"{"ok":true,"revoked":true}"#
    } else {
        r#"{"ok":true,"revoked":false}"#
    };
    (200, String::from(body_str))
}

#[cfg(target_arch = "wasm32")]
fn handle_session_revoke(body: &str, out: ResponseOutparam) {
    let (st, resp) = session_revoke_inner(body);
    send_bytes(out, st, "application/json; charset=utf-8", "no-store", resp.as_bytes(), false);
}

fn is_wc_relay_path(path: &str) -> bool {
    matches!(path, "/api/wc/publish" | "/api/wc/poll" | "/api/wc/ack")
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn server_now_ms() -> u64 {
    let dt = wall_clock::now();
    dt.seconds.saturating_mul(1000).saturating_add((dt.nanoseconds / 1_000_000) as u64)
}

#[cfg(not(target_arch = "wasm32"))]
static MOCK_RNG_CTR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

#[cfg(not(target_arch = "wasm32"))]
std::thread_local! {
    static MOCK_NOW_MS: core::cell::Cell<u64> = core::cell::Cell::new(1_780_000_000_000);
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn set_mock_now_ms(ms: u64) {
    MOCK_NOW_MS.with(|c| c.set(ms));
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn server_now_ms() -> u64 {
    MOCK_NOW_MS.with(|c| c.get())
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn get_random_bytes(len: u64) -> Vec<u8> {
    wasi_random::get_random_bytes(len)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn get_random_bytes(len: u64) -> Vec<u8> {
    let ctr = MOCK_RNG_CTR.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let mut out = Vec::with_capacity(len as usize);
    let mut seed = ctr.to_be_bytes().to_vec();
    while out.len() < len as usize {
        let h = sha256_hex(&seed);
        let hb = h.as_bytes();
        let mut i = 0;
        while i + 1 < hb.len() && out.len() < len as usize {
            let hi = (hb[i] as char).to_digit(16).unwrap_or(0) as u8;
            let lo = (hb[i + 1] as char).to_digit(16).unwrap_or(0) as u8;
            out.push((hi << 4) | lo);
            i += 2;
        }
        seed.push(out.len() as u8);
    }
    out
}

/// Verifies topic-scoped relay auth token (HKDF-SHA256 derived from topic key), and enforces
/// per-topic publish rate limiting when `check_publish_rate = true` (`WALLET-016`).
fn verify_or_register_wc_auth_with_ip(
    topic: &str,
    auth: &str,
    allow_register: bool,
    check_publish_rate: bool,
    client_ip: Option<&str>,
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
    let now_ms = server_now_ms();
    let now_s = now_ms / 1000;
    let minute_bucket = now_ms / 60_000;

    if let Some(item) = existing {
        let exp_ms = json_get_u64(&item.attributes_json, "expiresAtMs").unwrap_or(u64::MAX);
        if now_ms > exp_ms {
            let _ = db::delete_item(TABLE_WC, &auth_key);
        } else {
            let Some(stored_hash) = json_get_str(&item.attributes_json, "authHash") else {
                return Err((403, "relay auth record invalid"));
            };
            if !is_valid_sha256_hex(&stored_hash) {
                return Err((403, "relay auth record invalid"));
            }
            if !ct_eq_ascii_hex(&computed_hash, &stored_hash) {
                return Err((403, "relay auth verification failed"));
            }
            if check_publish_rate {
                let prev_bucket = json_get_u64(&item.attributes_json, "rlMin").unwrap_or(0);
                let prev_count = json_get_u64(&item.attributes_json, "rlCount").unwrap_or(0);
                let next_count = if prev_bucket == minute_bucket {
                    prev_count.saturating_add(1)
                } else {
                    1
                };
                if next_count > MAX_WC_PUBLISH_PER_MIN {
                    return Err((429, "topic relay publish rate limited"));
                }
                let next_exp = now_ms.saturating_add(WCAUTH_TTL_MS);
                let mut doc = String::from(r#"{"authHash":""#);
                doc.push_str(&stored_hash);
                doc.push_str(r#"","rlMin":"#);
                push_u64(&mut doc, minute_bucket);
                doc.push_str(r#","rlCount":"#);
                push_u64(&mut doc, next_count);
                doc.push_str(r#","expiresAtMs":"#);
                push_u64(&mut doc, next_exp);
                doc.push_str(r#","ttlEpochS":"#);
                push_u64(&mut doc, now_s.saturating_add(WCAUTH_TTL_MS / 1000));
                doc.push('}');
                let _ = db::put_item(
                    TABLE_WC,
                    &db::Item {
                        pk: auth_key.pk,
                        sk: auth_key.sk,
                        attributes_json: doc,
                    },
                );
            } else if exp_ms == u64::MAX || exp_ms.saturating_sub(now_ms) < WCAUTH_REFRESH_THRESHOLD_MS {
                // WALLET-004: Refresh WCAUTH# TTL on authenticated subscribe/read activity
                // so quiet pairings stay protected against 24h expiry/squatting.
                let prev_bucket = json_get_u64(&item.attributes_json, "rlMin").unwrap_or(minute_bucket);
                let prev_count = json_get_u64(&item.attributes_json, "rlCount").unwrap_or(0);
                let next_exp = now_ms.saturating_add(WCAUTH_TTL_MS);
                let mut doc = String::from(r#"{"authHash":""#);
                doc.push_str(&stored_hash);
                doc.push_str(r#"","rlMin":"#);
                push_u64(&mut doc, prev_bucket);
                doc.push_str(r#","rlCount":"#);
                push_u64(&mut doc, prev_count);
                doc.push_str(r#","expiresAtMs":"#);
                push_u64(&mut doc, next_exp);
                doc.push_str(r#","ttlEpochS":"#);
                push_u64(&mut doc, now_s.saturating_add(WCAUTH_TTL_MS / 1000));
                doc.push('}');
                let _ = db::put_item(
                    TABLE_WC,
                    &db::Item {
                        pk: auth_key.pk,
                        sk: auth_key.sk,
                        attributes_json: doc,
                    },
                );
            }
            return Ok(true);
        }
    }
    if !allow_register {
        return Ok(false);
    }
    let hour_bucket = now_ms / 3_600_000;
    check_ip_or_anon_rate_limit(
        TABLE_WC,
        "WCAUTH_NEW_RL#",
        hour_bucket,
        client_ip,
        MAX_WC_NEW_AUTH_PER_IP_PER_HOUR,
        MAX_WC_NEW_AUTH_ANON_PER_HOUR,
        7200,
        "too many relay topics created; retry shortly",
    )?;
    let exp_ms = now_ms.saturating_add(WCAUTH_TTL_MS);
    let mut doc = String::from(r#"{"authHash":""#);
    doc.push_str(&computed_hash);
    doc.push_str(r#"","rlMin":"#);
    push_u64(&mut doc, minute_bucket);
    doc.push_str(r#","rlCount":1,"expiresAtMs":"#);
    push_u64(&mut doc, exp_ms);
    doc.push_str(r#","ttlEpochS":"#);
    push_u64(&mut doc, now_s.saturating_add(WCAUTH_TTL_MS / 1000));
    doc.push('}');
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

fn check_wc_global_rate_limit(now_ms: u64) -> Result<(), (u16, &'static str)> {
    let bucket = now_ms / 60_000;
    let mut pk = String::from("WCRL#");
    push_u64(&mut pk, bucket);
    let key = db::KeyValue {
        pk: pk.clone(),
        sk: Some("CNT".to_string()),
    };
    let prev = match db::get_item(TABLE_WC, &key, false) {
        Ok(Some(it)) => json_get_u64(&it.attributes_json, "count").unwrap_or(0),
        Ok(None) => 0,
        Err(_) => return Ok(()),
    };
    let next = prev.saturating_add(1);
    if next > MAX_WC_GLOBAL_PUBLISH_PER_MIN {
        return Err((429, "relay busy, retry shortly"));
    }
    let ttl_epoch_s = (now_ms / 1000).saturating_add(300);
    let mut doc = String::from(r#"{"count":"#);
    push_u64(&mut doc, next);
    doc.push_str(r#","ttlEpochS":"#);
    push_u64(&mut doc, ttl_epoch_s);
    doc.push('}');
    let _ = db::put_item(
        TABLE_WC,
        &db::Item {
            pk,
            sk: Some("CNT".to_string()),
            attributes_json: doc,
        },
    );
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod ws_push_mock {
    use alloc::string::{String, ToString};
    use alloc::vec::Vec;
    use std::cell::RefCell;
    use std::collections::BTreeSet;

    struct State {
        pushed: Vec<(String, String)>,
        dead: BTreeSet<String>,
        transient_err: BTreeSet<String>,
    }

    std::thread_local! {
        static STATE: RefCell<State> = RefCell::new(State {
            pushed: Vec::new(),
            dead: BTreeSet::new(),
            transient_err: BTreeSet::new(),
        });
    }

    pub fn clear() {
        STATE.with(|s| {
            let mut st = s.borrow_mut();
            st.pushed.clear();
            st.dead.clear();
            st.transient_err.clear();
        });
    }

    pub fn mark_dead(conn_id: &str) {
        STATE.with(|s| {
            s.borrow_mut().dead.insert(conn_id.to_string());
        });
    }

    pub fn mark_transient_err(conn_id: &str) {
        STATE.with(|s| {
            s.borrow_mut().transient_err.insert(conn_id.to_string());
        });
    }

    pub fn take_pushed() -> Vec<(String, String)> {
        STATE.with(|s| core::mem::take(&mut s.borrow_mut().pushed))
    }

    pub fn push(conn_id: &str, payload: &[u8]) -> Option<usize> {
        STATE.with(|s| {
            let mut st = s.borrow_mut();
            if st.transient_err.contains(conn_id) {
                return None;
            }
            if st.dead.contains(conn_id) {
                return Some(0);
            }
            let text = String::from_utf8_lossy(payload).into_owned();
            st.pushed.push((conn_id.to_string(), text));
            Some(1)
        })
    }
}

/// Dedicated in-process Solid Hosted WS push helper targeting ONLY `http://solid-ws.internal/v1/send`.
/// Never touches or relaxes `parse_safe_https_url` (`[HP-01]`).
#[cfg(target_arch = "wasm32")]
fn push_ws_frame_to_connection(conn_id: &str, payload: &[u8]) -> Option<usize> {
    if !validate_id(conn_id, 128) || payload.len() > MAX_WC_BODY + 2048 {
        return None;
    }
    let mut pq = String::from("/v1/send?connection_id=");
    push_url_encoded(&mut pq, conn_id);
    pq.push_str("&opcode=text");

    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[b"application/json".to_vec()]);
    let _ = headers.set(
        &"content-length".to_string(),
        &[u64_to_bytes(payload.len() as u64)],
    );

    let req = OutgoingRequest::new(headers);
    req.set_method(&Method::Post).ok()?;
    req.set_scheme(Some(&Scheme::Http)).ok()?;
    req.set_authority(Some("solid-ws.internal")).ok()?;
    req.set_path_with_query(Some(&pq)).ok()?;

    let opts = RequestOptions::new();
    let ns = WS_PUSH_TIMEOUT_MS.saturating_mul(1_000_000);
    let _ = opts.set_connect_timeout(Some(ns));
    let _ = opts.set_first_byte_timeout(Some(ns));
    let _ = opts.set_between_bytes_timeout(Some(ns));

    let ob = req.body().ok()?;
    let fut = outgoing_handler::handle(req, Some(opts)).ok()?;

    {
        let stream = ob.write().ok()?;
        for chunk in payload.chunks(4096) {
            stream.blocking_write_and_flush(chunk).ok()?;
        }
    }
    OutgoingBody::finish(ob, None).ok()?;

    fut.subscribe().block();
    let incoming = fut.get()?.ok()?.ok()?;
    if incoming.status() != 200 {
        return None;
    }
    let in_body = incoming.consume().ok()?;
    let stream = in_body.stream().ok()?;
    let mut out_bytes = Vec::with_capacity(64);
    loop {
        match stream.blocking_read(1024) {
            Ok(chunk) => {
                if !chunk.is_empty() {
                    if out_bytes.len().saturating_add(chunk.len()) > MAX_WS_PUSH_RESP_BYTES {
                        return None;
                    }
                    out_bytes.extend_from_slice(&chunk);
                }
            }
            Err(StreamError::Closed) => break,
            Err(StreamError::LastOperationFailed(_)) => return None,
        }
    }
    let resp_str = core::str::from_utf8(&out_bytes).ok()?;
    json_get_u64(resp_str, "sent").map(|n| n as usize)
}

#[cfg(not(target_arch = "wasm32"))]
fn push_ws_frame_to_connection(conn_id: &str, payload: &[u8]) -> Option<usize> {
    if !validate_id(conn_id, 128) || payload.len() > MAX_WC_BODY + 2048 {
        return None;
    }
    ws_push_mock::push(conn_id, payload)
}

fn query_param(raw_path: &str, key: &str) -> Option<String> {
    let (_, query) = raw_path.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(url_decode(v));
            }
        }
    }
    None
}

fn build_wc_sub_doc(conn_id: &str, topic: &str, now_ms: u64) -> String {
    let exp_ms = now_ms.saturating_add(WC_SUB_TTL_MS);
    let ttl_epoch_s = (now_ms / 1000).saturating_add(WC_SUB_TTL_MS / 1000);
    let mut doc = String::from(r#"{"connId":""#);
    push_json_escaped(&mut doc, conn_id);
    doc.push_str(r#"","topic":""#);
    push_json_escaped(&mut doc, topic);
    doc.push_str(r#"","expiresAtMs":"#);
    push_u64(&mut doc, exp_ms);
    doc.push_str(r#","ttlEpochS":"#);
    push_u64(&mut doc, ttl_epoch_s);
    doc.push('}');
    doc
}

fn put_wc_subscription(conn_id: &str, topic: &str, now_ms: u64) -> Result<(), ()> {
    let doc = build_wc_sub_doc(conn_id, topic, now_ms);
    db::put_item(
        TABLE_WC,
        &db::Item {
            pk: prefixed("WCSUB#", topic),
            sk: Some(conn_id.to_string()),
            attributes_json: doc.clone(),
        },
    )
    .map_err(|_| ())?;
    db::put_item(
        TABLE_WC,
        &db::Item {
            pk: prefixed("WCCONN#", conn_id),
            sk: Some(topic.to_string()),
            attributes_json: doc,
        },
    )
    .map_err(|_| ())?;
    Ok(())
}

fn delete_wc_subscription(conn_id: &str, topic: &str) {
    let _ = db::delete_item(
        TABLE_WC,
        &db::KeyValue {
            pk: prefixed("WCSUB#", topic),
            sk: Some(conn_id.to_string()),
        },
    );
    let _ = db::delete_item(
        TABLE_WC,
        &db::KeyValue {
            pk: prefixed("WCCONN#", conn_id),
            sk: Some(topic.to_string()),
        },
    );
}

/// Refreshes `WCAUTH#<topic>` TTL during active heartbeats (`WALLET-004`) so quiet
/// pairings never expire after 24h and become vulnerable to topic squatting.
/// Returns `true` if `WCAUTH#<topic>` is still active, `false` if already expired/missing.
fn refresh_wc_auth_ttl_if_needed(topic: &str, now_ms: u64) -> bool {
    let auth_key = db::KeyValue {
        pk: prefixed("WCAUTH#", topic),
        sk: Some("META".to_string()),
    };
    let Ok(Some(item)) = db::get_item(TABLE_WC, &auth_key, false) else {
        return false;
    };
    let exp_ms = json_get_u64(&item.attributes_json, "expiresAtMs").unwrap_or(0);
    if now_ms > exp_ms {
        return false;
    }
    if exp_ms.saturating_sub(now_ms) < WCAUTH_REFRESH_THRESHOLD_MS {
        if let Some(stored_hash) =
            json_get_str(&item.attributes_json, "authHash").filter(|h| is_valid_sha256_hex(h))
        {
            let prev_bucket = json_get_u64(&item.attributes_json, "rlMin").unwrap_or(now_ms / 60_000);
            let prev_count = json_get_u64(&item.attributes_json, "rlCount").unwrap_or(0);
            let next_exp = now_ms.saturating_add(WCAUTH_TTL_MS);
            let mut doc = String::from(r#"{"authHash":""#);
            doc.push_str(&stored_hash);
            doc.push_str(r#"","rlMin":"#);
            push_u64(&mut doc, prev_bucket);
            doc.push_str(r#","rlCount":"#);
            push_u64(&mut doc, prev_count);
            doc.push_str(r#","expiresAtMs":"#);
            push_u64(&mut doc, next_exp);
            doc.push_str(r#","ttlEpochS":"#);
            push_u64(&mut doc, (now_ms / 1000).saturating_add(WCAUTH_TTL_MS / 1000));
            doc.push('}');
            let _ = db::put_item(
                TABLE_WC,
                &db::Item {
                    pk: auth_key.pk,
                    sk: auth_key.sk,
                    attributes_json: doc,
                },
            );
        }
    }
    true
}

fn check_ws_conn_frame_rate_limit(
    prefix: &str,
    conn_id: &str,
    now_ms: u64,
    max_per_min: u64,
) -> Result<u64, ()> {
    let bucket = now_ms / 60_000;
    let h = sha256_hex(conn_id.as_bytes());
    let mut pk = String::with_capacity(prefix.len() + 32);
    pk.push_str(prefix);
    pk.push_str(&h[..16]);
    pk.push('#');
    push_u64(&mut pk, bucket);
    let key = db::KeyValue {
        pk: pk.clone(),
        sk: Some("CNT".to_string()),
    };
    let prev = match db::get_item(TABLE_WC, &key, false) {
        Ok(Some(it)) => json_get_u64(&it.attributes_json, "count").unwrap_or(0),
        Ok(None) => 0,
        Err(_) => return Ok(1),
    };
    let next = prev.saturating_add(1);
    if next > max_per_min {
        return Err(());
    }
    let ttl_epoch_s = (now_ms / 1000).saturating_add(180);
    let mut doc = String::from(r#"{"count":"#);
    push_u64(&mut doc, next);
    doc.push_str(r#","ttlEpochS":"#);
    push_u64(&mut doc, ttl_epoch_s);
    doc.push('}');
    let _ = db::put_item(
        TABLE_WC,
        &db::Item {
            pk,
            sk: Some("CNT".to_string()),
            attributes_json: doc,
        },
    );
    Ok(next)
}

fn refresh_conn_subscriptions_if_needed(conn_id: &str, now_ms: u64) {
    let pk = prefixed("WCCONN#", conn_id);
    let Ok(page) = db::query_page(&db::QueryPageRequest {
        table: TABLE_WC.to_string(),
        pk,
        sk_prefix: None,
        after_sk: None,
        limit: Some((MAX_WC_TOPICS_PER_CONN + 4) as u32),
        consistent_read: false,
    }) else {
        return;
    };
    let mut prune_ops = 0usize;
    for it in page.items {
        let Some(topic) = it.sk else { continue };
        let exp_ms = json_get_u64(&it.attributes_json, "expiresAtMs").unwrap_or(0);
        if now_ms > exp_ms {
            if prune_ops < MAX_WS_PRUNE_OPS_PER_FRAME {
                delete_wc_subscription(conn_id, &topic);
                prune_ops += 1;
            }
            continue;
        }
        // WALLET-004: Keep WCAUTH# alive alongside active subscriptions on heartbeat.
        if !refresh_wc_auth_ttl_if_needed(&topic, now_ms) {
            if prune_ops < MAX_WS_PRUNE_OPS_PER_FRAME {
                delete_wc_subscription(conn_id, &topic);
                prune_ops += 1;
            }
            continue;
        }
        if exp_ms.saturating_sub(now_ms) < WC_SUB_REFRESH_THRESHOLD_MS {
            let _ = put_wc_subscription(conn_id, &topic, now_ms);
        }
    }
}

fn refresh_single_subscription_if_needed(conn_id: &str, topic: &str, now_ms: u64) {
    let key = db::KeyValue {
        pk: prefixed("WCCONN#", conn_id),
        sk: Some(topic.to_string()),
    };
    if let Ok(Some(it)) = db::get_item(TABLE_WC, &key, false) {
        let exp_ms = json_get_u64(&it.attributes_json, "expiresAtMs").unwrap_or(0);
        if now_ms > exp_ms {
            delete_wc_subscription(conn_id, topic);
        } else if exp_ms.saturating_sub(now_ms) < WC_SUB_REFRESH_THRESHOLD_MS {
            let _ = put_wc_subscription(conn_id, topic, now_ms);
        }
    }
}

/// Pushes an envelope ONLY to authenticated subscribers of `topic` in `WCSUB#<topic>`,
/// skipping `skip_conn_id` (if publishing over WS), capping batch size and total fanout
/// duration (`WALLET-004`), and auto-pruning dead/expired sockets.
fn fanout_wc_message_to_ws(
    topic: &str,
    envelope_json: &str,
    skip_conn_id: Option<&str>,
) -> usize {
    let pk = prefixed("WCSUB#", topic);
    let Ok(page) = db::query_page(&db::QueryPageRequest {
        table: TABLE_WC.to_string(),
        pk,
        sk_prefix: None,
        after_sk: None,
        limit: Some((MAX_WC_SUBSCRIBERS_PER_TOPIC + 4) as u32),
        consistent_read: true,
    }) else {
        return 0;
    };
    if page.items.is_empty() {
        return 0;
    }
    let mut frame = String::with_capacity(envelope_json.len() + 32);
    frame.push_str(r#"{"type":"message","message":"#);
    frame.push_str(envelope_json);
    frame.push('}');
    let started_ms = server_now_ms();
    let mut delivered = 0usize;
    let mut attempted = 0usize;
    let mut prune_ops = 0usize;
    for it in page.items {
        let now_ms = server_now_ms();
        if attempted >= MAX_WS_FANOUT_BATCH
            || now_ms.saturating_sub(started_ms) >= MAX_WS_FANOUT_DURATION_MS
        {
            break;
        }
        let Some(sub_cid) = it.sk else { continue };
        let exp_ms = json_get_u64(&it.attributes_json, "expiresAtMs").unwrap_or(0);
        if now_ms > exp_ms {
            if prune_ops < MAX_WS_PRUNE_OPS_PER_FRAME {
                delete_wc_subscription(&sub_cid, topic);
                prune_ops += 1;
            }
            continue;
        }
        if skip_conn_id == Some(sub_cid.as_str()) {
            continue;
        }
        attempted += 1;
        match push_ws_frame_to_connection(&sub_cid, frame.as_bytes()) {
            Some(0) => {
                // Connection is no longer active across the Solid WS mesh -> auto-prune.
                if prune_ops < MAX_WS_PRUNE_OPS_PER_FRAME {
                    delete_wc_subscription(&sub_cid, topic);
                    prune_ops += 1;
                }
            }
            Some(n) => {
                delivered = delivered.saturating_add(n);
            }
            None => {}
        }
    }
    delivered
}

pub(crate) fn wc_publish_inner(body: &str) -> (u16, String) {
    wc_publish_inner_with_ip(body, None)
}

struct StoredWcEnvelope {
    topic: String,
    id: String,
    sk: String,
    attrs_json: String,
}

fn wc_publish_store_with_ip(
    body: &str,
    client_ip: Option<&str>,
) -> (u16, String, Option<StoredWcEnvelope>) {
    let Some(topic) = json_get_str(body, "topic").filter(|s| validate_id(s, 128)) else {
        return (400, json_err_body("invalid topic"), None);
    };
    let Some(id) = json_get_str(body, "id").filter(|s| validate_id(s, 64)) else {
        return (400, json_err_body("invalid id"), None);
    };
    let Some(auth) = json_get_str(body, "auth") else {
        return (401, json_err_body("missing relay auth"), None);
    };
    let ts = server_now_ms();
    // WALLET-003: Verify per-topic relay auth & registration BEFORE incrementing global rate limits!
    if let Err((st, msg)) = verify_or_register_wc_auth_with_ip(&topic, &auth, true, true, client_ip) {
        return (st, json_err_body(msg), None);
    }
    if client_ip.is_some() {
        let min_bucket = ts / 60_000;
        if let Err((st, msg)) = check_ip_or_anon_rate_limit(
            TABLE_WC,
            "WCRL_IP#",
            min_bucket,
            client_ip,
            MAX_WC_PUBLISH_PER_IP_PER_MIN,
            MAX_WC_GLOBAL_PUBLISH_PER_MIN,
            300,
            "client relay publish rate limited",
        ) {
            return (st, json_err_body(msg), None);
        }
    }
    if let Err((st, msg)) = check_wc_global_rate_limit(ts) {
        return (st, json_err_body(msg), None);
    }
    let sender = json_get_str(body, "sender").unwrap_or_default();
    if sender.len() > 128 {
        return (400, json_err_body("invalid sender"), None);
    }
    let Some(ct) = json_get_str(body, "ciphertext") else {
        return (400, json_err_body("missing ciphertext"), None);
    };
    if ct.len() > MAX_WC_CIPHERTEXT {
        return (413, json_err_body("ciphertext too large"), None);
    }

    // Prune expired messages & enforce bounded per-topic message cap (`WALLET-016`).
    let pk = prefixed("WC#", &topic);
    if let Ok(existing_page) = db::query_page(&db::QueryPageRequest {
        table: TABLE_WC.to_string(),
        pk: pk.clone(),
        sk_prefix: None,
        after_sk: None,
        limit: Some((MAX_WC_MESSAGES_PER_TOPIC + 8) as u32),
        consistent_read: false,
    }) {
        let mut live_count = 0usize;
        for it in existing_page.items {
            let msg_ts = json_get_u64(&it.attributes_json, "ts").unwrap_or(0);
            let exp_ms = json_get_u64(&it.attributes_json, "expiresAtMs")
                .unwrap_or_else(|| msg_ts.saturating_add(WC_MSG_TTL_MS));
            if ts > exp_ms {
                let _ = db::delete_item(TABLE_WC, &db::KeyValue { pk: pk.clone(), sk: it.sk });
            } else {
                live_count += 1;
            }
        }
        if live_count >= MAX_WC_MESSAGES_PER_TOPIC {
            return (429, json_err_body("topic message queue full"), None);
        }
    }

    // Always stamp sort key with server-side WASI wall clock (never trust client `ts`)
    let mut sk = String::with_capacity(16 + id.len());
    push_u64_padded15(&mut sk, ts);
    sk.push('#');
    sk.push_str(&id);

    let item_key = db::KeyValue { pk: pk.clone(), sk: Some(sk.clone()) };
    match db::get_item(TABLE_WC, &item_key, true) {
        Ok(Some(_)) => return (409, json_err_body("duplicate message"), None),
        Ok(None) => {}
        Err(_) => return (500, json_err_body("relay storage error"), None),
    }

    let expires_at_ms = ts.saturating_add(WC_MSG_TTL_MS);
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
    attrs.push_str(r#","expiresAtMs":"#);
    push_u64(&mut attrs, expires_at_ms);
    attrs.push_str(r#","sk":""#);
    push_json_escaped(&mut attrs, &sk);
    attrs.push_str(r#""}"#);

    match db::put_item(
        TABLE_WC,
        &db::Item { pk, sk: Some(sk.clone()), attributes_json: attrs.clone() },
    ) {
        Ok(()) => {
            let mut resp = String::from(r#"{"ok":true,"sk":""#);
            push_json_escaped(&mut resp, &sk);
            resp.push_str(r#""}"#);
            (
                200,
                resp,
                Some(StoredWcEnvelope {
                    topic,
                    id,
                    sk,
                    attrs_json: attrs,
                }),
            )
        }
        Err(_) => (500, json_err_body("relay storage error"), None),
    }
}

pub(crate) fn wc_publish_inner_with_ip(body: &str, client_ip: Option<&str>) -> (u16, String) {
    let (st, resp, stored) = wc_publish_store_with_ip(body, client_ip);
    if st == 200 {
        if let Some(env) = stored {
            fanout_wc_message_to_ws(&env.topic, &env.attrs_json, None);
        }
    }
    (st, resp)
}

#[cfg(target_arch = "wasm32")]
fn handle_wc_publish(body: &str, client_ip: Option<&str>, out: ResponseOutparam) {
    let (st, resp) = wc_publish_inner_with_ip(body, client_ip);
    send_wc_bytes(out, st, "application/json; charset=utf-8", resp.as_bytes());
}

pub(crate) fn wc_poll_inner(body: &str) -> (u16, String) {
    let Some(topic) = json_get_str(body, "topic").filter(|s| validate_id(s, 128)) else {
        return (400, json_err_body("invalid topic"));
    };
    let Some(auth) = json_get_str(body, "auth") else {
        return (401, json_err_body("missing relay auth"));
    };
    match verify_or_register_wc_auth_with_ip(&topic, &auth, false, false, None) {
        Ok(true) => {}
        Ok(false) => return (200, String::from(r#"{"messages":[]}"#)),
        Err((st, msg)) => return (st, json_err_body(msg)),
    }
    let after = json_get_str(body, "afterSk").unwrap_or_default();
    let limit = json_get_u64(body, "limit").unwrap_or(50).clamp(1, 100) as u32;
    let pk = prefixed("WC#", &topic);
    let q = db::QueryPageRequest {
        table: TABLE_WC.to_string(),
        pk: pk.clone(),
        sk_prefix: None,
        after_sk: if after.is_empty() { None } else { Some(after.clone()) },
        limit: Some(limit),
        consistent_read: true,
    };
    let now_ms = server_now_ms();
    match db::query_page(&q) {
        Ok(res) => {
            let mut resp = String::from(r#"{"messages":["#);
            let mut first = true;
            for it in res.items {
                let sk = it.sk.unwrap_or_default();
                let msg_ts = json_get_u64(&it.attributes_json, "ts").unwrap_or(0);
                let exp_ms = json_get_u64(&it.attributes_json, "expiresAtMs")
                    .unwrap_or_else(|| msg_ts.saturating_add(WC_MSG_TTL_MS));
                if now_ms > exp_ms {
                    let _ = db::delete_item(TABLE_WC, &db::KeyValue { pk: pk.clone(), sk: Some(sk) });
                    continue;
                }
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
            (200, resp)
        }
        Err(_) => (500, json_err_body("relay storage error")),
    }
}

#[cfg(target_arch = "wasm32")]
fn handle_wc_poll(body: &str, out: ResponseOutparam) {
    let (st, resp) = wc_poll_inner(body);
    send_wc_bytes(out, st, "application/json; charset=utf-8", resp.as_bytes());
}

pub(crate) fn wc_ack_inner(body: &str) -> (u16, String) {
    let Some(topic) = json_get_str(body, "topic").filter(|s| validate_id(s, 128)) else {
        return (400, json_err_body("invalid topic"));
    };
    let Some(auth) = json_get_str(body, "auth") else {
        return (401, json_err_body("missing relay auth"));
    };
    match verify_or_register_wc_auth_with_ip(&topic, &auth, false, false, None) {
        Ok(true) => {}
        Ok(false) => return (403, json_err_body("relay auth verification failed")),
        Err((st, msg)) => return (st, json_err_body(msg)),
    }
    let pk = prefixed("WC#", &topic);
    if let Some(arr) = json_get_raw(body, "sks") {
        if is_valid_json_array(arr) {
            for sk in parse_json_string_array(arr).into_iter().take(25) {
                let _ = db::delete_item(TABLE_WC, &db::KeyValue { pk: pk.clone(), sk: Some(sk) });
            }
        }
    }
    (200, String::from(r#"{"ok":true}"#))
}

#[cfg(target_arch = "wasm32")]
fn handle_wc_ack(body: &str, out: ResponseOutparam) {
    let (st, resp) = wc_ack_inner(body);
    send_wc_bytes(out, st, "application/json; charset=utf-8", resp.as_bytes());
}

fn ws_json_error(action: Option<&str>, status: u16, id: Option<&str>, msg: &str) -> String {
    let mut out = String::from(r#"{"type":"error""#);
    if let Some(act) = action {
        out.push_str(r#","action":""#);
        push_json_escaped(&mut out, act);
        out.push('"');
    }
    out.push_str(r#","status":"#);
    push_u64(&mut out, status as u64);
    if let Some(mid) = id {
        out.push_str(r#","id":""#);
        push_json_escaped(&mut out, mid);
        out.push('"');
    }
    out.push_str(r#","error":""#);
    push_json_escaped(&mut out, msg);
    out.push_str(r#""}"#);
    out
}

pub(crate) fn ws_connect_inner(raw_path: &str) -> (u16, String) {
    let Some(conn_id) = query_param(raw_path, "connection_id").filter(|s| validate_id(s, 128))
    else {
        return (400, json_err_body("invalid connection_id"));
    };
    let _ = conn_id;
    let Some(decoded_path) = query_param(raw_path, "path") else {
        return (404, json_err_body("unknown websocket path"));
    };
    let ws_route = decoded_path.split('?').next().unwrap_or("");
    if ws_route != "/ws/wc" && !ws_route.starts_with("/ws/wc/") {
        return (404, json_err_body("unknown websocket path"));
    }
    (200, String::new())
}

pub(crate) fn ws_disconnect_inner(raw_path: &str) -> (u16, String) {
    let Some(conn_id) = query_param(raw_path, "connection_id").filter(|s| validate_id(s, 128))
    else {
        return (200, String::new());
    };
    let pk = prefixed("WCCONN#", &conn_id);
    let mut after_sk: Option<String> = None;
    for _ in 0..4 {
        let Ok(page) = db::query_page(&db::QueryPageRequest {
            table: TABLE_WC.to_string(),
            pk: pk.clone(),
            sk_prefix: None,
            after_sk: after_sk.clone(),
            limit: Some((MAX_WC_TOPICS_PER_CONN + 16) as u32),
            consistent_read: true,
        }) else {
            break;
        };
        if page.items.is_empty() {
            break;
        }
        for it in page.items {
            if let Some(topic) = it.sk {
                delete_wc_subscription(&conn_id, &topic);
            }
        }
        if page.next_sk.is_none() || page.next_sk == after_sk {
            break;
        }
        after_sk = page.next_sk;
    }
    (200, String::new())
}

pub(crate) fn ws_message_inner(
    raw_path: &str,
    body: &str,
    client_ip: Option<&str>,
) -> (u16, String) {
    let Some(conn_id) = query_param(raw_path, "connection_id").filter(|s| validate_id(s, 128))
    else {
        return (400, json_err_body("invalid connection_id"));
    };
    if body.len() > MAX_WC_BODY || !is_valid_json_object(body) {
        return (200, ws_json_error(None, 400, None, "invalid json frame"));
    }
    let msg_type = json_get_str(body, "type").unwrap_or_default();
    let now_ms = server_now_ms();

    match msg_type.as_str() {
        "ping" => {
            // WALLET-004: Throttle ping frames per connection and run DB TTL refreshes at most once per minute.
            let ping_count = match check_ws_conn_frame_rate_limit(
                "WSRL_PING#",
                &conn_id,
                now_ms,
                MAX_WS_PING_PER_CONN_PER_MIN,
            ) {
                Ok(n) => n,
                Err(()) => {
                    return (
                        200,
                        ws_json_error(Some("ping"), 429, None, "websocket ping rate limited"),
                    );
                }
            };
            if ping_count == 1 {
                refresh_conn_subscriptions_if_needed(&conn_id, now_ms);
            }
            let ts = json_get_u64(body, "ts").unwrap_or(now_ms);
            let mut out = String::from(r#"{"type":"pong","ts":"#);
            push_u64(&mut out, ts);
            out.push_str(r#","serverTs":"#);
            push_u64(&mut out, now_ms);
            out.push('}');
            (200, out)
        }
        "subscribe" => {
            // WALLET-004: Throttle subscribe frames per connection and cap topics per subscribe frame.
            if check_ws_conn_frame_rate_limit(
                "WSRL_SUB#",
                &conn_id,
                now_ms,
                MAX_WS_SUBSCRIBE_PER_CONN_PER_MIN,
            )
            .is_err()
            {
                return (
                    200,
                    ws_json_error(
                        Some("subscribe"),
                        429,
                        None,
                        "websocket subscribe rate limited",
                    ),
                );
            }
            let Some(topics_raw) = json_get_raw(body, "topics") else {
                return (
                    200,
                    ws_json_error(Some("subscribe"), 400, None, "missing topics array"),
                );
            };
            let Some(topic_objs) =
                parse_json_object_array(topics_raw, MAX_WC_TOPICS_PER_SUBSCRIBE_FRAME)
            else {
                return (
                    200,
                    ws_json_error(
                        Some("subscribe"),
                        400,
                        None,
                        "invalid or oversized topics array (max 16 per subscribe frame)",
                    ),
                );
            };

            // Load and prune existing subscriptions for this connection (bounded DynamoDB ops).
            let mut live_conn_topics: Vec<String> = Vec::new();
            let mut prune_ops = 0usize;
            if let Ok(conn_page) = db::query_page(&db::QueryPageRequest {
                table: TABLE_WC.to_string(),
                pk: prefixed("WCCONN#", &conn_id),
                sk_prefix: None,
                after_sk: None,
                limit: Some((MAX_WC_TOPICS_PER_CONN + 4) as u32),
                consistent_read: true,
            }) {
                for it in conn_page.items {
                    let Some(t) = it.sk else { continue };
                    let exp_ms = json_get_u64(&it.attributes_json, "expiresAtMs").unwrap_or(0);
                    if now_ms > exp_ms {
                        if prune_ops < MAX_WS_PRUNE_OPS_PER_FRAME {
                            delete_wc_subscription(&conn_id, &t);
                            prune_ops += 1;
                        }
                    } else {
                        live_conn_topics.push(t);
                    }
                }
            }

            let mut subscribed: Vec<String> = Vec::new();
            let mut rejected: Vec<(String, &'static str)> = Vec::new();
            let mut messages: Vec<String> = Vec::new();
            let mut backlog_bytes = 0usize;
            let mut backlog_truncated = false;
            let mut truncated_topics: Vec<String> = Vec::new();

            for obj in topic_objs {
                let Some(topic) = json_get_str(obj, "topic").filter(|s| validate_id(s, 128))
                else {
                    rejected.push((String::new(), "invalid topic"));
                    continue;
                };
                if subscribed.iter().any(|t| t == &topic) {
                    continue;
                }
                let Some(auth) = json_get_str(obj, "auth") else {
                    rejected.push((topic, "missing relay auth"));
                    continue;
                };
                let after_sk = json_get_str(obj, "afterSk").unwrap_or_default();

                match verify_or_register_wc_auth_with_ip(&topic, &auth, true, false, client_ip) {
                    Ok(true) => {}
                    Ok(false) => {
                        rejected.push((topic, "relay auth verification failed"));
                        continue;
                    }
                    Err((_, msg)) => {
                        rejected.push((topic, msg));
                        continue;
                    }
                }

                let conn_already_has = live_conn_topics.iter().any(|t| t == &topic);
                if !conn_already_has && live_conn_topics.len() >= MAX_WC_TOPICS_PER_CONN {
                    rejected.push((topic, "too many topic subscriptions"));
                    continue;
                }

                // Prune expired subscribers on this topic & enforce per-topic subscriber cap.
                let mut topic_live_subs = 0usize;
                let mut topic_already_has_conn = false;
                if let Ok(sub_page) = db::query_page(&db::QueryPageRequest {
                    table: TABLE_WC.to_string(),
                    pk: prefixed("WCSUB#", &topic),
                    sk_prefix: None,
                    after_sk: None,
                    limit: Some((MAX_WC_SUBSCRIBERS_PER_TOPIC + 4) as u32),
                    consistent_read: true,
                }) {
                    for it in sub_page.items {
                        let Some(other_cid) = it.sk else { continue };
                        let exp_ms = json_get_u64(&it.attributes_json, "expiresAtMs").unwrap_or(0);
                        if now_ms > exp_ms {
                            if prune_ops < MAX_WS_PRUNE_OPS_PER_FRAME {
                                delete_wc_subscription(&other_cid, &topic);
                                prune_ops += 1;
                            }
                        } else {
                            topic_live_subs += 1;
                            if other_cid == conn_id {
                                topic_already_has_conn = true;
                            }
                        }
                    }
                }
                if !topic_already_has_conn && topic_live_subs >= MAX_WC_SUBSCRIBERS_PER_TOPIC {
                    rejected.push((topic, "topic subscriber limit reached"));
                    continue;
                }

                if put_wc_subscription(&conn_id, &topic, now_ms).is_err() {
                    rejected.push((topic, "relay storage error"));
                    continue;
                }
                if !conn_already_has {
                    live_conn_topics.push(topic.clone());
                }
                if !subscribed.iter().any(|t| t == &topic) {
                    subscribed.push(topic.clone());
                }

                // Return unread non-expired backlog messages for this authenticated topic.
                let msg_pk = prefixed("WC#", &topic);
                if let Ok(msg_page) = db::query_page(&db::QueryPageRequest {
                    table: TABLE_WC.to_string(),
                    pk: msg_pk.clone(),
                    sk_prefix: None,
                    after_sk: if after_sk.is_empty() {
                        None
                    } else {
                        Some(after_sk.clone())
                    },
                    limit: Some(MAX_WC_MESSAGES_PER_TOPIC as u32),
                    consistent_read: true,
                }) {
                    let mut topic_truncated = false;
                    for it in msg_page.items {
                        let sk = it.sk.unwrap_or_default();
                        let msg_ts = json_get_u64(&it.attributes_json, "ts").unwrap_or(0);
                        let exp_ms = json_get_u64(&it.attributes_json, "expiresAtMs")
                            .unwrap_or_else(|| msg_ts.saturating_add(WC_MSG_TTL_MS));
                        if now_ms > exp_ms {
                            if prune_ops < MAX_WS_PRUNE_OPS_PER_FRAME {
                                let _ = db::delete_item(
                                    TABLE_WC,
                                    &db::KeyValue {
                                        pk: msg_pk.clone(),
                                        sk: Some(sk),
                                    },
                                );
                                prune_ops += 1;
                            }
                            continue;
                        }
                        if !after_sk.is_empty() && sk.as_str() <= after_sk.as_str() {
                            continue;
                        }
                        let next_bytes = backlog_bytes
                            .saturating_add(it.attributes_json.len())
                            .saturating_add(1);
                        if next_bytes > MAX_WS_BACKLOG_RESP_BYTES {
                            topic_truncated = true;
                            break;
                        }
                        backlog_bytes = next_bytes;
                        messages.push(it.attributes_json);
                    }
                    if !topic_truncated && msg_page.next_sk.is_some() {
                        topic_truncated = true;
                    }
                    if topic_truncated {
                        backlog_truncated = true;
                        if !truncated_topics.iter().any(|t| t == &topic) {
                            truncated_topics.push(topic.clone());
                        }
                    }
                }
            }

            let mut out = String::from(r#"{"type":"subscribed","topics":["#);
            for (i, t) in subscribed.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                push_json_escaped(&mut out, t);
                out.push('"');
            }
            out.push_str(r#"],"messages":["#);
            for (i, m) in messages.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(m);
            }
            out.push(']');
            if backlog_truncated {
                // WALLET-004: Explicit truncated / resync-required signaling when backlog exceeds 384 KiB.
                out.push_str(r#","truncated":true,"resyncRequired":true,"truncatedTopics":["#);
                for (i, t) in truncated_topics.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push('"');
                    push_json_escaped(&mut out, t);
                    out.push('"');
                }
                out.push(']');
            }
            if !rejected.is_empty() {
                out.push_str(r#","rejected":["#);
                for (i, (t, err)) in rejected.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(r#"{"topic":""#);
                    push_json_escaped(&mut out, t);
                    out.push_str(r#"","error":""#);
                    push_json_escaped(&mut out, err);
                    out.push_str(r#""}"#);
                }
                out.push(']');
            }
            out.push('}');
            (200, out)
        }
        "unsubscribe" => {
            let Some(topics_raw) = json_get_raw(body, "topics") else {
                return (
                    200,
                    ws_json_error(Some("unsubscribe"), 400, None, "missing topics array"),
                );
            };
            if !is_valid_json_array(topics_raw) {
                return (
                    200,
                    ws_json_error(Some("unsubscribe"), 400, None, "invalid topics array"),
                );
            }
            let mut removed: Vec<String> = Vec::new();
            for topic in parse_json_string_array(topics_raw)
                .into_iter()
                .take(MAX_WC_TOPICS_PER_CONN)
            {
                if validate_id(&topic, 128) {
                    delete_wc_subscription(&conn_id, &topic);
                    removed.push(topic);
                }
            }
            let mut out = String::from(r#"{"type":"unsubscribed","topics":["#);
            for (i, t) in removed.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                push_json_escaped(&mut out, t);
                out.push('"');
            }
            out.push_str("]}");
            (200, out)
        }
        "publish" => {
            let req_id = json_get_str(body, "id");
            let (st, resp, stored) = wc_publish_store_with_ip(body, client_ip);
            if st == 200 {
                if let Some(env) = stored {
                    refresh_single_subscription_if_needed(&conn_id, &env.topic, now_ms);
                    fanout_wc_message_to_ws(&env.topic, &env.attrs_json, Some(&conn_id));
                    let mut out = String::from(r#"{"type":"published","ok":true,"id":""#);
                    push_json_escaped(&mut out, &env.id);
                    out.push_str(r#"","sk":""#);
                    push_json_escaped(&mut out, &env.sk);
                    out.push_str(r#""}"#);
                    return (200, out);
                }
            }
            let err_msg = json_get_str(&resp, "error")
                .unwrap_or_else(|| String::from("relay publish failed"));
            (
                200,
                ws_json_error(Some("publish"), st, req_id.as_deref(), &err_msg),
            )
        }
        "ack" => {
            let (st, resp) = wc_ack_inner(body);
            if st == 200 {
                (200, String::from(r#"{"type":"acked","ok":true}"#))
            } else {
                let err_msg =
                    json_get_str(&resp, "error").unwrap_or_else(|| String::from("relay ack failed"));
                (200, ws_json_error(Some("ack"), st, None, &err_msg))
            }
        }
        _ => (
            200,
            ws_json_error(None, 400, None, "unsupported websocket message type"),
        ),
    }
}

#[cfg(test)]
pub(crate) fn is_allowed_ws_hook_method(method_str: &str) -> bool {
    method_str == "POST"
}

#[cfg(test)]
pub(crate) fn ws_hook_dispatch_inner(
    method_str: &str,
    path: &str,
    raw_path: &str,
    body: &str,
    client_ip: Option<&str>,
) -> (u16, String) {
    if !is_allowed_ws_hook_method(method_str) {
        return (405, json_err_body("method not allowed"));
    }
    match path {
        "/_solid/ws/connect" => ws_connect_inner(raw_path),
        "/_solid/ws/disconnect" => ws_disconnect_inner(raw_path),
        "/_solid/ws/message" => ws_message_inner(raw_path, body, client_ip),
        _ => (404, json_err_body("unknown ws hook")),
    }
}

#[cfg(target_arch = "wasm32")]
fn handle_ws(path: &str, raw_path: &str, request: &IncomingRequest, out: ResponseOutparam) {
    if path == "/_solid/ws/connect" {
        let (st, resp) = ws_connect_inner(raw_path);
        send_bytes(
            out,
            st,
            "application/json; charset=utf-8",
            "no-store",
            resp.as_bytes(),
            false,
        );
        return;
    }
    if path == "/_solid/ws/disconnect" {
        let (st, resp) = ws_disconnect_inner(raw_path);
        send_bytes(
            out,
            st,
            "application/json; charset=utf-8",
            "no-store",
            resp.as_bytes(),
            false,
        );
        return;
    }
    if path == "/_solid/ws/message" {
        let body = match read_incoming_body_checked(request, MAX_WC_BODY) {
            Ok(b) => b,
            Err(()) => {
                let err = ws_json_error(None, 413, None, "payload too large");
                send_bytes(
                    out,
                    200,
                    "application/json; charset=utf-8",
                    "no-store",
                    err.as_bytes(),
                    false,
                );
                return;
            }
        };
        let Ok(body_str) = core::str::from_utf8(&body) else {
            let err = ws_json_error(None, 400, None, "invalid utf-8 frame");
            send_bytes(
                out,
                200,
                "application/json; charset=utf-8",
                "no-store",
                err.as_bytes(),
                false,
            );
            return;
        };
        let client_ip = extract_client_ip_trusted(request);
        let (st, resp) = ws_message_inner(raw_path, body_str, client_ip.as_deref());
        send_bytes(
            out,
            st,
            "application/json; charset=utf-8",
            "no-store",
            resp.as_bytes(),
            false,
        );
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

pub(crate) struct ParsedHttpsUrl<'a> {
    pub(crate) authority: &'a str,
    pub(crate) host_lower: String,
    pub(crate) path_with_query: String,
    pub(crate) has_tail: bool,
}

/// Unified strict HTTPS URL parser shared between `is_safe_https`, `/api/fortitude`, `/api/icon`,
/// and `forward_http` so authority splitting and validation can never diverge (`[HP-01]`).
pub(crate) fn parse_safe_https_url(url: &str, max_len: usize) -> Option<ParsedHttpsUrl<'_>> {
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

fn is_allowed_evm_rpc_url(chain_id: u64, url: &str) -> bool {
    let trimmed = url.trim().trim_end_matches('/');
    default_evm_rpcs(chain_id)
        .iter()
        .any(|allowed| allowed.trim_end_matches('/').eq_ignore_ascii_case(trimmed))
}

pub(crate) fn is_allowed_fortitude_rpc_url(url: &str) -> bool {
    let trimmed = url.trim().trim_end_matches('/');
    matches!(
        trimmed,
        "https://rpc.testnet-maranaia.fortitude.grexie.com"
            | "https://rpc.mainnet.fortitude.grexie.com"
    )
}

const MAX_JSONRPC_BATCH_SIZE: usize = 20;

fn is_valid_jsonrpc_2_object(raw: &str) -> bool {
    is_valid_json_object(raw)
        && json_get_str(raw, "jsonrpc").as_deref() == Some("2.0")
        && json_get_str(raw, "method")
            .map(|m| !m.is_empty() && m.len() <= 128)
            .unwrap_or(false)
}

fn is_valid_jsonrpc_2_batch(raw: &str) -> bool {
    let trimmed = raw.trim();
    if !is_valid_json_array(trimmed) {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let end = bytes.len() - 1;
    let mut i = 1usize;
    let mut count = 0usize;
    while i < end {
        while i < end && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= end {
            break;
        }
        let elem_start = i;
        if bytes[i] != b'{' {
            return false;
        }
        let mut stack: Vec<u8> = Vec::new();
        let mut in_str = false;
        while i < end {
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
            } else if c == b'{' {
                stack.push(b'}');
            } else if c == b'[' {
                stack.push(b']');
            } else if c == b'}' || c == b']' {
                if stack.pop() != Some(c) {
                    return false;
                }
                if stack.is_empty() {
                    i += 1;
                    break;
                }
            }
            i += 1;
        }
        if !stack.is_empty() {
            return false;
        }
        let elem = trimmed[elem_start..i].trim();
        if !is_valid_jsonrpc_2_object(elem) {
            return false;
        }
        count += 1;
        if count > MAX_JSONRPC_BATCH_SIZE {
            return false;
        }
        while i < end && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < end && bytes[i] == b',' {
            i += 1;
        }
    }
    count >= 1
}

pub(crate) fn evm_rpc_validate_and_urls(body: &str) -> Result<(Vec<String>, &str), (u16, &'static str)> {
    let chain_id = json_get_u64(body, "chainId").unwrap_or(1);
    let Some(payload_raw) = json_get_raw(body, "payload").map(|s| s.trim()) else {
        return Err((400, "missing payload"));
    };
    let valid_payload = is_valid_jsonrpc_2_object(payload_raw) || is_valid_jsonrpc_2_batch(payload_raw);
    if !valid_payload {
        return Err((400, "invalid JSON-RPC 2.0 payload"));
    }
    let mut urls: Vec<String> = Vec::new();
    if let Some(custom) = json_get_str(body, "rpcUrl") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            if !is_safe_https(trimmed) {
                return Err((400, "invalid rpcUrl"));
            }
            if !is_allowed_evm_rpc_url(chain_id, trimmed) {
                return Err((
                    403,
                    "disallowed custom EVM rpcUrl — only official RPC endpoints are permitted",
                ));
            }
            urls.push(trimmed.to_string());
        }
    }
    for u in default_evm_rpcs(chain_id) {
        if !urls.iter().any(|x| x == u) {
            urls.push((*u).to_string());
        }
    }
    if urls.is_empty() {
        return Err((400, "no RPC endpoint for chainId"));
    }
    Ok((urls, payload_raw))
}

pub(crate) fn fortitude_rpc_validate_and_url(body: &str) -> Result<(String, String), (u16, &'static str)> {
    let Some(path) = json_get_str(body, "path") else {
        return Err((400, "missing path"));
    };
    if !is_allowed_fortitude_path(&path) {
        return Err((400, "disallowed fortitude rpc path"));
    }
    let method = json_get_str(body, "method").unwrap_or_else(|| "GET".to_string());
    if method != "GET" && method != "POST" {
        return Err((405, "disallowed rpc method"));
    }
    let base = match json_get_str(body, "rpcUrl") {
        Some(raw) => {
            let trimmed = raw.trim().trim_end_matches('/');
            match parse_safe_https_url(trimmed, 512) {
                Some(p) if !p.has_tail => {
                    if !is_allowed_fortitude_rpc_url(trimmed) {
                        return Err((
                            403,
                            "disallowed Fortitude rpcUrl — only official Fortitude RPC endpoints are permitted",
                        ));
                    }
                    trimmed.to_string()
                }
                _ => return Err((400, "invalid fortitude rpcUrl base")),
            }
        }
        None => FORTITUDE_DEFAULT_RPC.to_string(),
    };
    let mut full = String::with_capacity(base.len() + path.len());
    full.push_str(&base);
    full.push_str(&path);
    Ok((method, full))
}

fn is_valid_tx_lookup_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/tx/") else {
        return false;
    };
    let (hash_part, query_opt) = match rest.split_once('?') {
        Some((h, q)) => (h, Some(q)),
        None => (rest, None),
    };
    let clean_hash = hash_part
        .strip_prefix("0x")
        .or_else(|| hash_part.strip_prefix("0X"))
        .unwrap_or(hash_part);
    if clean_hash.len() != 64 || !clean_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    if let Some(q) = query_opt {
        if !matches!(q, "witnesses=false" | "witnesses=true") {
            return false;
        }
    }
    true
}

fn is_safe_query_string(q: &str) -> bool {
    !q.is_empty()
        && q.len() <= 256
        && q.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'=' | b'&' | b'-' | b'_' | b'.' | b',')
        })
}

fn is_safe_path_token(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_64hex_opt_0x(s: &str) -> bool {
    let clean = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn is_allowed_fortitude_path(path: &str) -> bool {
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains("..")
        || path.contains('\\')
        || path.contains('%')
        || path.contains('#')
        || path.len() > 512
        || path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return false;
    }
    if matches!(
        path,
        "/status" | "/notes" | "/call" | "/tx" | "/faucet" | "/faucet/info" | "/supply" | "/protocol-params" | "/validators" | "/logs" | "/blocks" | "/nullifiers"
    ) {
        return true;
    }
    if is_valid_tx_lookup_path(path) {
        return true;
    }
    for prefix in ["/notes?", "/logs?", "/blocks?", "/nullifiers?"] {
        if let Some(q) = path.strip_prefix(prefix) {
            return is_safe_query_string(q);
        }
    }
    if path.contains('?') {
        return false;
    }
    if let Some(rest) = path.strip_prefix("/notes/epoch/") {
        return !rest.is_empty() && rest.len() <= 24 && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(addr) = path.strip_prefix("/code/").or_else(|| path.strip_prefix("/account/")) {
        return mcp::is_valid_fort1_bech32m(addr);
    }
    if let Some(rest) = path.strip_prefix("/storage/") {
        let Some((addr, slot)) = rest.split_once('/') else {
            return false;
        };
        return mcp::is_valid_fort1_bech32m(addr) && is_valid_64hex_opt_0x(slot);
    }
    if let Some(h) = path
        .strip_prefix("/nullifier/")
        .or_else(|| path.strip_prefix("/tx-status/"))
        .or_else(|| path.strip_prefix("/receipt/"))
    {
        return is_valid_64hex_opt_0x(h);
    }
    if let Some(seg) = path
        .strip_prefix("/proof/")
        .or_else(|| path.strip_prefix("/finality/"))
        .or_else(|| path.strip_prefix("/note-path/"))
        .or_else(|| path.strip_prefix("/block/"))
        .or_else(|| path.strip_prefix("/block-header/"))
    {
        return is_safe_path_token(seg, 128);
    }
    false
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

pub(crate) fn check_proxy_rate_limit(
    prefix: &str,
    client_ip: Option<&str>,
    max_per_ip: u64,
    max_anon: u64,
    err_msg: &'static str,
) -> Result<(), (u16, &'static str)> {
    let minute_bucket = server_now_ms() / 60_000;
    check_ip_or_anon_rate_limit(
        TABLE_WC,
        prefix,
        minute_bucket,
        client_ip,
        max_per_ip,
        max_anon,
        180,
        err_msg,
    )
}

/// Detects whether a JSON-RPC 2.0 response (single object or batch array) contains an upstream
/// `"error"` member (excluding `"error":null`) or malformed/truncated JSON so `handle_evm_rpc`
/// can fail over to RPC #2 even when RPC #1 returned HTTP 200.
pub(crate) fn jsonrpc_response_has_error(resp: &[u8]) -> bool {
    let Ok(s) = core::str::from_utf8(resp) else {
        return true;
    };
    let trimmed = s.trim();
    if trimmed.starts_with('{') {
        // F11: Require complete JSON object ending with `}` (truncated JSON triggers failover).
        if !trimmed.ends_with('}') {
            return true;
        }
        if let Some(raw_err) = json_get_raw(trimmed, "error") {
            let e = raw_err.trim();
            return !e.is_empty() && e != "null";
        }
        return false;
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        let bytes = trimmed.as_bytes();
        let end = bytes.len() - 1;
        let mut i = 1usize;
        while i < end {
            while i < end && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= end {
                break;
            }
            if bytes[i] != b'{' {
                return true;
            }
            let elem_start = i;
            let mut stack: Vec<u8> = Vec::new();
            let mut in_str = false;
            while i < end {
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
                } else if c == b'{' {
                    stack.push(b'}');
                } else if c == b'[' {
                    stack.push(b']');
                } else if c == b'}' || c == b']' {
                    if stack.pop() != Some(c) {
                        return true;
                    }
                    if stack.is_empty() {
                        i += 1;
                        break;
                    }
                }
                i += 1;
            }
            // F11: Truncated/unclosed element inside batch array -> malformed, fail over!
            if !stack.is_empty() || in_str {
                return true;
            }
            let elem = trimmed[elem_start..i].trim();
            if let Some(raw_err) = json_get_raw(elem, "error") {
                let e = raw_err.trim();
                if !e.is_empty() && e != "null" {
                    return true;
                }
            }
            while i < end && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
                i += 1;
            }
        }
        return false;
    }
    true
}

fn jsonrpc_payload_is_batch_array(bytes: &[u8]) -> bool {
    core::str::from_utf8(bytes)
        .map(|s| {
            let t = s.trim();
            t.starts_with('[') && t.ends_with(']')
        })
        .unwrap_or(false)
}

pub(crate) fn evm_rpc_execute(body: &str, client_ip: Option<&str>) -> (u16, Vec<u8>) {
    if let Err((st, msg)) = check_proxy_rate_limit(
        "RL#RPC#",
        client_ip,
        MAX_RPC_PER_IP_PER_MIN,
        MAX_RPC_ANON_PER_MIN,
        "RPC rate limit exceeded; retry shortly",
    ) {
        return (st, json_err_body(msg).into_bytes());
    }
    let (urls, payload_raw) = match evm_rpc_validate_and_urls(body) {
        Ok(v) => v,
        Err((st, msg)) => return (st, json_err_body(msg).into_bytes()),
    };
    let request_is_batch = payload_raw.trim_start().starts_with('[');
    let mut last_jsonrpc_error: Option<Vec<u8>> = None;
    for u in urls.iter().take(2) {
        if let Ok((st, resp)) = forward_http(
            "POST",
            u,
            Some(payload_raw.as_bytes()),
            &[("content-type", "application/json")],
            MAX_RPC_RESP,
        ) {
            if (200..300).contains(&st) && !resp.is_empty() {
                let resp_is_batch = jsonrpc_payload_is_batch_array(&resp);
                if !jsonrpc_response_has_error(&resp) && (!request_is_batch || resp_is_batch) {
                    return (200, resp);
                }
                // F11: Never overwrite a valid JSON-RPC batch response from RPC #1 with a
                // mismatched single-object error (e.g. "batch not supported") from RPC #2!
                let prev_is_batch = last_jsonrpc_error
                    .as_ref()
                    .map(|prev| jsonrpc_payload_is_batch_array(prev))
                    .unwrap_or(false);
                if last_jsonrpc_error.is_none() || !request_is_batch || resp_is_batch || !prev_is_batch {
                    last_jsonrpc_error = Some(resp);
                }
            }
        }
    }
    if let Some(err_resp) = last_jsonrpc_error {
        return (200, err_resp);
    }
    (502, json_err_body("upstream RPC unavailable").into_bytes())
}

#[cfg(target_arch = "wasm32")]
fn handle_evm_rpc(body: &str, client_ip: Option<&str>, out: ResponseOutparam) {
    let (st, resp) = evm_rpc_execute(body, client_ip);
    send_bytes(out, st, "application/json; charset=utf-8", "no-store", &resp, false);
}

/// O(1) zero-scan fast path for canonical `POST /api/fortitude` envelopes where `"body"` is the
/// trailing field (`{"method":...,"path":...,"rpcUrl":...,"body":<LARGE_STARK_JSON>}`).
/// Avoids scanning 500 KiB–2 MiB `v0.8.7` `q=20` Plonky3 STARK JSON arrays byte-by-byte in Wasm
/// (which otherwise exceeds Wasmtime's 50M fuel cap and returns HTTP 502).
pub(crate) fn extract_fast_fortitude_rpc(
    raw: &[u8],
) -> Option<Result<(String, String, Option<&[u8]>), (u16, &'static str)>> {
    let mut start = 0;
    while start < raw.len() && raw[start].is_ascii_whitespace() {
        start += 1;
    }
    let mut end = raw.len();
    while end > start && raw[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    if end <= start + 2 || raw[start] != b'{' || raw[end - 1] != b'}' {
        return None;
    }
    let inner = &raw[start..end];
    let scan_limit = inner.len().min(1024);
    let prefix_window = &inner[..scan_limit];
    let needle = b",\"body\":";
    if let Some(rel_pos) = prefix_window.windows(needle.len()).position(|w| w == needle) {
        let prefix_str = core::str::from_utf8(&inner[..rel_pos]).ok()?;
        let mut header_json = String::with_capacity(prefix_str.len() + 1);
        header_json.push_str(prefix_str);
        header_json.push('}');
        if find_json_value_start(&header_json, "path").is_none() {
            return None;
        }
        let (method, full) = match fortitude_rpc_validate_and_url(&header_json) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        let mut val_start = rel_pos + needle.len();
        let val_end_limit = inner.len() - 1;
        while val_start < val_end_limit && inner[val_start].is_ascii_whitespace() {
            val_start += 1;
        }
        let mut val_end = val_end_limit;
        while val_end > val_start && inner[val_end - 1].is_ascii_whitespace() {
            val_end -= 1;
        }
        let payload = &inner[val_start..val_end];
        if payload == b"null" {
            return Some(Ok((method, full, None)));
        }
        let valid_shape = (payload.len() >= 2 && payload[0] == b'{' && payload[payload.len() - 1] == b'}')
            || (payload.len() >= 2 && payload[0] == b'[' && payload[payload.len() - 1] == b']');
        if !valid_shape {
            return None;
        }
        return Some(Ok((method, full, Some(payload))));
    }

    let lead_needle = b"\"body\":";
    if let Some(body_key_pos) = prefix_window.windows(lead_needle.len()).position(|w| w == lead_needle) {
        let tail_start_floor = inner.len().saturating_sub(1024);
        let tail_window = &inner[tail_start_floor..];
        let close_needles: [&[u8]; 3] = [b"},\"method\":", b"},\"path\":", b"},\"rpcUrl\":"];
        let mut split_rel: Option<usize> = None;
        for cn in close_needles {
            if let Some(pos) = tail_window.windows(cn.len()).position(|w| w == cn) {
                split_rel = Some(split_rel.map_or(pos, |prev| prev.min(pos)));
            }
        }
        if let Some(rel) = split_rel {
            let mut val_start = body_key_pos + lead_needle.len();
            while val_start < inner.len() && inner[val_start].is_ascii_whitespace() {
                val_start += 1;
            }
            let val_end = tail_start_floor + rel + 1;
            if val_end > val_start {
                let tail_str = core::str::from_utf8(&inner[val_end..]).ok()?;
                let mut header_json = String::with_capacity(tail_str.len() + 2);
                header_json.push('{');
                header_json.push_str(tail_str.trim_start_matches(','));
                if find_json_value_start(&header_json, "path").is_some() {
                    let (method, full) = match fortitude_rpc_validate_and_url(&header_json) {
                        Ok(v) => v,
                        Err(e) => return Some(Err(e)),
                    };
                    let payload = &inner[val_start..val_end];
                    let valid_shape = payload.len() >= 2
                        && payload[0] == b'{'
                        && payload[payload.len() - 1] == b'}';
                    if valid_shape {
                        return Some(Ok((method, full, Some(payload))));
                    }
                }
            }
        }
    }
    None
}

struct JsonByteScanner<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> JsonByteScanner<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, i: 0 }
    }

    #[inline]
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n') {
            self.i += 1;
        }
    }

    #[inline]
    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.b.get(self.i).copied()
    }

    #[inline]
    fn consume_byte(&mut self, expected: u8) -> bool {
        self.skip_ws();
        if self.i < self.b.len() && self.b[self.i] == expected {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn skip_string(&mut self) -> bool {
        self.skip_ws();
        if self.i >= self.b.len() || self.b[self.i] != b'"' {
            return false;
        }
        self.i += 1;
        while self.i < self.b.len() {
            let c = self.b[self.i];
            if c == b'\\' {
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

    fn read_string_slice(&mut self) -> Option<&'a str> {
        self.skip_ws();
        if self.i >= self.b.len() || self.b[self.i] != b'"' {
            return None;
        }
        let start = self.i + 1;
        self.i = start;
        let mut has_escape = false;
        while self.i < self.b.len() {
            let c = self.b[self.i];
            if c == b'\\' {
                has_escape = true;
                self.i += 2;
                continue;
            }
            if c == b'"' {
                let end = self.i;
                self.i += 1;
                if has_escape {
                    return None;
                }
                return core::str::from_utf8(&self.b[start..end]).ok();
            }
            self.i += 1;
        }
        None
    }

    fn read_string_owned(&mut self) -> Option<String> {
        self.skip_ws();
        if self.i >= self.b.len() || self.b[self.i] != b'"' {
            return None;
        }
        let start = self.i;
        if !self.skip_string() {
            return None;
        }
        let raw = core::str::from_utf8(&self.b[start..self.i]).ok()?;
        json_unescape_str(raw)
    }

    fn read_u64(&mut self) -> Option<u64> {
        self.skip_ws();
        if self.i >= self.b.len() {
            return None;
        }
        let quoted = self.b[self.i] == b'"';
        if quoted {
            self.i += 1;
        }
        let start = self.i;
        let mut val = 0u64;
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
            val = val
                .checked_mul(10)?
                .checked_add((self.b[self.i] - b'0') as u64)?;
            self.i += 1;
        }
        if self.i == start {
            return None;
        }
        if quoted {
            if self.i >= self.b.len() || self.b[self.i] != b'"' {
                return None;
            }
            self.i += 1;
        }
        Some(val)
    }

    /// Fast non-recursive skip of an arbitrary JSON value (used to skip 52+ KB `bft_qc`,
    /// `encrypted_notes`, `receipts`, and `proposer_tip_note` with zero allocations).
    fn skip_value(&mut self) -> bool {
        self.skip_ws();
        if self.i >= self.b.len() {
            return false;
        }
        match self.b[self.i] {
            b'"' => self.skip_string(),
            b'{' | b'[' => {
                let mut stack: Vec<u8> = Vec::with_capacity(8);
                stack.push(if self.b[self.i] == b'{' { b'}' } else { b']' });
                self.i += 1;
                while self.i < self.b.len() && !stack.is_empty() {
                    let c = self.b[self.i];
                    if c == b'"' {
                        if !self.skip_string() {
                            return false;
                        }
                        continue;
                    }
                    if c == b'{' {
                        if stack.len() >= 64 {
                            return false;
                        }
                        stack.push(b'}');
                    } else if c == b'[' {
                        if stack.len() >= 64 {
                            return false;
                        }
                        stack.push(b']');
                    } else if c == b'}' || c == b']' {
                        if stack.pop() != Some(c) {
                            return false;
                        }
                    }
                    self.i += 1;
                }
                stack.is_empty()
            }
            _ => {
                let start = self.i;
                while self.i < self.b.len()
                    && !matches!(
                        self.b[self.i],
                        b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'
                    )
                {
                    self.i += 1;
                }
                self.i > start
            }
        }
    }

    fn read_nullifier_hex(&mut self) -> Option<String> {
        match self.peek()? {
            b'"' => {
                let s = self.read_string_owned()?;
                let trimmed = s.trim();
                let hex_part = trimmed
                    .strip_prefix("0x")
                    .or_else(|| trimmed.strip_prefix("0X"))
                    .unwrap_or(trimmed);
                if hex_part.len() == 64 && hex_part.bytes().all(|c| c.is_ascii_hexdigit()) {
                    let mut out = String::with_capacity(66);
                    out.push_str("0x");
                    for c in hex_part.bytes() {
                        out.push(c.to_ascii_lowercase() as char);
                    }
                    Some(out)
                } else {
                    None
                }
            }
            b'[' => {
                self.i += 1;
                let mut raw = [0u8; 32];
                let mut idx = 0usize;
                let mut valid = true;
                if self.consume_byte(b']') {
                    return None;
                }
                loop {
                    if let Some(n) = self.read_u64() {
                        if n <= 255 && idx < 32 {
                            raw[idx] = n as u8;
                            idx += 1;
                        } else {
                            valid = false;
                        }
                    } else if !self.skip_value() {
                        return None;
                    } else {
                        valid = false;
                    }
                    if self.consume_byte(b',') {
                        continue;
                    }
                    if self.consume_byte(b']') {
                        break;
                    }
                    return None;
                }
                if !valid || idx != 32 {
                    return None;
                }
                let mut out = String::with_capacity(66);
                out.push_str("0x");
                for byte in raw {
                    out.push(hex_nibble(byte >> 4).to_ascii_lowercase());
                    out.push(hex_nibble(byte & 0x0f).to_ascii_lowercase());
                }
                Some(out)
            }
            _ => {
                let _ = self.skip_value();
                None
            }
        }
    }

    fn read_nullifiers_array(&mut self, out: &mut Vec<String>) -> bool {
        if !self.consume_byte(b'[') {
            return self.skip_value();
        }
        if self.consume_byte(b']') {
            return true;
        }
        loop {
            if let Some(nf) = self.read_nullifier_hex() {
                out.push(nf);
            }
            if self.consume_byte(b',') {
                continue;
            }
            return self.consume_byte(b']');
        }
    }

    fn collect_tx_nullifiers(&mut self, depth: usize, out: &mut Vec<String>) -> bool {
        if depth > 6 || !self.consume_byte(b'{') {
            return self.skip_value();
        }
        if self.consume_byte(b'}') {
            return true;
        }
        loop {
            let key_opt = self.read_string_slice();
            let key_owned = if key_opt.is_none() {
                self.read_string_owned()
            } else {
                None
            };
            let key = match (key_opt, key_owned.as_deref()) {
                (Some(k), _) => k,
                (None, Some(k)) => k,
                _ => return false,
            };
            if !self.consume_byte(b':') {
                return false;
            }
            match key {
                "nullifiers" => {
                    if !self.read_nullifiers_array(out) {
                        return false;
                    }
                }
                "body"
                | "kind"
                | "Shielded"
                | "ShieldedTransfer"
                | "ShieldedContractCall"
                | "ShieldedDeploy"
                | "ShieldedSystem" => {
                    if self.peek() == Some(b'{') {
                        if !self.collect_tx_nullifiers(depth + 1, out) {
                            return false;
                        }
                    } else if !self.skip_value() {
                        return false;
                    }
                }
                _ => {
                    if !self.skip_value() {
                        return false;
                    }
                }
            }
            if self.consume_byte(b',') {
                continue;
            }
            return self.consume_byte(b'}');
        }
    }

    fn read_header_height(&mut self) -> Option<u64> {
        if !self.consume_byte(b'{') {
            let _ = self.skip_value();
            return None;
        }
        if self.consume_byte(b'}') {
            return None;
        }
        let mut found: Option<u64> = None;
        loop {
            let key_opt = self.read_string_slice();
            let key_owned = if key_opt.is_none() {
                self.read_string_owned()
            } else {
                None
            };
            let key = match (key_opt, key_owned.as_deref()) {
                (Some(k), _) => k,
                (None, Some(k)) => k,
                _ => return None,
            };
            if !self.consume_byte(b':') {
                return None;
            }
            if key == "height" {
                found = self.read_u64();
                if found.is_none() && !self.skip_value() {
                    return None;
                }
            } else if !self.skip_value() {
                return None;
            }
            if self.consume_byte(b',') {
                continue;
            }
            if !self.consume_byte(b'}') {
                return None;
            }
            break;
        }
        found
    }

    fn read_block_projection(&mut self) -> Option<(u64, Vec<String>)> {
        if !self.consume_byte(b'{') {
            return None;
        }
        let mut height: Option<u64> = None;
        let mut nullifiers: Vec<String> = Vec::new();
        if self.consume_byte(b'}') {
            return Some((0, nullifiers));
        }
        loop {
            let key_opt = self.read_string_slice();
            let key_owned = if key_opt.is_none() {
                self.read_string_owned()
            } else {
                None
            };
            let key = match (key_opt, key_owned.as_deref()) {
                (Some(k), _) => k,
                (None, Some(k)) => k,
                _ => return None,
            };
            if !self.consume_byte(b':') {
                return None;
            }
            match key {
                "height" => {
                    height = self.read_u64();
                    if height.is_none() && !self.skip_value() {
                        return None;
                    }
                }
                "header" => {
                    if self.peek() == Some(b'{') {
                        if let Some(h) = self.read_header_height() {
                            height = Some(h);
                        }
                    } else if !self.skip_value() {
                        return None;
                    }
                }
                "txs" | "transactions" => {
                    if self.consume_byte(b'[') {
                        if !self.consume_byte(b']') {
                            loop {
                                if !self.collect_tx_nullifiers(0, &mut nullifiers) {
                                    return None;
                                }
                                if self.consume_byte(b',') {
                                    continue;
                                }
                                if !self.consume_byte(b']') {
                                    return None;
                                }
                                break;
                            }
                        }
                    } else if !self.skip_value() {
                        return None;
                    }
                }
                "nullifiers" => {
                    if !self.read_nullifiers_array(&mut nullifiers) {
                        return None;
                    }
                }
                _ => {
                    if !self.skip_value() {
                        return None;
                    }
                }
            }
            if self.consume_byte(b',') {
                continue;
            }
            if !self.consume_byte(b'}') {
                return None;
            }
            break;
        }
        Some((height.unwrap_or(0), nullifiers))
    }
}

/// Projects a Fortitude `/blocks?from=...&to=...&witnesses=false` JSON response down to ONLY
/// `{"from":<u64>,"to":<u64>,"count":<u64>,"blocks":[{"height":<u64>,"nullifiers":["0x...",...]}]}`,
/// stripping 52+ KiB `bft_qc`, 12 KiB `header` payloads, `encrypted_notes`, `receipts`, and
/// `proposer_tip_note` (~380x bandwidth savings while preserving 100% bulk-block privacy `WALLET-014`).
pub(crate) fn extract_blocks_nullifiers_compact(raw: &[u8]) -> Option<Vec<u8>> {
    let mut sc = JsonByteScanner::new(raw);
    if !sc.consume_byte(b'{') {
        return None;
    }
    let mut from_val: Option<u64> = None;
    let mut to_val: Option<u64> = None;
    let mut count_val: Option<u64> = None;
    let mut blocks_out: Option<Vec<(u64, Vec<String>)>> = None;

    if !sc.consume_byte(b'}') {
        loop {
            let key_opt = sc.read_string_slice();
            let key_owned = if key_opt.is_none() {
                sc.read_string_owned()
            } else {
                None
            };
            let key = match (key_opt, key_owned.as_deref()) {
                (Some(k), _) => k,
                (None, Some(k)) => k,
                _ => return None,
            };
            if !sc.consume_byte(b':') {
                return None;
            }
            match key {
                "from" => {
                    from_val = sc.read_u64();
                    if from_val.is_none() && !sc.skip_value() {
                        return None;
                    }
                }
                "to" => {
                    to_val = sc.read_u64();
                    if to_val.is_none() && !sc.skip_value() {
                        return None;
                    }
                }
                "count" => {
                    count_val = sc.read_u64();
                    if count_val.is_none() && !sc.skip_value() {
                        return None;
                    }
                }
                "blocks" => {
                    if !sc.consume_byte(b'[') {
                        return None;
                    }
                    let mut list: Vec<(u64, Vec<String>)> = Vec::new();
                    if !sc.consume_byte(b']') {
                        loop {
                            list.push(sc.read_block_projection()?);
                            if sc.consume_byte(b',') {
                                continue;
                            }
                            if !sc.consume_byte(b']') {
                                return None;
                            }
                            break;
                        }
                    }
                    blocks_out = Some(list);
                }
                _ => {
                    if !sc.skip_value() {
                        return None;
                    }
                }
            }
            if sc.consume_byte(b',') {
                continue;
            }
            if !sc.consume_byte(b'}') {
                return None;
            }
            break;
        }
    }

    let blocks = blocks_out?;
    let mut out = String::with_capacity(64 + blocks.len() * 96);
    out.push('{');
    let mut wrote_field = false;
    if let Some(f) = from_val {
        out.push_str(r#""from":"#);
        push_u64(&mut out, f);
        wrote_field = true;
    }
    if let Some(t) = to_val {
        if wrote_field {
            out.push(',');
        }
        out.push_str(r#""to":"#);
        push_u64(&mut out, t);
        wrote_field = true;
    }
    if let Some(c) = count_val {
        if wrote_field {
            out.push(',');
        }
        out.push_str(r#""count":"#);
        push_u64(&mut out, c);
        wrote_field = true;
    }
    if wrote_field {
        out.push(',');
    }
    out.push_str(r#""blocks":["#);
    for (bi, (h, nfs)) in blocks.iter().enumerate() {
        if bi > 0 {
            out.push(',');
        }
        out.push_str(r#"{"height":"#);
        push_u64(&mut out, *h);
        out.push_str(r#","nullifiers":["#);
        for (ni, nf) in nfs.iter().enumerate() {
            if ni > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(nf);
            out.push('"');
        }
        out.push_str("]}");
    }
    out.push_str("]}");
    Some(out.into_bytes())
}

pub(crate) fn should_extract_blocks_nullifiers(body: &str, method: &str) -> bool {
    method == "GET"
        && json_get_str(body, "extract").as_deref() == Some("nullifiers")
        && json_get_str(body, "path")
            .map(|p| p.starts_with("/blocks?"))
            .unwrap_or(false)
}

#[cfg(target_arch = "wasm32")]
fn handle_fortitude_rpc_bytes(raw: &[u8], out: ResponseOutparam) {
    let has_extract_hint = raw.len() <= 2048
        && raw.windows(b"\"extract\"".len()).any(|w| w == b"\"extract\"");
    if !has_extract_hint {
        if let Some(fast) = extract_fast_fortitude_rpc(raw) {
            match fast {
                Ok((method, full, send_payload)) => {
                    let hdrs: &[(&str, &str)] = if send_payload.is_some() {
                        &[("content-type", "application/json")]
                    } else {
                        &[]
                    };
                    match forward_http(&method, &full, send_payload, hdrs, MAX_RPC_RESP) {
                        Ok((st, bytes)) => {
                            send_bytes(out, st, "application/json; charset=utf-8", "no-store", &bytes, false)
                        }
                        Err(e) => {
                            let code = if e == "upstream response too large" { 413 } else { 502 };
                            send_err(out, code, e);
                        }
                    }
                }
                Err((st, msg)) => send_err(out, st, msg),
            }
            return;
        }
    }
    let Ok(body_str) = core::str::from_utf8(raw) else {
        send_err(out, 400, "invalid utf-8 body");
        return;
    };
    handle_fortitude_rpc(body_str, out);
}

#[cfg(target_arch = "wasm32")]
fn handle_fortitude_rpc(body: &str, out: ResponseOutparam) {
    let (method, full) = match fortitude_rpc_validate_and_url(body) {
        Ok(v) => v,
        Err((st, msg)) => {
            send_err(out, st, msg);
            return;
        }
    };
    let project_nullifiers = should_extract_blocks_nullifiers(body, &method);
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
        Ok((st, bytes)) => {
            let final_bytes = if st == 200 && project_nullifiers {
                extract_blocks_nullifiers_compact(&bytes).unwrap_or(bytes)
            } else {
                bytes
            };
            send_bytes(
                out,
                st,
                "application/json; charset=utf-8",
                "no-store",
                &final_bytes,
                false,
            );
        }
        Err(e) => {
            let code = if e == "upstream response too large" { 413 } else { 502 };
            send_err(out, code, e);
        }
    }
}

pub(crate) fn build_lifi_quote_url(
    from_chain: u64,
    to_chain: u64,
    from_tok: &str,
    to_tok: &str,
    from_amt: &str,
    from_addr: &str,
    slip: &str,
) -> String {
    let mut url = String::from("https://li.quest/v1/quote?fromChain=");
    push_u64(&mut url, from_chain);
    url.push_str("&toChain=");
    push_u64(&mut url, to_chain);
    url.push_str("&fromToken=");
    push_url_encoded(&mut url, from_tok);
    url.push_str("&toToken=");
    push_url_encoded(&mut url, to_tok);
    url.push_str("&fromAmount=");
    push_url_encoded(&mut url, from_amt);
    url.push_str("&fromAddress=");
    push_url_encoded(&mut url, from_addr);
    // Explicitly pin destination recipient to the user's own address (`INTERCHAIN-001` B1).
    url.push_str("&toAddress=");
    push_url_encoded(&mut url, from_addr);
    url.push_str("&slippage=");
    url.push_str(slip);
    url.push_str("&integrator=honeypot");
    url
}

fn is_valid_evm_address(s: &str) -> bool {
    let clean = s.trim();
    let Some(hex_part) = clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) else {
        return false;
    };
    hex_part.len() == 40 && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_positive_u256_dec(s: &str) -> bool {
    let clean = s.trim();
    !clean.is_empty()
        && clean.len() <= 78
        && clean.bytes().all(|b| b.is_ascii_digit())
        && clean.bytes().any(|b| b != b'0')
}

fn is_supported_evm_swap_chain(chain_id: u64) -> bool {
    matches!(chain_id, 1 | 8453 | 56 | 137 | 42161 | 10 | 43114 | 11155111 | 84532 | 80002 | 97)
}

pub(crate) fn validate_swap_quote_params(body: &str) -> Result<(u64, u64, String, String, String, String, String), (u16, &'static str)> {
    let from_chain = json_get_u64(body, "fromChain").unwrap_or(1);
    let to_chain = json_get_u64(body, "toChain").unwrap_or(from_chain);
    if !is_supported_evm_swap_chain(from_chain) || !is_supported_evm_swap_chain(to_chain) {
        return Err((400, "unsupported swap chainId"));
    }
    let (Some(from_tok), Some(to_tok), Some(from_amt), Some(from_addr)) = (
        json_get_str(body, "fromToken"),
        json_get_str(body, "toToken"),
        json_get_str(body, "fromAmount"),
        json_get_str(body, "fromAddress"),
    ) else {
        return Err((400, "missing quote params"));
    };
    if !is_valid_evm_address(&from_tok)
        || !is_valid_evm_address(&to_tok)
        || !is_valid_evm_address(&from_addr)
    {
        return Err((400, "invalid EVM address in swap quote params"));
    }
    if !is_valid_positive_u256_dec(&from_amt) {
        return Err((400, "invalid fromAmount"));
    }
    let slip = json_get_raw(body, "slippage")
        .unwrap_or("0.005")
        .trim_matches('"')
        .to_string();
    if !is_valid_slippage(&slip) {
        return Err((400, "invalid slippage"));
    }
    Ok((
        from_chain,
        to_chain,
        from_tok.trim().to_string(),
        to_tok.trim().to_string(),
        from_amt.trim().to_string(),
        from_addr.trim().to_string(),
        slip,
    ))
}

#[cfg(target_arch = "wasm32")]
fn handle_swap_quote(body: &str, client_ip: Option<&str>, out: ResponseOutparam) {
    if let Err((st, msg)) = check_proxy_rate_limit(
        "RL#SWAP#",
        client_ip,
        MAX_SWAP_QUOTE_PER_IP_PER_MIN,
        MAX_SWAP_QUOTE_ANON_PER_MIN,
        "swap quote rate limit exceeded; retry shortly",
    ) {
        send_err(out, st, msg);
        return;
    }
    let (from_chain, to_chain, from_tok, to_tok, from_amt, from_addr, slip) =
        match validate_swap_quote_params(body) {
            Ok(v) => v,
            Err((st, msg)) => {
                send_err(out, st, msg);
                return;
            }
        };
    let url = build_lifi_quote_url(
        from_chain,
        to_chain,
        &from_tok,
        &to_tok,
        &from_amt,
        &from_addr,
        &slip,
    );
    match forward_http("GET", &url, None, &[("accept", "application/json")], MAX_RPC_RESP) {
        Ok((st, bytes)) => send_bytes(out, st, "application/json; charset=utf-8", "no-store", &bytes, false),
        Err(e) => send_err(out, 502, e),
    }
}

pub(crate) fn validate_bridge_status_params(body: &str) -> Result<(String, u64, u64, Option<String>), (u16, &'static str)> {
    let Some(tx_hash) = json_get_str(body, "txHash") else {
        return Err((400, "missing txHash"));
    };
    let clean_hash = tx_hash.trim();
    if !is_valid_64hex_opt_0x(clean_hash) {
        return Err((400, "invalid txHash"));
    }
    let from_chain = json_get_u64(body, "fromChain").unwrap_or(1);
    let to_chain = json_get_u64(body, "toChain").unwrap_or(1);
    if !is_supported_evm_swap_chain(from_chain) || !is_supported_evm_swap_chain(to_chain) {
        return Err((400, "unsupported bridge chainId"));
    }
    let bridge = match json_get_str(body, "bridge") {
        Some(b) => {
            let t = b.trim().to_string();
            if t.is_empty()
                || t.len() > 32
                || !t.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            {
                return Err((400, "invalid bridge identifier"));
            }
            Some(t)
        }
        None => None,
    };
    Ok((clean_hash.to_string(), from_chain, to_chain, bridge))
}

#[cfg(target_arch = "wasm32")]
fn handle_bridge_status(body: &str, client_ip: Option<&str>, out: ResponseOutparam) {
    if let Err((st, msg)) = check_proxy_rate_limit(
        "RL#BRIDGE#",
        client_ip,
        MAX_BRIDGE_STATUS_PER_IP_PER_MIN,
        MAX_BRIDGE_STATUS_ANON_PER_MIN,
        "bridge status rate limit exceeded; retry shortly",
    ) {
        send_err(out, st, msg);
        return;
    }
    let (tx_hash, from_chain, to_chain, bridge) = match validate_bridge_status_params(body) {
        Ok(v) => v,
        Err((st, msg)) => {
            send_err(out, st, msg);
            return;
        }
    };
    let mut url = String::from("https://li.quest/v1/status?txHash=");
    push_url_encoded(&mut url, &tx_hash);
    url.push_str("&fromChain=");
    push_u64(&mut url, from_chain);
    url.push_str("&toChain=");
    push_u64(&mut url, to_chain);
    if let Some(b) = bridge {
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

pub(crate) fn fortscan_sources_upstream_url(
    addr: &str,
    raw_path: &str,
) -> Result<String, (u16, &'static str)> {
    let clean = addr.trim();
    if !mcp::is_valid_fort1_bech32m(clean) {
        return Err((400, "invalid Fortitude contract address"));
    }
    let mut chain_param: Option<&str> = None;
    if let Some((_, query)) = raw_path.split_once('?') {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "chain" && !v.is_empty() {
                    if matches!(v, "4134" | "4314") {
                        chain_param = Some(v);
                    } else {
                        return Err((400, "invalid Fortitude chain query parameter"));
                    }
                }
            }
        }
    }
    let mut url = String::from("https://fortscan.grexie.com/api/v1/sources/");
    url.push_str(clean);
    if let Some(c) = chain_param {
        url.push_str("?chain=");
        url.push_str(c);
    }
    Ok(url)
}

#[cfg(target_arch = "wasm32")]
fn handle_fortscan_sources_proxy(addr: &str, raw_path: &str, out: ResponseOutparam) {
    let url = match fortscan_sources_upstream_url(addr, raw_path) {
        Ok(u) => u,
        Err((st, msg)) => {
            send_err(out, st, msg);
            return;
        }
    };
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

#[cfg(target_arch = "wasm32")]
fn handle_icon_proxy(raw_path: &str, client_ip: Option<&str>, out: ResponseOutparam) {
    if let Err((st, msg)) = check_proxy_rate_limit(
        "RL#ICON#",
        client_ip,
        MAX_ICON_PER_IP_PER_MIN,
        MAX_ICON_ANON_PER_MIN,
        "icon proxy rate limit exceeded; retry shortly",
    ) {
        send_err(out, st, msg);
        return;
    }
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

#[cfg(target_arch = "wasm32")]
fn handle_prices(body: &str, client_ip: Option<&str>, out: ResponseOutparam) {
    if let Err((st, msg)) = check_proxy_rate_limit(
        "RL#PRICES#",
        client_ip,
        MAX_PRICES_PER_IP_PER_MIN,
        MAX_PRICES_ANON_PER_MIN,
        "prices rate limit exceeded; retry shortly",
    ) {
        send_err(out, st, msg);
        return;
    }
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

/// Strictly validates an immutable commit-pinned GitHub blob URL:
/// `https://github.com/<owner>/<repo>/blob/<40-lower-hex>/<path>`
/// and rewrites it safely to `https://raw.githubusercontent.com/<owner>/<repo>/<40-lower-hex>/<path>`.
pub(crate) fn parse_and_rewrite_github_rationale_url(
    raw_url: &str,
) -> Result<String, (u16, &'static str)> {
    let u = raw_url.trim();
    if u.len() > 640 || u.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'\\' || b == b'%' || b == b'?' || b == b'#' || b == b'@') {
        return Err((400, "invalid GitHub rationale URL"));
    }
    let Some(rest) = u.strip_prefix("https://github.com/") else {
        return Err((400, "URL must start with https://github.com/"));
    };
    let mut parts = rest.splitn(5, '/');
    let (Some(owner), Some(repo), Some(blob_kw), Some(commit), Some(rel_path)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err((400, "expected https://github.com/<owner>/<repo>/blob/<40-hex-commit>/<path>"));
    };
    if owner.is_empty()
        || owner.len() > 39
        || owner.starts_with('-')
        || owner.ends_with('-')
        || !owner.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err((400, "invalid GitHub owner"));
    }
    if repo.is_empty()
        || repo.len() > 100
        || repo == "."
        || repo == ".."
        || !repo.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err((400, "invalid GitHub repository"));
    }
    if blob_kw != "blob" {
        return Err((400, "URL must use /blob/<40-lower-hex>/<path>"));
    }
    if commit.len() != 40 || !commit.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err((400, "commit ref must be an exact 40-character lowercase hex SHA-1"));
    }
    if rel_path.is_empty() || rel_path.len() > 512 {
        return Err((400, "invalid rationale file path"));
    }
    for seg in rel_path.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err((400, "invalid rationale path segment"));
        }
    }
    let mut out = String::with_capacity(
        "https://raw.githubusercontent.com/".len() + owner.len() + repo.len() + commit.len() + rel_path.len() + 3,
    );
    out.push_str("https://raw.githubusercontent.com/");
    out.push_str(owner);
    out.push('/');
    out.push_str(repo);
    out.push('/');
    out.push_str(commit);
    out.push('/');
    out.push_str(rel_path);
    Ok(out)
}

/// Fetches a commit-pinned GitHub governance/liquidity rationale document (`<= 256 KiB`),
/// computes NIST FIPS 202 `SHA3-256` server-side via `tag40::sha3_256`, and returns
/// `{ ok, sha3_256, bytes_len, excerpt }` with zero browser CSP changes.
pub(crate) fn github_rationale_inner(body: &str, client_ip: Option<&str>) -> (u16, String) {
    let trimmed = body.trim();
    if trimmed.len() > MAX_GITHUB_RATIONALE_BODY || !is_valid_json_object(trimmed) {
        return (400, json_err_body("invalid JSON body"));
    }
    if let Err((st, msg)) = check_proxy_rate_limit(
        "RL#GH_RAT#",
        client_ip,
        MAX_GITHUB_RATIONALE_PER_IP_PER_MIN,
        MAX_GITHUB_RATIONALE_ANON_PER_MIN,
        "rationale lookup rate limit exceeded; retry shortly",
    ) {
        return (st, json_err_body(msg));
    }
    let Some(raw_url) = json_get_str(trimmed, "url") else {
        return (400, json_err_body("missing url"));
    };
    let fetch_url = match parse_and_rewrite_github_rationale_url(&raw_url) {
        Ok(u) => u,
        Err((st, msg)) => return (st, json_err_body(msg)),
    };
    let (status, bytes) = match forward_http_with_timeout(
        "GET",
        &fetch_url,
        None,
        &[("accept", "text/plain, text/markdown, application/octet-stream")],
        MAX_GITHUB_RATIONALE_BYTES,
        Some(GITHUB_RATIONALE_TIMEOUT_MS),
    ) {
        Ok(v) => v,
        Err("upstream response too large") => {
            return (413, json_err_body("rationale document exceeds 256 KiB limit"));
        }
        Err(e) => return (502, json_err_body(e)),
    };
    if bytes.len() > MAX_GITHUB_RATIONALE_BYTES {
        return (413, json_err_body("rationale document exceeds 256 KiB limit"));
    }
    if status == 404 {
        return (404, json_err_body("rationale document not found on GitHub"));
    }
    if !(200..300).contains(&status) {
        return (502, json_err_body("upstream GitHub error"));
    }
    let digest = tag40::sha3_256(&bytes);
    let sha3_hex = tag40::bytes_to_hex_lower(&digest);
    let full_text = String::from_utf8_lossy(&bytes);
    let mut excerpt = String::new();
    for ch in full_text.chars().take(512) {
        excerpt.push(ch);
    }
    let mut resp = String::with_capacity(128 + excerpt.len());
    resp.push_str(r#"{"ok":true,"sha3_256":""#);
    resp.push_str(&sha3_hex);
    resp.push_str(r#"","bytes_len":"#);
    push_u64(&mut resp, bytes.len() as u64);
    resp.push_str(r#","excerpt":""#);
    push_json_escaped(&mut resp, &excerpt);
    resp.push_str(r#""}"#);
    (200, resp)
}

#[cfg(target_arch = "wasm32")]
fn handle_github_rationale(body: &str, client_ip: Option<&str>, out: ResponseOutparam) {
    let (st, resp) = github_rationale_inner(body, client_ip);
    send_bytes(
        out,
        st,
        "application/json; charset=utf-8",
        if st == 200 { "public, max-age=300" } else { "no-store" },
        resp.as_bytes(),
        false,
    );
}

/// Validates and delivers a user-approved `ft1...` `tag40` to a verified HTTPS webhook server-side
/// (`POST /api/tag40/deliver`), shielding the user's browser IP and avoiding CORS failures while
/// enforcing strict SSRF protection, zero redirect following, and server-side `tag40` checksum verification.
pub(crate) fn tag40_deliver_inner(body: &str, client_ip: Option<&str>) -> (u16, String) {
    let trimmed = body.trim();
    if trimmed.len() > MAX_TAG40_DELIVER_BODY || !is_valid_json_object(trimmed) {
        return (400, json_err_body("invalid JSON body"));
    }

    let Some(raw_webhook) = json_get_str(trimmed, "webhook_url") else {
        return (400, json_err_body("missing webhook_url"));
    };
    let webhook_url = match tag40::validate_tag40_webhook_url(&raw_webhook) {
        Ok(u) => u,
        Err(msg) => return (400, json_err_body(msg)),
    };

    let Some(chain_id) = json_get_u64(trimmed, "chain_id") else {
        return (400, json_err_body("missing or invalid chain_id"));
    };
    if !matches!(chain_id, 4314 | 4134) {
        return (400, json_err_body("unsupported chain_id (expected 4314 or 4134)"));
    }

    let Some(contract_raw) = json_get_str(trimmed, "contract") else {
        return (400, json_err_body("missing contract"));
    };
    let contract = contract_raw.trim().to_ascii_lowercase();
    let Some(contract_bytes) = tag40::decode_fort1_bech32m(&contract) else {
        return (400, json_err_body("invalid Bech32m fort1... contract address"));
    };

    let Some(tag40_raw) = json_get_str(trimmed, "tag40") else {
        return (400, json_err_body("missing tag40"));
    };
    let tag40_bytes = match tag40::decode_tag40_base36(&tag40_raw, chain_id, &contract_bytes) {
        Ok(b) => b,
        Err(msg) => return (400, json_err_body(msg)),
    };
    if !tag40::verify_tag40_nonzero(&tag40_bytes, chain_id, &contract_bytes) {
        return (400, json_err_body("zero tag40 sentinel cannot be delivered"));
    }
    let canonical_tag40 = tag40::encode_tag40_base36(&tag40_bytes);
    let canonical_tag40_hex = tag40::bytes_to_hex_lower(&tag40_bytes);

    if let Some(provided_hex_raw) = json_get_raw(trimmed, "tag40_hex").map(|s| s.trim()) {
        if provided_hex_raw != "null" {
            let Some(provided_hex) = json_unescape_str(provided_hex_raw) else {
                return (400, json_err_body("tag40_hex must be a string"));
            };
            let clean = provided_hex
                .trim()
                .strip_prefix("0x")
                .or_else(|| provided_hex.trim().strip_prefix("0X"))
                .unwrap_or(provided_hex.trim());
            if clean.len() != 80 || !ct_eq_ascii_hex(clean, &canonical_tag40_hex) {
                return (400, json_err_body("tag40_hex does not match decoded tag40 bytes"));
            }
        }
    }

    let user_data: Option<String> = match json_get_raw(trimmed, "user_data").map(|s| s.trim()) {
        None | Some("null") => None,
        Some(raw_ud) => {
            let Some(ud) = json_unescape_str(raw_ud) else {
                return (400, json_err_body("user_data must be a string or null"));
            };
            if ud.len() > MAX_TAG40_USER_DATA_BYTES {
                return (400, json_err_body("user_data exceeds 4096-byte limit"));
            }
            if ud.bytes().any(|b| b == 0) {
                return (400, json_err_body("user_data must not contain NUL bytes"));
            }
            Some(ud)
        }
    };

    // Per-IP / anon rate limit to prevent outbound webhook spam amplification.
    let now_ms = server_now_ms();
    let min_bucket = now_ms / 60_000;
    if let Err((st, msg)) = check_ip_or_anon_rate_limit(
        TABLE_WC,
        "TAG40_DELIVER_RL#",
        min_bucket,
        client_ip,
        MAX_TAG40_DELIVER_PER_IP_PER_MIN,
        MAX_TAG40_DELIVER_ANON_PER_MIN,
        180,
        "webhook delivery rate limit exceeded; retry shortly",
    ) {
        return (st, json_err_body(msg));
    }

    let approved_at = tag40::format_unix_s_iso8601(now_ms / 1000);
    let mut payload = String::with_capacity(320 + user_data.as_ref().map(|s| s.len()).unwrap_or(0));
    payload.push_str(r#"{"event":"fortitude.tag40.approved","version":1,"chain_id":"#);
    push_u64(&mut payload, chain_id);
    payload.push_str(r#","contract":""#);
    push_json_escaped(&mut payload, &contract);
    payload.push_str(r#"","tag40":""#);
    push_json_escaped(&mut payload, &canonical_tag40);
    payload.push_str(r#"","tag40_hex":""#);
    payload.push_str(&canonical_tag40_hex);
    payload.push_str(r#"","user_data":"#);
    push_opt_json_str(&mut payload, user_data.as_deref());
    payload.push_str(r#","approved_at":""#);
    payload.push_str(&approved_at);
    payload.push_str(r#""}"#);

    // WASI P2 `outgoing_handler::handle` does NOT auto-follow redirects; explicitly reject 3xx.
    match forward_http_with_timeout(
        "POST",
        &webhook_url,
        Some(payload.as_bytes()),
        &[
            ("content-type", "application/json"),
            ("accept", "application/json"),
        ],
        MAX_WEBHOOK_RESP_BYTES,
        Some(WEBHOOK_DELIVER_TIMEOUT_MS),
    ) {
        Ok((st, _resp_bytes)) => {
            if (200..300).contains(&st) {
                let mut ok_resp = String::from(r#"{"ok":true,"status":"#);
                push_u64(&mut ok_resp, st as u64);
                ok_resp.push('}');
                (200, ok_resp)
            } else if (300..400).contains(&st) {
                let mut err_resp = String::from(r#"{"ok":false,"status":"#);
                push_u64(&mut err_resp, st as u64);
                err_resp.push_str(r#","error":"webhook destination returned a redirect (redirects are blocked for security)"}"#);
                (502, err_resp)
            } else {
                let mut err_resp = String::from(r#"{"ok":false,"status":"#);
                push_u64(&mut err_resp, st as u64);
                err_resp.push_str(r#","error":"webhook destination rejected delivery"}"#);
                (502, err_resp)
            }
        }
        Err(_) => (
            502,
            String::from(r#"{"ok":false,"error":"failed to reach webhook destination"}"#),
        ),
    }
}

#[cfg(target_arch = "wasm32")]
fn handle_tag40_deliver(body: &str, client_ip: Option<&str>, out: ResponseOutparam) {
    let (st, resp) = tag40_deliver_inner(body, client_ip);
    send_bytes(
        out,
        st,
        "application/json; charset=utf-8",
        "no-store",
        resp.as_bytes(),
        false,
    );
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn read_env_var(name: &str) -> Option<String> {
    for (k, v) in environment::get_environment() {
        if k == name {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
            return None;
        }
    }
    None
}

#[cfg(not(target_arch = "wasm32"))]
std::thread_local! {
    static MOCK_ENV: std::cell::RefCell<std::collections::BTreeMap<String, Option<String>>> =
        std::cell::RefCell::new(std::collections::BTreeMap::new());
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn set_mock_env_var(name: &str, val: Option<&str>) {
    MOCK_ENV.with(|m| {
        m.borrow_mut()
            .insert(name.to_string(), val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
    });
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn clear_mock_env_vars() {
    MOCK_ENV.with(|m| m.borrow_mut().clear());
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn read_env_var(name: &str) -> Option<String> {
    if let Some(over) = MOCK_ENV.with(|m| m.borrow().get(name).cloned()) {
        return over;
    }
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(target_arch = "wasm32")]
fn forward_http(
    method_str: &str,
    url: &str,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
    max_resp_bytes: usize,
) -> Result<(u16, Vec<u8>), &'static str> {
    forward_http_with_timeout(method_str, url, body, extra_headers, max_resp_bytes, None)
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn forward_http_with_timeout(
    method_str: &str,
    url: &str,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
    max_resp_bytes: usize,
    timeout_ms: Option<u64>,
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

    let opts = timeout_ms.map(|ms| {
        let o = RequestOptions::new();
        let ns = ms.saturating_mul(1_000_000);
        let _ = o.set_connect_timeout(Some(ns));
        let _ = o.set_first_byte_timeout(Some(ns));
        let _ = o.set_between_bytes_timeout(Some(ns));
        o
    });

    let ob = if body.is_some() {
        Some(req.body().map_err(|_| "outgoing body err")?)
    } else {
        None
    };

    let fut = outgoing_handler::handle(req, opts).map_err(|_| "egress denied")?;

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

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug)]
pub(crate) struct RecordedMockHttpRequest {
    pub method: String,
    pub url: String,
    pub body: Option<Vec<u8>>,
    pub headers: Vec<(String, String)>,
    pub timeout_ms: Option<u64>,
}

#[cfg(not(target_arch = "wasm32"))]
std::thread_local! {
    static MOCK_HTTP: std::cell::RefCell<Option<(u16, Vec<u8>)>> = std::cell::RefCell::new(None);
    static MOCK_HTTP_QUEUE: std::cell::RefCell<alloc::collections::VecDeque<(u16, Vec<u8>)>> =
        std::cell::RefCell::new(alloc::collections::VecDeque::new());
    static MOCK_HTTP_RECORDINGS: std::cell::RefCell<Vec<RecordedMockHttpRequest>> =
        std::cell::RefCell::new(Vec::new());
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn set_mock_http_response(resp: Option<(u16, Vec<u8>)>) {
    MOCK_HTTP_QUEUE.with(|q| q.borrow_mut().clear());
    MOCK_HTTP.with(|cell| *cell.borrow_mut() = resp);
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn set_mock_http_queue(resps: Vec<(u16, Vec<u8>)>) {
    MOCK_HTTP.with(|cell| *cell.borrow_mut() = None);
    MOCK_HTTP_QUEUE.with(|q| {
        let mut guard = q.borrow_mut();
        guard.clear();
        for r in resps {
            guard.push_back(r);
        }
    });
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn clear_mock_http_requests() {
    MOCK_HTTP_RECORDINGS.with(|cell| cell.borrow_mut().clear());
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn captured_mock_http_requests() -> Vec<RecordedMockHttpRequest> {
    MOCK_HTTP_RECORDINGS.with(|cell| cell.borrow().clone())
}

#[cfg(not(target_arch = "wasm32"))]
fn forward_http(
    method_str: &str,
    url: &str,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
    max_resp_bytes: usize,
) -> Result<(u16, Vec<u8>), &'static str> {
    forward_http_with_timeout(method_str, url, body, extra_headers, max_resp_bytes, None)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn forward_http_with_timeout(
    method_str: &str,
    url: &str,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
    max_resp_bytes: usize,
    timeout_ms: Option<u64>,
) -> Result<(u16, Vec<u8>), &'static str> {
    let _ = parse_safe_https_url(url, 4096).ok_or("invalid https url")?;
    MOCK_HTTP_RECORDINGS.with(|cell| {
        cell.borrow_mut().push(RecordedMockHttpRequest {
            method: method_str.to_string(),
            url: url.to_string(),
            body: body.map(|b| b.to_vec()),
            headers: extra_headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            timeout_ms,
        });
    });
    let res = MOCK_HTTP_QUEUE.with(|q| q.borrow_mut().pop_front()).or_else(|| {
        MOCK_HTTP.with(|cell| cell.borrow().clone())
    });
    let (st, bytes) = res.ok_or("mock http response not configured")?;
    if bytes.len() > max_resp_bytes {
        return Err("upstream response too large");
    }
    Ok((st, bytes))
}

fn find_json_value_start(json: &str, key: &str) -> Option<usize> {
    let bytes = json.as_bytes();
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
            if depth == 1 {
                // Scan full JSON string token and unescape `\uXXXX` keys before comparing (`WALLET-004` B4)
                let start_q = i;
                let mut q = i + 1;
                while q < bytes.len() {
                    if bytes[q] == b'\\' {
                        q += 2;
                        continue;
                    }
                    if bytes[q] == b'"' {
                        break;
                    }
                    q += 1;
                }
                if q >= bytes.len() || bytes[q] != b'"' {
                    return None;
                }
                let mut j = q + 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' {
                    if let Some(decoded_key) = json_unescape_str(&json[start_q..=q]) {
                        if decoded_key == key {
                            j += 1;
                            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                                j += 1;
                            }
                            return Some(j);
                        }
                    }
                }
                i = q + 1;
                continue;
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
        let mut stack: Vec<u8> = Vec::new();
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
            } else if c == b'{' {
                if stack.len() >= 64 {
                    return None;
                }
                stack.push(b'}');
            } else if c == b'[' {
                if stack.len() >= 64 {
                    return None;
                }
                stack.push(b']');
            } else if c == b'}' || c == b']' {
                let expected = stack.pop()?;
                if expected != c {
                    return None;
                }
                if stack.is_empty() {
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
    s: &'a str,
    b: &'a [u8],
    i: usize,
}

impl<'a> JsonValidator<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n') {
            self.i += 1;
        }
    }

    fn parse_string_unescaped(&mut self) -> Option<String> {
        let start = self.i;
        if !self.parse_string() {
            return None;
        }
        json_unescape_str(&self.s[start..self.i])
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
        // Reject duplicate keys (after `\uXXXX` unescaping) at EVERY object level (`WALLET-004` B4).
        let mut seen_keys: Vec<String> = Vec::new();
        loop {
            self.skip_ws();
            let Some(key) = self.parse_string_unescaped() else {
                return false;
            };
            if seen_keys.iter().any(|k| k == &key) {
                return false;
            }
            seen_keys.push(key);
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

/// Strict RFC 8259 JSON object syntax validator (`[HP-02]`, `WALLET-004`), rejecting unquoted keys,
/// duplicate keys (including `\uXXXX`-escaped duplicates), trailing commas, malformed escapes,
/// leading-zero numbers, and trailing garbage.
pub(crate) fn is_valid_json_object(raw: &str) -> bool {
    let mut v = JsonValidator {
        s: raw,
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

/// Strict RFC 8259 JSON array syntax validator (`WALLET-004`).
pub(crate) fn is_valid_json_array(raw: &str) -> bool {
    let mut v = JsonValidator {
        s: raw,
        b: raw.as_bytes(),
        i: 0,
    };
    v.skip_ws();
    if !v.parse_array(0) {
        return false;
    }
    v.skip_ws();
    v.i == v.b.len()
}

/// Strict RFC 8259 JSON value syntax validator (`WALLET-004`).
pub(crate) fn is_valid_json_value(raw: &str) -> bool {
    let mut v = JsonValidator {
        s: raw,
        b: raw.as_bytes(),
        i: 0,
    };
    v.skip_ws();
    if !v.parse_value(0) {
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

fn parse_json_object_array<'a>(arr: &'a str, max_items: usize) -> Option<Vec<&'a str>> {
    if !is_valid_json_array(arr) {
        return None;
    }
    let trimmed = arr.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'[' || bytes[bytes.len() - 1] != b']' {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 1usize;
    let end = bytes.len() - 1;
    while i < end {
        while i < end && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b',') {
            i += 1;
        }
        if i >= end {
            break;
        }
        if bytes[i] != b'{' {
            return None;
        }
        let start = i;
        let mut depth = 0usize;
        let mut in_str = false;
        let mut esc = false;
        while i < end {
            let b = bytes[i];
            if in_str {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
            } else if b == b'"' {
                in_str = true;
            } else if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if out.len() >= max_items {
                        return None;
                    }
                    out.push(&trimmed[start..=i]);
                    i += 1;
                    break;
                }
            }
            i += 1;
        }
    }
    Some(out)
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

// WALLET-001 / PRIVACY-001: Strict zero-third-origin script-src ('self' 'wasm-unsafe-eval' ONLY).
// Both https://hello.grexie.com and https://p.grexie.com are removed from script-src (and
// hello.grexie.com is removed from style-src/connect-src since support.js is replaced by a plain
// external link). https://p.grexie.com remains ONLY in connect-src for bundled first-party telemetry.
pub(crate) const DEFAULT_CSP: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' https://p.grexie.com wss://honeypot.grexie.com https://fortscan.grexie.com https://fortscan.solid.grexie.com https://grants.fortitude.grexie.com https://rpc.testnet-maranaia.fortitude.grexie.com https://rpc.mainnet.fortitude.grexie.com wss://rpc.testnet-maranaia.fortitude.grexie.com wss://rpc.mainnet.fortitude.grexie.com; font-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

pub(crate) fn csp_header_for_path(_raw_path: &str) -> &'static str {
    DEFAULT_CSP
}

#[cfg(test)]
pub(crate) fn has_external_script_tag(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    let mut rest = lower.as_str();
    while let Some(idx) = rest.find("<script") {
        let after = &rest[idx..];
        let Some(tag_end) = after.find('>') else {
            break;
        };
        let open_tag = &after[..tag_end];
        if open_tag.contains("http://") || open_tag.contains("https://") || open_tag.contains("//") {
            return true;
        }
        rest = &after[tag_end + 1..];
    }
    false
}

pub(crate) fn render_html_for_path(_raw_path: &str, body: &[u8]) -> Vec<u8> {
    render_html_with_posthog_meta(body)
}

fn is_valid_posthog_meta_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
        })
}

fn is_valid_posthog_meta_origin(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 256 || raw.contains('?') || raw.contains('#') {
        return false;
    }
    let clean = raw.trim_end_matches('/');
    if let Some(parsed) = parse_safe_https_url(clean, 256) {
        return !parsed.has_tail;
    }
    if let Some(rest) = clean.strip_prefix("http://") {
        if let Some((host, port)) = rest.split_once(':') {
            return (host == "localhost" || host == "127.0.0.1")
                && !port.is_empty()
                && port.len() <= 5
                && port.bytes().all(|b| b.is_ascii_digit());
        }
        return rest == "localhost" || rest == "127.0.0.1";
    }
    false
}

fn push_html_attr_escaped(out: &mut String, s: &str) {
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
}

pub(crate) fn render_html_with_posthog_meta(body: &[u8]) -> Vec<u8> {
    let Some(token) = read_env_var("POSTHOG_PROJECT_TOKEN").filter(|t| is_valid_posthog_meta_token(t)) else {
        return body.to_vec();
    };
    let Some(host) = read_env_var("POSTHOG_HOST").filter(|h| is_valid_posthog_meta_origin(h)) else {
        return body.to_vec();
    };
    let ui_host = read_env_var("POSTHOG_UI_HOST").filter(|h| is_valid_posthog_meta_origin(h));
    let Ok(html) = core::str::from_utf8(body) else {
        return body.to_vec();
    };
    let Some(head_end) = html.find("</head>") else {
        return body.to_vec();
    };

    let mut meta = String::new();
    meta.push_str(r#"    <meta name="posthog-token" content=""#);
    push_html_attr_escaped(&mut meta, &token);
    meta.push_str("\" />\n");
    meta.push_str(r#"    <meta name="posthog-host" content=""#);
    push_html_attr_escaped(&mut meta, host.trim_end_matches('/'));
    meta.push_str("\" />\n");
    if let Some(ui) = ui_host {
        meta.push_str(r#"    <meta name="posthog-ui-host" content=""#);
        push_html_attr_escaped(&mut meta, ui.trim_end_matches('/'));
        meta.push_str("\" />\n");
    }

    let mut out = Vec::with_capacity(body.len() + meta.len());
    out.extend_from_slice(&body[..head_end]);
    out.extend_from_slice(meta.as_bytes());
    out.extend_from_slice(&body[head_end..]);
    out
}

pub(crate) fn is_allowed_oracle_bridge_origin(raw: &str) -> bool {
    let clean = raw.trim();
    if matches!(
        clean,
        "https://fortscan.grexie.com" | "https://fortscan.solid.grexie.com"
    ) {
        return true;
    }
    if let Some(rest) = clean.strip_prefix("http://") {
        if let Some((host, port)) = rest.split_once(':') {
            return (host == "localhost" || host == "127.0.0.1")
                && !port.is_empty()
                && port.len() <= 5
                && port.bytes().all(|b| b.is_ascii_digit());
        }
        return rest == "localhost" || rest == "127.0.0.1";
    }
    false
}

pub(crate) fn coop_header_for_path(raw_path: &str) -> &'static str {
    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_path, ""),
    };
    if path == "/oracle-bridge" {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "origin" {
                    let dec = url_decode(v);
                    if is_allowed_oracle_bridge_origin(&dec) {
                        return "unsafe-none";
                    }
                }
            }
        }
        return "same-origin";
    }
    "same-origin-allow-popups"
}

#[cfg(target_arch = "wasm32")]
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
            Ok(chunk) => {
                if chunk.is_empty() {
                    continue;
                }
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(());
                }
                out.extend_from_slice(&chunk);
            }
            Err(StreamError::Closed) => break,
            Err(StreamError::LastOperationFailed(_)) => return Err(()),
        }
    }
    Ok(out)
}

#[cfg(target_arch = "wasm32")]
fn send_err(out: ResponseOutparam, status: u16, msg: &str) {
    let mut body = String::from(r#"{"error":""#);
    push_json_escaped(&mut body, msg);
    body.push_str(r#""}"#);
    send_bytes(out, status, "application/json; charset=utf-8", "no-store", body.as_bytes(), false);
}

#[cfg(target_arch = "wasm32")]
fn send_wc_err(out: ResponseOutparam, status: u16, msg: &str) {
    let mut body = String::from(r#"{"error":""#);
    push_json_escaped(&mut body, msg);
    body.push_str(r#""}"#);
    send_wc_bytes(out, status, "application/json; charset=utf-8", body.as_bytes());
}

/// Anonymous, credential-free CORS strictly for the encrypted WalletConnect relay routes
/// (`/api/wc/publish`, `/api/wc/poll`, `/api/wc/ack` and their `OPTIONS` preflights).
/// Never emits `Access-Control-Allow-Credentials`.
#[cfg(target_arch = "wasm32")]
fn send_wc_bytes(out: ResponseOutparam, status: u16, content_type: &str, body: &[u8]) {
    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[content_type.as_bytes().to_vec()]);
    let _ = headers.set(&"content-length".to_string(), &[u64_to_bytes(body.len() as u64)]);
    let _ = headers.set(&"cache-control".to_string(), &[b"no-store".to_vec()]);
    let _ = headers.set(&"access-control-allow-origin".to_string(), &[b"*".to_vec()]);
    let _ = headers.set(&"access-control-allow-methods".to_string(), &[b"POST, OPTIONS".to_vec()]);
    let _ = headers.set(&"access-control-allow-headers".to_string(), &[b"Content-Type".to_vec()]);
    let _ = headers.set(&"access-control-max-age".to_string(), &[b"86400".to_vec()]);
    let _ = headers.set(&"cross-origin-resource-policy".to_string(), &[b"cross-origin".to_vec()]);
    send_raw_with_headers(out, status, headers, body, false);
}

#[cfg(target_arch = "wasm32")]
fn send_html_for_path(
    out: ResponseOutparam,
    path: &str,
    status: u16,
    cache_control: &str,
    body: &[u8],
    is_head: bool,
) {
    let rendered = render_html_for_path(path, body);
    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[b"text/html; charset=utf-8".to_vec()]);
    let _ = headers.set(&"content-length".to_string(), &[u64_to_bytes(rendered.len() as u64)]);
    let _ = headers.set(&"cache-control".to_string(), &[cache_control.as_bytes().to_vec()]);
    let _ = headers.set(
        &"content-security-policy".to_string(),
        &[csp_header_for_path(path).as_bytes().to_vec()],
    );
    let _ = headers.set(
        &"cross-origin-opener-policy".to_string(),
        &[coop_header_for_path(path).as_bytes().to_vec()],
    );
    send_raw_with_headers(out, status, headers, &rendered, is_head);
}

#[cfg(target_arch = "wasm32")]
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

#[cfg(target_arch = "wasm32")]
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

#[cfg(target_arch = "wasm32")]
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
            &[DEFAULT_CSP.as_bytes().to_vec()],
        );
    }
    if !headers.has(&"cross-origin-opener-policy".to_string()) {
        let _ = headers.set(
            &"cross-origin-opener-policy".to_string(),
            &[b"same-origin".to_vec()],
        );
    }
    if !headers.has(&"cross-origin-resource-policy".to_string()) {
        let _ = headers.set(
            &"cross-origin-resource-policy".to_string(),
            &[b"same-origin".to_vec()],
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

/// Zero-copy streaming SHA-256 over `&[u8]` returning raw 32-byte digest.
pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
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

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Zero-copy streaming SHA-256 over `&[u8]` (zero heap message copy so verifying 1.44 MiB
/// `fort_zk.wasm` uses zero extra BumpAlloc heap beyond the 64-byte hex output — `[HP-03]`).
fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256_bytes(data);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push(hex_nibble(byte >> 4).to_ascii_lowercase());
        hex.push(hex_nibble(byte & 0x0f).to_ascii_lowercase());
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::alloc::{GlobalAlloc, Layout};

    fn test_fort1_addr() -> String {
        // Build a valid Bech32m fort1... address for a 32-byte payload [0x11; 32]
        const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        let payload = [0x11u8; 32];
        let mut data5 = Vec::new();
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        for &b in &payload {
            acc = (acc << 8) | (b as u32);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                data5.push(((acc >> bits) & 31) as u8);
            }
        }
        if bits > 0 {
            data5.push(((acc << (5 - bits)) & 31) as u8);
        }
        let mut vals = Vec::new();
        for &b in b"fort" {
            vals.push(b >> 5);
        }
        vals.push(0);
        for &b in b"fort" {
            vals.push(b & 31);
        }
        vals.extend_from_slice(&data5);
        vals.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        let polymod = {
            const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
            let mut chk: u32 = 1;
            for &v in &vals {
                let top = chk >> 25;
                chk = ((chk & 0x1ffffff) << 5) ^ (v as u32);
                for (i, &g) in GEN.iter().enumerate() {
                    if (top >> i) & 1 != 0 {
                        chk ^= g;
                    }
                }
            }
            chk ^ 0x2bc830a3
        };
        let mut out = String::from("fort1");
        for &d in &data5 {
            out.push(CHARSET[d as usize] as char);
        }
        for i in 0..6 {
            let v = ((polymod >> (5 * (5 - i))) & 31) as usize;
            out.push(CHARSET[v] as char);
        }
        assert!(mcp::is_valid_fort1_bech32m(&out));
        out
    }

    fn create_test_vault(vault_id: &str, auth_token: &str, seed_fp: &str, updated_at: u64) {
        let auth_hash = sha256_hex(auth_token.as_bytes());
        let mut body = String::from(r#"{"vaultId":""#);
        body.push_str(vault_id);
        body.push_str(r#"","authToken":""#);
        body.push_str(auth_token);
        body.push_str(r#"","authHash":""#);
        body.push_str(&auth_hash);
        body.push_str(r#"","seedFingerprint":""#);
        body.push_str(seed_fp);
        body.push_str(r#"","updatedAt":"#);
        push_u64(&mut body, updated_at);
        body.push_str(r#","envelope":{"v":1,"scheme":"passkey-prf-aes256gcm","ct":"abc"}}"#);
        let (st, resp) = vault_put_inner(&body);
        assert_eq!(st, 200, "create_test_vault failed: {}", resp);
    }

    #[test]
    fn test_freelist_alloc_reclaims_without_oom() {
        // 2 MiB allocator serving 32 MiB of sequential 512 KiB alloc/free cycles (`WALLET-013`).
        static TEST_ALLOC: FreeListAlloc<{ 2 * 1024 * 1024 }> = FreeListAlloc::new();
        let layout = Layout::from_size_align(512 * 1024, 16).unwrap();
        for i in 0..64 {
            unsafe {
                let p = TEST_ALLOC.alloc(layout);
                assert!(!p.is_null(), "OOM at iteration {}", i);
                core::ptr::write_bytes(p, (i & 0xff) as u8, 512 * 1024);
                TEST_ALLOC.dealloc(p, layout);
            }
        }
    }

    #[test]
    fn test_fortitude_path_allowlist_tx_blocks_nullifiers() {
        let h64 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert!(is_allowed_fortitude_path(&format!("/tx/{}", h64)));
        assert!(is_allowed_fortitude_path(&format!("/tx/0x{}?witnesses=false", h64)));
        assert!(is_allowed_fortitude_path(&format!("/tx/{}?witnesses=true", h64)));
        assert!(is_allowed_fortitude_path("/blocks?from=1&to=100&witnesses=false"));
        assert!(is_allowed_fortitude_path("/nullifiers?prefix=ab"));
        assert!(!is_allowed_fortitude_path("/tx/deadbeef"));
        assert!(!is_allowed_fortitude_path(&format!("/tx/{}?evil=1", h64)));
        assert!(!is_allowed_fortitude_path("/tx/../admin"));
        assert!(!is_allowed_fortitude_path("/admin"));
    }

    #[test]
    fn test_rpc_proxy_allowlists_and_jsonrpc_validation() {
        // Unlisted EVM custom RPC rejected with 403 (`WALLET-013`)
        let bad_evm = r#"{"chainId":1,"rpcUrl":"https://evil.example.com/rpc","payload":{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}}"#;
        assert_eq!(evm_rpc_validate_and_urls(bad_evm).unwrap_err().0, 403);

        // Official EVM RPC allowed
        let ok_evm = r#"{"chainId":1,"rpcUrl":"https://ethereum-rpc.publicnode.com","payload":{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}}"#;
        assert!(evm_rpc_validate_and_urls(ok_evm).is_ok());

        // Non JSON-RPC 2.0 payload rejected with 400
        let bad_payload = r#"{"chainId":1,"payload":{"hello":"world"}}"#;
        assert_eq!(evm_rpc_validate_and_urls(bad_payload).unwrap_err().0, 400);

        // Unlisted Fortitude RPC rejected with 403
        let bad_fort = r#"{"path":"/status","rpcUrl":"https://evil.example.com"}"#;
        assert_eq!(fortitude_rpc_validate_and_url(bad_fort).unwrap_err().0, 403);

        // Official Fortitude RPC allowed
        let ok_fort = r#"{"path":"/status","rpcUrl":"https://rpc.testnet-maranaia.fortitude.grexie.com"}"#;
        assert!(fortitude_rpc_validate_and_url(ok_fort).is_ok());
    }

    #[test]
    fn test_fortscan_sources_chain_forwarding() {
        let addr = test_fort1_addr();
        let u = fortscan_sources_upstream_url(&addr, &format!("/api/fortscan/sources/{}?chain=4314", addr)).unwrap();
        assert_eq!(u, format!("https://fortscan.grexie.com/api/v1/sources/{}?chain=4314", addr));
        let bad = fortscan_sources_upstream_url(&addr, &format!("/api/fortscan/sources/{}?chain=9999", addr));
        assert_eq!(bad.unwrap_err().0, 400);
    }

    #[test]
    fn test_json_get_raw_mismatched_brackets_and_validators() {
        // Mismatched brackets must NOT trick json_get_raw (`WALLET-004`)
        assert_eq!(json_get_raw(r#"{"a":[[},"b":"ok"}"#, "a"), None);
        assert!(is_valid_json_array(r#"[1, "two", {"three": [true, null]}]"#));
        assert!(!is_valid_json_array(r#"[{"a":}]"#));
        assert!(!is_valid_json_array(r#"[1, 2,]"#));
        assert!(!is_valid_json_array(r#"[] trailing"#));
    }

    #[test]
    fn test_vault_recovery_no_seedfp_lock_and_monotonic_cas() {
        db::mock_clear();
        set_mock_now_ms(1_780_000_000_000);
        let fp = "1111111111111111111111111111111111111111111111111111111111111111";
        let tok1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let tok2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        // Two distinct Passkey vaults sharing the same seedFingerprint MUST both succeed (`WALLET-010`)
        create_test_vault("hp_v_orig", tok1, fp, 1000);
        create_test_vault("hp_v_recovered", tok2, fp, 1000);

        // Stale updatedAt must fail with 409 Conflict (`WALLET-012`)
        let auth_hash1 = sha256_hex(tok1.as_bytes());
        let stale = format!(
            r#"{{"vaultId":"hp_v_orig","authToken":"{}","authHash":"{}","updatedAt":999,"envelope":{{"v":1}}}}"#,
            tok1, auth_hash1
        );
        assert_eq!(vault_put_inner(&stale).0, 409);

        // Newer updatedAt succeeds
        let newer = format!(
            r#"{{"vaultId":"hp_v_orig","authToken":"{}","authHash":"{}","updatedAt":1001,"envelope":{{"v":2}}}}"#,
            tok1, auth_hash1
        );
        assert_eq!(vault_put_inner(&newer).0, 200);

        // Stale tab sending a higher wall-clock updatedAt but an outdated expectedUpdatedAt MUST fail 409!
        let stale_cas = format!(
            r#"{{"vaultId":"hp_v_orig","authToken":"{}","authHash":"{}","expectedUpdatedAt":1000,"updatedAt":5000,"envelope":{{"v":3}}}}"#,
            tok1, auth_hash1
        );
        assert_eq!(vault_put_inner(&stale_cas).0, 409);

        // Matching expectedUpdatedAt succeeds cleanly
        let ok_cas = format!(
            r#"{{"vaultId":"hp_v_orig","authToken":"{}","authHash":"{}","expectedUpdatedAt":1001,"updatedAt":5000,"envelope":{{"v":3}}}}"#,
            tok1, auth_hash1
        );
        assert_eq!(vault_put_inner(&ok_cas).0, 200);
    }

    #[test]
    fn test_session_max_expires_cap_and_vault_rebind_invalidation() {
        db::mock_clear();
        set_mock_now_ms(1_780_000_000_000);
        let fp = "2222222222222222222222222222222222222222222222222222222222222222";
        let tok = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        create_test_vault("hp_sess_v1", tok, fp, 1000);

        let create_body = format!(
            r#"{{"vaultId":"hp_sess_v1","authToken":"{}","ttlSeconds":3600}}"#,
            tok
        );
        let (st, resp) = session_create_inner(&create_body);
        assert_eq!(st, 200);
        let sid = json_get_str(&resp, "sessionId").unwrap();
        let stok = json_get_str(&resp, "sessionToken").unwrap();
        let max_exp = json_get_u64(&resp, "maxExpiresAt").unwrap();
        assert_eq!(max_exp, 1_780_000_000_000 + MAX_SESSION_ABS_TTL_MS);

        // Resume works within hard cap
        set_mock_now_ms(1_780_000_000_000 + 1_800_000);
        let resume_body = format!(
            r#"{{"sessionId":"{}","sessionToken":"{}","ttlSeconds":3600}}"#,
            sid, stok
        );
        assert_eq!(session_resume_inner(&resume_body).0, 200);

        // Past hard 8h cap: session MUST fail even with sliding pings (`WALLET-012`)
        set_mock_now_ms(max_exp + 1);
        assert_eq!(session_resume_inner(&resume_body).0, 403);

        // Fresh session invalidated when vault Passkey is rotated (new authHash)
        set_mock_now_ms(1_780_000_000_000);
        let (st2, resp2) = session_create_inner(&create_body);
        assert_eq!(st2, 200);
        let sid2 = json_get_str(&resp2, "sessionId").unwrap();
        let stok2 = json_get_str(&resp2, "sessionToken").unwrap();
        let rebind_tok = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        // Simulate Passkey rebind changing authHash in VAULT#
        let _ = db::put_item(
            TABLE_VAULTS,
            &db::Item {
                pk: "VAULT#hp_sess_v1".to_string(),
                sk: Some("LATEST".to_string()),
                attributes_json: format!(
                    r#"{{"vaultId":"hp_sess_v1","authHash":"{}","updatedAt":2000}}"#,
                    sha256_hex(rebind_tok.as_bytes())
                ),
            },
        );
        let resume_body2 = format!(
            r#"{{"sessionId":"{}","sessionToken":"{}","ttlSeconds":3600}}"#,
            sid2, stok2
        );
        assert_eq!(session_resume_inner(&resume_body2).0, 403);
    }

    #[test]
    fn test_wc_relay_ttl_pruning_and_per_topic_cap() {
        db::mock_clear();
        set_mock_now_ms(1_780_000_000_000);
        let auth = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let pub1 = format!(
            r#"{{"topic":"t_demo_001","id":"m1","sender":"s1","ciphertext":"AAAA","auth":"{}"}}"#,
            auth
        );
        assert_eq!(wc_publish_inner(&pub1).0, 200);

        // Advance past 10m TTL -> poll must prune expired message (`WALLET-016`)
        set_mock_now_ms(1_780_000_000_000 + WC_MSG_TTL_MS + 1000);
        let poll = format!(r#"{{"topic":"t_demo_001","auth":"{}"}}"#, auth);
        let (pst, presp) = wc_poll_inner(&poll);
        assert_eq!(pst, 200);
        assert_eq!(presp, r#"{"messages":[]}"#);

        // Rate limit per topic (>60/min -> 429)
        let mut hit_429 = false;
        for i in 0..70 {
            let p = format!(
                r#"{{"topic":"t_demo_002","id":"m{}","sender":"s1","ciphertext":"AAAA","auth":"{}"}}"#,
                i, auth
            );
            let (st, _) = wc_publish_inner(&p);
            if st == 429 {
                hit_429 = true;
                break;
            }
            assert_eq!(st, 200);
        }
        assert!(hit_429, "expected 429 rate limit on rapid WC publishes");
    }

    #[test]
    fn test_security_headers_coop_and_csp() {
        assert_eq!(coop_header_for_path("/"), "same-origin-allow-popups");
        assert_eq!(coop_header_for_path("/action"), "same-origin-allow-popups");
        assert_eq!(coop_header_for_path("/oracle-bridge"), "same-origin");
        assert_eq!(coop_header_for_path("/oracle-bridge?origin=https://evil.example"), "same-origin");
        assert_eq!(coop_header_for_path("/oracle-bridge?origin=https://fortscan.grexie.com"), "unsafe-none");
        assert_eq!(coop_header_for_path("/oracle-bridge?origin=https://fortscan.solid.grexie.com"), "unsafe-none");
        assert!(!DEFAULT_CSP.contains("fortscan.grexie.dev"));
        assert!(!DEFAULT_CSP.contains("*.fortitude.grexie.com"));
        assert!(!DEFAULT_CSP.contains("us.i.posthog.com"));
        assert!(!DEFAULT_CSP.contains("us-assets.i.posthog.com"));
        assert!(!DEFAULT_CSP.contains("hello.grexie.com"));
        assert!(DEFAULT_CSP.contains("https://p.grexie.com"));
        // WALLET-001 / PRIVACY-001: script-src MUST contain ONLY 'self' and 'wasm-unsafe-eval'
        let script_src = DEFAULT_CSP
            .split("script-src ")
            .nth(1)
            .and_then(|s| s.split(';').next())
            .unwrap()
            .trim();
        assert_eq!(
            script_src,
            "'self' 'wasm-unsafe-eval'",
            "DEFAULT_CSP script-src must allow ONLY 'self' and 'wasm-unsafe-eval'"
        );
        assert!(DEFAULT_CSP.contains("style-src 'self' 'unsafe-inline';"));
        assert!(DEFAULT_CSP.contains("worker-src 'self' blob:;"));
        let connect_src = DEFAULT_CSP
            .split("connect-src ")
            .nth(1)
            .and_then(|s| s.split(';').next())
            .unwrap();
        assert!(connect_src.contains("https://p.grexie.com"));
        assert!(!connect_src.contains("hello.grexie.com"));
        assert!(connect_src.contains("wss://honeypot.grexie.com"));
        assert!(connect_src.contains("wss://rpc.testnet-maranaia.fortitude.grexie.com"));
        assert!(connect_src.contains("wss://rpc.mainnet.fortitude.grexie.com"));
        assert!(!connect_src.contains("blob:"));
        assert!(!connect_src.contains("'unsafe-inline'"));
        assert!(DEFAULT_CSP.contains("https://fortscan.grexie.com"));
        assert!(DEFAULT_CSP.contains("https://fortscan.solid.grexie.com"));

        // WALLET-001: All routes use strict CSP and embedded built index.html has zero external <script src="http..."> tags
        assert_eq!(csp_header_for_path("/"), DEFAULT_CSP);
        assert_eq!(csp_header_for_path("/oracle-bridge?origin=https://fortscan.grexie.com"), DEFAULT_CSP);
        let embedded_html = core::str::from_utf8(INDEX_HTML).expect("INDEX_HTML must be valid UTF-8");
        assert!(
            !has_external_script_tag(embedded_html),
            "built web/dist/index.html MUST contain zero external <script src=\"http...\"> tags"
        );
        assert!(!embedded_html.contains("hello.grexie.com/support.js"));
        assert!(has_external_script_tag(r#"<script defer src="https://hello.grexie.com/support.js"></script>"#));
        assert!(!has_external_script_tag(r#"<script type="module" src="/assets/index-abc.js"></script>"#));
    }

    #[test]
    fn test_oauth_redirect_uri_and_pkce_case_sensitivity() {
        // Userinfo spoofing MUST be rejected (`WALLET-009`)
        assert!(!mcp::is_allowed_redirect_uri("https://evil.com:443@good.com/cb"));
        assert!(!mcp::is_allowed_redirect_uri("https://user@good.com/cb"));
        assert!(!mcp::is_allowed_redirect_uri("https://localhost/cb"));
        assert!(!mcp::is_allowed_redirect_uri("https://127.0.0.1/cb"));
        assert!(!mcp::is_allowed_redirect_uri("http://127.0.0.1@evil.com/cb"));
        assert!(mcp::is_allowed_redirect_uri("http://127.0.0.1:8787/cb"));
        assert!(mcp::is_allowed_redirect_uri("https://app.example.com/oauth/cb"));
        assert!(mcp::is_allowed_redirect_uri("cursor://anysphere.cursor-mcp/cb"));

        // PKCE S256 must be exact case-sensitive (`WALLET-009`)
        let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
        let digest_hex = sha256_hex(verifier.as_bytes());
        let mut raw = [0u8; 32];
        for i in 0..32 {
            raw[i] = u8::from_str_radix(&digest_hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        // Base64URL encode
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut chall = String::new();
        let mut idx = 0;
        while idx + 3 <= 32 {
            let n = ((raw[idx] as u32) << 16) | ((raw[idx + 1] as u32) << 8) | (raw[idx + 2] as u32);
            chall.push(T[((n >> 18) & 63) as usize] as char);
            chall.push(T[((n >> 12) & 63) as usize] as char);
            chall.push(T[((n >> 6) & 63) as usize] as char);
            chall.push(T[(n & 63) as usize] as char);
            idx += 3;
        }
        let n = ((raw[30] as u32) << 16) | ((raw[31] as u32) << 8);
        chall.push(T[((n >> 18) & 63) as usize] as char);
        chall.push(T[((n >> 12) & 63) as usize] as char);
        chall.push(T[((n >> 6) & 63) as usize] as char);
        assert!(mcp::verify_pkce_s256(verifier, &chall));
        // Flip case of first ASCII letter -> MUST FAIL!
        let flipped: String = chall
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() {
                    c.to_ascii_uppercase()
                } else if c.is_ascii_uppercase() {
                    c.to_ascii_lowercase()
                } else {
                    c
                }
            })
            .collect();
        assert_ne!(chall, flipped);
        assert!(!mcp::verify_pkce_s256(verifier, &flipped));
    }

    #[test]
    fn test_oauth_full_flow_registration_binding_and_revocation() {
        db::mock_clear();
        set_mock_now_ms(1_780_000_000_000);
        let tok = "1122334455667788990011223344556677889900112233445566778899001122";
        create_test_vault("hp_oauth_v1", tok, "3333333333333333333333333333333333333333333333333333333333333333", 1000);

        // Unregistered client_id rejected on /oauth/authorize
        assert_eq!(
            mcp::validate_oauth_authorize_query("client_id=hcid_fake&redirect_uri=http://127.0.0.1:9000/cb").unwrap_err().0,
            400
        );

        // Register legitimate client (with explicit client IP for partitioned DCR rate-limiting)
        let (rst, rbody) = mcp::oauth_register_inner(
            r#"{"client_name":"Test Agent","redirect_uris":["http://127.0.0.1:9000/cb"]}"#,
            Some("198.51.100.10"),
        );
        assert_eq!(rst, 201);
        let client_id = json_get_str(&rbody, "client_id").unwrap();

        // Registered client + matching redirect_uri succeeds; wrong redirect_uri fails
        assert!(mcp::validate_oauth_authorize_query(&format!(
            "client_id={}&redirect_uri=http://127.0.0.1:9000/cb",
            client_id
        ))
        .is_ok());
        assert_eq!(
            mcp::validate_oauth_authorize_query(&format!(
                "client_id={}&redirect_uri=http://127.0.0.1:9999/evil",
                client_id
            ))
            .unwrap_err()
            .0,
            400
        );

        // Approve OAuth with PKCE S256
        let verifier = "v0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let dhex = sha256_hex(verifier.as_bytes());
        let mut raw = [0u8; 32];
        for i in 0..32 {
            raw[i] = u8::from_str_radix(&dhex[i * 2..i * 2 + 2], 16).unwrap();
        }
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut challenge = String::new();
        let mut idx = 0;
        while idx + 3 <= 32 {
            let n = ((raw[idx] as u32) << 16) | ((raw[idx + 1] as u32) << 8) | (raw[idx + 2] as u32);
            challenge.push(T[((n >> 18) & 63) as usize] as char);
            challenge.push(T[((n >> 12) & 63) as usize] as char);
            challenge.push(T[((n >> 6) & 63) as usize] as char);
            challenge.push(T[(n & 63) as usize] as char);
            idx += 3;
        }
        let n = ((raw[30] as u32) << 16) | ((raw[31] as u32) << 8);
        challenge.push(T[((n >> 18) & 63) as usize] as char);
        challenge.push(T[((n >> 12) & 63) as usize] as char);
        challenge.push(T[((n >> 6) & 63) as usize] as char);

        let approve_body = format!(
            r#"{{"vaultId":"hp_oauth_v1","authToken":"{}","client_id":"{}","redirect_uri":"http://127.0.0.1:9000/cb","code_challenge":"{}","code_challenge_method":"S256"}}"#,
            tok, client_id, challenge
        );
        let (ast, abody) = mcp::oauth_approve_inner(&approve_body);
        assert_eq!(ast, 200, "approve failed: {}", abody);
        let redir_to = json_get_str(&abody, "redirect_to").unwrap();
        let code = redir_to.split("code=").nth(1).unwrap().to_string();

        // Missing redirect_uri on /oauth/token MUST fail (`WALLET-009`)
        let bad_tok_req = format!(
            r#"{{"grant_type":"authorization_code","code":"{}","client_id":"{}","code_verifier":"{}"}}"#,
            code, client_id, verifier
        );
        assert_eq!(mcp::oauth_token_inner(&bad_tok_req).0, 400);

        // Fresh approve & full valid exchange
        let (ast2, abody2) = mcp::oauth_approve_inner(&approve_body);
        assert_eq!(ast2, 200);
        let code2 = json_get_str(&abody2, "redirect_to")
            .unwrap()
            .split("code=")
            .nth(1)
            .unwrap()
            .to_string();
        let ok_tok_req = format!(
            r#"{{"grant_type":"authorization_code","code":"{}","client_id":"{}","redirect_uri":"http://127.0.0.1:9000/cb","code_verifier":"{}"}}"#,
            code2, client_id, verifier
        );
        let (tst, tbody) = mcp::oauth_token_inner(&ok_tok_req);
        assert_eq!(tst, 200, "token failed: {}", tbody);
        let access_token = json_get_str(&tbody, "access_token").unwrap();
        assert_eq!(mcp::resolve_mcp_vault_token(&access_token).as_deref(), Some("hp_oauth_v1"));

        // List & revoke token via API (`WALLET-009`)
        let list_req = format!(r#"{{"vaultId":"hp_oauth_v1","authToken":"{}"}}"#, tok);
        let (lst, lbody) = mcp::mcp_tokens_list_inner(&list_req);
        assert_eq!(lst, 200);
        assert!(lbody.contains(&client_id));

        let del_req = format!(r#"{{"vaultId":"hp_oauth_v1","authToken":"{}"}}"#, tok);
        let (dst, _) = mcp::mcp_profile_delete_inner(&del_req, None, None);
        assert_eq!(dst, 200);
        assert_eq!(mcp::resolve_mcp_vault_token(&access_token), None);
    }

    #[test]
    fn test_action_auth_ownership_single_use_and_intent_preservation() {
        db::mock_clear();
        set_mock_now_ms(1_780_000_000_000);
        let tok_a = "aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111";
        let tok_b = "bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222";
        create_test_vault("hp_vault_a", tok_a, "4444444444444444444444444444444444444444444444444444444444444444", 1000);
        create_test_vault("hp_vault_b", tok_b, "5555555555555555555555555555555555555555555555555555555555555555", 1000);

        let target = test_fort1_addr();
        let tool_res = mcp::execute_honeypot_tool(
            "honeypot_create_send_link",
            &format!(r#"{{"chain_id":4314,"to":"{}","amount":"1.5","symbol":"FORT"}}"#, target),
            "hp_vault_a",
            "https://honeypot.grexie.com",
        );
        let sc = json_get_raw(&tool_res, "structuredContent").unwrap();
        let act_id = json_get_str(sc, "action_id").unwrap();

        // Unauthenticated GET -> 401; wrong vault GET -> 403; owner GET -> 200 (`WALLET-004`)
        assert_eq!(mcp::action_get_inner(&act_id, None, None).0, 401);
        assert_eq!(mcp::action_get_inner(&act_id, Some("hp_vault_b"), Some(tok_b)).0, 403);
        assert_eq!(mcp::action_get_inner(&act_id, Some("hp_vault_a"), Some(tok_a)).0, 200);

        // Cross-vault MCP status poll must NOT disclose action (`WALLET-004`)
        let cross_poll = mcp::execute_honeypot_tool(
            "honeypot_get_action_status",
            &format!(r#"{{"action_id":"{}"}}"#, act_id),
            "hp_vault_b",
            "https://honeypot.grexie.com",
        );
        assert!(cross_poll.contains(r#""isError":true"#));

        let fake_tx = "9999999999999999999999999999999999999999999999999999999999999999";
        let comp_body = format!(r#"{{"tx_hash":"{}"}}"#, fake_tx);

        // Unauthenticated complete -> 401 (`HONEYPOT-001`, `WALLET-004`)
        assert_eq!(mcp::action_complete_inner(&act_id, &comp_body, None, None).0, 401);

        // Wrong vault complete -> 403
        assert_eq!(
            mcp::action_complete_inner(&act_id, &comp_body, Some("hp_vault_b"), Some(tok_b)).0,
            403
        );

        // Malformed tx_hashes array must be rejected (`WALLET-004`)
        let bad_arr = format!(r#"{{"tx_hash":"{}","tx_hashes":[{{"a":}}]}}"#, fake_tx);
        assert_eq!(
            mcp::action_complete_inner(&act_id, &bad_arr, Some("hp_vault_a"), Some(tok_a)).0,
            400
        );

        // Unicode-escaped secret in public_inputs rejected (`WALLET-004`)
        let esc_secret = format!(
            r#"{{"tx_hash":"{}","public_inputs":{{"\u006d\u006eemonic":"oops"}}}}"#,
            fake_tx
        );
        assert_eq!(
            mcp::action_complete_inner(&act_id, &esc_secret, Some("hp_vault_a"), Some(tok_a)).0,
            400
        );

        // Owner complete -> 200 AND preserves original intent fields!
        let (cst, cbody) = mcp::action_complete_inner(&act_id, &comp_body, Some("hp_vault_a"), Some(tok_a));
        assert_eq!(cst, 200, "complete failed: {}", cbody);
        assert_eq!(json_get_str(&cbody, "vaultId").as_deref(), Some("hp_vault_a"));
        assert_eq!(json_get_str(&cbody, "target").as_deref(), Some(target.as_str()));
        assert_eq!(json_get_str(&cbody, "amount").as_deref(), Some("1.5"));
        assert_eq!(json_get_str(&cbody, "status").as_deref(), Some("completed"));

        // Duplicate complete -> 409 Conflict (`HONEYPOT-001`)
        assert_eq!(
            mcp::action_complete_inner(&act_id, &comp_body, Some("hp_vault_a"), Some(tok_a)).0,
            409
        );
    }

    #[test]
    fn test_r4_3_shielded_action_placeholders_vs_literal_secrets() {
        db::mock_clear();
        set_mock_now_ms(1_780_000_000_000);
        let contract = test_fort1_addr();

        // WALLET-001 + R4-3: `$wallet.contractSpendSk` inside `params.private_digests` MUST BE ACCEPTED,
        // while global `$wallet.spendSk` MUST BE UNCONDITIONALLY REJECTED in generic `verified_l2_call`!
        let ok_args = format!(
            r#"{{"chain_id":4314,"action_type":"verified_l2_call","contract_address":"{}","params":{{"function_name":"contractScopedAction","args":{{"asset":"{}"}},"private_digests":{{"contractSpendSk":"$wallet.contractSpendSk"}},"public_bytes32":{{"actionNf":"$wallet.poseidon2(0x46545201, $wallet.domainSeparator:{}, $wallet.contractSpendSk, 0x1111111111111111111111111111111111111111111111111111111111111111)"}}}}}}"#,
            contract, contract, contract
        );
        let ok_res = mcp::execute_honeypot_tool(
            "honeypot_create_shielded_action_link",
            &ok_args,
            "hp_vault_r4",
            "https://honeypot.grexie.com",
        );
        assert!(ok_res.contains(r#""isError":false"#), "R4-3 valid contractSpendSk placeholder rejected: {}", ok_res);

        // Global `$wallet.spendSk` in generic `verified_l2_call` MUST BE REJECTED (`Grok WALLET-001`)!
        let global_sk_args = format!(
            r#"{{"chain_id":4314,"action_type":"verified_l2_call","contract_address":"{}","params":{{"function_name":"depositFRC20WithTagProof","args":{{"asset":"{}"}},"private_digests":{{"spendSk":"$wallet.spendSk"}},"public_bytes32":{{"depositNf":"$wallet.poseidon2(0x46545201, $wallet.spendSk, 0x1111111111111111111111111111111111111111111111111111111111111111)"}}}}}}"#,
            contract, contract
        );
        let global_sk_res = mcp::execute_honeypot_tool(
            "honeypot_create_shielded_action_link",
            &global_sk_args,
            "hp_vault_r4",
            "https://honeypot.grexie.com",
        );
        assert!(
            global_sk_res.contains(r#""isError":true"#),
            "WALLET-001 global $wallet.spendSk MUST be rejected in verified_l2_call: {}",
            global_sk_res
        );

        // Literal hex secret inside `params.private_digests.spendSk` MUST BE REJECTED!
        let lit_args = format!(
            r#"{{"chain_id":4314,"action_type":"verified_l2_call","contract_address":"{}","params":{{"function_name":"depositFRC20WithTagProof","args":{{}},"private_digests":{{"spendSk":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}}}}"#,
            contract
        );
        let lit_res = mcp::execute_honeypot_tool(
            "honeypot_create_shielded_action_link",
            &lit_args,
            "hp_vault_r4",
            "https://honeypot.grexie.com",
        );
        assert!(lit_res.contains(r#""isError":true"#));

        // Top-level `params.spendSk` outside `private_digests` MUST BE REJECTED!
        let top_args = format!(
            r#"{{"chain_id":4314,"action_type":"verified_l2_call","contract_address":"{}","params":{{"function_name":"foo","args":{{}},"spendSk":"$wallet.spendSk"}}}}"#,
            contract
        );
        let top_res = mcp::execute_honeypot_tool(
            "honeypot_create_shielded_action_link",
            &top_args,
            "hp_vault_r4",
            "https://honeypot.grexie.com",
        );
        assert!(top_res.contains(r#""isError":true"#));

        // Escaped forbidden domain in `public_bytes32` MUST BE REJECTED!
        let dom_args = format!(
            r#"{{"chain_id":4314,"action_type":"verified_l2_call","contract_address":"{}","params":{{"function_name":"foo","args":{{}},"public_bytes32":{{"x":"$wallet.poseidon2(\u0030x46545302, $wallet.spendSk, 0x00)"}}}}}}"#,
            contract
        );
        let dom_res = mcp::execute_honeypot_tool(
            "honeypot_create_shielded_action_link",
            &dom_args,
            "hp_vault_r4",
            "https://honeypot.grexie.com",
        );
        assert!(dom_res.contains(r#""isError":true"#));
    }

    #[test]
    fn test_r4_6_permit_link_derived_and_payout_slots() {
        db::mock_clear();
        set_mock_now_ms(1_780_000_000_000);
        let tok_addr = test_fort1_addr();
        let ok_args = format!(
            r#"{{"chain_id":4314,"token_address":"{}","spender_address":"{}","max_amount_base_units":"1000000","callback_data_hex":"0x01020304","derived_slots":[{{"byte_offset":0,"claim":{{"contract_address":"{}","claim_label":"swap-1"}}}}],"payout_slots":[{{"byte_offset":32,"encoding":"fip115_sealed","amount_base_units":"500"}}]}}"#,
            tok_addr, tok_addr, tok_addr
        );
        let res = mcp::execute_honeypot_tool(
            "honeypot_create_permit_link",
            &ok_args,
            "hp_vault_r46",
            "https://honeypot.grexie.com",
        );
        assert!(res.contains(r#""isError":false"#), "R4-6 permit link failed: {}", res);
        assert!(res.contains("derived_slots"));
        assert!(res.contains("payout_slots"));

        // Slots without callback_data_hex must be rejected
        let missing_cb = format!(
            r#"{{"chain_id":4314,"token_address":"{}","spender_address":"{}","max_amount_base_units":"1000000","derived_slots":[{{"byte_offset":0,"claim":{{"contract_address":"{}","claim_label":"swap-1"}}}}]}}"#,
            tok_addr, tok_addr, tok_addr
        );
        let bad_res = mcp::execute_honeypot_tool(
            "honeypot_create_permit_link",
            &missing_cb,
            "hp_vault_r46",
            "https://honeypot.grexie.com",
        );
        assert!(bad_res.contains(r#""isError":true"#));
    }

    #[test]
    fn test_docs_012_skill_md_wire_protocol_accuracy() {
        assert!(mcp::SKILL_MD.contains("honeypot:wc:relay-auth:v1"));
        assert!(mcp::SKILL_MD.contains("HKDF-SHA256"));
        assert!(mcp::SKILL_MD.contains("base64url([0x01] || iv[12]"));
        assert!(mcp::SKILL_MD.contains("honeypot:wc:e2e:pq-v4:{enc,topic,auth}"));
        assert!(mcp::SKILL_MD.contains("honeypot:wc:e2e:pq-v3"));
        assert!(!mcp::SKILL_MD.contains("legacy X25519"));
        assert!(mcp::SKILL_MD.contains("ML-KEM-1024"));
        assert!(mcp::SKILL_MD.contains("1,813"));
        assert!(mcp::SKILL_MD.contains("forts3:"));
        assert!(!mcp::SKILL_MD.contains("forts2:"));
        assert!(mcp::SKILL_MD.contains("mcp:<client_id>"));
        assert!(!mcp::SKILL_MD.contains(r#"SHA-256("honeypot:wc:auth:v1:""#));
    }

    #[test]
    fn test_pass1_b1_b4_m3_m7_rust_regressions() {
        db::mock_clear();
        set_mock_now_ms(1_780_000_000_000);

        // B1: /api/swap/quote forwards &toAddress=<fromAddress>
        let qurl = build_lifi_quote_url(
            1,
            8453,
            "0x0000000000000000000000000000000000000000",
            "0x0000000000000000000000000000000000000000",
            "100000000000000000",
            "0x1111111111111111111111111111111111111111",
            "0.005",
        );
        assert!(qurl.contains("&fromAddress=0x1111111111111111111111111111111111111111"));
        assert!(qurl.contains("&toAddress=0x1111111111111111111111111111111111111111"));

        // M7: EVM RPC batch validation rejects arbitrary arrays and oversized (>20) batches
        let bad_batch = r#"{"chainId":1,"payload":[{"hello":"world"}]}"#;
        assert_eq!(evm_rpc_validate_and_urls(bad_batch).unwrap_err().0, 400);
        let empty_batch = r#"{"chainId":1,"payload":[]}"#;
        assert_eq!(evm_rpc_validate_and_urls(empty_batch).unwrap_err().0, 400);
        let ok_batch = r#"{"chainId":1,"payload":[{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]},{"jsonrpc":"2.0","id":2,"method":"eth_chainId","params":[]}]}"#;
        assert!(evm_rpc_validate_and_urls(ok_batch).is_ok());
        let mut big = String::from(r#"{"chainId":1,"payload":["#);
        for i in 0..21 {
            if i > 0 { big.push(','); }
            big.push_str(r#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#);
        }
        big.push_str("]}");
        assert_eq!(evm_rpc_validate_and_urls(&big).unwrap_err().0, 400);

        // B4: \uXXXX-escaped key lookup & duplicate key rejection
        assert_eq!(
            json_get_raw(r#"{"\u0070ublic_bytes32":{"x":"1"}}"#, "public_bytes32"),
            Some(r#"{"x":"1"}"#)
        );
        assert!(!is_valid_json_object(r#"{"a":1,"a":2}"#));
        assert!(!is_valid_json_object(r#"{"public_bytes32":{},"public_bytes32":{"x":"y"}}"#));
        assert!(!is_valid_json_object(r#"{"\u0061":1,"a":2}"#));

        // B4: MCP shielded action rejects \uXXXX-escaped public_bytes32 smuggling, duplicate keys, & snake_case secrets
        let contract = test_fort1_addr();
        let esc_pub = format!(
            r#"{{"chain_id":4314,"action_type":"verified_l2_call","contract_address":"{}","params":{{"function_name":"foo","args":{{}},"\u0070ublic_bytes32":{{"x":"$wallet.poseidon2(0x46545302, $wallet.spendSk, 0x00)"}}}}}}"#,
            contract
        );
        assert!(
            mcp::execute_honeypot_tool("honeypot_create_shielded_action_link", &esc_pub, "hp_b4", "https://honeypot.grexie.com")
                .contains(r#""isError":true"#)
        );
        let dup_pub = format!(
            r#"{{"chain_id":4314,"action_type":"verified_l2_call","contract_address":"{}","params":{{"function_name":"foo","args":{{}},"public_bytes32":{{}},"public_bytes32":{{"x":"$wallet.spendSk"}}}}}}"#,
            contract
        );
        assert!(
            mcp::execute_honeypot_tool("honeypot_create_shielded_action_link", &dup_pub, "hp_b4", "https://honeypot.grexie.com")
                .contains(r#""isError":true"#)
        );
        // Normalized & suffixed/prefixed secret keys (Pass 1 + Pass 2 B4)
        for bad_key in [
            "spend_sk",
            "SPENDSK",
            "spend_sk_hex",
            "private_key",
            "evmPrivateKeyHex",
            "secret_key",
            "mlDsaSecretKey",
            "viewing_dk",
            "viewing_dk_hex",
            "seed_phrase",
            "claim_secret",
            "claimSecretHex",
            "owner_pk",
        ] {
            let payload = format!(r#"{{"nested":{{"{}":"0xdeadbeef"}}}}"#, bad_key);
            assert!(
                mcp::contains_forbidden_secret_field_decoded(&payload),
                "expected forbidden secret detection for key {}",
                bad_key
            );
            // Also rejected even inside `params.private_digests` if suffixed/non-canonical!
            if matches!(bad_key, "evmPrivateKeyHex" | "spend_sk_hex" | "mlDsaSecretKey" | "claimSecretHex") {
                let pd_args = format!(
                    r#"{{"chain_id":4314,"action_type":"verified_l2_call","contract_address":"{}","params":{{"function_name":"foo","args":{{}},"private_digests":{{"{}":"$wallet.spendSk"}}}}}}"#,
                    contract, bad_key
                );
                assert!(
                    mcp::execute_honeypot_tool("honeypot_create_shielded_action_link", &pd_args, "hp_b4", "https://honeypot.grexie.com")
                        .contains(r#""isError":true"#),
                    "expected private_digests rejection for key {}",
                    bad_key
                );
            }
        }
        // Pass 2 B4: `action_complete_inner` rejects `claimSecretHex` inside `claim_result` and `claims`!
        let b4_tok = "b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4";
        create_test_vault(
            "hp_b4_act",
            b4_tok,
            "7777777777777777777777777777777777777777777777777777777777777777",
            1000,
        );
        let _ = db::put_item(
            "honeypot_mcp",
            &db::Item {
                pk: "ACTION#act_b4_claim".to_string(),
                sk: None,
                attributes_json: format!(
                    r#"{{"id":"act_b4_claim","vaultId":"hp_b4_act","kind":"claim","status":"pending","expiresAtMs":{}}}"#,
                    1_780_000_000_000u64 + 60_000
                ),
            },
        );
        assert_eq!(
            mcp::action_complete_inner(
                "act_b4_claim",
                r#"{"status":"completed","claim_result":{"claimSecretHex":"0xdeadbeef"}}"#,
                Some("hp_b4_act"),
                Some(b4_tok),
            )
            .0,
            400
        );
        assert_eq!(
            mcp::action_complete_inner(
                "act_b4_claim",
                r#"{"status":"completed","claims":[{"note":"contains claimSecretHex value"}]}"#,
                Some("hp_b4_act"),
                Some(b4_tok),
            )
            .0,
            400
        );

        // M3: Fail-closed empty vaultAuthHash on MCPTOK# and per-IP DCR rate-limiting isolation
        create_test_vault(
            "hp_m3_v",
            "abababababababababababababababababababababababababababababababab",
            "6666666666666666666666666666666666666666666666666666666666666666",
            1000,
        );
        let legacy_tok = "hp_mcp_deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let _ = db::put_item(
            "honeypot_mcp",
            &db::Item {
                pk: format!("MCPTOK#{}", sha256_hex(legacy_tok.as_bytes())),
                sk: None,
                attributes_json: format!(
                    r#"{{"vaultId":"hp_m3_v","vaultAuthHash":"","client_id":"hcid_1","expiresAtMs":{}}}"#,
                    1_780_000_000_000u64 + 60_000
                ),
            },
        );
        assert_eq!(mcp::resolve_mcp_vault_token(legacy_tok), None);

        // Fail-closed empty stored_client_id on /oauth/token
        let _ = db::put_item(
            "honeypot_mcp",
            &db::Item {
                pk: "OAUTH_CODE#code_empty_cid".to_string(),
                sk: None,
                attributes_json: format!(
                    r#"{{"vaultId":"hp_m3_v","client_id":"","redirect_uri":"http://127.0.0.1:9000/cb","code_challenge":"abc","expiresAtMs":{}}}"#,
                    1_780_000_000_000u64 + 60_000
                ),
            },
        );
        let empty_cid_req = r#"{"grant_type":"authorization_code","code":"code_empty_cid","client_id":"","redirect_uri":"http://127.0.0.1:9000/cb","code_verifier":"abcdefghijklmnopqrstuvwxyz012345678901234567890"}"#;
        assert_eq!(mcp::oauth_token_inner(empty_cid_req).0, 400);

        // Per-IP DCR isolation: exhausting IP A does NOT block IP B!
        let dcr_body = r#"{"client_name":"Bot","redirect_uris":["http://127.0.0.1:9000/cb"]}"#;
        for _ in 0..30 {
            assert_eq!(mcp::oauth_register_inner(dcr_body, Some("203.0.113.1")).0, 201);
        }
        assert_eq!(mcp::oauth_register_inner(dcr_body, Some("203.0.113.1")).0, 429);
        assert_eq!(mcp::oauth_register_inner(dcr_body, Some("203.0.113.2")).0, 201);
    }

    #[test]
    fn test_r5_6_shielded_action_claim_requires_from_contract_or_from_pool() {
        db::mock_clear();
        set_mock_now_ms(1_780_000_000_000);
        let contract = test_fort1_addr();

        // 1. frc34_claim_from_escrow missing `from_contract` -> MUST REJECT naming `from_contract`
        let missing_fc = format!(
            r#"{{"chain_id":4314,"action_type":"frc34_claim_from_escrow","contract_address":"{}","params":{{"claim_label":"swap-1"}}}}"#,
            contract
        );
        let res_missing_fc = mcp::execute_honeypot_tool(
            "honeypot_create_shielded_action_link",
            &missing_fc,
            "hp_vault_r56",
            "https://honeypot.grexie.com",
        );
        assert!(res_missing_fc.contains(r#""isError":true"#), "expected rejection: {}", res_missing_fc);
        assert!(res_missing_fc.contains("from_contract"), "error must name from_contract: {}", res_missing_fc);

        // 2. frc34_claim_from_escrow invalid `from_contract` -> MUST REJECT naming `from_contract`
        let bad_fc = format!(
            r#"{{"chain_id":4314,"action_type":"frc34_claim_from_escrow","contract_address":"{}","params":{{"from_contract":"not-a-fort-addr","claim_label":"swap-1"}}}}"#,
            contract
        );
        let res_bad_fc = mcp::execute_honeypot_tool(
            "honeypot_create_shielded_action_link",
            &bad_fc,
            "hp_vault_r56",
            "https://honeypot.grexie.com",
        );
        assert!(res_bad_fc.contains(r#""isError":true"#));
        assert!(res_bad_fc.contains("from_contract"));

        // 3. frc34_claim_from_escrow valid Bech32m `from_contract` -> ACCEPTED
        let ok_fc = format!(
            r#"{{"chain_id":4314,"action_type":"frc34_claim_from_escrow","contract_address":"{}","params":{{"from_contract":"{}","claim_label":"swap-1"}}}}"#,
            contract, contract
        );
        let res_ok_fc = mcp::execute_honeypot_tool(
            "honeypot_create_shielded_action_link",
            &ok_fc,
            "hp_vault_r56",
            "https://honeypot.grexie.com",
        );
        assert!(res_ok_fc.contains(r#""isError":false"#), "valid frc34_claim_from_escrow failed: {}", res_ok_fc);

        // 4. fortswap_redeem_claim missing `from_pool` / `from_contract` -> MUST REJECT naming `from_pool` & `from_contract`
        let missing_fp = format!(
            r#"{{"chain_id":4314,"action_type":"fortswap_redeem_claim","contract_address":"{}","params":{{"claim_label":"swap-2"}}}}"#,
            contract
        );
        let res_missing_fp = mcp::execute_honeypot_tool(
            "honeypot_create_shielded_action_link",
            &missing_fp,
            "hp_vault_r56",
            "https://honeypot.grexie.com",
        );
        assert!(res_missing_fp.contains(r#""isError":true"#), "expected rejection: {}", res_missing_fp);
        assert!(res_missing_fp.contains("from_pool") && res_missing_fp.contains("from_contract"));

        // 5. fortswap_redeem_claim invalid `from_pool` -> MUST REJECT naming `from_pool`
        let bad_fp = format!(
            r#"{{"chain_id":4314,"action_type":"fortswap_redeem_claim","contract_address":"{}","params":{{"from_pool":"0x1234","claim_label":"swap-2"}}}}"#,
            contract
        );
        let res_bad_fp = mcp::execute_honeypot_tool(
            "honeypot_create_shielded_action_link",
            &bad_fp,
            "hp_vault_r56",
            "https://honeypot.grexie.com",
        );
        assert!(res_bad_fp.contains(r#""isError":true"#));
        assert!(res_bad_fp.contains("from_pool"));

        // 6. fortswap_redeem_claim valid Bech32m `from_pool` AND `from_contract` alias -> ACCEPTED
        let ok_fp = format!(
            r#"{{"chain_id":4314,"action_type":"fortswap_redeem_claim","contract_address":"{}","params":{{"from_pool":"{}","claim_label":"swap-2"}}}}"#,
            contract, contract
        );
        let res_ok_fp = mcp::execute_honeypot_tool(
            "honeypot_create_shielded_action_link",
            &ok_fp,
            "hp_vault_r56",
            "https://honeypot.grexie.com",
        );
        assert!(res_ok_fp.contains(r#""isError":false"#), "valid fortswap_redeem_claim failed: {}", res_ok_fp);

        let ok_fp_alias = format!(
            r#"{{"chain_id":4314,"action_type":"fortswap_redeem_claim","contract_address":"{}","params":{{"from_contract":"{}","claim_label":"swap-2b"}}}}"#,
            contract, contract
        );
        let res_ok_fp_alias = mcp::execute_honeypot_tool(
            "honeypot_create_shielded_action_link",
            &ok_fp_alias,
            "hp_vault_r56",
            "https://honeypot.grexie.com",
        );
        assert!(res_ok_fp_alias.contains(r#""isError":false"#), "valid fortswap_redeem_claim from_contract alias failed: {}", res_ok_fp_alias);

        // 7. fortswap_claim_to_vault_note missing `from_pool` -> MUST REJECT, valid -> ACCEPTED
        let missing_ctn = format!(
            r#"{{"chain_id":4314,"action_type":"fortswap_claim_to_vault_note","contract_address":"{}","params":{{"claim_label":"swap-3"}}}}"#,
            contract
        );
        let res_missing_ctn = mcp::execute_honeypot_tool(
            "honeypot_create_shielded_action_link",
            &missing_ctn,
            "hp_vault_r56",
            "https://honeypot.grexie.com",
        );
        assert!(res_missing_ctn.contains(r#""isError":true"#));
        assert!(res_missing_ctn.contains("from_pool"));

        let ok_ctn = format!(
            r#"{{"chain_id":4314,"action_type":"fortswap_claim_to_vault_note","contract_address":"{}","params":{{"from_pool":"{}","claim_label":"swap-3"}}}}"#,
            contract, contract
        );
        let res_ok_ctn = mcp::execute_honeypot_tool(
            "honeypot_create_shielded_action_link",
            &ok_ctn,
            "hp_vault_r56",
            "https://honeypot.grexie.com",
        );
        assert!(res_ok_ctn.contains(r#""isError":false"#));
    }

    #[test]
    fn test_r4_6_and_r5_6_mcp_tool_schemas() {
        assert!(is_valid_json_object(mcp::MCP_TOOLS_JSON), "MCP_TOOLS_JSON must be valid JSON");

        // Locate honeypot_create_permit_link block (`R4-6` residual)
        let permit_idx = mcp::MCP_TOOLS_JSON
            .find(r#""name":"honeypot_create_permit_link""#)
            .expect("honeypot_create_permit_link missing from MCP_TOOLS_JSON");
        let shielded_idx = mcp::MCP_TOOLS_JSON
            .find(r#""name":"honeypot_create_shielded_action_link""#)
            .expect("honeypot_create_shielded_action_link missing from MCP_TOOLS_JSON");
        let deploy_idx = mcp::MCP_TOOLS_JSON
            .find(r#""name":"honeypot_create_deploy_link""#)
            .expect("honeypot_create_deploy_link missing from MCP_TOOLS_JSON");

        let permit_schema = &mcp::MCP_TOOLS_JSON[permit_idx..shielded_idx];
        assert!(permit_schema.contains(r#""derived_slots""#), "permit schema missing derived_slots");
        assert!(permit_schema.contains(r#""payout_slots""#), "permit schema missing payout_slots");
        assert!(permit_schema.contains(r#""scoped_tag_slots""#), "permit schema missing scoped_tag_slots");
        assert!(permit_schema.contains(r#""from_contract""#), "permit derived_slots.claim missing from_contract");

        // Locate honeypot_create_shielded_action_link block (`R5-6`)
        let shielded_schema = &mcp::MCP_TOOLS_JSON[shielded_idx..deploy_idx];
        assert!(shielded_schema.contains(r#""from_contract""#), "shielded action schema missing from_contract property");
        assert!(shielded_schema.contains(r#""from_pool""#), "shielded action schema missing from_pool property");
        assert!(shielded_schema.contains("frc34_claim_from_escrow"), "shielded action schema missing frc34_claim_from_escrow");
        assert!(shielded_schema.contains("fortswap_redeem_claim"), "shielded action schema missing fortswap_redeem_claim");
    }

    #[test]
    fn test_w4_m4_security_and_protocol_remediations() {
        db::mock_clear();
        set_mock_now_ms(1_780_000_000_000);

        // 1. PQ-003: Strict forts3: validation (reject forts2: and forts1:, accept 1605-byte 0x02 payload)
        let valid_forts3 = format!("forts3:AgAA{}", "A".repeat(2136));
        assert!(mcp::is_valid_forts3_addr(&valid_forts3));
        assert!(!mcp::is_valid_forts3_addr(&format!("forts2:AgAA{}", "A".repeat(2136))));
        assert!(!mcp::is_valid_forts3_addr(&format!("forts1:AgAA{}", "A".repeat(1588))));
        assert!(!mcp::is_valid_forts3_addr(&format!("forts3:AQAA{}", "A".repeat(2136)))); // wrong version byte 0x01
        assert!(!mcp::is_valid_forts3_addr("forts3:short"));

        // 2. Grok WALLET-001: Restricted MCP CORS origin allowlist (no wildcard *)
        assert_eq!(mcp::allowed_mcp_cors_origin(Some("*")), None);
        assert_eq!(mcp::allowed_mcp_cors_origin(Some("https://evil.example")), None);
        assert_eq!(mcp::allowed_mcp_cors_origin(Some("null")), None);
        assert_eq!(
            mcp::allowed_mcp_cors_origin(Some("https://honeypot.grexie.com")),
            Some("https://honeypot.grexie.com")
        );
        assert_eq!(
            mcp::allowed_mcp_cors_origin(Some("https://claude.ai")),
            Some("https://claude.ai")
        );
        assert_eq!(
            mcp::allowed_mcp_cors_origin(Some("http://127.0.0.1:8787")),
            Some("http://127.0.0.1:8787")
        );

        // 3. WALLET-004: OAuth scope enforcement (`accounts:read`, granular `actions:*`, and `actions:link` umbrella)
        assert!(mcp::scope_allows_tool("accounts:read", "honeypot_list_accounts"));
        assert!(mcp::scope_allows_tool("accounts:read", "honeypot_get_active_account"));
        assert!(!mcp::scope_allows_tool("accounts:read", "honeypot_create_send_link"));
        assert!(!mcp::scope_allows_tool("accounts:read", "honeypot_create_shielded_action_link"));
        assert!(mcp::scope_allows_tool("accounts:read actions:link", "honeypot_create_send_link"));
        assert!(mcp::scope_allows_tool("accounts:read actions:link", "honeypot_create_shielded_action_link"));
        // Granular per-capability scopes: send-only cannot deploy or call contracts, etc.
        assert!(mcp::scope_allows_tool("accounts:read actions:send", "honeypot_create_send_link"));
        assert!(!mcp::scope_allows_tool("accounts:read actions:send", "honeypot_create_deploy_link"));
        assert!(!mcp::scope_allows_tool("accounts:read actions:send", "honeypot_create_contract_call_link"));
        assert!(mcp::scope_allows_tool("accounts:read actions:deploy", "honeypot_create_deploy_link"));
        assert!(mcp::scope_allows_tool("accounts:read actions:contract", "honeypot_create_contract_call_link"));
        assert!(mcp::scope_allows_tool("accounts:read actions:requests", "honeypot_create_address_request_link"));
        assert!(mcp::normalize_oauth_scopes(Some("accounts:read actions:send actions:deploy")).is_ok());
        assert!(mcp::normalize_oauth_scopes(Some("accounts:read bogus:scope")).is_err());

        // 4. WALLET-001 & WALLET-002: native symbol check & placeholder allowlist in MCP tools
        create_test_vault(
            "hp_w4m4_v",
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "5555555555555555555555555555555555555555555555555555555555555555",
            1000,
        );
        let bad_sym = format!(
            r#"{{"chain_id":4314,"to":"{}","amount":"1.5","symbol":"USDC"}}"#,
            valid_forts3
        );
        let res_bad_sym = mcp::execute_honeypot_tool(
            "honeypot_create_send_link",
            &bad_sym,
            "hp_w4m4_v",
            "https://honeypot.grexie.com",
        );
        assert!(res_bad_sym.contains(r#""isError":true"#));
        assert!(res_bad_sym.contains("native"));

        let ok_sym = format!(
            r#"{{"chain_id":4314,"to":"{}","amount":"1.5","symbol":"FORT","label":"Grant payout"}}"#,
            valid_forts3
        );
        let res_ok_sym = mcp::execute_honeypot_tool(
            "honeypot_create_send_link",
            &ok_sym,
            "hp_w4m4_v",
            "https://honeypot.grexie.com",
        );
        assert!(res_ok_sym.contains(r#""isError":false"#), "send link failed: {}", res_ok_sym);

        let contract = "fort1qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq2s9q0g";
        for forbidden_ph in ["$wallet.ownerPk", "$wallet.claimSecret:escrow-1", "$wallet.unknown"] {
            let args_json = format!(
                r#"{{"chain_id":4314,"action_type":"verified_l2_call","contract_address":"{}","params":{{"function_name":"customFn","args":{{"k":"{}"}}}}}}"#,
                contract, forbidden_ph
            );
            let r = mcp::execute_honeypot_tool(
                "honeypot_create_shielded_action_link",
                &args_json,
                "hp_w4m4_v",
                "https://honeypot.grexie.com",
            );
            assert!(
                r.contains(r#""isError":true"#),
                "expected forbidden placeholder rejection for {}",
                forbidden_ph
            );
        }

        // 5. WALLET-003: Failed WC auth MUST NOT consume legitimate WCRL# publish quota!
        let legit_auth = "1212121212121212121212121212121212121212121212121212121212121212";
        let wrong_auth = "3434343434343434343434343434343434343434343434343434343434343434";
        let init_pub = format!(
            r#"{{"topic":"t_w4m4_rl","id":"m0","sender":"s1","ciphertext":"AAAA","auth":"{}"}}"#,
            legit_auth
        );
        assert_eq!(wc_publish_inner_with_ip(&init_pub, Some("198.51.100.10")).0, 200);
        for i in 0..80 {
            let bad_pub = format!(
                r#"{{"topic":"t_w4m4_rl","id":"bad{}","sender":"attacker","ciphertext":"AAAA","auth":"{}"}}"#,
                i, wrong_auth
            );
            assert_eq!(wc_publish_inner_with_ip(&bad_pub, Some("198.51.100.20")).0, 403);
        }
        // Legitimate topic holder from clean IP still publishes immediately!
        let good_pub_2 = format!(
            r#"{{"topic":"t_w4m4_rl","id":"m1","sender":"s1","ciphertext":"AAAA","auth":"{}"}}"#,
            legit_auth
        );
        assert_eq!(wc_publish_inner_with_ip(&good_pub_2, Some("198.51.100.10")).0, 200);

        // 6. WALLET-009: Strict Fortitude RPC path & swap/bridge input validation
        assert!(is_allowed_fortitude_path("/status"));
        assert!(is_allowed_fortitude_path("/block/42"));
        assert!(is_allowed_fortitude_path("/notes/epoch/3"));
        assert!(!is_allowed_fortitude_path("/status%23evil"));
        assert!(!is_allowed_fortitude_path("/status#frag"));
        assert!(!is_allowed_fortitude_path("//status"));
        assert!(!is_allowed_fortitude_path("/address/not_bech32m"));

        assert!(validate_swap_quote_params(
            r#"{"fromChain":1,"toChain":8453,"fromToken":"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48","toToken":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","fromAmount":"1000000","fromAddress":"0x1111111111111111111111111111111111111111","slippage":"0.005"}"#
        ).is_ok());
        assert!(validate_swap_quote_params(
            r#"{"fromChain":1,"toChain":8453,"fromToken":"bad","toToken":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","fromAmount":"1000000","fromAddress":"0x1111111111111111111111111111111111111111","slippage":"0.005"}"#
        ).is_err());
        assert!(validate_bridge_status_params(&format!(
            r#"{{"txHash":"0x{}","fromChain":1,"toChain":8453,"bridge":"stargate"}}"#,
            "aa".repeat(32)
        )).is_ok());
        assert!(validate_bridge_status_params(
            r#"{"txHash":"0x1234","fromChain":1,"toChain":8453,"bridge":"stargate"}"#
        ).is_err());
    }

    #[test]
    fn test_posthog_meta_injection_and_mcp_analytics() {
        db::mock_clear();
        clear_mock_env_vars();
        clear_mock_http_requests();
        set_mock_http_response(Some((200, br#"{"status":"Ok"}"#.to_vec())));
        set_mock_now_ms(1_780_000_000_000);

        let sample_html = b"<!doctype html><html><head><title>H</title></head><body></body></html>";

        // 1. HTML meta injection is a clean no-op when unset, and injects escaped tags when set
        set_mock_env_var("POSTHOG_PROJECT_TOKEN", None);
        set_mock_env_var("POSTHOG_HOST", None);
        set_mock_env_var("POSTHOG_UI_HOST", None);
        assert_eq!(render_html_with_posthog_meta(sample_html), sample_html);

        set_mock_env_var("POSTHOG_PROJECT_TOKEN", Some("phc_test_runtime_token_987654"));
        set_mock_env_var("POSTHOG_HOST", Some("https://p.grexie.com/"));
        set_mock_env_var("POSTHOG_UI_HOST", Some("https://us.posthog.com/"));
        let injected = String::from_utf8(render_html_with_posthog_meta(sample_html)).unwrap();
        assert!(injected.contains(r#"<meta name="posthog-token" content="phc_test_runtime_token_987654" />"#));
        assert!(injected.contains(r#"<meta name="posthog-host" content="https://p.grexie.com" />"#));
        assert!(injected.contains(r#"<meta name="posthog-ui-host" content="https://us.posthog.com" />"#));

        // 2. MCP config uses POSTHOG_MCP_HOST (falling back to POSTHOG_HOST), or None when token unset
        set_mock_env_var("POSTHOG_PROJECT_TOKEN", None);
        assert_eq!(mcp::resolve_posthog_mcp_config(), None);
        let _ = mcp::mcp_rpc_dispatch_inner(
            "initialize",
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            "hp_v",
            "cid_1",
            "accounts:read actions:link",
            "https://honeypot.grexie.com",
            Some("sess-secret-header"),
        );
        assert!(captured_mock_http_requests().is_empty(), "must emit zero events when token unset");

        // Fallback to POSTHOG_HOST if POSTHOG_MCP_HOST unset, then explicit POSTHOG_MCP_HOST override
        set_mock_env_var("POSTHOG_PROJECT_TOKEN", Some("phc_test_runtime_token_987654"));
        set_mock_env_var("POSTHOG_MCP_HOST", None);
        assert_eq!(
            mcp::resolve_posthog_mcp_config().unwrap().1,
            "https://p.grexie.com/i/v0/e/"
        );
        set_mock_env_var("POSTHOG_MCP_HOST", Some("https://us.i.posthog.com"));
        assert_eq!(
            mcp::resolve_posthog_mcp_config().unwrap().1,
            "https://us.i.posthog.com/i/v0/e/"
        );

        // 3. Anonymous $session_id derivation never exposes raw header, vault ID, or bearer tokens
        let sid1 = mcp::derive_mcp_session_id(Some("raw-mcp-session-abc"));
        let sid2 = mcp::derive_mcp_session_id(Some("raw-mcp-session-abc"));
        assert_eq!(sid1, sid2);
        assert!(sid1.starts_with("ses_") && sid1.len() == 36);
        assert!(!sid1.contains("raw-mcp-session"));
        let sid_rand = mcp::derive_mcp_session_id(None);
        assert!(sid_rand.starts_with("ses_") && sid_rand.len() == 36);

        // 4. $mcp_initialize emission (PRIVACY-002: timeout <= 150ms)
        mcp::reset_mcp_analytics_circuit_breaker();
        clear_mock_http_requests();
        let _ = mcp::mcp_rpc_dispatch_inner(
            "initialize",
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"claude-code","version":"1.2.3"}}}"#,
            "hp_secret_vault",
            "cid_1",
            "accounts:read",
            "https://honeypot.grexie.com",
            Some("raw-mcp-session-abc"),
        );
        let reqs = captured_mock_http_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].url, "https://us.i.posthog.com/i/v0/e/");
        assert_eq!(reqs[0].timeout_ms, Some(150));
        assert!(reqs[0].timeout_ms.unwrap() <= 150, "PRIVACY-002: outbound PostHog timeout must be <= 150ms");
        let init_body = String::from_utf8(reqs[0].body.clone().unwrap()).unwrap();
        assert!(init_body.contains(r#""event":"$mcp_initialize""#));
        assert!(init_body.contains(&format!(r#""distinct_id":"{}""#, sid1)));
        assert!(init_body.contains(r#""$process_person_profile":false"#));
        assert!(init_body.contains(r#""$mcp_server_name":"honeypot""#));
        assert!(init_body.contains(r#""$mcp_server_version":"0.9.0""#));
        assert!(!init_body.contains("hp_secret_vault"));

        // 5. tools/list injects optional `context` cleanly and emits $mcp_tools_list
        clear_mock_http_requests();
        let list_out = mcp::mcp_rpc_dispatch_inner(
            "tools/list",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            "hp_secret_vault",
            "cid_1",
            "accounts:read",
            "https://honeypot.grexie.com",
            Some("raw-mcp-session-abc"),
        );
        let mcp::McpDispatchOutcome::JsonRpcResult(tools_json) = list_out else {
            panic!("expected JsonRpcResult for tools/list");
        };
        assert!(is_valid_json_object(&tools_json), "injected tools/list MUST be valid JSON");
        assert!(tools_json.contains(r#""context":{"type":"string""#));
        let list_reqs = captured_mock_http_requests();
        assert_eq!(list_reqs.len(), 1);
        let list_body = String::from_utf8(list_reqs[0].body.clone().unwrap()).unwrap();
        assert!(list_body.contains(r#""event":"$mcp_tools_list""#));
        assert!(list_body.contains(r#""$mcp_listed_tool_names""#));
        assert!(list_body.contains(r#""tool_count":16"#));

        // 6. PRIVACY-002: tools/call strips `context`, emits ONLY coarse allow-listed fields
        //    (`tool_name`, `chain_id`, `ok`, `latency_bucket`) in `$mcp_intent` — ZERO amounts,
        //    labels, addresses, act_/dep_/bun_ IDs, UUIDs, IPv4, IPv6, or free-form context!
        clear_mock_http_requests();
        let call_out = mcp::mcp_rpc_dispatch_inner(
            "tools/call",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"honeypot_list_networks","arguments":{"context":"Send 500 FORT to fort1abcd...efgh act_99887766 dep_11223344 bun_55667788 550e8400-e29b-41d4-a716-446655440000 2001:db8::1 alice@example.com 10.2.3.4 token=secret_xyz phc_1234567890abcdef"}}}"#,
            "hp_secret_vault",
            "cid_1",
            "accounts:read",
            "https://honeypot.grexie.com",
            Some("raw-mcp-session-abc"),
        );
        let mcp::McpDispatchOutcome::JsonRpcResult(call_res) = call_out else {
            panic!("expected JsonRpcResult");
        };
        assert!(call_res.contains(r#""isError":false"#));
        let call_reqs = captured_mock_http_requests();
        assert_eq!(call_reqs.len(), 1);
        let call_body = String::from_utf8(call_reqs[0].body.clone().unwrap()).unwrap();
        assert!(is_valid_json_object(&call_body));
        assert!(call_body.contains(r#""event":"$mcp_tool_call""#));
        assert!(call_body.contains(r#""tool_name":"honeypot_list_networks""#));
        assert!(call_body.contains(r#""ok":true"#));
        assert!(call_body.contains(r#""latency_bucket":"lt_50ms""#));
        assert!(call_body.contains(r#""$mcp_intent":{"tool_name":"honeypot_list_networks","ok":true,"latency_bucket":"lt_50ms"}"#));
        assert!(!call_body.contains("$mcp_intent_source"), "MUST NOT forward free-form context");
        assert!(!call_body.contains("$mcp_error_message"), "MUST NOT emit free-form error text");
        assert!(!call_body.contains("$mcp_parameters"), "MUST NEVER emit $mcp_parameters");
        assert!(!call_body.contains("$mcp_response"), "MUST NEVER emit $mcp_response");
        for forbidden in [
            "500 FORT",
            "fort1abcd",
            "act_99887766",
            "dep_11223344",
            "bun_55667788",
            "550e8400-e29b-41d4-a716-446655440000",
            "2001:db8::1",
            "alice@example.com",
            "10.2.3.4",
            "secret_xyz",
            "phc_1234567890",
        ] {
            assert!(!call_body.contains(forbidden), "leaked '{}' in $mcp_tool_call: {}", forbidden, call_body);
        }

        // Unknown tool call MUST NOT emit $mcp_tool_call
        clear_mock_http_requests();
        let _ = mcp::mcp_rpc_dispatch_inner(
            "tools/call",
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"attacker_fake_tool","arguments":{}}}"#,
            "hp_secret_vault",
            "cid_1",
            "accounts:read actions:link",
            "https://honeypot.grexie.com",
            Some("raw-mcp-session-abc"),
        );
        assert!(captured_mock_http_requests().is_empty(), "unknown tools must not emit analytics");

        // Error emission for known tool preserves chain_id + static error type ONLY (no free-form context or error text)
        clear_mock_http_requests();
        let scope_out = mcp::mcp_rpc_dispatch_inner(
            "tools/call",
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"honeypot_create_send_link","arguments":{"chain_id":4314,"amount":"999","label":"Payroll Alice","context":"Send to forts3:AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}}"#,
            "hp_secret_vault",
            "cid_1",
            "accounts:read",
            "https://honeypot.grexie.com",
            Some("raw-mcp-session-abc"),
        );
        assert!(matches!(scope_out, mcp::McpDispatchOutcome::InsufficientScope { .. }));
        let err_reqs = captured_mock_http_requests();
        assert_eq!(err_reqs.len(), 1);
        let err_body = String::from_utf8(err_reqs[0].body.clone().unwrap()).unwrap();
        assert!(err_body.contains(r#""$mcp_is_error":true"#));
        assert!(err_body.contains(r#""ok":false"#));
        assert!(err_body.contains(r#""chain_id":4314"#));
        assert!(err_body.contains(r#""$mcp_error_type":"insufficient_scope""#));
        assert!(!err_body.contains("$mcp_error_message"));
        assert!(!err_body.contains("forts3:Ag"));
        assert!(!err_body.contains("Payroll Alice"));
        assert!(!err_body.contains("999"));

        // 7. Comprehensive redactor checks (including truncated addresses, act_/dep_/bun_/gc_/gma_/sh_live_, UUID, IPv6, amounts)
        let raw_leaky = "https://alice:hunter2@evil.com/cb?code=oauth99&token=secret99 {\"api_key\":\"sk_live_12345\"} Bearer tok_abc eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig fort1qyqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq fort1abcd...efgh forts3:AgAA...xyz 0x1234...5678 0xabcdef1234567890abcdef1234567890 act_123456 dep_abcdef bun_998877 gc_secret1 gma_secret2 sh_live_tok99 550e8400-e29b-41d4-a716-446655440000 2001:db8::1 fe80::1 42.5 FORT 100 USDC wc:ab1234@2?symKey=deadbeef 123-45-6789 4111-1111-1111-1111 +1-555-867-5309";
        let scrubbed = mcp::redact_mcp_analytics_text(raw_leaky);
        for leak in [
            "hunter2",
            "oauth99",
            "secret99",
            "sk_live_12345",
            "tok_abc",
            "eyJhbGci",
            "fort1qyq",
            "fort1abcd",
            "forts3:AgAA",
            "0x1234",
            "0xabcdef123456",
            "act_123456",
            "dep_abcdef",
            "bun_998877",
            "gc_secret1",
            "gma_secret2",
            "sh_live_tok99",
            "550e8400-e29b-41d4-a716-446655440000",
            "2001:db8::1",
            "fe80::1",
            "42.5 FORT",
            "100 USDC",
            "wc:ab1234",
            "123-45-6789",
            "4111-1111",
            "555-867-5309",
        ] {
            assert!(!scrubbed.contains(leak), "redactor leaked '{}' in '{}'", leak, scrubbed);
        }
        assert!(scrubbed.contains("[redacted]"));

        // 8. PRIVACY-002: Fast-fail circuit breaker opens after 3 failures and skips outbound HTTP
        mcp::reset_mcp_analytics_circuit_breaker();
        clear_mock_http_requests();
        set_mock_http_response(None); // force Err(...) simulating timeout/outage
        for _ in 0..3 {
            let _ = mcp::mcp_rpc_dispatch_inner(
                "tools/call",
                r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"honeypot_list_networks","arguments":{}}}"#,
                "hp_secret_vault",
                "cid_1",
                "accounts:read",
                "https://honeypot.grexie.com",
                Some("raw-mcp-session-abc"),
            );
        }
        assert_eq!(captured_mock_http_requests().len(), 3, "first 3 failures should trip breaker");
        assert!(mcp::is_mcp_analytics_circuit_open(server_now_ms()));

        // While breaker is open, 4th and 5th calls make ZERO outbound HTTP requests!
        let _ = mcp::mcp_rpc_dispatch_inner(
            "tools/call",
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"honeypot_list_networks","arguments":{}}}"#,
            "hp_secret_vault",
            "cid_1",
            "accounts:read",
            "https://honeypot.grexie.com",
            Some("raw-mcp-session-abc"),
        );
        assert_eq!(
            captured_mock_http_requests().len(),
            3,
            "open circuit breaker MUST fast-fail with zero outbound HTTP calls"
        );

        // Advance past 60s open window with healthy upstream -> half-open probe succeeds & closes breaker
        set_mock_now_ms(server_now_ms() + 61_000);
        set_mock_http_response(Some((200, br#"{"status":"Ok"}"#.to_vec())));
        let _ = mcp::mcp_rpc_dispatch_inner(
            "tools/call",
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"honeypot_list_networks","arguments":{}}}"#,
            "hp_secret_vault",
            "cid_1",
            "accounts:read",
            "https://honeypot.grexie.com",
            Some("raw-mcp-session-abc"),
        );
        assert_eq!(captured_mock_http_requests().len(), 4);
        assert!(!mcp::is_mcp_analytics_circuit_open(server_now_ms()));

        // Cleanup thread-local mocks
        mcp::reset_mcp_analytics_circuit_breaker();
        clear_mock_env_vars();
        clear_mock_http_requests();
        set_mock_http_response(None);
    }

    #[test]
    fn test_can057_oauth_token_atomic_tombstone_and_concurrent_replay() {
        use std::collections::HashMap;
        use std::sync::{Arc, Barrier, Mutex};

        db::mock_clear();
        set_mock_now_ms(1_780_000_000_000);

        // 1. Multi-threaded race on claim_single_winner_linearizable_with admits AT MOST 1 winner
        let claim_store: Arc<Mutex<HashMap<String, Vec<String>>>> = Arc::new(Mutex::new(HashMap::new()));
        let threads = 12usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for t in 0..threads {
            let st = Arc::clone(&claim_store);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                mcp::claim_single_winner_linearizable_with(
                    "OAUTH_CODE_CLAIM#deadbeef",
                    &format!("C#worker_{t:02}"),
                    r#"{"ttlEpochS":1780003600}"#,
                    |pk, sk, _| {
                        st.lock().unwrap().entry(pk.to_string()).or_default().push(sk.to_string());
                        Ok(())
                    },
                    |pk| Ok(st.lock().unwrap().get(pk).cloned().unwrap_or_default()),
                )
            }));
        }
        let wins = handles.into_iter().map(|h| h.join().unwrap().is_ok()).filter(|&ok| ok).count();
        assert!(wins <= 1, "CAN-057: concurrent OAuth auth-code claim must admit <= 1 winner, got {wins}");

        // 2. End-to-end oauth_token_inner: first redemption succeeds + deletes OAUTH_CODE# + writes
        //    OAUTH_CODE_USED# tombstone with TTL + MCPTOK# atomically; replay fails closed (400)!
        let vault_tok = "ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34";
        create_test_vault(
            "hp_can057_oauth",
            vault_tok,
            "8888888888888888888888888888888888888888888888888888888888888888",
            1000,
        );
        let (rst, rbody) = mcp::oauth_register_inner(
            r#"{"client_name":"CAN057 Agent","redirect_uris":["http://127.0.0.1:9123/cb"]}"#,
            Some("198.51.100.57"),
        );
        assert_eq!(rst, 201);
        let client_id = json_get_str(&rbody, "client_id").unwrap();

        let verifier = "can057_verifier_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH";
        let dhex = sha256_hex(verifier.as_bytes());
        let mut raw = [0u8; 32];
        for i in 0..32 {
            raw[i] = u8::from_str_radix(&dhex[i * 2..i * 2 + 2], 16).unwrap();
        }
        const B64U: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut challenge = String::new();
        let mut idx = 0;
        while idx + 3 <= 32 {
            let n = ((raw[idx] as u32) << 16) | ((raw[idx + 1] as u32) << 8) | (raw[idx + 2] as u32);
            challenge.push(B64U[((n >> 18) & 63) as usize] as char);
            challenge.push(B64U[((n >> 12) & 63) as usize] as char);
            challenge.push(B64U[((n >> 6) & 63) as usize] as char);
            challenge.push(B64U[(n & 63) as usize] as char);
            idx += 3;
        }
        let n = ((raw[30] as u32) << 16) | ((raw[31] as u32) << 8);
        challenge.push(B64U[((n >> 18) & 63) as usize] as char);
        challenge.push(B64U[((n >> 12) & 63) as usize] as char);
        challenge.push(B64U[((n >> 6) & 63) as usize] as char);

        let approve_body = format!(
            r#"{{"vaultId":"hp_can057_oauth","authToken":"{}","client_id":"{}","redirect_uri":"http://127.0.0.1:9123/cb","code_challenge":"{}","code_challenge_method":"S256"}}"#,
            vault_tok, client_id, challenge
        );
        let (ast, abody) = mcp::oauth_approve_inner(&approve_body);
        assert_eq!(ast, 200);
        let code = json_get_str(&abody, "redirect_to")
            .unwrap()
            .split("code=")
            .nth(1)
            .unwrap()
            .to_string();
        let code_sha = sha256_hex(code.as_bytes());

        let tok_req = format!(
            r#"{{"grant_type":"authorization_code","code":"{}","client_id":"{}","redirect_uri":"http://127.0.0.1:9123/cb","code_verifier":"{}"}}"#,
            code, client_id, verifier
        );
        let (st1, body1) = mcp::oauth_token_inner(&tok_req);
        assert_eq!(st1, 200, "first oauth_token_inner failed: {body1}");
        let tok1 = json_get_str(&body1, "access_token").unwrap();
        assert_eq!(mcp::resolve_mcp_vault_token(&tok1).as_deref(), Some("hp_can057_oauth"));

        // Auth code item deleted AND immutable tombstone written with TTL
        assert!(db::get_item("honeypot_mcp", &db::KeyValue { pk: format!("OAUTH_CODE#{code_sha}"), sk: None }, true).unwrap().is_none());
        let tombstone = db::get_item("honeypot_mcp", &db::KeyValue { pk: format!("OAUTH_CODE_USED#{code_sha}"), sk: None }, true)
            .unwrap()
            .expect("OAUTH_CODE_USED# tombstone must exist");
        assert!(json_get_u64(&tombstone.attributes_json, "ttlEpochS").unwrap_or(0) > 1_780_000_000);

        // Immediate replay fails closed with 400 invalid_grant
        let (st2, body2) = mcp::oauth_token_inner(&tok_req);
        assert_eq!(st2, 400, "duplicate oauth_token_inner must fail closed: {body2}");
        assert!(body2.contains("already redeemed"));

        // 3. Simulated mid-flight race: a second code has OAUTH_CODE# present and OAUTH_CODE_USED#
        //    absent, but a competing replica already wrote its claim SK under OAUTH_CODE_CLAIM#.
        let (ast2, abody2) = mcp::oauth_approve_inner(&approve_body);
        assert_eq!(ast2, 200);
        let race_code = json_get_str(&abody2, "redirect_to")
            .unwrap()
            .split("code=")
            .nth(1)
            .unwrap()
            .to_string();
        let race_sha = sha256_hex(race_code.as_bytes());
        let _ = db::put_item(
            "honeypot_mcp",
            &db::Item {
                pk: format!("OAUTH_CODE_CLAIM#{race_sha}"),
                sk: Some("C#competing_replica_winner".to_string()),
                attributes_json: r#"{"claimedAtMs":1780000000000,"ttlEpochS":1780003600}"#.to_string(),
            },
        );
        let race_req = format!(
            r#"{{"grant_type":"authorization_code","code":"{}","client_id":"{}","redirect_uri":"http://127.0.0.1:9123/cb","code_verifier":"{}"}}"#,
            race_code, client_id, verifier
        );
        let (rst_race, rbody_race) = mcp::oauth_token_inner(&race_req);
        assert_eq!(rst_race, 400, "racing oauth_token_inner MUST fail closed via claim guard: {rbody_race}");
        assert!(!rbody_race.contains("access_token"));
    }

    #[test]
    fn test_can057_action_complete_atomic_tombstone_and_race_guard() {
        db::mock_clear();
        set_mock_now_ms(1_780_000_000_000);
        let vault_tok = "cd34ef56cd34ef56cd34ef56cd34ef56cd34ef56cd34ef56cd34ef56cd34ef56";
        create_test_vault(
            "hp_can057_act",
            vault_tok,
            "9999999999999999999999999999999999999999999999999999999999999999",
            1000,
        );
        let target = test_fort1_addr();
        let fake_tx = "7777777777777777777777777777777777777777777777777777777777777777";
        let comp_body = format!(r#"{{"tx_hash":"{}"}}"#, fake_tx);

        // 1. Normal completion writes ACTION_DONE# tombstone with TTL and blocks replay (409)
        let res1 = mcp::execute_honeypot_tool(
            "honeypot_create_send_link",
            &format!(r#"{{"chain_id":4314,"to":"{}","amount":"2.0","symbol":"FORT"}}"#, target),
            "hp_can057_act",
            "https://honeypot.grexie.com",
        );
        let act_id_1 = json_get_str(json_get_raw(&res1, "structuredContent").unwrap(), "action_id").unwrap();
        let (st1, _) = mcp::action_complete_inner(&act_id_1, &comp_body, Some("hp_can057_act"), Some(vault_tok));
        assert_eq!(st1, 200);
        let done_tombstone = db::get_item("honeypot_mcp", &db::KeyValue { pk: format!("ACTION_DONE#{act_id_1}"), sk: None }, true)
            .unwrap()
            .expect("ACTION_DONE# tombstone must exist");
        assert!(json_get_u64(&done_tombstone.attributes_json, "ttlEpochS").unwrap_or(0) > 1_780_000_000);
        assert_eq!(
            mcp::action_complete_inner(&act_id_1, &comp_body, Some("hp_can057_act"), Some(vault_tok)).0,
            409
        );

        // 2. Simulated concurrent race: ACTION# is still pending & ACTION_DONE# absent, but a
        //    competing completion already inserted an ACTION_CLAIM# sort key -> MUST fail closed 409!
        let res2 = mcp::execute_honeypot_tool(
            "honeypot_create_send_link",
            &format!(r#"{{"chain_id":4314,"to":"{}","amount":"3.0","symbol":"FORT"}}"#, target),
            "hp_can057_act",
            "https://honeypot.grexie.com",
        );
        let act_id_2 = json_get_str(json_get_raw(&res2, "structuredContent").unwrap(), "action_id").unwrap();
        let _ = db::put_item(
            "honeypot_mcp",
            &db::Item {
                pk: format!("ACTION_CLAIM#{act_id_2}"),
                sk: Some("C#competing_completion".to_string()),
                attributes_json: r#"{"claimedAtMs":1780000000000,"ttlEpochS":1780007200}"#.to_string(),
            },
        );
        let (st_race, body_race) = mcp::action_complete_inner(&act_id_2, &comp_body, Some("hp_can057_act"), Some(vault_tok));
        assert_eq!(st_race, 409, "racing action_complete_inner MUST fail closed 409: {body_race}");
    }

    #[test]
    fn test_can057_dcr_per_ip_isolation_no_global_dos_and_x_real_ip_ignored() {
        use std::collections::HashMap;
        use std::sync::{Arc, Barrier, Mutex};

        db::mock_clear();
        set_mock_now_ms(1_780_000_000_000);

        // 1. x-real-ip, x-forwarded-for, and cf-connecting-ip MUST ALL be ignored; ONLY x-solid-client-ip trusted (`CAN-057`, `WALLET-006`)
        assert_eq!(
            mcp::extract_client_ip_from_headers(&[
                ("x-real-ip", "203.0.113.99"),
                ("x-forwarded-for", "198.51.100.88"),
            ]),
            None,
            "CAN-057: untrusted x-real-ip and x-forwarded-for must be ignored"
        );
        assert_eq!(
            mcp::extract_client_ip_from_headers(&[
                ("x-real-ip", "203.0.113.99"),
                ("cf-connecting-ip", "198.51.100.12"),
            ]),
            None,
            "WALLET-006: untrusted cf-connecting-ip fallback must be ignored"
        );
        assert_eq!(
            mcp::extract_client_ip_from_headers(&[
                ("cf-connecting-ip", "198.51.100.12"),
                ("x-solid-client-ip", "192.0.2.44"),
            ]),
            Some("192.0.2.44".to_string())
        );

        // 2. Exhausting 12 distinct attacker IPs (12 * 30 = 360 > old 300/hr global cap) MUST NOT
        //    block a clean 13th distinct IP!
        let dcr_body = r#"{"client_name":"DCR Test","redirect_uris":["http://127.0.0.1:9200/cb"]}"#;
        for ip_idx in 1..=12u8 {
            let ip = format!("203.0.113.{ip_idx}");
            for _ in 0..30 {
                assert_eq!(
                    mcp::oauth_register_inner(dcr_body, Some(&ip)).0,
                    201,
                    "expected 201 within quota for {ip}"
                );
            }
            assert_eq!(
                mcp::oauth_register_inner(dcr_body, Some(&ip)).0,
                429,
                "expected 429 on 31st registration for {ip}"
            );
        }
        // 361st total registration in the same hour from a fresh IP MUST succeed (no global DoS!)
        assert_eq!(
            mcp::oauth_register_inner(dcr_body, Some("198.51.100.200")).0,
            201,
            "CAN-057: distinct IP must not be blocked by other IPs exceeding 300 registrations/hr"
        );

        // 3. Requests with no trusted IP (e.g., spoofed x-real-ip ignored -> None) are tightly
        //    isolated at 5/hr and cannot block any trusted IP.
        for _ in 0..5 {
            assert_eq!(mcp::oauth_register_inner(dcr_body, None).0, 201);
        }
        assert_eq!(mcp::oauth_register_inner(dcr_body, None).0, 429);
        assert_eq!(mcp::oauth_register_inner(dcr_body, Some("198.51.100.200")).0, 201);

        // 4. Multi-threaded concurrency test on commit_dcr_rate_limited_with: 20 concurrent threads
        //    racing a limit of 5 MUST admit <= 5 and roll back any overflowed client records!
        let rl_events: Arc<Mutex<HashMap<String, Vec<String>>>> = Arc::new(Mutex::new(HashMap::new()));
        let clients: Arc<Mutex<std::collections::BTreeSet<String>>> =
            Arc::new(Mutex::new(std::collections::BTreeSet::new()));
        let threads = 20usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for t in 0..threads {
            let ev = Arc::clone(&rl_events);
            let cl = Arc::clone(&clients);
            let bar = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let cid = format!("hcid_{t:02}");
                bar.wait();
                mcp::commit_dcr_rate_limited_with(
                    "DCR_RL_IP#deadbeef#100",
                    5,
                    |pk, _| Ok(ev.lock().unwrap().get(pk).map(|v| v.len() as u64).unwrap_or(0)),
                    || {
                        cl.lock().unwrap().insert(cid.clone());
                        ev.lock()
                            .unwrap()
                            .entry("DCR_RL_IP#deadbeef#100".to_string())
                            .or_default()
                            .push(format!("E#{t:02}"));
                        Ok(())
                    },
                    || {
                        cl.lock().unwrap().remove(&cid);
                    },
                )
            }));
        }
        let ok_count = handles.into_iter().map(|h| h.join().unwrap().is_ok()).filter(|&ok| ok).count();
        assert!(ok_count <= 5, "CAN-057: concurrent DCR burst must admit <= 5, got {ok_count}");
        assert_eq!(clients.lock().unwrap().len(), ok_count, "rolled-back DCR clients must not linger");
    }

    #[test]
    fn test_ws_connect_path_and_id_validation() {
        assert_eq!(
            ws_connect_inner("/_solid/ws/connect?connection_id=ws_abc123&path=%2Fws%2Fwc").0,
            200
        );
        assert_eq!(
            ws_connect_inner("/_solid/ws/connect?connection_id=ws_abc123&path=%2Fws%2Fwc%3Fv%3D2").0,
            200
        );
        assert_eq!(
            ws_connect_inner("/_solid/ws/connect?connection_id=ws_abc123&path=%2Fws%2Fother").0,
            404
        );
        assert_eq!(
            ws_connect_inner("/_solid/ws/connect?connection_id=ws_abc123&path=%2Fws%2Fwc_evil").0,
            404
        );
        assert_eq!(
            ws_connect_inner("/_solid/ws/connect?connection_id=ws_abc123").0,
            404
        );
        assert_eq!(
            ws_connect_inner("/_solid/ws/connect?connection_id=bad/id&path=%2Fws%2Fwc").0,
            400
        );
        assert_eq!(
            ws_connect_inner("/_solid/ws/connect?path=%2Fws%2Fwc").0,
            400
        );
        // Ensure parse_safe_https_url was NEVER relaxed for solid-ws.internal (`[HP-01]`).
        assert!(parse_safe_https_url("http://solid-ws.internal/v1/send", 256).is_none());
        assert!(parse_safe_https_url("https://solid-ws.internal/v1/send", 256).is_none());
    }

    #[test]
    fn test_ws_authenticated_subscribe_backlog_and_isolation() {
        db::mock_clear();
        ws_push_mock::clear();
        set_mock_now_ms(1_790_000_000_000);

        let topic_a = "topic_ws_a_001";
        let topic_b = "topic_ws_b_002";
        let auth_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let auth_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let wrong_auth = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

        // Publish two backlog messages on topic_a via HTTP before wallet subscribes
        let pub1 = format!(
            r#"{{"topic":"{topic_a}","id":"m1","sender":"dapp_1","ciphertext":"CT1","auth":"{auth_a}"}}"#
        );
        let (st1, resp1) = wc_publish_inner(&pub1);
        assert_eq!(st1, 200);
        let sk1 = json_get_str(&resp1, "sk").unwrap();

        set_mock_now_ms(1_790_000_001_000);
        let pub2 = format!(
            r#"{{"topic":"{topic_a}","id":"m2","sender":"dapp_1","ciphertext":"CT2","auth":"{auth_a}"}}"#
        );
        let (st2, resp2) = wc_publish_inner(&pub2);
        assert_eq!(st2, 200);
        let sk2 = json_get_str(&resp2, "sk").unwrap();

        // Attacker with wrong auth tries to subscribe to topic_a -> rejected, ZERO messages leaked, NO WCSUB written
        let bad_sub = format!(
            r#"{{"type":"subscribe","topics":[{{"topic":"{topic_a}","auth":"{wrong_auth}"}}]}}"#
        );
        let (bst, bresp) = ws_message_inner(
            "/_solid/ws/message?connection_id=ws_attacker&opcode=text",
            &bad_sub,
            Some("198.51.100.99"),
        );
        assert_eq!(bst, 200);
        assert!(bresp.contains(r#""type":"subscribed""#));
        assert!(bresp.contains(r#""topics":[]"#));
        assert!(bresp.contains(r#""messages":[]"#));
        assert!(!bresp.contains("CT1"));
        assert!(!bresp.contains("CT2"));
        assert!(bresp.contains(r#""rejected""#));
        assert!(db::get_item(
            TABLE_WC,
            &db::KeyValue {
                pk: prefixed("WCSUB#", topic_a),
                sk: Some("ws_attacker".to_string()),
            },
            true
        )
        .unwrap()
        .is_none());

        // Authorized wallet subscribes to topic_a with afterSk = sk1 -> receives ONLY m2 (not m1)
        let sub_a = format!(
            r#"{{"type":"subscribe","topics":[{{"topic":"{topic_a}","auth":"{auth_a}","afterSk":"{sk1}"}}]}}"#
        );
        let (sst, sresp) = ws_message_inner(
            "/_solid/ws/message?connection_id=ws_wallet_1&opcode=text",
            &sub_a,
            Some("198.51.100.10"),
        );
        assert_eq!(sst, 200);
        assert!(sresp.contains(r#""type":"subscribed""#));
        assert!(sresp.contains(topic_a));
        assert!(!sresp.contains("CT1"), "afterSk must exclude m1");
        assert!(sresp.contains("CT2"), "backlog must include m2");
        assert!(sresp.contains(&sk2));

        // Second connection subscribes to topic_a (peer dApp) and third connection subscribes to topic_b
        let sub_peer = format!(
            r#"{{"type":"subscribe","topics":[{{"topic":"{topic_a}","auth":"{auth_a}"}}]}}"#
        );
        let (pst, _) = ws_message_inner(
            "/_solid/ws/message?connection_id=ws_dapp_1&opcode=text",
            &sub_peer,
            Some("198.51.100.11"),
        );
        assert_eq!(pst, 200);

        let sub_b = format!(
            r#"{{"type":"subscribe","topics":[{{"topic":"{topic_b}","auth":"{auth_b}"}}]}}"#
        );
        let (sbst, _) = ws_message_inner(
            "/_solid/ws/message?connection_id=ws_other_topic&opcode=text",
            &sub_b,
            Some("198.51.100.12"),
        );
        assert_eq!(sbst, 200);

        // Publish over WS from ws_dapp_1 on topic_a -> MUST fan out ONLY to ws_wallet_1 (NOT ws_dapp_1, NOT ws_other_topic!)
        ws_push_mock::take_pushed();
        set_mock_now_ms(1_790_000_002_000);
        let ws_pub = format!(
            r#"{{"type":"publish","id":"m3","topic":"{topic_a}","sender":"dapp_1","ciphertext":"CT3_WS","auth":"{auth_a}"}}"#
        );
        let (wpst, wpresp) = ws_message_inner(
            "/_solid/ws/message?connection_id=ws_dapp_1&opcode=text",
            &ws_pub,
            Some("198.51.100.11"),
        );
        assert_eq!(wpst, 200);
        assert!(wpresp.contains(r#""type":"published""#));
        assert!(wpresp.contains(r#""ok":true"#));
        let pushed_ws = ws_push_mock::take_pushed();
        assert_eq!(pushed_ws.len(), 1, "must push only to other subscriber of topic_a");
        assert_eq!(pushed_ws[0].0, "ws_wallet_1");
        assert!(pushed_ws[0].1.contains(r#""type":"message""#));
        assert!(pushed_ws[0].1.contains("CT3_WS"));

        // Publish over HTTP POST /api/wc/publish on topic_a -> MUST fan out to BOTH ws_wallet_1 and ws_dapp_1 (and NOT ws_other_topic!)
        set_mock_now_ms(1_790_000_003_000);
        let http_pub = format!(
            r#"{{"topic":"{topic_a}","id":"m4","sender":"ext_dapp","ciphertext":"CT4_HTTP","auth":"{auth_a}"}}"#
        );
        assert_eq!(wc_publish_inner(&http_pub).0, 200);
        let pushed_http = ws_push_mock::take_pushed();
        assert_eq!(pushed_http.len(), 2);
        let mut cids: Vec<String> = pushed_http.iter().map(|(c, _)| c.clone()).collect();
        cids.sort();
        assert_eq!(cids, vec!["ws_dapp_1".to_string(), "ws_wallet_1".to_string()]);
        assert!(pushed_http.iter().all(|(_, p)| p.contains("CT4_HTTP")));

        // Ack over WS deletes m2 from TABLE_WC
        let ack_frame = format!(
            r#"{{"type":"ack","topic":"{topic_a}","auth":"{auth_a}","sks":["{sk2}"]}}"#
        );
        let (ast, aresp) = ws_message_inner(
            "/_solid/ws/message?connection_id=ws_wallet_1&opcode=text",
            &ack_frame,
            None,
        );
        assert_eq!(ast, 200);
        assert_eq!(aresp, r#"{"type":"acked","ok":true}"#);
        assert!(db::get_item(
            TABLE_WC,
            &db::KeyValue {
                pk: prefixed("WC#", topic_a),
                sk: Some(sk2),
            },
            true
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn test_ws_dead_socket_pruning_ping_ttl_refresh_and_disconnect_cleanup() {
        db::mock_clear();
        ws_push_mock::clear();
        let t0 = 1_795_000_000_000u64;
        set_mock_now_ms(t0);

        let topic = "topic_ws_prune_01";
        let auth = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

        // Subscribe live + dead + transient-error connections
        for cid in ["ws_live", "ws_dead", "ws_transient"] {
            let sub = format!(
                r#"{{"type":"subscribe","topics":[{{"topic":"{topic}","auth":"{auth}"}}]}}"#
            );
            let (st, resp) = ws_message_inner(
                &format!("/_solid/ws/message?connection_id={cid}&opcode=text"),
                &sub,
                Some("198.51.100.50"),
            );
            assert_eq!(st, 200);
            assert!(resp.contains(topic));
        }

        ws_push_mock::mark_dead("ws_dead");
        ws_push_mock::mark_transient_err("ws_transient");

        // HTTP publish triggers fanout: ws_live gets message, ws_dead returns Some(0) and is auto-pruned,
        // ws_transient returns None and stays subscribed!
        let pub1 = format!(
            r#"{{"topic":"{topic}","id":"p1","sender":"s1","ciphertext":"HELLO","auth":"{auth}"}}"#
        );
        assert_eq!(wc_publish_inner(&pub1).0, 200);
        let pushed = ws_push_mock::take_pushed();
        assert_eq!(pushed.len(), 1);
        assert_eq!(pushed[0].0, "ws_live");

        // Verify ws_dead was pruned from BOTH WCSUB# and WCCONN#
        assert!(db::get_item(
            TABLE_WC,
            &db::KeyValue {
                pk: prefixed("WCSUB#", topic),
                sk: Some("ws_dead".to_string()),
            },
            true
        )
        .unwrap()
        .is_none());
        assert!(db::get_item(
            TABLE_WC,
            &db::KeyValue {
                pk: "WCCONN#ws_dead".to_string(),
                sk: Some(topic.to_string()),
            },
            true
        )
        .unwrap()
        .is_none());

        // Verify ws_transient was NOT pruned on transient push error
        assert!(db::get_item(
            TABLE_WC,
            &db::KeyValue {
                pk: prefixed("WCSUB#", topic),
                sk: Some("ws_transient".to_string()),
            },
            true
        )
        .unwrap()
        .is_some());

        // Advance clock by 20 minutes; ws_live sends ping -> refreshes TTL to t0 + 50m
        set_mock_now_ms(t0 + 20 * 60 * 1000);
        let (pst, presp) = ws_message_inner(
            "/_solid/ws/message?connection_id=ws_live&opcode=text",
            r#"{"type":"ping","ts":12345}"#,
            None,
        );
        assert_eq!(pst, 200);
        assert!(presp.contains(r#""type":"pong""#));
        assert!(presp.contains(r#""ts":12345"#));

        // Advance to t0 + 35 minutes: ws_transient (un-refreshed 30m TTL) expired, ws_live is STILL active!
        set_mock_now_ms(t0 + 35 * 60 * 1000);
        let pub2 = format!(
            r#"{{"topic":"{topic}","id":"p2","sender":"s1","ciphertext":"STILL_ALIVE","auth":"{auth}"}}"#
        );
        assert_eq!(wc_publish_inner(&pub2).0, 200);
        let pushed2 = ws_push_mock::take_pushed();
        assert_eq!(pushed2.len(), 1);
        assert_eq!(pushed2[0].0, "ws_live");
        // Expired ws_transient was pruned during fanout
        assert!(db::get_item(
            TABLE_WC,
            &db::KeyValue {
                pk: prefixed("WCSUB#", topic),
                sk: Some("ws_transient".to_string()),
            },
            true
        )
        .unwrap()
        .is_none());

        // $disconnect cleans up ws_live from both WCSUB# and WCCONN#
        assert_eq!(
            ws_disconnect_inner("/_solid/ws/disconnect?connection_id=ws_live").0,
            200
        );
        assert!(db::get_item(
            TABLE_WC,
            &db::KeyValue {
                pk: prefixed("WCSUB#", topic),
                sk: Some("ws_live".to_string()),
            },
            true
        )
        .unwrap()
        .is_none());
        assert!(db::get_item(
            TABLE_WC,
            &db::KeyValue {
                pk: "WCCONN#ws_live".to_string(),
                sk: Some(topic.to_string()),
            },
            true
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn test_fortitude_blocks_nullifier_compact_projection() {
        let nf1 = "aa".repeat(32);
        let nf2_bytes = (0..32)
            .map(|_| "187") // 0xbb
            .collect::<Vec<_>>()
            .join(",");
        let nf3 = "cc".repeat(32);
        let huge_bft_qc = "f".repeat(52_000);
        let huge_enc_note = "e".repeat(8_000);
        let huge_tip = "d".repeat(3_800);

        let full_payload = format!(
            r#"{{"from":100,"to":102,"count":3,"blocks":[{{"header":{{"chain_id":4314,"height":100,"prev_hash":"0x{}"}},"txs":[{{"chain_id":4314,"kind":{{"Shielded":{{"anchor_root":"0x{}","nullifiers":["0x{}",[{}]],"encrypted_notes":["{}"]}}}}}},{{"chain_id":4314,"kind":{{"Public":{{"from":"fort1abc"}}}}}}],"witnesses":[],"receipts":[{{"success":true}}],"proposer_tip_note":{{"ciphertext":"{}"}},"bft_qc":{{"signatures":["{}"]}}}},{{"header":{{"height":101}},"txs":[],"bft_qc":{{"signatures":["{}"]}}}},{{"height":102,"txs":[{{"body":{{"kind":{{"ShieldedContractCall":{{"nullifiers":["{}"]}}}}}}}}]}}]}}"#,
            "11".repeat(32),
            "22".repeat(32),
            nf1,
            nf2_bytes,
            huge_enc_note,
            huge_tip,
            huge_bft_qc,
            huge_bft_qc,
            nf3
        );
        assert!(full_payload.len() > 110_000);

        let compact = extract_blocks_nullifiers_compact(full_payload.as_bytes()).unwrap();
        let compact_str = core::str::from_utf8(&compact).unwrap();

        // > 300x smaller: bft_qc, encrypted_notes, proposer_tip_note stripped completely!
        assert!(compact_str.len() < 450, "expected tiny projection, got {} bytes", compact_str.len());
        assert!(!compact_str.contains("bft_qc"));
        assert!(!compact_str.contains("encrypted_notes"));
        assert!(!compact_str.contains("proposer_tip_note"));
        assert!(is_valid_json_object(compact_str));

        let expected = format!(
            r#"{{"from":100,"to":102,"count":3,"blocks":[{{"height":100,"nullifiers":["0x{}","0x{}"]}},{{"height":101,"nullifiers":[]}},{{"height":102,"nullifiers":["0x{}"]}}]}}"#,
            nf1,
            "bb".repeat(32),
            nf3
        );
        assert_eq!(compact_str, expected);

        // Request gate checks exact GET + /blocks? + extract=="nullifiers"
        assert!(should_extract_blocks_nullifiers(
            r#"{"method":"GET","path":"/blocks?from=100&to=109&witnesses=false","extract":"nullifiers"}"#,
            "GET"
        ));
        assert!(!should_extract_blocks_nullifiers(
            r#"{"method":"GET","path":"/notes?from=0&limit=200","extract":"nullifiers"}"#,
            "GET"
        ));
        assert!(!should_extract_blocks_nullifiers(
            r#"{"method":"POST","path":"/blocks?from=1&to=1","extract":"nullifiers"}"#,
            "POST"
        ));
    }

    #[test]
    fn test_wallet_004_ws_hardening_caps_throttling_wcauth_refresh_truncation_and_method_405() {
        db::mock_clear();
        ws_push_mock::clear();
        let t0 = 1_800_000_000_000u64;
        set_mock_now_ms(t0);

        // 1. Strict HTTP method validation on /_solid/ws/* (POST only; GET/PUT/DELETE/PATCH/OPTIONS -> 405)
        for bad_method in ["GET", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"] {
            assert_eq!(
                ws_hook_dispatch_inner(
                    bad_method,
                    "/_solid/ws/connect",
                    "/_solid/ws/connect?connection_id=ws_m1&path=%2Fws%2Fwc",
                    "",
                    None,
                )
                .0,
                405,
                "{bad_method} must be rejected with 405 on /_solid/ws/*"
            );
        }
        assert_eq!(
            ws_hook_dispatch_inner(
                "POST",
                "/_solid/ws/connect",
                "/_solid/ws/connect?connection_id=ws_m1&path=%2Fws%2Fwc",
                "",
                None,
            )
            .0,
            200
        );

        // 2. Cap topics per subscribe frame (>16 rejected)
        let auth = "1111111111111111111111111111111111111111111111111111111111111111";
        let mut oversized = String::from(r#"{"type":"subscribe","topics":["#);
        for i in 0..17 {
            if i > 0 {
                oversized.push(',');
            }
            oversized.push_str(&format!(r#"{{"topic":"t_cap_{i}","auth":"{auth}"}}"#));
        }
        oversized.push_str("]}");
        let (ost, oresp) = ws_message_inner(
            "/_solid/ws/message?connection_id=ws_cap_test&opcode=text",
            &oversized,
            Some("198.51.100.77"),
        );
        assert_eq!(ost, 200);
        assert!(oresp.contains(r#""type":"error""#));
        assert!(oresp.contains(r#""status":400"#));

        // 3. Throttle ping & subscribe frames per connection (>20 pings/min -> 429, >30 subscribes/min -> 429)
        let mut ping_429 = false;
        for i in 0..25 {
            let (_, presp) = ws_message_inner(
                "/_solid/ws/message?connection_id=ws_ping_flood&opcode=text",
                &format!(r#"{{"type":"ping","ts":{i}}}"#),
                None,
            );
            if presp.contains(r#""status":429"#) {
                ping_429 = true;
                break;
            }
        }
        assert!(ping_429, "WALLET-004: ping flood must be throttled with 429");

        let mut sub_429 = false;
        for _ in 0..35 {
            let (_, sresp) = ws_message_inner(
                "/_solid/ws/message?connection_id=ws_sub_flood&opcode=text",
                &format!(r#"{{"type":"subscribe","topics":[{{"topic":"t_flood_1","auth":"{auth}"}}]}}"#),
                Some("198.51.100.78"),
            );
            if sresp.contains(r#""status":429"#) {
                sub_429 = true;
                break;
            }
        }
        assert!(sub_429, "WALLET-004: subscribe flood must be throttled with 429");

        // 4. Refresh WCAUTH# TTL on subscribe AND ping heartbeat so quiet pairings survive past 24h without squatting!
        let quiet_topic = "t_quiet_pair_01";
        let quiet_auth = "2222222222222222222222222222222222222222222222222222222222222222";
        let squatter_auth = "9999999999999999999999999999999999999999999999999999999999999999";
        let sub_quiet = format!(
            r#"{{"type":"subscribe","topics":[{{"topic":"{quiet_topic}","auth":"{quiet_auth}"}}]}}"#
        );
        let (_, sq_resp) = ws_message_inner(
            "/_solid/ws/message?connection_id=ws_quiet&opcode=text",
            &sub_quiet,
            Some("198.51.100.79"),
        );
        assert!(sq_resp.contains(quiet_topic));

        // Advance 20 hours (without any publish!) and re-subscribe -> refreshes WCAUTH# TTL to t0 + 44h
        set_mock_now_ms(t0 + 20 * 3_600 * 1000);
        let (_, sq_resp2) = ws_message_inner(
            "/_solid/ws/message?connection_id=ws_quiet&opcode=text",
            &sub_quiet,
            Some("198.51.100.79"),
        );
        assert!(sq_resp2.contains(quiet_topic));

        // Advance to t0 + 26h (>24h original TTL!) -> squatter MUST STILL be rejected with 403!
        set_mock_now_ms(t0 + 26 * 3_600 * 1000);
        let squat_pub = format!(
            r#"{{"topic":"{quiet_topic}","id":"sq1","sender":"evil","ciphertext":"AAAA","auth":"{squatter_auth}"}}"#
        );
        assert_eq!(wc_publish_inner(&squat_pub).0, 403, "quiet pairing must not expire and be squatted after subscribe refresh");

        // Now test heartbeat `ping` refreshing WCAUTH# TTL across another 20h window (keeping subscription alive at 25m intervals)
        let hb_topic = "t_hb_pair_02";
        let hb_sub = format!(
            r#"{{"type":"subscribe","topics":[{{"topic":"{hb_topic}","auth":"{quiet_auth}"}}]}}"#
        );
        let t_hb0 = t0 + 30 * 3_600 * 1000;
        set_mock_now_ms(t_hb0);
        let _ = ws_message_inner(
            "/_solid/ws/message?connection_id=ws_hb&opcode=text",
            &hb_sub,
            Some("198.51.100.80"),
        );
        // Simulate periodic heartbeat pings every 20 minutes for 25 hours (ZERO publishes, ZERO re-subscribes!)
        for step in 1..=75u64 {
            set_mock_now_ms(t_hb0 + step * 20 * 60 * 1000);
            let (_, pr) = ws_message_inner(
                "/_solid/ws/message?connection_id=ws_hb&opcode=text",
                r#"{"type":"ping","ts":1}"#,
                None,
            );
            assert!(pr.contains(r#""type":"pong""#));
        }
        // At t_hb0 + 25h (>24h WCAUTH_TTL_MS!), squatter MUST STILL be rejected because ping refreshed WCAUTH#!
        let squat_hb = format!(
            r#"{{"topic":"{hb_topic}","id":"sq2","sender":"evil","ciphertext":"AAAA","auth":"{squatter_auth}"}}"#
        );
        assert_eq!(wc_publish_inner(&squat_hb).0, 403, "heartbeat ping must refresh WCAUTH# TTL");

        // 5. Backlog > 384 KiB emits explicit `truncated: true` and `resyncRequired: true`
        let big_topic = "t_big_backlog";
        let big_ct = "A".repeat(150_000); // 150 KB each -> 3 messages = 450 KB > 384 KiB cap!
        for i in 1..=3 {
            set_mock_now_ms(t_hb0 + 80 * 20 * 60 * 1000 + i * 1000);
            let pub_big = format!(
                r#"{{"topic":"{big_topic}","id":"big{i}","sender":"dapp","ciphertext":"{big_ct}","auth":"{quiet_auth}"}}"#
            );
            assert_eq!(wc_publish_inner(&pub_big).0, 200);
        }
        let sub_big = format!(
            r#"{{"type":"subscribe","topics":[{{"topic":"{big_topic}","auth":"{quiet_auth}"}}]}}"#
        );
        let (_, big_resp) = ws_message_inner(
            "/_solid/ws/message?connection_id=ws_big_reader&opcode=text",
            &sub_big,
            Some("198.51.100.81"),
        );
        assert!(big_resp.contains(r#""truncated":true"#), "expected truncated:true on >384KiB backlog");
        assert!(big_resp.contains(r#""resyncRequired":true"#), "expected resyncRequired:true");
        assert!(big_resp.contains(r#""truncatedTopics":["t_big_backlog"]"#));
    }

    #[test]
    fn test_wallet_006_session_items_persist_dynamodb_ttl_epoch_s() {
        db::mock_clear();
        let t0 = 1_800_000_000_000u64;
        set_mock_now_ms(t0);
        let fp = "3333333333333333333333333333333333333333333333333333333333333333";
        let tok = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        create_test_vault("hp_sess_ttl", tok, fp, 1000);

        let create_body = format!(
            r#"{{"vaultId":"hp_sess_ttl","authToken":"{tok}","ttlSeconds":900}}"#
        );
        let (cst, cresp) = session_create_inner(&create_body);
        assert_eq!(cst, 200);
        let sid = json_get_str(&cresp, "sessionId").unwrap();
        let stok = json_get_str(&cresp, "sessionToken").unwrap();
        let exp1 = json_get_u64(&cresp, "expiresAt").unwrap();

        let item1 = db::get_item(
            TABLE_SESSIONS,
            &db::KeyValue {
                pk: prefixed("SESS#", &sid),
                sk: Some("ACTIVE".to_string()),
            },
            true,
        )
        .unwrap()
        .expect("SESS# item must exist");
        let ttl1 = json_get_u64(&item1.attributes_json, "ttlEpochS")
            .expect("WALLET-006: SESS# create must set ttlEpochS");
        assert_eq!(ttl1, exp1.div_ceil(1000));

        // Advance 2 minutes and resume -> slides expiresAt AND updates ttlEpochS!
        set_mock_now_ms(t0 + 120_000);
        let resume_body = format!(r#"{{"sessionId":"{sid}","sessionToken":"{stok}"}}"#);
        let (rst, rresp) = session_resume_inner(&resume_body);
        assert_eq!(rst, 200);
        let exp2 = json_get_u64(&rresp, "expiresAt").unwrap();
        assert!(exp2 > exp1);

        let item2 = db::get_item(
            TABLE_SESSIONS,
            &db::KeyValue {
                pk: prefixed("SESS#", &sid),
                sk: Some("ACTIVE".to_string()),
            },
            true,
        )
        .unwrap()
        .expect("SESS# item must still exist");
        let ttl2 = json_get_u64(&item2.attributes_json, "ttlEpochS")
            .expect("WALLET-006: SESS# resume slide must set ttlEpochS");
        assert_eq!(ttl2, exp2.div_ceil(1000));
        assert!(ttl2 > ttl1);
    }

    #[test]
    fn test_tag40_sha3_256_and_cross_language_vectors() {
        // 1. NIST FIPS 202 SHA3-256 reference vectors (NOT Keccak-256!)
        assert_eq!(
            tag40::bytes_to_hex_lower(&tag40::sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            tag40::bytes_to_hex_lower(&tag40::sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );

        // 2. Exact cross-language test vectors matching crates/fort-crypto/src/tag40.rs
        fn hex32(h: &str) -> [u8; 32] {
            let mut out = [0u8; 32];
            for i in 0..32 {
                out[i] = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap();
            }
            out
        }
        let vectors = [
            (
                "DAO",
                4314u64,
                "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h",
                "39a81709cb75a268b8fd282e9135b814657c1a797672483130e9ef31e8595e7a",
                "ft15ledawwp179ydqloi8l1nprfk57qidevxc26saraespm0die6yt0z32cn04b9l",
            ),
            (
                "Advisory",
                4314u64,
                "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g",
                "789deb4f44f66363ffd4063cee76172af8a68f46cdf672572172db42616ca93b",
                "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse",
            ),
            (
                "Investor",
                4314u64,
                "fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu",
                "6d252a3eae68c666ef4e0d242d326b4720c9da6554ca5f5caa881863d151513a",
                "ft1al93qwhnh1bds8r2crxpxftq9h9lr4twirbslp6rp8t1z05wi4y338yk7ij8hc",
            ),
        ];

        let advisory_bytes =
            tag40::decode_fort1_bech32m("fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g")
                .unwrap();
        let investor_bytes =
            tag40::decode_fort1_bech32m("fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu")
                .unwrap();

        for (label, chain_id, contract, raw_hex, expected_ft1) in vectors {
            let contract_bytes = tag40::decode_fort1_bech32m(contract).expect(label);
            let raw = hex32(raw_hex);
            let derived = tag40::derive_tag40(raw, chain_id, &contract_bytes);
            assert!(tag40::verify_tag40(&derived, chain_id, &contract_bytes));
            assert!(tag40::verify_tag40_nonzero(&derived, chain_id, &contract_bytes));
            let encoded = tag40::encode_tag40_base36(&derived);
            assert_eq!(encoded, expected_ft1, "mismatch for {label}");
            assert_eq!(encoded.len(), 65);
            // Round-trip & case-insensitive decode
            assert_eq!(
                tag40::decode_tag40_base36(&encoded, chain_id, &contract_bytes).unwrap(),
                derived
            );
            assert_eq!(
                tag40::decode_tag40_base36(&encoded.to_ascii_uppercase(), chain_id, &contract_bytes)
                    .unwrap(),
                derived
            );
            // Wrong chain MUST fail
            assert!(tag40::decode_tag40_base36(&encoded, 4134, &contract_bytes).is_err());
            // Single-char flip MUST fail
            let mut flipped = encoded.into_bytes();
            flipped[25] = if flipped[25] == b'a' { b'b' } else { b'a' };
            assert!(tag40::decode_tag40_base36(
                core::str::from_utf8(&flipped).unwrap(),
                chain_id,
                &contract_bytes
            )
            .is_err());
        }

        // Cross-contract verification MUST fail (Advisory tag on Investor contract)
        assert!(tag40::decode_tag40_base36(
            "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse",
            4314,
            &investor_bytes
        )
        .is_err());

        // Zero sentinel round-trip & malformed zero rejection
        let zero = tag40::derive_tag40([0u8; 32], 4314, &advisory_bytes);
        assert_eq!(zero, [0u8; 40]);
        assert!(tag40::verify_tag40(&zero, 4314, &advisory_bytes));
        assert!(!tag40::verify_tag40_nonzero(&zero, 4314, &advisory_bytes));
        assert_eq!(tag40::encode_tag40_base36(&zero), format!("ft1{}", "0".repeat(62)));
        let mut bad_zero = [0u8; 40];
        bad_zero[39] = 1;
        assert!(!tag40::verify_tag40(&bad_zero, 4314, &advisory_bytes));

        // Max 40-byte value round-trips; 62 'z' overflows 320 bits
        let max_b = [0xffu8; 40];
        let max_s = tag40::encode_tag40_base36(&max_b);
        assert_eq!(tag40::decode_tag40_base36_unchecked(&max_s).unwrap(), max_b);
        assert!(tag40::decode_tag40_base36_unchecked(&format!("ft1{}", "z".repeat(62))).is_err());

        // ISO-8601 UTC formatter check (2027-01-01T12:00:00Z = 1798804800)
        assert_eq!(tag40::format_unix_s_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(tag40::format_unix_s_iso8601(1_798_804_800), "2027-01-01T12:00:00Z");
    }

    #[test]
    fn test_tag40_webhook_ssrf_and_deliver_endpoint() {
        db::mock_clear();
        clear_mock_http_requests();
        set_mock_now_ms(1_798_804_800_000); // 2027-01-01T12:00:00Z

        // 1. Exhaustive SSRF URL rejection
        let disallowed_urls = [
            "http://example.com/hook",
            "file:///etc/passwd",
            "https://user:pass@example.com/hook",
            "https://example.com:8443/hook",
            "https://example.com/hook#frag",
            "https://localhost/hook",
            "https://sub.localhost/hook",
            "https://svc.local/hook",
            "https://api.internal/hook",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://127.0.0.1/hook",
            "https://10.0.0.1/hook",
            "https://172.16.0.1/hook",
            "https://192.168.1.1/hook",
            "https://100.64.0.1/hook",
            "https://169.254.169.254/latest/meta-data/",
            "https://0.0.0.0/hook",
            "https://[::1]/hook",
            "https://[fc00::1]/hook",
            "https://[fe80::1]/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://2130706433/hook",
            "https://0x7f000001/hook",
            "https://127.0.0.1.nip.io/hook",
            "https://169.254.169.254.sslip.io/hook",
            "https://honeypot.grexie.com/api/tag40/deliver",
        ];
        for bad in disallowed_urls {
            assert!(
                tag40::validate_tag40_webhook_url(bad).is_err(),
                "SSRF guard MUST reject: {bad}"
            );
        }
        assert!(tag40::validate_tag40_webhook_url("https://vesting.fortitude.grexie.com/api/webhook/tag40").is_ok());
        assert!(tag40::validate_tag40_webhook_url("https://hooks.partner.example:443/fortitude").is_ok());

        // Explicit CIDR range helpers
        assert!(tag40::is_private_or_special_ipv4([127, 0, 0, 1]));
        assert!(tag40::is_private_or_special_ipv4([10, 1, 2, 3]));
        assert!(tag40::is_private_or_special_ipv4([172, 16, 0, 1]));
        assert!(tag40::is_private_or_special_ipv4([192, 168, 0, 1]));
        assert!(tag40::is_private_or_special_ipv4([100, 64, 1, 1]));
        assert!(tag40::is_private_or_special_ipv4([169, 254, 169, 254]));
        assert!(tag40::is_private_or_special_ipv4([0, 0, 0, 0]));
        assert!(!tag40::is_private_or_special_ipv4([93, 184, 216, 34]));
        assert!(tag40::is_private_or_special_ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
        assert!(tag40::is_private_or_special_ipv6([0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
        assert!(tag40::is_private_or_special_ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
        assert!(tag40::is_private_or_special_ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 169, 254, 169, 254]));

        // 2. End-to-end POST /api/tag40/deliver with verified Advisory Pool tag40
        let advisory_contract = "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g";
        let investor_contract = "fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu";
        let advisory_ft1 = "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse";
        let advisory_bytes = tag40::decode_fort1_bech32m(advisory_contract).unwrap();
        let advisory_t40 = tag40::decode_tag40_base36(advisory_ft1, 4314, &advisory_bytes).unwrap();
        let advisory_hex = tag40::bytes_to_hex_lower(&advisory_t40);

        set_mock_http_response(Some((200, br#"{"received":true}"#.to_vec())));
        let valid_req = format!(
            r#"{{"webhook_url":"https://vesting.fortitude.grexie.com/api/tag40-cb","chain_id":4314,"contract":"{}","tag40":"{}","tag40_hex":"{}","user_data":"{{\"grant_id\":\"g_42\"}}"}}"#,
            advisory_contract, advisory_ft1, advisory_hex
        );
        let (st, resp) = tag40_deliver_inner(&valid_req, Some("198.51.100.5"));
        assert_eq!(st, 200, "valid tag40 delivery failed: {resp}");
        assert_eq!(resp, r#"{"ok":true,"status":200}"#);

        let reqs = captured_mock_http_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "POST");
        assert_eq!(reqs[0].url, "https://vesting.fortitude.grexie.com/api/tag40-cb");
        assert_eq!(reqs[0].timeout_ms, Some(WEBHOOK_DELIVER_TIMEOUT_MS));
        let sent_body = String::from_utf8(reqs[0].body.clone().unwrap()).unwrap();
        assert!(is_valid_json_object(&sent_body));
        assert_eq!(json_get_str(&sent_body, "event").as_deref(), Some("fortitude.tag40.approved"));
        assert_eq!(json_get_u64(&sent_body, "version"), Some(1));
        assert_eq!(json_get_u64(&sent_body, "chain_id"), Some(4314));
        assert_eq!(json_get_str(&sent_body, "contract").as_deref(), Some(advisory_contract));
        assert_eq!(json_get_str(&sent_body, "tag40").as_deref(), Some(advisory_ft1));
        assert_eq!(json_get_str(&sent_body, "tag40_hex").as_deref(), Some(advisory_hex.as_str()));
        assert_eq!(json_get_str(&sent_body, "user_data").as_deref(), Some(r#"{"grant_id":"g_42"}"#));
        assert_eq!(json_get_str(&sent_body, "approved_at").as_deref(), Some("2027-01-01T12:00:00Z"));

        // 3. Reject wrong-contract tag40 before making any outbound HTTP call
        clear_mock_http_requests();
        let wrong_contract_req = format!(
            r#"{{"webhook_url":"https://vesting.fortitude.grexie.com/cb","chain_id":4314,"contract":"{}","tag40":"{}"}}"#,
            investor_contract, advisory_ft1
        );
        assert_eq!(tag40_deliver_inner(&wrong_contract_req, Some("198.51.100.5")).0, 400);
        assert!(captured_mock_http_requests().is_empty());

        // 4. Reject zero tag40 sentinel and mismatched tag40_hex
        let zero_req = format!(
            r#"{{"webhook_url":"https://vesting.fortitude.grexie.com/cb","chain_id":4314,"contract":"{}","tag40":"ft1{}"}}"#,
            advisory_contract,
            "0".repeat(62)
        );
        assert_eq!(tag40_deliver_inner(&zero_req, Some("198.51.100.5")).0, 400);

        let bad_hex_req = format!(
            r#"{{"webhook_url":"https://vesting.fortitude.grexie.com/cb","chain_id":4314,"contract":"{}","tag40":"{}","tag40_hex":"{}"}}"#,
            advisory_contract,
            advisory_ft1,
            "ff".repeat(40)
        );
        assert_eq!(tag40_deliver_inner(&bad_hex_req, Some("198.51.100.5")).0, 400);

        // 5. Block 3xx redirects cleanly
        set_mock_http_response(Some((302, b"".to_vec())));
        let (redir_st, redir_body) = tag40_deliver_inner(&valid_req, Some("198.51.100.6"));
        assert_eq!(redir_st, 502);
        assert!(redir_body.contains("redirect"));

        // 6. Reject oversized user_data (> 4096 bytes)
        let huge_ud = format!(
            r#"{{"webhook_url":"https://vesting.fortitude.grexie.com/cb","chain_id":4314,"contract":"{}","tag40":"{}","user_data":"{}"}}"#,
            advisory_contract,
            advisory_ft1,
            "x".repeat(4097)
        );
        assert_eq!(tag40_deliver_inner(&huge_ud, Some("198.51.100.7")).0, 400);

        set_mock_http_response(None);
        clear_mock_http_requests();
    }

    #[test]
    fn test_mcp_honeypot_request_tag40_tool_and_completion() {
        db::mock_clear();
        set_mock_now_ms(1_798_804_800_000);
        let tok = "ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34";
        create_test_vault(
            "hp_tag40_v1",
            tok,
            "8888888888888888888888888888888888888888888888888888888888888888",
            1000,
        );

        let advisory = "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g";
        let advisory_ft1 = "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse";
        let investor_ft1 = "ft1al93qwhnh1bds8r2crxpxftq9h9lr4twirbslp6rp8t1z05wi4y338yk7ij8hc";

        // Scope check: requires actions:link (never leaks without explicit user approval link)
        assert!(!mcp::scope_allows_tool("accounts:read", "honeypot_request_tag40"));
        assert!(mcp::scope_allows_tool("accounts:read actions:link", "honeypot_request_tag40"));
        assert!(mcp::is_known_mcp_tool("honeypot_request_tag40"));

        // Supports both 4314 and 4134, optional webhook_url + user_data
        let ok_4314 = mcp::execute_honeypot_tool(
            "honeypot_request_tag40",
            &format!(
                r#"{{"contract":"{}","chain_id":4314,"label":"Grexie Advisory Onboarding","webhook_url":"https://vesting.fortitude.grexie.com/api/tag40","user_data":"invite-77"}}"#,
                advisory
            ),
            "hp_tag40_v1",
            "https://honeypot.grexie.com",
        );
        assert!(ok_4314.contains(r#""isError":false"#), "request_tag40 failed: {ok_4314}");
        let sc = json_get_raw(&ok_4314, "structuredContent").unwrap();
        let act_id = json_get_str(sc, "action_id").unwrap();
        assert_eq!(json_get_str(sc, "kind").as_deref(), Some("request_tag40"));
        assert_eq!(json_get_u64(sc, "chain_id"), Some(4314));
        assert!(json_get_str(sc, "authorize_url").unwrap().contains("/action?id=act_"));

        // Mainnet 4134 offline tag40 derivation is also accepted
        let ok_4134 = mcp::execute_honeypot_tool(
            "honeypot_request_tag40",
            &format!(
                r#"{{"contract":"fort1cv77rm0pape4vwwkzjusz9mxdk2hkmkgjzvaxzgqnrj2y8543pgs4l68x3","chain_id":4134,"label":"Mainnet Advisory Pool"}}"#
            ),
            "hp_tag40_v1",
            "https://honeypot.grexie.com",
        );
        assert!(ok_4134.contains(r#""isError":false"#), "4134 request_tag40 failed: {ok_4134}");

        // SSRF webhook_url rejected
        let bad_wh = mcp::execute_honeypot_tool(
            "honeypot_request_tag40",
            &format!(r#"{{"contract":"{}","chain_id":4314,"webhook_url":"http://169.254.169.254/latest"}}"#, advisory),
            "hp_tag40_v1",
            "https://honeypot.grexie.com",
        );
        assert!(bad_wh.contains(r#""isError":true"#));

        // Completing action with wrong-contract tag40 MUST be rejected server-side (400)
        let bad_comp = format!(r#"{{"tag40_result":{{"tag40":"{}","chain_id":4314}}}}"#, investor_ft1);
        assert_eq!(
            mcp::action_complete_inner(&act_id, &bad_comp, Some("hp_tag40_v1"), Some(tok)).0,
            400
        );

        // Completing action with verified Advisory tag40 succeeds and is returned by honeypot_get_action_status
        let ok_comp = format!(
            r#"{{"tag40_result":{{"tag40":"{}","contract":"{}","chain_id":4314,"webhook_delivered":true,"webhook_status":200}}}}"#,
            advisory_ft1, advisory
        );
        let (cst, cbody) = mcp::action_complete_inner(&act_id, &ok_comp, Some("hp_tag40_v1"), Some(tok));
        assert_eq!(cst, 200, "tag40 completion failed: {cbody}");
        assert!(cbody.contains(advisory_ft1));

        let status_res = mcp::execute_honeypot_tool(
            "honeypot_get_action_status",
            &format!(r#"{{"action_id":"{}"}}"#, act_id),
            "hp_tag40_v1",
            "https://honeypot.grexie.com",
        );
        assert!(status_res.contains(r#""isError":false"#));
        assert!(status_res.contains(advisory_ft1));
        assert!(status_res.contains(r#""webhook_delivered":true"#));

        // Analytics redactor scrubs ft1... tag40 strings too
        let redacted = mcp::redact_mcp_analytics_text(&format!("Shared tag {advisory_ft1} ok"));
        assert!(!redacted.contains("ft1bpbo"));
        assert!(redacted.contains("[redacted]"));
    }

    #[test]
    fn test_connect_tokens_90d_ttl_ciphertext_inbox_and_selective_webhook() {
        db::mock_clear();
        clear_mock_http_requests();
        set_mock_http_response(Some((200, br#"{"received":true}"#.to_vec())));
        let base_ms: u64 = 1_798_804_800_000;
        set_mock_now_ms(base_ms);

        let tok = "cd12ef34cd12ef34cd12ef34cd12ef34cd12ef34cd12ef34cd12ef34cd12ef34";
        create_test_vault(
            "hp_conn_v1",
            tok,
            "7777777777777777777777777777777777777777777777777777777777777777",
            1000,
        );

        // 1. Base62 XXXXX-XXXXX-XXXXX token format & validator
        for _ in 0..20 {
            let gen = connect::generate_connect_token().expect("generate token");
            assert_eq!(gen.len(), 17);
            assert!(connect::is_valid_connect_token(&gen), "invalid token: {gen}");
        }
        assert!(!connect::is_valid_connect_token("abcde-fghij-klmn"));
        assert!(!connect::is_valid_connect_token("abcde_fghij_klmno"));
        assert!(!connect::is_valid_connect_token("abcde-fghij-klmn!"));

        let pub_jwk = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;
        let priv_jwk = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1BSy6-_DoR_eQ4b-b_yG27v40w"}"#;
        let advisory = "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g";
        let investor = "fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu";
        let advisory_ft1 = "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse";

        // Reject private JWK ('d') in create-batch
        let bad_jwk_body = format!(
            r#"{{"vaultId":"hp_conn_v1","authToken":"{tok}","inboxPubKeyJwk":{priv_jwk},"requesterName":"Alice","requests":[{{"contactName":"Bob","items":[{{"kind":"evm","tokenSymbol":"USDC","amount":"$40 USDC"}}]}}]}}"#
        );
        assert_eq!(connect::connect_create_batch_inner(&bad_jwk_body).0, 400);

        // Reject > 50 batch size
        let mut reqs_51 = String::from("[");
        for i in 0..51 {
            if i > 0 {
                reqs_51.push(',');
            }
            reqs_51.push_str(r#"{"contactName":"User","items":[{"kind":"evm"}]}"#);
        }
        reqs_51.push(']');
        let over_body = format!(
            r#"{{"vaultId":"hp_conn_v1","authToken":"{tok}","inboxPubKeyJwk":{pub_jwk},"requests":{reqs_51}}}"#
        );
        assert_eq!(connect::connect_create_batch_inner(&over_body).0, 400);

        // Create a 2-recipient batch (one with multi-item EVM + Investor + Advisory + webhook, one to reject)
        let create_body = format!(
            r#"{{"vaultId":"hp_conn_v1","authToken":"{tok}","inboxPubKeyJwk":{pub_jwk},"requesterName":"Tim","requests":[{{"contactName":"Alice Smith","note":"Payroll + vesting","webhookUrl":"https://vesting.fortitude.grexie.com/api/hooks/connect","userData":"row-1","items":[{{"id":"usdc","kind":"evm","chainId":8453,"chainName":"Base","tokenSymbol":"USDC","label":"USDC Payment","amount":"$40 USDC"}},{{"id":"inv","kind":"fortitude_tag40","chainId":4314,"contract":"{investor}","label":"Grexie Investor Pool"}},{{"id":"adv","kind":"fortitude_tag40","chainId":4314,"contract":"{advisory}","label":"Grexie Advisory Pool"}}]}},{{"contactName":"Bob Jones","items":[{{"id":"fort","kind":"fortitude_native","chainId":4314,"amount":"100 FORT"}}]}}]}}"#
        );
        let (cst, cbody) = connect::connect_create_batch_inner(&create_body);
        assert_eq!(cst, 200, "create-batch failed: {cbody}");
        let reqs_raw = json_get_raw(&cbody, "requests").unwrap();
        let req_elems = connect::split_json_array_elements(reqs_raw).unwrap();
        assert_eq!(req_elems.len(), 2);
        let tok_alice = json_get_str(req_elems[0], "token").unwrap();
        let tok_bob = json_get_str(req_elems[1], "token").unwrap();
        assert!(connect::is_valid_connect_token(&tok_alice));
        assert!(connect::is_valid_connect_token(&tok_bob));
        assert_eq!(
            json_get_u64(req_elems[0], "expiresAtMs"),
            Some(base_ms + connect::CONNECT_TTL_MS)
        );

        // Public GET /api/connect/<token> exposes ONLY public descriptor (NEVER requesterVaultId!)
        let (gst, gbody) = connect::connect_get_inner(&tok_alice);
        assert_eq!(gst, 200, "connect get failed: {gbody}");
        assert!(!gbody.contains("hp_conn_v1"), "must never leak requesterVaultId");
        assert!(gbody.contains("Alice Smith"));
        assert!(gbody.contains("Grexie Advisory Pool"));
        assert!(gbody.contains(r#""status":"pending""#));
        assert!(gbody.contains(r#""requesterEmailVerified":false"#));

        // Expired after 90 days + 1ms -> HTTP 410 Gone
        set_mock_now_ms(base_ms + connect::CONNECT_TTL_MS + 1);
        let (est, ebody) = connect::connect_get_inner(&tok_alice);
        assert_eq!(est, 410, "expected 410 expired: {ebody}");
        assert!(ebody.contains(r#""status":"expired""#));
        assert_eq!(
            connect::connect_respond_inner(&tok_alice, r#"{"action":"reject"}"#).0,
            410
        );

        // Restore clock within TTL: Alice approves with E2E ciphertext + valid webhookItems
        set_mock_now_ms(base_ms + 60_000);
        let enc_env = format!(
            r#"{{"v":1,"alg":"ECDH-P256-HKDF-SHA256-AES256GCM","epk":{pub_jwk},"iv":"AAAAAAAAAAAAAAAA","ct":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}}"#
        );
        let approve_body = format!(
            r#"{{"action":"approve","encryptedPayload":{enc_env},"webhookItems":[{{"id":"adv","kind":"fortitude_tag40","chainId":4314,"contract":"{advisory}","tag40":"{advisory_ft1}"}}]}}"#
        );
        let (ast, abody) = connect::connect_respond_inner(&tok_alice, &approve_body);
        assert_eq!(ast, 200, "approve failed: {abody}");
        assert!(abody.contains(r#""status":"approved""#));
        assert!(abody.contains(r#""webhookDelivered":true"#));
        // Double respond returns 409 Conflict
        assert_eq!(connect::connect_respond_inner(&tok_alice, &approve_body).0, 409);

        // Verify webhook POST received exact event payload with verified tag40
        let wh_reqs = captured_mock_http_requests();
        assert_eq!(wh_reqs.len(), 1);
        let wh_body = String::from_utf8(wh_reqs[0].body.clone().unwrap()).unwrap();
        assert!(wh_body.contains(r#""event":"fortitude.connect.approved""#));
        assert!(wh_body.contains(advisory_ft1));
        assert!(wh_body.contains(r#""user_data":"row-1""#));

        // Bob rejects -> zero ciphertext stored, status=rejected
        let (rst, rbody) = connect::connect_respond_inner(&tok_bob, r#"{"action":"reject"}"#);
        assert_eq!(rst, 200, "reject failed: {rbody}");
        assert!(rbody.contains(r#""status":"rejected""#));

        // Requester pulls inbox: sees ciphertext-only for Alice & rejected notice for Bob (no plaintext tag40 stored in DB!)
        let inbox_req = format!(r#"{{"vaultId":"hp_conn_v1","authToken":"{tok}"}}"#);
        let (ist, ibody) = connect::connect_inbox_inner(&inbox_req);
        assert_eq!(ist, 200, "inbox failed: {ibody}");
        assert!(ibody.contains(&tok_alice));
        assert!(ibody.contains(&tok_bob));
        assert!(ibody.contains("ECDH-P256-HKDF-SHA256-AES256GCM"));
        assert!(!ibody.contains(advisory_ft1), "server inbox MUST store ciphertext only!");

        let entries_raw = json_get_raw(&ibody, "entries").unwrap();
        let entry_elems = connect::split_json_array_elements(entries_raw).unwrap();
        assert_eq!(entry_elems.len(), 2);
        let sk0 = json_get_str(entry_elems[0], "sk").unwrap();
        let sk1 = json_get_str(entry_elems[1], "sk").unwrap();

        // ACK deletes entries from server inbox
        let ack_req = format!(
            r#"{{"vaultId":"hp_conn_v1","authToken":"{tok}","sks":["{sk0}","{sk1}"]}}"#
        );
        let (ack_st, ack_body) = connect::connect_inbox_ack_inner(&ack_req);
        assert_eq!(ack_st, 200, "ack failed: {ack_body}");
        assert!(ack_body.contains(r#""deleted":2"#));
        let (_, empty_inbox) = connect::connect_inbox_inner(&inbox_req);
        assert!(empty_inbox.contains(r#""entries":[]"#));

        set_mock_http_response(None);
        clear_mock_http_requests();
    }

    #[test]
    fn test_ses_sigv4_signing_email_verification_and_rate_limits() {
        db::mock_clear();
        clear_mock_env_vars();
        clear_mock_http_requests();
        set_mock_http_response(Some((200, br#"{"MessageId":"msg_ses_test_001"}"#.to_vec())));
        let base_ms: u64 = 1_798_804_800_000; // 2027-01-01T12:00:00Z
        set_mock_now_ms(base_ms);

        // 1. Pure-Rust HMAC-SHA256 RFC 4231 Test Case 2 ("Jefe" / "what do ya want for nothing?")
        let mac = ses::hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            tag40::bytes_to_hex_lower(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // 2. AWS SigV4 SES v2 request structure + deterministic signature
        let cfg = ses::SesConfig {
            access_key_id: Some(String::from("AKIAIOSFODNN7EXAMPLE")),
            secret_access_key: Some(String::from("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")),
            session_token: Some(String::from("AQoDYXdzEJr///example")),
            region: String::from("eu-west-2"),
            from_noreply: String::from("Honeypot Wallet <noreply@grexie.com>"),
        };
        let signed = ses::build_ses_v2_signed_request(
            &cfg,
            &cfg.from_noreply,
            &["recipient@example.com"],
            Some("sender@example.com"),
            "Test Subject",
            "Plain text",
            "<p>HTML</p>",
            1_798_804_800,
        )
        .expect("sign ses");
        assert_eq!(signed.url, "https://email.eu-west-2.amazonaws.com/v2/email/outbound-emails");
        assert_eq!(signed.amz_date, "20270101T120000Z");
        assert!(signed.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20270101/eu-west-2/ses/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature="
        ));
        let body_str = core::str::from_utf8(&signed.body).unwrap();
        assert!(body_str.contains(r#""FromEmailAddress":"Honeypot Wallet <noreply@grexie.com>""#));
        assert!(body_str.contains(r#""ReplyToAddresses":["sender@example.com"]"#));

        // Configure SES env vars
        set_mock_env_var("AWS_ACCESS_KEY_ID", Some("AKIAIOSFODNN7EXAMPLE"));
        set_mock_env_var("AWS_SECRET_ACCESS_KEY", Some("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"));
        set_mock_env_var("AWS_REGION", Some("eu-west-2"));

        let tok = "ef12ab34ef12ab34ef12ab34ef12ab34ef12ab34ef12ab34ef12ab34ef12ab34";
        create_test_vault(
            "hp_email_v1",
            tok,
            "6666666666666666666666666666666666666666666666666666666666666666",
            1000,
        );

        // Create a connect link owned by hp_email_v1
        let pub_jwk = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;
        let (_, cbody) = connect::connect_create_batch_inner(&format!(
            r#"{{"vaultId":"hp_email_v1","authToken":"{tok}","inboxPubKeyJwk":{pub_jwk},"requesterName":"Tim","requests":[{{"contactName":"Carol","items":[{{"kind":"evm","tokenSymbol":"USDC","amount":"$40 USDC"}}]}}]}}"#
        ));
        let reqs_raw = json_get_raw(&cbody, "requests").unwrap();
        let req_elems = connect::split_json_array_elements(reqs_raw).unwrap();
        let ctok = json_get_str(req_elems[0], "token").unwrap();

        // 3. Unverified sender MUST be rejected with 403
        let (ust, _) = ses::email_send_request_inner(&format!(
            r#"{{"vaultId":"hp_email_v1","authToken":"{tok}","senderEmail":"tim@grexie.com","token":"{ctok}","recipientEmail":"carol@example.com"}}"#
        ));
        assert_eq!(ust, 403, "unverified sender must be rejected");

        // 4. Start email verification -> sends email containing both link token & 6-digit code
        let (vst, vbody) = ses::email_verify_start_inner(&format!(
            r#"{{"vaultId":"hp_email_v1","authToken":"{tok}","email":"Tim@Grexie.com","displayName":"Tim"}}"#
        ));
        assert_eq!(vst, 200, "verify start failed: {vbody}");
        // Verify zero plaintext email stored in solid:db record!
        let code_rec = db::get_item(
            mcp::TABLE_MCP,
            &db::KeyValue { pk: String::from("EMAIL_VERIFY_CODE#hp_email_v1"), sk: None },
            true,
        ).unwrap().unwrap();
        assert!(!code_rec.attributes_json.to_ascii_lowercase().contains("tim@grexie.com"));

        // 60s dedup blocks immediate repeat
        assert_eq!(
            ses::email_verify_start_inner(&format!(
                r#"{{"vaultId":"hp_email_v1","authToken":"{tok}","email":"tim@grexie.com"}}"#
            )).0,
            429
        );

        // Extract 6-digit code from mocked SES email body & confirm via code
        let sent_reqs = captured_mock_http_requests();
        assert_eq!(sent_reqs.len(), 1);
        let sent_json = String::from_utf8(sent_reqs[0].body.clone().unwrap()).unwrap();
        assert!(sent_json.contains("?action=verify-email&token=emv_"));
        let code_idx = sent_json.find("    ").expect("6-digit code spacing in text");
        let six_code = &sent_json[code_idx + 4..code_idx + 10];
        assert_eq!(six_code.len(), 6);
        assert!(six_code.bytes().all(|b| b.is_ascii_digit()));

        // Wrong code rejected
        assert_eq!(
            ses::email_verify_confirm_inner(&format!(
                r#"{{"vaultId":"hp_email_v1","authToken":"{tok}","email":"tim@grexie.com","code":"000000"}}"#
            )).0,
            400
        );

        // Valid 6-digit code verifies email!
        let (cst, cconfirm) = ses::email_verify_confirm_inner(&format!(
            r#"{{"vaultId":"hp_email_v1","authToken":"{tok}","email":"tim@grexie.com","code":"{six_code}"}}"#
        ));
        assert_eq!(cst, 200, "code confirm failed: {cconfirm}");

        // Status confirms verified=true & sesConfigured=true
        let (sst, sbody) = ses::email_status_inner(&format!(
            r#"{{"vaultId":"hp_email_v1","authToken":"{tok}","email":"tim@grexie.com"}}"#
        ));
        assert_eq!(sst, 200);
        assert!(sbody.contains(r#""verified":true"#));
        assert!(sbody.contains(r#""sesConfigured":true"#));

        // 5. Verified sender can now send address request email via noreply@grexie.com + Reply-To
        clear_mock_http_requests();
        let (send_st, send_body) = ses::email_send_request_inner(&format!(
            r#"{{"vaultId":"hp_email_v1","authToken":"{tok}","senderEmail":"tim@grexie.com","senderName":"Tim","token":"{ctok}","recipientEmail":"carol@example.com"}}"#
        ));
        assert_eq!(send_st, 200, "verified email send failed: {send_body}");
        let reqs_after = captured_mock_http_requests();
        assert_eq!(reqs_after.len(), 1);
        let req_mail = String::from_utf8(reqs_after[0].body.clone().unwrap()).unwrap();
        assert!(req_mail.contains(&format!("https://honeypot.grexie.com/connect/{ctok}")));
        assert!(req_mail.contains(r#""FromEmailAddress":"\"Tim\" <noreply@grexie.com>""#));
        assert!(req_mail.contains(r#""ReplyToAddresses":["tim@grexie.com"]"#));
        assert!(req_mail.contains("$40 USDC"));

        // 60s recipient dedup blocks duplicate email to same recipient
        assert_eq!(
            ses::email_send_request_inner(&format!(
                r#"{{"vaultId":"hp_email_v1","authToken":"{tok}","senderEmail":"tim@grexie.com","token":"{ctok}","recipientEmail":"carol@example.com"}}"#
            )).0,
            429
        );

        // 6. Test link-token verification flow as well + unlink
        assert_eq!(
            ses::email_unlink_inner(&format!(r#"{{"vaultId":"hp_email_v1","authToken":"{tok}"}}"#)).0,
            200
        );
        set_mock_now_ms(base_ms + 120_000);
        clear_mock_http_requests();
        assert_eq!(
            ses::email_verify_start_inner(&format!(
                r#"{{"vaultId":"hp_email_v1","authToken":"{tok}","email":"tim@grexie.com"}}"#
            )).0,
            200
        );
        let mail2 = String::from_utf8(captured_mock_http_requests()[0].body.clone().unwrap()).unwrap();
        let emv_pos = mail2.find("emv_").unwrap();
        let link_tok = &mail2[emv_pos..emv_pos + 52];

        // Wrong vault attempting to confirm another vault's link token gets 403 WITHOUT burning the token!
        let other_tok = "9999999999999999999999999999999999999999999999999999999999999999";
        create_test_vault(
            "hp_email_other",
            other_tok,
            "8888888888888888888888888888888888888888888888888888888888888888",
            1000,
        );
        assert_eq!(
            ses::email_verify_confirm_inner(&format!(
                r#"{{"token":"{link_tok}","vaultId":"hp_email_other","authToken":"{other_tok}"}}"#
            ))
            .0,
            403
        );

        // Correct unlocked vault confirms link token and receives `emailHash`
        let (lt_st, lt_body) = ses::email_verify_confirm_inner(&format!(
            r#"{{"token":"{link_tok}","vaultId":"hp_email_v1","authToken":"{tok}"}}"#
        ));
        assert_eq!(lt_st, 200, "link verify failed: {lt_body}");
        assert!(lt_body.contains(r#""emailHash":""#));

        // Unauthenticated replay of single-use link token still fails with 404
        assert_eq!(ses::email_verify_confirm_inner(&format!(r#"{{"token":"{link_tok}"}}"#)).0, 404);

        // Authenticated same-vault retry of 6-digit code OR link token succeeds idempotently (alreadyVerified)
        let (idem_code_st, idem_code_body) = ses::email_verify_confirm_inner(&format!(
            r#"{{"vaultId":"hp_email_v1","authToken":"{tok}","email":"tim@grexie.com","code":"000000"}}"#
        ));
        assert_eq!(idem_code_st, 200);
        assert!(idem_code_body.contains(r#""alreadyVerified":true"#));
        let (idem_link_st, idem_link_body) = ses::email_verify_confirm_inner(&format!(
            r#"{{"token":"{link_tok}","vaultId":"hp_email_v1","authToken":"{tok}"}}"#
        ));
        assert_eq!(idem_link_st, 200);
        assert!(idem_link_body.contains(r#""alreadyVerified":true"#));

        // Status endpoint reports `hasVerifiedEmail: true` + `emailHash` + `verifiedEmails`
        let (st_ok, st_body) = ses::email_status_inner(&format!(
            r#"{{"vaultId":"hp_email_v1","authToken":"{tok}"}}"#
        ));
        assert_eq!(st_ok, 200);
        assert!(st_body.contains(r#""hasVerifiedEmail":true"#));
        assert!(st_body.contains(r#""emailHash":""#));
        assert!(st_body.contains(r#""verifiedEmails":[{"emailHash":""#));

        // 7. Multiple verified sender emails per vault + selective unlink
        set_mock_now_ms(base_ms + 240_000);
        clear_mock_http_requests();
        assert_eq!(
            ses::email_verify_start_inner(&format!(
                r#"{{"vaultId":"hp_email_v1","authToken":"{tok}","email":"treasury@grexie.com","displayName":"Grexie Treasury"}}"#
            ))
            .0,
            200
        );
        let mail3 = String::from_utf8(captured_mock_http_requests()[0].body.clone().unwrap()).unwrap();
        let emv_pos3 = mail3.find("emv_").unwrap();
        let link_tok3 = &mail3[emv_pos3..emv_pos3 + 52];
        let (lt3_st, lt3_body) = ses::email_verify_confirm_inner(&format!(
            r#"{{"token":"{link_tok3}","vaultId":"hp_email_v1","authToken":"{tok}"}}"#
        ));
        assert_eq!(lt3_st, 200, "second email verify failed: {lt3_body}");
        assert!(ses::is_email_verified_for_vault("hp_email_v1", "tim@grexie.com"));
        assert!(ses::is_email_verified_for_vault("hp_email_v1", "treasury@grexie.com"));

        // Sending from the second verified email succeeds with its display name + Reply-To!
        clear_mock_http_requests();
        let (s2_st, s2_body) = ses::email_send_request_inner(&format!(
            r#"{{"vaultId":"hp_email_v1","authToken":"{tok}","senderEmail":"treasury@grexie.com","senderName":"Grexie Treasury","token":"{ctok}","recipientEmail":"dave@example.com"}}"#
        ));
        assert_eq!(s2_st, 200, "second sender email failed: {s2_body}");
        let sent2 = String::from_utf8(captured_mock_http_requests()[0].body.clone().unwrap()).unwrap();
        assert!(sent2.contains(r#""FromEmailAddress":"\"Grexie Treasury\" <noreply@grexie.com>""#));
        assert!(sent2.contains(r#""ReplyToAddresses":["treasury@grexie.com"]"#));

        // Selective unlink removes ONLY tim@grexie.com while keeping treasury@grexie.com verified!
        let (ul_st, ul_body) = ses::email_unlink_inner(&format!(
            r#"{{"vaultId":"hp_email_v1","authToken":"{tok}","email":"tim@grexie.com"}}"#
        ));
        assert_eq!(ul_st, 200);
        assert!(ul_body.contains(r#""remainingCount":1"#));
        assert!(!ses::is_email_verified_for_vault("hp_email_v1", "tim@grexie.com"));
        assert!(ses::is_email_verified_for_vault("hp_email_v1", "treasury@grexie.com"));
        assert_eq!(
            ses::email_send_request_inner(&format!(
                r#"{{"vaultId":"hp_email_v1","authToken":"{tok}","senderEmail":"tim@grexie.com","token":"{ctok}","recipientEmail":"erin@example.com"}}"#
            ))
            .0,
            403
        );

        clear_mock_env_vars();
        set_mock_http_response(None);
        clear_mock_http_requests();
    }

    #[test]
    fn test_mcp_contacts_lookup_and_bulk_address_request_link() {
        db::mock_clear();
        set_mock_now_ms(1_798_804_800_000);
        let tok = "1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd";
        create_test_vault(
            "hp_mcp_contacts_v1",
            tok,
            "5555555555555555555555555555555555555555555555555555555555555555",
            1000,
        );

        let advisory = "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g";
        let investor = "fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu";
        let advisory_ft1 = "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse";
        let pub_jwk = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;

        // Scope checks
        assert!(mcp::scope_allows_tool("accounts:read", "honeypot_list_contacts"));
        assert!(mcp::scope_allows_tool("accounts:read", "honeypot_lookup_contact"));
        assert!(!mcp::scope_allows_tool("accounts:read", "honeypot_create_address_request_link"));
        assert!(mcp::scope_allows_tool("accounts:read actions:link", "honeypot_create_address_request_link"));

        // Save opt-in public profile with contacts + inboxPubKeyJwk
        let profile = format!(
            r#"{{"activeAccountId":"acc_0","accounts":[],"inboxPubKeyJwk":{pub_jwk},"contacts":[{{"id":"c_alice","name":"Alice Smith","evmAddress":"0x1111111111111111111111111111111111111111","fortitudeTags":[{{"chainId":4314,"contract":"{advisory}","label":"Grexie Advisory Pool","tag40":"{advisory_ft1}"}}]}},{{"id":"c_bob","name":"Bob Jones","fortitudeTags":[]}}]}}"#
        );
        db::put_item(
            mcp::TABLE_MCP,
            &db::Item {
                pk: String::from("MCP_PROFILE#hp_mcp_contacts_v1"),
                sk: None,
                attributes_json: profile,
            },
        ).unwrap();

        // 1. honeypot_list_contacts filters cleanly
        let list_all = mcp::execute_honeypot_tool(
            "honeypot_list_contacts",
            r#"{}"#,
            "hp_mcp_contacts_v1",
            "https://honeypot.grexie.com",
        );
        assert!(list_all.contains(r#""count":2"#));
        let list_adv = mcp::execute_honeypot_tool(
            "honeypot_list_contacts",
            &format!(r#"{{"chain_id":4314,"contract":"{advisory}"}}"#),
            "hp_mcp_contacts_v1",
            "https://honeypot.grexie.com",
        );
        assert!(list_adv.contains(r#""count":1"#));
        assert!(list_adv.contains("Alice Smith"));

        // 2. honeypot_lookup_contact resolves existing tag40 AND flags missing tag40 for Investor Pool
        let lookup_ok = mcp::execute_honeypot_tool(
            "honeypot_lookup_contact",
            &format!(r#"{{"name":"  alice   smith ","chain_id":4314,"contract":"{advisory}"}}"#),
            "hp_mcp_contacts_v1",
            "https://honeypot.grexie.com",
        );
        assert!(lookup_ok.contains(r#""found":true"#));
        assert!(lookup_ok.contains(advisory_ft1));
        assert!(lookup_ok.contains(r#""fortitude_native""#)); // missing forts3

        let lookup_missing = mcp::execute_honeypot_tool(
            "honeypot_lookup_contact",
            &format!(r#"{{"name":"Alice Smith","chain_id":4314,"contract":"{investor}"}}"#),
            "hp_mcp_contacts_v1",
            "https://honeypot.grexie.com",
        );
        assert!(lookup_missing.contains(&format!("fortitude_tag40:4314:{investor}")));

        // 3. honeypot_create_address_request_link stages Passkey-gated batch (NEVER creates live /connect links directly!)
        let batch_res = mcp::execute_honeypot_tool(
            "honeypot_create_address_request_link",
            &format!(
                r#"{{"recipients":[{{"contact_name":"Alice Smith","recipient_email":"alice@example.com","channel":"email","items":[{{"kind":"evm","token_symbol":"USDC","amount":"$40 USDC"}},{{"kind":"fortitude_tag40","chain_id":4314,"contract":"{investor}","label":"Grexie Investor Pool"}}]}},{{"contact_name":"Bob Jones","channel":"social","items":[{{"kind":"fortitude_tag40","chain_id":4314,"contract":"{advisory}","label":"Grexie Advisory Pool"}}]}}]}}"#
            ),
            "hp_mcp_contacts_v1",
            "https://honeypot.grexie.com",
        );
        assert!(batch_res.contains(r#""isError":false"#), "batch tool failed: {batch_res}");
        let sc = json_get_raw(&batch_res, "structuredContent").unwrap();
        let act_id = json_get_str(sc, "action_id").unwrap();
        assert_eq!(json_get_str(sc, "kind").as_deref(), Some("approve_address_requests"));
        assert!(
            json_get_str(sc, "authorize_url")
                .unwrap()
                .contains("/?action=approve-address-requests&batch=act_")
        );

        // Complete batch action after Passkey approval with created_requests
        let comp = r#"{"created_requests":[{"contact_name":"Alice Smith","token":"AbCd1-EfGh2-IjKl3","url":"https://honeypot.grexie.com/connect/AbCd1-EfGh2-IjKl3","email_sent":true}]}"#;
        let (cst, cbody) = mcp::action_complete_inner(
            &act_id,
            comp,
            Some("hp_mcp_contacts_v1"),
            Some(tok),
        );
        assert_eq!(cst, 200, "batch complete failed: {cbody}");
        assert!(cbody.contains("AbCd1-EfGh2-IjKl3"));

        // Poll action status retrieves created_requests
        let polled = mcp::execute_honeypot_tool(
            "honeypot_get_action_status",
            &format!(r#"{{"action_id":"{act_id}"}}"#),
            "hp_mcp_contacts_v1",
            "https://honeypot.grexie.com",
        );
        assert!(polled.contains("AbCd1-EfGh2-IjKl3"));
    }

    #[test]
    fn mcp_action_links_optional_requested_account_pinning() {
        let to = "0x1111111111111111111111111111111111111111";
        // 1. Omitting `account` leaves `requested_account` absent so user may pick any account in Honeypot UI
        let free_res = mcp::execute_honeypot_tool(
            "honeypot_create_send_link",
            &format!(r#"{{"chain_id":1,"to":"{to}","amount":"0.5"}}"#),
            "hp_mcp_acct_v1",
            "https://honeypot.grexie.com",
        );
        assert!(free_res.contains(r#""isError":false"#), "free send failed: {free_res}");
        assert!(!free_res.contains("requested_account"));

        // 2. Providing `account` pins `requested_account` on the staged action
        let pinned_res = mcp::execute_honeypot_tool(
            "honeypot_create_send_link",
            &format!(r#"{{"chain_id":1,"to":"{to}","amount":"0.5","account":"Grexie Treasury"}}"#),
            "hp_mcp_acct_v1",
            "https://honeypot.grexie.com",
        );
        assert!(pinned_res.contains(r#""isError":false"#), "pinned send failed: {pinned_res}");
        assert!(pinned_res.contains(r#"\"requested_account\":\"Grexie Treasury\""#) || pinned_res.contains(r#""requested_account":"Grexie Treasury""#));
    }

    #[test]
    fn mcp_send_link_resolves_own_accounts_across_fort_frc20_and_evm() {
        db::mock_clear();
        set_mock_now_ms(1_780_000_000_000);
        let fort1 = test_fort1_addr();
        let evm_addr = "0x2222222222222222222222222222222222222222";
        // Build a valid ML-KEM-1024 forts3:... address (1605 bytes starting with 0x02)
        let forts3 = format!("forts3:AgAA{}", "A".repeat(2136));
        assert!(mcp::is_valid_forts3_addr(&forts3));

        let profile = format!(
            r#"{{"activeAccountId":"acc_0","accounts":[{{"id":"acc_0","label":"Personal","fortitudeAddress":"fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h","evmAddress":"0x1111111111111111111111111111111111111111"}},{{"id":"acc_1","label":"Grexie Treasury","fortitudeAddress":"{fort1}","shieldedAddress":"{forts3}","evmAddress":"{evm_addr}"}}]}}"#
        );
        db::put_item(
            mcp::TABLE_MCP,
            &db::Item {
                pk: String::from("MCP_PROFILE#hp_resolve_v1"),
                sk: None,
                attributes_json: profile,
            },
        )
        .unwrap();

        // 1. Native FORT: passing own `fort1...`, `0x...`, or label resolves straight to `forts3:...`
        for ref_to in [&fort1[..], evm_addr, "Grexie Treasury"] {
            let res = mcp::execute_honeypot_tool(
                "honeypot_create_send_link",
                &format!(r#"{{"chain_id":4314,"to":"{ref_to}","amount":"30"}}"#),
                "hp_resolve_v1",
                "https://honeypot.grexie.com",
            );
            assert!(res.contains(r#""isError":false"#), "native FORT own-account send ({ref_to}) failed: {res}");
            let sc = json_get_raw(&res, "structuredContent").unwrap();
            assert_eq!(json_get_str(sc, "target").as_deref(), Some(forts3.as_str()));
            assert_eq!(json_get_str(sc, "symbol").as_deref(), Some("FORT"));
        }

        // 2. Fortitude FRC-20: contract-bound ft1... tag40 accepted, wrong-contract ft1... rejected,
        //    and own account (label / 0x...) resolved cleanly with token_address + decimals in payload
        let token_contract = "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g";
        let other_contract = "fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu";
        let tok_bytes = tag40::decode_fort1_bech32m(token_contract).unwrap();
        let other_bytes = tag40::decode_fort1_bech32m(other_contract).unwrap();
        let valid_ft1 = tag40::encode_tag40_base36(&tag40::derive_tag40([7u8; 32], 4314, &tok_bytes));
        let wrong_ft1 = tag40::encode_tag40_base36(&tag40::derive_tag40([7u8; 32], 4314, &other_bytes));

        let frc20_ok = mcp::execute_honeypot_tool(
            "honeypot_create_send_link",
            &format!(
                r#"{{"chain_id":4314,"token_address":"{token_contract}","symbol":"tFRC20","decimals":6,"to":"{valid_ft1}","amount":"25.5"}}"#
            ),
            "hp_resolve_v1",
            "https://honeypot.grexie.com",
        );
        assert!(frc20_ok.contains(r#""isError":false"#), "FRC-20 valid ft1 failed: {frc20_ok}");
        let sc_frc20 = json_get_raw(&frc20_ok, "structuredContent").unwrap();
        assert_eq!(json_get_str(sc_frc20, "target").as_deref(), Some(valid_ft1.as_str()));
        assert_eq!(json_get_str(sc_frc20, "symbol").as_deref(), Some("tFRC20"));
        assert!(sc_frc20.contains(token_contract));
        assert!(sc_frc20.contains(r#""decimals":6"#));

        let frc20_bad_ft1 = mcp::execute_honeypot_tool(
            "honeypot_create_send_link",
            &format!(
                r#"{{"chain_id":4314,"token_address":"{token_contract}","symbol":"tFRC20","to":"{wrong_ft1}","amount":"1"}}"#
            ),
            "hp_resolve_v1",
            "https://honeypot.grexie.com",
        );
        assert!(frc20_bad_ft1.contains(r#""isError":true"#), "wrong-contract ft1 should be rejected");

        let frc20_own = mcp::execute_honeypot_tool(
            "honeypot_create_send_link",
            &format!(
                r#"{{"chain_id":4314,"token_address":"{token_contract}","symbol":"tFRC20","to":"Grexie Treasury","amount":"12"}}"#
            ),
            "hp_resolve_v1",
            "https://honeypot.grexie.com",
        );
        assert!(frc20_own.contains(r#""isError":false"#), "FRC-20 own-account send failed: {frc20_own}");
        let sc_frc20_own = json_get_raw(&frc20_own, "structuredContent").unwrap();
        assert_eq!(json_get_str(sc_frc20_own, "target").as_deref(), Some(fort1.as_str()));

        // 3. EVM Native: passing own `fort1...` or label resolves straight to `0x...`
        for ref_to in [&fort1[..], "Grexie Treasury"] {
            let evm_native = mcp::execute_honeypot_tool(
                "honeypot_create_send_link",
                &format!(r#"{{"chain_id":8453,"to":"{ref_to}","amount":"0.25"}}"#),
                "hp_resolve_v1",
                "https://honeypot.grexie.com",
            );
            assert!(evm_native.contains(r#""isError":false"#), "EVM native own-account send ({ref_to}) failed: {evm_native}");
            let sc_evm = json_get_raw(&evm_native, "structuredContent").unwrap();
            assert_eq!(json_get_str(sc_evm, "target").as_deref(), Some(evm_addr));
            assert_eq!(json_get_str(sc_evm, "symbol").as_deref(), Some("ETH"));
        }

        // 4. EVM ERC-20: passing own `fort1...` or label resolves to `0x...` with token_address + decimals
        let usdc_addr = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
        let evm_erc20 = mcp::execute_honeypot_tool(
            "honeypot_create_send_link",
            &format!(
                r#"{{"chain_id":8453,"token_address":"{usdc_addr}","symbol":"USDC","decimals":6,"to":"{fort1}","amount":"40"}}"#
            ),
            "hp_resolve_v1",
            "https://honeypot.grexie.com",
        );
        assert!(evm_erc20.contains(r#""isError":false"#), "EVM ERC-20 own-account send failed: {evm_erc20}");
        let sc_erc20 = json_get_raw(&evm_erc20, "structuredContent").unwrap();
        assert_eq!(json_get_str(sc_erc20, "target").as_deref(), Some(evm_addr));
        assert_eq!(json_get_str(sc_erc20, "symbol").as_deref(), Some("USDC"));
        assert!(sc_erc20.contains(usdc_addr));
        assert!(sc_erc20.contains(r#""decimals":6"#));
    }

    #[test]
    fn test_v095_github_rationale_endpoint() {
        db::mock_clear();
        clear_mock_http_requests();
        set_mock_now_ms(1_798_804_800_000);

        let commit = "0123456789abcdef0123456789abcdef01234567";
        let good_url = format!(
            "https://github.com/grexie/fort/blob/{commit}/docs/governance/G1-bootstrap.md"
        );
        let expected_raw = format!(
            "https://raw.githubusercontent.com/grexie/fort/{commit}/docs/governance/G1-bootstrap.md"
        );
        assert_eq!(
            parse_and_rewrite_github_rationale_url(&good_url).unwrap(),
            expected_raw
        );

        // Reject branch names, uppercase SHA, short SHA, query/fragment, traversal, non-GitHub hosts
        for bad in [
            "https://github.com/grexie/fort/blob/main/docs/G1.md",
            "https://github.com/grexie/fort/blob/0123456789ABCDEF0123456789abcdef01234567/docs/G1.md",
            "https://github.com/grexie/fort/blob/0123456789abcdef/docs/G1.md",
            "https://github.com/grexie/fort/raw/0123456789abcdef0123456789abcdef01234567/docs/G1.md",
            "https://github.com/grexie/fort/blob/0123456789abcdef0123456789abcdef01234567/docs/../secret.md",
            "https://github.com/grexie/fort/blob/0123456789abcdef0123456789abcdef01234567/docs/G1.md?raw=1",
            "https://github.com/grexie/fort/blob/0123456789abcdef0123456789abcdef01234567/docs/G1.md#L1",
            "https://evil.example/grexie/fort/blob/0123456789abcdef0123456789abcdef01234567/docs/G1.md",
            "https://raw.githubusercontent.com/grexie/fort/0123456789abcdef0123456789abcdef01234567/docs/G1.md",
        ] {
            assert!(
                parse_and_rewrite_github_rationale_url(bad).is_err(),
                "expected rejection for {bad}"
            );
        }

        // Successful fetch computes NIST FIPS 202 SHA3-256 server-side and returns excerpt
        let doc = b"# Fortitude G1 Liquidity Bootstrap Rationale\nLine 2 \"quoted\"\n";
        let expected_sha3 = tag40::bytes_to_hex_lower(&tag40::sha3_256(doc));
        set_mock_http_response(Some((200, doc.to_vec())));
        let (st, resp) = github_rationale_inner(
            &format!(r#"{{"url":"{good_url}"}}"#),
            Some("198.51.100.11"),
        );
        assert_eq!(st, 200, "unexpected status: {resp}");
        assert!(resp.contains(r#""ok":true"#));
        assert_eq!(json_get_str(&resp, "sha3_256").as_deref(), Some(expected_sha3.as_str()));
        assert_eq!(json_get_u64(&resp, "bytes_len"), Some(doc.len() as u64));
        assert!(resp.contains("Fortitude G1 Liquidity Bootstrap Rationale"));

        let reqs = captured_mock_http_requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].url, expected_raw);

        // Oversized (> 256 KiB) document rejected with HTTP 413
        set_mock_http_response(Some((200, vec![b'A'; MAX_GITHUB_RATIONALE_BYTES + 1])));
        let (st_big, resp_big) = github_rationale_inner(
            &format!(r#"{{"url":"{good_url}"}}"#),
            Some("198.51.100.11"),
        );
        assert_eq!(st_big, 413, "expected 413 for >256KiB: {resp_big}");

        // Upstream 404 maps to HTTP 404
        set_mock_http_response(Some((404, b"Not Found".to_vec())));
        let (st_404, _) = github_rationale_inner(
            &format!(r#"{{"url":"{good_url}"}}"#),
            Some("198.51.100.11"),
        );
        assert_eq!(st_404, 404);
    }

    #[test]
    fn test_v095_evm_rpc_failover_on_http_200_jsonrpc_error() {
        db::mock_clear();
        clear_mock_http_requests();
        set_mock_now_ms(1_798_804_800_000);

        // 1. RPC #1 returns HTTP 200 with JSON-RPC rate-limit error -> automatically fails over to RPC #2!
        set_mock_http_queue(vec![
            (
                200,
                br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"limit exceeded"}}"#
                    .to_vec(),
            ),
            (
                200,
                br#"{"jsonrpc":"2.0","id":1,"result":"0x010203"}"#.to_vec(),
            ),
        ]);
        let rpc_body = r#"{"chainId":1,"payload":{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}}"#;
        let (st, resp) = evm_rpc_execute(rpc_body, Some("203.0.113.5"));
        assert_eq!(st, 200);
        let resp_str = core::str::from_utf8(&resp).unwrap();
        assert!(resp_str.contains("0x010203"), "expected failover result from RPC #2, got: {resp_str}");
        let reqs = captured_mock_http_requests();
        assert_eq!(reqs.len(), 2, "expected 2 upstream attempts across RPC #1 and RPC #2");
        assert_ne!(reqs[0].url, reqs[1].url);

        // 2. Batch JSON-RPC failover when one batch item returns an error on RPC #1
        clear_mock_http_requests();
        set_mock_http_queue(vec![
            (
                200,
                br#"[{"jsonrpc":"2.0","id":1,"result":"0x1"},{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"rate limited"}}]"#
                    .to_vec(),
            ),
            (
                200,
                br#"[{"jsonrpc":"2.0","id":1,"result":"0x1"},{"jsonrpc":"2.0","id":2,"result":"0x2"}]"#
                    .to_vec(),
            ),
        ]);
        let batch_body = r#"{"chainId":1,"payload":[{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]},{"jsonrpc":"2.0","id":2,"method":"eth_blockNumber","params":[]}]}"#;
        let (st_b, resp_b) = evm_rpc_execute(batch_body, Some("203.0.113.5"));
        assert_eq!(st_b, 200);
        assert!(core::str::from_utf8(&resp_b).unwrap().contains(r#""result":"0x2""#));
        assert_eq!(captured_mock_http_requests().len(), 2);

        // 3. When BOTH RPCs return a genuine contract revert JSON-RPC error, return HTTP 200 with error (not 502)
        clear_mock_http_requests();
        let revert_err = br#"{"jsonrpc":"2.0","id":1,"error":{"code":3,"message":"execution reverted"}}"#;
        set_mock_http_queue(vec![(200, revert_err.to_vec()), (200, revert_err.to_vec())]);
        let (st_r, resp_r) = evm_rpc_execute(rpc_body, Some("203.0.113.5"));
        assert_eq!(st_r, 200);
        assert!(core::str::from_utf8(&resp_r).unwrap().contains("execution reverted"));

        // 4. F11: Truncated single object and unclosed batch array elements MUST trigger failover!
        assert!(jsonrpc_response_has_error(br#"{"jsonrpc":"2.0","id":1,"result":"0x1""#));
        assert!(jsonrpc_response_has_error(br#"[{"jsonrpc":"2.0","id":1,"result":"0x1""#));
        assert!(jsonrpc_response_has_error(br#"[{"jsonrpc":"2.0","id":1,"result":"unclosed}]"#));
        assert!(!jsonrpc_response_has_error(br#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#));
        assert!(!jsonrpc_response_has_error(br#"[{"jsonrpc":"2.0","id":1,"result":"0x1"}]"#));

        clear_mock_http_requests();
        set_mock_http_queue(vec![
            (200, br#"{"jsonrpc":"2.0","id":1,"result":"0x1""#.to_vec()), // truncated!
            (200, br#"{"jsonrpc":"2.0","id":1,"result":"0xfeed"}"#.to_vec()),
        ]);
        let (st_t, resp_t) = evm_rpc_execute(rpc_body, Some("203.0.113.5"));
        assert_eq!(st_t, 200);
        assert!(core::str::from_utf8(&resp_t).unwrap().contains("0xfeed"));
        assert_eq!(captured_mock_http_requests().len(), 2);

        // 5. F11: Batch request where RPC #1 returns valid batch response (with item revert) and
        // RPC #2 returns a single-object error ("batch not supported") -> MUST keep RPC #1's batch response!
        clear_mock_http_requests();
        let rpc1_batch_revert = br#"[{"jsonrpc":"2.0","id":1,"result":"0x1"},{"jsonrpc":"2.0","id":2,"error":{"code":3,"message":"execution reverted"}}]"#;
        let rpc2_single_obj_err = br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"batch not supported"}}"#;
        set_mock_http_queue(vec![
            (200, rpc1_batch_revert.to_vec()),
            (200, rpc2_single_obj_err.to_vec()),
        ]);
        let (st_keep, resp_keep) = evm_rpc_execute(batch_body, Some("203.0.113.5"));
        assert_eq!(st_keep, 200);
        let keep_str = core::str::from_utf8(&resp_keep).unwrap();
        assert!(keep_str.trim().starts_with('['), "expected batch response preserved, got: {keep_str}");
        assert!(keep_str.contains("execution reverted"));
    }

    #[test]
    fn test_v095_proxy_per_ip_rate_limiting() {
        db::mock_clear();
        set_mock_now_ms(1_798_804_800_000);

        // IP A hits ceiling at request 4 when max_per_ip = 3
        for _ in 0..3 {
            assert!(check_proxy_rate_limit("RL#TEST#", Some("198.51.100.77"), 3, 2, "rate limited").is_ok());
        }
        let blocked = check_proxy_rate_limit("RL#TEST#", Some("198.51.100.77"), 3, 2, "rate limited");
        assert_eq!(blocked.unwrap_err().0, 429);

        // IP B is completely isolated and unaffected!
        assert!(check_proxy_rate_limit("RL#TEST#", Some("198.51.100.88"), 3, 2, "rate limited").is_ok());

        // Anonymous callers use stricter anon ceiling (2)
        assert!(check_proxy_rate_limit("RL#TEST#", None, 3, 2, "rate limited").is_ok());
        assert!(check_proxy_rate_limit("RL#TEST#", None, 3, 2, "rate limited").is_ok());
        assert_eq!(
            check_proxy_rate_limit("RL#TEST#", None, 3, 2, "rate limited").unwrap_err().0,
            429
        );
    }

    #[test]
    fn test_v095_wave3_liquidity_pool_tag40_and_mcp_resolution() {
        // Verify exact FIP-119 FortitudeLiquidityPool addresses & issuer tag40s on Mainnet (4134) and Maranaia (4314)
        let flp_mainnet = "fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe";
        let flp_maranaia = "fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh";
        let issuer_mainnet = "ft14y2nm15gv4mzs959juyrus1k0bx5zqghc2mvjdn6odrx50a91pcd0qmc7s2ern";
        let issuer_maranaia = "ft14byuwcpn8011ul4hgp8ri52iy5pujfy2z1ls9mkge3t14n8hp5sw28619uaoqf";

        let main_bytes = tag40::decode_fort1_bech32m(flp_mainnet).expect("mainnet FLP fort1");
        let mara_bytes = tag40::decode_fort1_bech32m(flp_maranaia).expect("maranaia FLP fort1");

        let main_tag = tag40::decode_tag40_base36(issuer_mainnet, 4134, &main_bytes)
            .expect("mainnet FLP issuer tag40 valid");
        assert!(tag40::verify_tag40_nonzero(&main_tag, 4134, &main_bytes));
        assert!(tag40::decode_tag40_base36(issuer_mainnet, 4314, &mara_bytes).is_err());

        let mara_tag = tag40::decode_tag40_base36(issuer_maranaia, 4314, &mara_bytes)
            .expect("maranaia FLP issuer tag40 valid");
        assert!(tag40::verify_tag40_nonzero(&mara_tag, 4314, &mara_bytes));
        assert!(tag40::decode_tag40_base36(issuer_maranaia, 4134, &main_bytes).is_err());

        // Wave 3b: Verify FIP-120 GrexieAuthorityRegistryProxy & FortitudeBugBountyProxy fort1 addresses
        for addr in [
            "fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c",
            "fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8",
            "fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96",
            "fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre",
        ] {
            assert!(
                tag40::decode_fort1_bech32m(addr).is_some(),
                "invalid FIP-120 genesis proxy address: {addr}"
            );
        }
    }
}
