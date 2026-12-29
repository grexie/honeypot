//! Honeypot MCP Server (`POST /mcp`), Passkey OAuth 2.1 + PKCE Ceremony,
//! Read-Only Account Directory Lookup, and Passkey-Gated Action Deep Links.
//!
//! Zero-custody guarantee:
//! - Private keys, mnemonics, spend keys, and viewing keys NEVER leave the browser.
//! - MCP agents can ONLY inspect the user's explicitly approved public account directory
//!   (labels, active account, `fort1...`, `forts2:...`, `0x...`, networks, tokens).
//! - EVERY destructive action (sending funds, calling contracts, deploying contracts,
//!   voting or submitting grants) is strictly deferred to a Passkey-gated Honeypot deep link
//!   (`https://honeypot.grexie.com/action?id=...` or `https://honeypot.grexie.com/deploy?intent=...`).

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use wasi::http::types::{Fields, IncomingRequest, Method, ResponseOutparam};
use wasi::random::random as wasi_random;

use super::{
    bytes_to_hex, ct_eq_ascii_hex, db, forward_http, is_valid_json_object, json_get_raw,
    json_get_str, json_get_u64, prefixed, push_json_escaped, push_u64, push_url_encoded,
    read_incoming_body_checked, send_bytes, send_err, send_raw_with_headers, server_now_ms,
    sha256_hex, u64_to_bytes, validate_id, verify_vault_auth, INDEX_HTML, TABLE_VAULTS,
};

const TABLE_MCP: &str = "honeypot_mcp";
const AUTH_CODE_TTL_MS: u64 = 300_000; // 5 minutes
const MCP_TOKEN_TTL_MS: u64 = 30 * 86_400 * 1000; // 30 days
const ACTION_TTL_MS: u64 = 1_800_000; // 30 minutes
const MAX_MCP_BODY: usize = 64 * 1024;
const MAX_PROFILE_BYTES: usize = 16 * 1024;

pub const SKILL_MD: &str = r#"---
name: honeypot
description: Look up the user's configured Honeypot wallet accounts (labels, active account, Fortitude `fort1...` & shielded `forts2:...` receiving addresses, EVM `0x...` addresses, configured networks & tokens) via Honeypot MCP (`https://honeypot.grexie.com/mcp`) and defer ALL destructive actions (sends, contract calls, contract deployments, grant submissions/votes) to Passkey-gated Honeypot deep links.
---

# Honeypot Wallet — Read-Only MCP & Deep-Link Action Skill

- **Wallet UI:** https://honeypot.grexie.com
- **Streamable HTTP MCP Endpoint (Passkey OAuth 2.1):** `https://honeypot.grexie.com/mcp`
- **This Skill URL:** `https://honeypot.grexie.com/skill/SKILL.md` (also exposed as MCP resource `honeypot://skill/SKILL.md`)
- **Companion Explorer & Contract MCP:** `https://fortscan.grexie.com/mcp` (`https://fortscan.grexie.com/skill/SKILL.md`)
- **Companion Grants DAO MCP:** `https://grants.fortitude.grexie.com/mcp` (`https://grants.fortitude.grexie.com/skill/SKILL.md`)

---

## 1. Zero-Custody Security Model

Honeypot is a **zero-knowledge, Passkey-protected post-quantum wallet**:
- Private keys (`spend_sk`, `viewing_dk`, ML-DSA-65 `secretKey`, EVM private keys, 24-word BIP-39 seeds) **NEVER** leave the user's browser and are **NEVER** accessible via MCP.
- Connecting to `https://honeypot.grexie.com/mcp` triggers a standard **MCP OAuth 2.1 + PKCE S256 Passkey ceremony** (`/oauth/authorize`). The user unlocks Honeypot with their Passkey and explicitly approves sharing their **read-only public account directory**.
- **NEVER ask the user to paste a private key or seed phrase into chat.**

## 2. MCP Tools (`POST https://honeypot.grexie.com/mcp`)

| Tool | Purpose |
|---|---|
| `honeypot_list_accounts` | List configured accounts (labels, active account ID, `fort1...`, `forts2:...`, `0x...`, custom tokens) |
| `honeypot_get_active_account` | Get the currently selected account and active network |
| `honeypot_list_networks` | List supported networks (`Fortitude` Mainnet Coming Soon, `Fortitude Maranaia` 4314, Ethereum, Base, etc.) |
| `honeypot_create_send_link` | Create a 30-min Passkey-gated deep link (`https://honeypot.grexie.com/action?id=act_...`) to send FORT or EVM tokens |
| `honeypot_create_scoped_tag_link` | Create a 30-min Passkey-gated link to explicitly derive & share your per-contract scoped `tag32` for up to 12 named `fort1...` contracts (per-contract consent checkboxes; zero private keys leave Honeypot) |
| `honeypot_create_claim_commitment_link` | Create a 30-min Passkey-gated link to derive a wallet-held claim commitment (`P(0x46545306, domainSep, claimSecret, claimNonce)`) for a Vault or FRC-34 contract BEFORE using it on-chain; Honeypot reads `domainSeparator()`, persists the seed-recoverable claim in the encrypted vault, and never exposes `claimSecret` |
| `honeypot_create_shielded_balance_link` | Create a 30-min Passkey-gated consent link (per-contract checkboxes defaulting **OFF**) to read `frc34`, `fortswap_vault`, or `native_fort` balances (`balance_base_units` + `max_spendable_base_units`, or `mode: "sufficient"` boolean only; zero note IDs) |
| `honeypot_create_contract_call_link` | Create a 30-min Passkey-gated deep link (`https://honeypot.grexie.com/action?id=act_...`) for any Fortitude FIP-4 contract call (supports `scoped_tag_slots`, B2 `derived_slots` for claim commitments, B8 `payout_slots` for 1,332-byte `fip115_sealed` native FORT unwraps, and disclosed `attached_value_base_units` for `WFORT.deposit`) |
| `honeypot_create_permit_link` | Create a 30-min Passkey-gated deep link to sign (and optionally atomically submit) an **FRC-2634 Scoped Cross-Contract Permit** (`ScopedPermitFRC20.consumeScopedPermitAndCall`) without weakening per-contract scoped caller tags |
| `honeypot_create_shielded_action_link` | Create a 30-min Passkey-gated deep link for **first-class FRC-34 & FortSwap Vault actions** (`frc34_transfer`, `frc34_mint`, `frc34_deposit_to_escrow`, `frc34_claim_from_escrow`, `fortswap_claim_to_vault_note`, `fortswap_vault_withdraw`, `fortswap_redeem_claim`) or **ABI-encoded generic Fortscan-verified L2 circuit calls** (`verified_l2_call`), proved locally in Honeypot's WASM enclave |
| `honeypot_create_deploy_link` | Convert a Fortscan staged deploy intent (`dep_...`) OR multi-step deploy bundle (`bun_...`) into a Passkey-gated Honeypot link (`https://honeypot.grexie.com/deploy?intent=dep_...` or `?bundle=bun_...`) |
| `honeypot_get_action_status` | Poll whether the user authorized & completed an `act_...` deep link -> returns `status`, `tx_hash`, `tx_hashes`, `settle_tx_hash`, `public_inputs`, `claims`, `claim_result`, `shielded_balances`, `permit_artifact`, `contract_tags`, and Fortscan URL |

## 3. Mandatory Workflow for Destructive Actions

For **any** transfer, contract call, contract deployment, or governance vote:
1. Inspect account addresses first with `honeypot_list_accounts` / `honeypot_get_active_account`.
2. Build a deep link via `honeypot_create_send_link`, `honeypot_create_contract_call_link`, `honeypot_create_shielded_action_link`, or `fortscan_create_deploy_intent` / `fortscan_create_deploy_bundle` -> `https://honeypot.grexie.com/deploy?intent=...` (or `?bundle=...`).
3. Hand the clickable Honeypot URL to the user so they review exact parameters and confirm with their **WebAuthn Passkey** inside Honeypot.
4. Once completed, poll `honeypot_get_action_status` (or `fortscan_get_deploy_intent` / `fortscan_get_deploy_bundle`) and **ALWAYS** give the user clickable network-prefixed explorer links (`https://fortscan.grexie.com/<testnet-maranaia|mainnet>/tx/<tx_hash>` and `https://fortscan.grexie.com/<testnet-maranaia|mainnet>/contract/<address>`).

## 4. Call Identity Mode, Gas Limits, FRC-2634 Scoped Permits, Vault Notes, WFORT & Verified L2 Proving

- **Scoped Caller Tags (`msg.sender`):** All Fortitude contract calls sent via Honeypot MCP action links (`/action?id=...`), creator constructor `init`, and dApp `fort_signTransaction` use **per-contract scoped caller tags** (`Poseidon2-16(spend_sk, contract_address)`). Because each contract sees a distinct `tag32` for the same wallet, cross-contract FRC-20 deposits must use either a push flow (`transferAndCall` / receiver hook) OR an **FRC-2634 Scoped Cross-Contract Permit** (`honeypot_create_permit_link` / WalletConnect `fort_signScopedPermit`) — never `approve` + `transferFrom(msg.sender, ...)`.
- **FRC-2634 Scoped Permits (`ScopedPermitFRC20`):** Cryptographically binds `(token_address, spender_address, max_amount, amount <= max_amount, operation_hash = Poseidon2(callback_data), expiry_ms, single-use permit_nf, chain_id, genesis_hash, domain_separator)` inside a local Plonky3 STARK proof and executes atomically via `consumeScopedPermitAndCall(...) -> IFRC20Receiver(spender).onFRC20Received(...)`.
- **First-Class Shielded FRC-34, FortSwap Vault Notes (`FSV\x01`) & Generic Verified L2 Proving:** Honeypot resolves contract L2 circuits AND verified ABIs dynamically from Fortscan (`/api/fortscan/sources/<addr>`) and **independently cross-checks the live RPC `/account/<addr>` `code_hash`** before proving in local WASM RAM.
  - **`frc34_transfer` `params`:** `{ "recipient": "forts2:...", "amount_base_units": "1000000000000000000" }`
  - **`frc34_mint` `params`:** `{ "amount_base_units": "100000000000", "testnet_minter_seed_hex": "<optional 64-hex, chain 4314 ONLY>", "recipient": "forts2:... (optional, defaults to self)" }`. Pre-checks `minterCommitment()`, `totalSupply()`, and `maxSupply()` on-chain before proving; without a seed, tries own issuer key or open `shieldedFaucet`.
  - **`frc34_deposit_to_escrow` `params`:** `{ "target_contract": "fort1...", "deposit_commitment_hex": "<64-hex>", "amount_base_units": "1000000000000000000" }`
  - **`frc34_claim_from_escrow` `params`:** `{ "claim_label": "swap-42" (recommended — wallet derives secret & deterministic nonce in RAM), "claim_nonce_hex": "<optional 64-hex>", "amount_base_units": "<optional — auto-read from escrowClaimAmount()>" }`
  - **`fortswap_claim_to_vault_note` `params`:** `{ "claim_label": "swap-42", "claim_nonce_hex": "<optional>" }` -> redeems Vault claim into encrypted `FSV\x01` Vault notes (ephemeral caller).
  - **`fortswap_vault_withdraw` `params`:** `{ "asset": "fort1...", "amount_base_units": "...", "settle_to_wallet": true }` -> spends up to 2 Vault notes (ephemeral caller); defaults recipient to token-scoped tag (FRC-20) or fresh wallet-held escrow claim (FRC-34) and optionally settles FRC-34 escrow claim in a 2nd tx (`settle_tx_hash`).
  - **`fortswap_redeem_claim` `params`:** `{ "claim_label": "swap-42", "claim_nonce_hex": "<optional>" }` -> **preferred single-approval, crash-resumable full exit** (`shieldedClaimToNote` -> `shieldedWithdraw` -> `shieldedClaimFromEscrow` for FRC-34; returns `tx_hashes`, `asset`, `amount_base_units`).
  - **`verified_l2_call` `params` (ABI-encoded `args` mode — recommended):**
    ```json
    {
      "function_name": "depositFRC20WithTagProof",
      "scoped": true,
      "args": { "asset": "fort1<token>", "depositNonce": "0x<64-hex>" },
      "private_digests": { "spendSk": "$wallet.spendSk" },
      "public_bytes32": {
        "assetHash": "<H(token)>",
        "tokenOwnerTag": "$wallet.scopedTag:fort1<token>",
        "zeroSalt": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "routerHash": "<H(router)>",
        "beneficiaryHash": "$wallet.hash($wallet.scopedTag:fort1<router>)",
        "depositNf": "$wallet.poseidon2(0x46545201, $wallet.spendSk, 0x<64-hex>)"
      },
      "public_u128s": { "amount": "2000000000" }
    }
    ```
    Honeypot encodes calldata directly from the verified ABI so every wallet-derived public input matches identically in both proof and calldata, and returns `{ tx_hash, verifier_id_hex, code_hash, public_inputs }`. Legacy `calldata_prefix_hex` is also supported with optional `calldata_slots: [{ byte_offset, public_input }]` (and verified against ABI offsets).
  - **Wallet Derivation Language & Guard Rails:** Supports `$wallet.scopedTag:<fort1...>`, `$wallet.claimCommitment:<domHex_or_fort1>:<label>[:<nonceHex>]`, `$wallet.claimNonce:<domHex_or_fort1>:<label>`, `$wallet.hash(<expr>)`, `$wallet.compress(<a>, <b>)`, `$wallet.poseidon2(<domain>, <args>...)`, and `u128:<value>` operands up to nesting depth 8. `$wallet.spendSk`, `$wallet.ownerPk`, and `$wallet.claimSecret:<label>` are **STRICTLY FORBIDDEN** as top-level public inputs; generic `$wallet.poseidon2` denies reserved domains `0x46540107`, 1-operand `0x46540101`, and `0x46545343`.
- **Native FORT via Immutable `WFORT` (`payout_slots` & Disclosed Value):**
  - Attached FORT (`attached_value_base_units` / `fort_signTransaction.value`) is passed as FIP-115 `disclosed_value` so `WFORT.deposit` and `WFORT.depositAndCall` accept native FORT directly.
  - For native FORT payouts (`WFORT.withdraw`, `FortSwapV2Router.swapExactTokensForFORT`, `removeLiquidityFORT`, `withdrawCreditAsFORT`), place 1,332 zero bytes at the `sealedEnvelope` body offset in calldata and pass `payout_slots: [{ "byte_offset": <off>, "encoding": "fip115_sealed", "amount_base_units": "<u128>" }]`. Honeypot seals a fresh ML-KEM-768 FIP-115 note directly to the user's shielded address in local RAM without any dApp ever seeing a viewing key!
- **Gas Limits:**
  - `honeypot_create_contract_call_link` defaults to **`5,000,000`** gas (valid range `100,000..=10,000,000`).
  - `honeypot_create_permit_link` & `honeypot_create_shielded_action_link` default to **`6,000,000`** gas.
  - dApp `fort_signTransaction` defaults to **`5,000,000`** gas (valid range `1..=10,000,000`).
- **Constructor `init_calldata_hex`:** Must ALWAYS begin with the 4-byte FIP-4 init selector **`0x00000000`** (even for zero-argument constructors: `"0x00000000"`). Honeypot waits for the on-chain receipt and verifies `receipt.success === true` before confirming initialization.

## 5. Third-Party dApp Connection Protocol (E2E-Encrypted Relay)

Public web dApps connect to Honeypot without needing an authenticated MCP session:
1. **Pairing URI & Encryption:** Generate a 32-byte random `topic` (64 hex), a 32-byte symmetric pairing key `symKey` (64 hex), and an X25519 ephemeral keypair. Build the URI `wc:<topic>@2?relay-protocol=irn&symKey=<64-hex>` and open `https://honeypot.grexie.com/#wc=<encodeURIComponent(uri)>`.
   - Every relay envelope is encrypted with **AES-256-GCM** (12-byte random IV prepended to ciphertext, base64url/base64 encoded) with AAD `UTF-8("${topic}:${senderId}")`.
   - Authenticate relay calls with `auth = hex(SHA-256("honeypot:wc:auth:v1:" + symKeyHex))`.
2. **Relay Endpoints (256 KiB body cap / 240 KiB ciphertext cap):** `POST /api/wc/publish` (`{ id, topic, sender, ciphertext, ts, auth }`), `POST /api/wc/poll` (`{ topic, auth, afterSk?, limit? }`), `POST /api/wc/ack` (`{ topic, auth, sks }`), plus optional WebSocket `wss://honeypot.grexie.com/ws/wc`.
3. **Discovering per-contract scoped tags BEFORE the first transaction:** Include `contractTagTargets: ["fort1..."]` (up to **12** Bech32m `fort1...` contract addresses) in your `WcSessionProposal`. Honeypot returns `fortitudeMeta.contractTags` for consented contracts.
4. **Wallet Claim Commitments (`fort_getClaimCommitment`):** Pass `params: [{ contract_address, claim_label, claim_nonce_hex? }]` -> returns `{ claim_commitment_hex, claim_nonce_hex, claim_label, domain_sep_hex }`. Claim labels are namespaced by dApp origin and persisted in the encrypted Honeypot vault.
5. **Consent-Gated Shielded Balances (`fort_getShieldedBalance`):** Pass `params: [{ requests: [{ kind: "frc34" | "fortswap_vault" | "native_fort", contract_address?, asset?, amount_base_units? }], mode?: "balance" | "sufficient" }]`. Per-contract consent defaults to **OFF** and is scoped strictly to the active session; returns `{ balances: [...] }` with zero note IDs.
6. **Signing transactions (`fort_signTransaction`):** Pass `params: [{ chain_id, genesis_hash, to, data, value, gas_limit, sponsored, sponsor_url, derived_slots?, payout_slots? }]`.
   - `derived_slots`: `[{ byte_offset, claim: { contract_address, claim_label, claim_nonce_hex? } }]` injects wallet claim commitments into calldata and returns `{ tx_hash, claims }`.
   - `payout_slots`: `[{ byte_offset, encoding: "fip115_sealed", amount_base_units }]` injects a 1,332-byte FIP-115 sealed FORT note envelope for the user's wallet.
   - `value`: attached FORT in `10^-18` base units (sent as FIP-115 `disclosed_value`).
7. **Signing FRC-2634 Scoped Permits (`fort_signScopedPermit`):** Pass `params: [{ token_address, spender_address, max_amount, amount?, expiry_ms, callback_data_hex?, operation_hash_hex?, description?, submit?: boolean, gas_limit? }]`.
8. **Verified Shielded L2 Proving (`fort_proveAndCallL2`):** Pass `params: [{ action_type: "frc34_transfer" | "frc34_mint" | "frc34_deposit_to_escrow" | "frc34_claim_from_escrow" | "fortswap_claim_to_vault_note" | "fortswap_vault_withdraw" | "fortswap_redeem_claim" | "verified_l2_call", contract_address, description?, gas_limit?, params: { ... } }]`. Returns `{ tx_hash, verifier_id_hex, code_hash, public_inputs?, tx_hashes?, settle_tx_hash?, asset?, amount_base_units? }`.
"#;

pub fn resolve_origin(request: &IncomingRequest) -> String {
    let candidates = [
        first_header(request, "x-forwarded-host"),
        first_header(request, "host"),
        request.authority().filter(|s| !s.trim().is_empty()),
    ];
    for cand in candidates.iter().flatten() {
        let lower = cand
            .split(',')
            .next()
            .unwrap_or(cand)
            .trim()
            .to_ascii_lowercase();
        let host_only = lower.split_once(':').map(|(h, _)| h).unwrap_or(&lower);
        if matches!(
            host_only,
            "honeypot.grexie.com" | "honeypot.grexie.dev" | "honeypot.solid.grexie.com"
        ) {
            let mut out = String::from("https://");
            out.push_str(host_only);
            return out;
        }
    }
    let is_proxied_https = first_header(request, "x-forwarded-proto")
        .map(|p| p.eq_ignore_ascii_case("https"))
        .unwrap_or(false)
        || first_header(request, "cf-ray").is_some();
    if !is_proxied_https {
        for cand in candidates.iter().flatten() {
            let lower = cand
                .split(',')
                .next()
                .unwrap_or(cand)
                .trim()
                .to_ascii_lowercase();
            if let Some((host_only, port)) = lower.split_once(':') {
                if (host_only == "localhost" || host_only == "127.0.0.1")
                    && !port.is_empty()
                    && port.bytes().all(|b| b.is_ascii_digit())
                {
                    let mut out = String::from("http://");
                    out.push_str(host_only);
                    out.push(':');
                    out.push_str(port);
                    return out;
                }
            }
        }
    }
    String::from("https://honeypot.grexie.com")
}

fn first_header(request: &IncomingRequest, name: &str) -> Option<String> {
    let hdrs = request.headers();
    let vals = hdrs.get(&name.to_string());
    vals.first()
        .and_then(|b| core::str::from_utf8(b).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn extract_bearer(request: &IncomingRequest) -> Option<String> {
    let auth = first_header(request, "authorization")?;
    let tok = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))?
        .trim();
    if tok.is_empty() {
        None
    } else {
        Some(tok.to_string())
    }
}

fn send_cors_json(out: ResponseOutparam, status: u16, cache_control: &str, body: &[u8]) {
    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[b"application/json; charset=utf-8".to_vec()]);
    let _ = headers.set(&"content-length".to_string(), &[u64_to_bytes(body.len() as u64)]);
    let _ = headers.set(&"cache-control".to_string(), &[cache_control.as_bytes().to_vec()]);
    let _ = headers.set(&"access-control-allow-origin".to_string(), &[b"*".to_vec()]);
    let _ = headers.set(
        &"access-control-allow-methods".to_string(),
        &[b"GET, POST, OPTIONS".to_vec()],
    );
    let _ = headers.set(
        &"access-control-allow-headers".to_string(),
        &[b"Content-Type, Authorization, Mcp-Session-Id".to_vec()],
    );
    let _ = headers.set(
        &"access-control-expose-headers".to_string(),
        &[b"WWW-Authenticate".to_vec()],
    );
    send_raw_with_headers(out, status, headers, body, false);
}

fn send_unauthorized_mcp(out: ResponseOutparam, origin: &str) {
    let mut www = String::from(r#"Bearer realm="honeypot", resource_metadata=""#);
    www.push_str(origin);
    www.push_str(r#"/.well-known/oauth-protected-resource""#);
    let body = br#"{"error":"unauthorized","error_description":"Sign in via Honeypot Passkey OAuth 2.1 ceremony to connect MCP"}"#;
    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[b"application/json; charset=utf-8".to_vec()]);
    let _ = headers.set(&"content-length".to_string(), &[u64_to_bytes(body.len() as u64)]);
    let _ = headers.set(&"cache-control".to_string(), &[b"no-store".to_vec()]);
    let _ = headers.set(&"www-authenticate".to_string(), &[www.into_bytes()]);
    let _ = headers.set(&"access-control-allow-origin".to_string(), &[b"*".to_vec()]);
    let _ = headers.set(
        &"access-control-expose-headers".to_string(),
        &[b"WWW-Authenticate".to_vec()],
    );
    send_raw_with_headers(out, 401, headers, body, false);
}

pub fn is_mcp_route(path: &str) -> bool {
    path == "/mcp"
        || path == "/skill/SKILL.md"
        || path == "/SKILL.md"
        || path == "/.well-known/skill.md"
        || path == "/.well-known/oauth-protected-resource"
        || path == "/.well-known/oauth-protected-resource/mcp"
        || path == "/.well-known/oauth-authorization-server"
        || path == "/.well-known/openid-configuration"
        || path == "/oauth/register"
        || path == "/oauth/authorize"
        || path == "/oauth/approve"
        || path == "/oauth/token"
        || path == "/api/mcp/profile"
        || path.starts_with("/api/mcp/action/")
        || path.starts_with("/api/oauth/client/")
}

pub fn handle(
    method: &Method,
    path: &str,
    raw_path: &str,
    request: &IncomingRequest,
    out: ResponseOutparam,
) {
    let origin = resolve_origin(request);

    if matches!(method, Method::Options)
        && (path == "/mcp"
            || path.starts_with("/.well-known/")
            || path.starts_with("/oauth/")
            || path.starts_with("/api/mcp/")
            || path.starts_with("/api/oauth/")
            || path == "/skill/SKILL.md"
            || path == "/SKILL.md")
    {
        send_cors_json(out, 204, "no-store", b"");
        return;
    }

    // 1. Agent Skill in obvious locations
    if matches!(method, Method::Get | Method::Head)
        && (path == "/skill/SKILL.md" || path == "/SKILL.md" || path == "/.well-known/skill.md")
    {
        let headers = Fields::new();
        let _ = headers.set(&"content-type".to_string(), &[b"text/markdown; charset=utf-8".to_vec()]);
        let _ = headers.set(&"content-length".to_string(), &[u64_to_bytes(SKILL_MD.len() as u64)]);
        let _ = headers.set(&"cache-control".to_string(), &[b"public, max-age=300".to_vec()]);
        let _ = headers.set(&"access-control-allow-origin".to_string(), &[b"*".to_vec()]);
        send_raw_with_headers(
            out,
            200,
            headers,
            SKILL_MD.as_bytes(),
            matches!(method, Method::Head),
        );
        return;
    }

    // 2. OAuth 2.1 Discovery (RFC 9728 + RFC 8414)
    if matches!(method, Method::Get | Method::Head)
        && (path == "/.well-known/oauth-protected-resource"
            || path == "/.well-known/oauth-protected-resource/mcp")
    {
        let mut doc = String::from(r#"{"resource":""#);
        push_json_escaped(&mut doc, &origin);
        doc.push_str(r#"/mcp","authorization_servers":[""#);
        push_json_escaped(&mut doc, &origin);
        doc.push_str(r#""],"bearer_methods_supported":["header"],"scopes_supported":["accounts:read","actions:link"],"resource_documentation":""#);
        push_json_escaped(&mut doc, &origin);
        doc.push_str(r#"/skill/SKILL.md"}"#);
        send_cors_json(out, 200, "public, max-age=300", doc.as_bytes());
        return;
    }

    if matches!(method, Method::Get | Method::Head)
        && (path == "/.well-known/oauth-authorization-server"
            || path == "/.well-known/openid-configuration")
    {
        let mut doc = String::from(r#"{"issuer":""#);
        push_json_escaped(&mut doc, &origin);
        doc.push_str(r#"","authorization_endpoint":""#);
        push_json_escaped(&mut doc, &origin);
        doc.push_str(r#"/oauth/authorize","token_endpoint":""#);
        push_json_escaped(&mut doc, &origin);
        doc.push_str(r#"/oauth/token","registration_endpoint":""#);
        push_json_escaped(&mut doc, &origin);
        doc.push_str(r#"/oauth/register","response_types_supported":["code"],"response_modes_supported":["query"],"grant_types_supported":["authorization_code"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["none","client_secret_post"],"scopes_supported":["accounts:read","actions:link"],"service_documentation":""#);
        push_json_escaped(&mut doc, &origin);
        doc.push_str(r#"/skill/SKILL.md"}"#);
        send_cors_json(out, 200, "public, max-age=300", doc.as_bytes());
        return;
    }

    // 3. OAuth Authorize Page -> serve Honeypot React SPA (`McpAuthorizePanel`)
    if path == "/oauth/authorize" && matches!(method, Method::Get | Method::Head) {
        let query = raw_path.split_once('?').map(|(_, q)| q).unwrap_or("");
        if let Some(redir) = get_query_param(query, "redirect_uri") {
            if !is_allowed_redirect_uri(&redir) {
                send_err(out, 400, "disallowed redirect_uri");
                return;
            }
        }
        send_bytes(
            out,
            200,
            "text/html; charset=utf-8",
            "no-store",
            INDEX_HTML,
            matches!(method, Method::Head),
        );
        return;
    }

    if let Some(client_id) = path.strip_prefix("/api/oauth/client/") {
        if matches!(method, Method::Get) {
            handle_get_oauth_client(client_id, out);
            return;
        }
    }

    if path == "/oauth/register" && matches!(method, Method::Post) {
        handle_oauth_register(request, out);
        return;
    }

    if path == "/oauth/approve" && matches!(method, Method::Post) {
        handle_oauth_approve(request, out);
        return;
    }

    if path == "/oauth/token" && matches!(method, Method::Post) {
        handle_oauth_token(request, out);
        return;
    }

    // 4. Honeypot Public Profile Sync (called from browser when accounts/labels change)
    if path == "/api/mcp/profile" && matches!(method, Method::Post) {
        handle_profile_sync(request, out);
        return;
    }

    // 5. Action Intent Read & Completion Callback (used by Honeypot `/action?id=act_...`)
    if let Some(rest) = path.strip_prefix("/api/mcp/action/") {
        if matches!(method, Method::Get) && !rest.contains('/') {
            handle_get_action(rest, &origin, out);
            return;
        }
        if let Some(act_id) = rest.strip_suffix("/complete") {
            if matches!(method, Method::Post) && !act_id.contains('/') {
                handle_complete_action(act_id, request, out);
                return;
            }
        }
    }

    // 6. Protected Streamable HTTP MCP Endpoint (`POST /mcp` & `GET /mcp`)
    if path == "/mcp" {
        handle_mcp_endpoint(method, request, &origin, out);
        return;
    }

    send_err(out, 405, "method not allowed");
}

fn is_loopback_boundary(rest: &str) -> bool {
    match rest.as_bytes().first() {
        None | Some(b'/') | Some(b'?') => true,
        Some(b':') => {
            let after_colon = &rest[1..];
            let port_end = after_colon
                .find(|c| c == '/' || c == '?')
                .unwrap_or(after_colon.len());
            let port = &after_colon[..port_end];
            !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit())
        }
        _ => false,
    }
}

fn is_allowed_redirect_uri(uri: &str) -> bool {
    let t = uri.trim();
    if t.is_empty()
        || t.len() > 2048
        || t.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        || t.contains('#')
        || t.contains('\\')
    {
        return false;
    }
    if let Some(rest) = t.strip_prefix("http://127.0.0.1") {
        return is_loopback_boundary(rest);
    }
    if let Some(rest) = t.strip_prefix("http://localhost") {
        return is_loopback_boundary(rest);
    }
    if let Some(rest) = t.strip_prefix("http://[::1]") {
        return is_loopback_boundary(rest);
    }
    if let Some(rest) = t.strip_prefix("https://") {
        let host_end = rest.find(|c| c == '/' || c == '?' || c == ':').unwrap_or(rest.len());
        let host = &rest[..host_end];
        return !host.is_empty()
            && !host.contains('@')
            && host.contains('.')
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    }
    for scheme in ["vscode://", "antigravity://", "cursor://"] {
        if let Some(rest) = t.strip_prefix(scheme) {
            return !rest.is_empty();
        }
    }
    false
}

/// Parses a strict JSON array of strings (e.g. `redirect_uris`), rejecting non-string items
/// and malformed JSON arrays.
fn parse_json_string_array(raw: &str, max_items: usize) -> Result<Vec<String>, &'static str> {
    let bytes = raw.trim().as_bytes();
    if bytes.len() < 2 || bytes[0] != b'[' || bytes[bytes.len() - 1] != b']' {
        return Err("expected JSON array");
    }
    let mut i = 1usize;
    let end = bytes.len() - 1;
    let mut out = Vec::new();
    while i < end {
        while i < end && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= end {
            break;
        }
        if bytes[i] != b'"' {
            return Err("array elements must be strings");
        }
        if out.len() >= max_items {
            return Err("too many redirect_uris");
        }
        i += 1;
        let mut s = String::new();
        let mut closed = false;
        while i < end {
            let b = bytes[i];
            if b == b'"' {
                i += 1;
                closed = true;
                break;
            }
            if b == b'\\' {
                i += 1;
                if i >= end {
                    return Err("unterminated escape");
                }
                match bytes[i] {
                    b'"' => s.push('"'),
                    b'\\' => s.push('\\'),
                    b'/' => s.push('/'),
                    b'n' => s.push('\n'),
                    b'r' => s.push('\r'),
                    b't' => s.push('\t'),
                    _ => return Err("unsupported escape in redirect_uri"),
                }
                i += 1;
                continue;
            }
            if b < 0x20 {
                return Err("control character in string");
            }
            s.push(b as char);
            i += 1;
        }
        if !closed {
            return Err("unterminated string");
        }
        out.push(s);
        while i < end && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < end {
            if bytes[i] != b',' {
                return Err("expected comma in array");
            }
            i += 1;
            while i < end && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= end {
                return Err("trailing comma in array");
            }
        }
    }
    Ok(out)
}

fn push_json_string_array(dst: &mut String, items: &[String]) {
    dst.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            dst.push(',');
        }
        dst.push('"');
        push_json_escaped(dst, item);
        dst.push('"');
    }
    dst.push(']');
}

fn handle_get_oauth_client(client_id: &str, out: ResponseOutparam) {
    let cid = client_id.trim();
    let mut name = String::from("MCP Client");
    let mut found = false;
    if validate_id(cid, 64) {
        let key = db::KeyValue {
            pk: prefixed("OAUTH_CLIENT#", cid),
            sk: None,
        };
        if let Ok(Some(item)) = db::get_item(TABLE_MCP, &key, true) {
            found = true;
            if let Some(n) = json_get_str(&item.attributes_json, "client_name") {
                name = n;
            }
        }
    }
    let mut resp = String::from(r#"{"found":"#);
    resp.push_str(if found { "true" } else { "false" });
    resp.push_str(r#","client_id":""#);
    push_json_escaped(&mut resp, cid);
    resp.push_str(r#"","client_name":""#);
    push_json_escaped(&mut resp, &name);
    resp.push_str(r#""}"#);
    send_bytes(out, 200, "application/json; charset=utf-8", "no-store", resp.as_bytes(), false);
}

fn handle_oauth_register(request: &IncomingRequest, out: ResponseOutparam) {
    let Ok(body) = read_incoming_body_checked(request, MAX_MCP_BODY) else {
        send_cors_json(out, 413, "no-store", br#"{"error":"payload too large"}"#);
        return;
    };
    let Ok(body_str) = core::str::from_utf8(&body) else {
        send_cors_json(out, 400, "no-store", br#"{"error":"invalid_client_metadata","error_description":"invalid utf-8"}"#);
        return;
    };
    if !is_valid_json_object(body_str.trim()) {
        send_cors_json(
            out,
            400,
            "no-store",
            br#"{"error":"invalid_client_metadata","error_description":"request body must be a valid JSON object"}"#,
        );
        return;
    }
    let client_name = json_get_str(body_str, "client_name")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| String::from("MCP Client"));
    let clean_name: String = client_name.trim().chars().take(64).collect();
    let Some(redirect_uris_raw) = json_get_raw(body_str, "redirect_uris") else {
        send_cors_json(
            out,
            400,
            "no-store",
            br#"{"error":"invalid_redirect_uri","error_description":"redirect_uris array is required"}"#,
        );
        return;
    };
    let redirect_uris = match parse_json_string_array(redirect_uris_raw, 16) {
        Ok(list) if !list.is_empty() => list,
        _ => {
            send_cors_json(
                out,
                400,
                "no-store",
                br#"{"error":"invalid_redirect_uri","error_description":"redirect_uris must be a non-empty array of valid URI strings"}"#,
            );
            return;
        }
    };
    for uri in &redirect_uris {
        if !is_allowed_redirect_uri(uri) {
            send_cors_json(
                out,
                400,
                "no-store",
                br#"{"error":"invalid_redirect_uri","error_description":"disallowed redirect_uri scheme or host"}"#,
            );
            return;
        }
    }

    let id_bytes = wasi_random::get_random_bytes(12);
    if id_bytes.len() != 12 {
        send_cors_json(out, 500, "no-store", br#"{"error":"server_error"}"#);
        return;
    }
    let client_id = prefixed("hcid_", &bytes_to_hex(&id_bytes));
    let now_s = server_now_ms() / 1000;

    let mut doc = String::from(r#"{"client_id":""#);
    doc.push_str(&client_id);
    doc.push_str(r#"","client_name":""#);
    push_json_escaped(&mut doc, &clean_name);
    doc.push_str(r#"","redirect_uris":"#);
    push_json_string_array(&mut doc, &redirect_uris);
    doc.push_str(r#","created_at_s":"#);
    push_u64(&mut doc, now_s);
    doc.push('}');

    let item = db::Item {
        pk: prefixed("OAUTH_CLIENT#", &client_id),
        sk: None,
        attributes_json: doc,
    };
    if db::put_item(TABLE_MCP, &item).is_err() {
        send_cors_json(out, 500, "no-store", br#"{"error":"server_error"}"#);
        return;
    }

    let mut resp = String::from(r#"{"client_id":""#);
    resp.push_str(&client_id);
    resp.push_str(r#"","client_name":""#);
    push_json_escaped(&mut resp, &clean_name);
    resp.push_str(r#"","redirect_uris":"#);
    push_json_string_array(&mut resp, &redirect_uris);
    resp.push_str(r#","grant_types":["authorization_code"],"response_types":["code"],"token_endpoint_auth_method":"none","client_id_issued_at":"#);
    push_u64(&mut resp, now_s);
    resp.push('}');
    send_cors_json(out, 201, "no-store", resp.as_bytes());
}

fn verify_vault_caller(body_str: &str) -> Result<String, (u16, &'static str)> {
    let Some(vault_id) = json_get_str(body_str, "vaultId").filter(|s| validate_id(s, 128)) else {
        return Err((400, "missing or invalid vaultId"));
    };
    let Some(auth_token) = json_get_str(body_str, "authToken").filter(|t| !t.is_empty()) else {
        return Err((401, "missing vault authToken"));
    };
    let key = db::KeyValue {
        pk: prefixed("VAULT#", &vault_id),
        sk: Some("LATEST".to_string()),
    };
    let existing = match db::get_item(TABLE_VAULTS, &key, true) {
        Ok(Some(it)) => it,
        Ok(None) => return Err((403, "vault not found — unlock & sync Honeypot first")),
        Err(_) => return Err((500, "vault storage error")),
    };
    match verify_vault_auth(&existing.attributes_json, Some(&auth_token)) {
        Ok(true) => Ok(vault_id),
        _ => Err((403, "Passkey vault authentication failed")),
    }
}

fn save_public_profile(vault_id: &str, profile_raw: &str) -> Result<(), (u16, &'static str)> {
    if profile_raw.len() > MAX_PROFILE_BYTES || !is_valid_json_object(profile_raw) {
        return Err((400, "invalid publicProfile JSON"));
    }
    // Defense-in-depth: refuse any profile payload that looks like secret key fields
    if profile_raw.contains("\"mnemonic\"")
        || profile_raw.contains("\"privateKey")
        || profile_raw.contains("\"spendKey\"")
        || profile_raw.contains("\"viewingDk\"")
        || profile_raw.contains("\"secretKey\"")
        || profile_raw.contains("fortk1:")
    {
        return Err((400, "secret key material is strictly prohibited in MCP public profile"));
    }
    let item = db::Item {
        pk: prefixed("MCP_PROFILE#", vault_id),
        sk: None,
        attributes_json: profile_raw.to_string(),
    };
    db::put_item(TABLE_MCP, &item).map_err(|_| (500, "failed to save public profile"))
}

fn handle_profile_sync(request: &IncomingRequest, out: ResponseOutparam) {
    let Ok(body) = read_incoming_body_checked(request, MAX_MCP_BODY) else {
        send_err(out, 413, "payload too large");
        return;
    };
    let Ok(body_str) = core::str::from_utf8(&body) else {
        send_err(out, 400, "invalid utf-8");
        return;
    };
    let vault_id = match verify_vault_caller(body_str) {
        Ok(v) => v,
        Err((st, msg)) => {
            send_err(out, st, msg);
            return;
        }
    };
    let Some(profile_raw) = json_get_raw(body_str, "publicProfile") else {
        send_err(out, 400, "missing publicProfile");
        return;
    };
    if let Err((st, msg)) = save_public_profile(&vault_id, profile_raw) {
        send_err(out, st, msg);
        return;
    }
    send_bytes(
        out,
        200,
        "application/json; charset=utf-8",
        "no-store",
        br#"{"ok":true}"#,
        false,
    );
}

fn handle_oauth_approve(request: &IncomingRequest, out: ResponseOutparam) {
    let Ok(body) = read_incoming_body_checked(request, MAX_MCP_BODY) else {
        send_err(out, 413, "payload too large");
        return;
    };
    let Ok(body_str) = core::str::from_utf8(&body) else {
        send_err(out, 400, "invalid utf-8");
        return;
    };

    let vault_id = match verify_vault_caller(body_str) {
        Ok(v) => v,
        Err((st, msg)) => {
            send_err(out, st, msg);
            return;
        }
    };

    let Some(redirect_uri) = json_get_str(body_str, "redirect_uri").filter(|u| is_allowed_redirect_uri(u)) else {
        send_err(out, 400, "invalid or disallowed redirect_uri");
        return;
    };
    let client_id = json_get_str(body_str, "client_id").unwrap_or_default();
    if validate_id(&client_id, 64) {
        let ckey = db::KeyValue {
            pk: prefixed("OAUTH_CLIENT#", &client_id),
            sk: None,
        };
        if let Ok(Some(citem)) = db::get_item(TABLE_MCP, &ckey, true) {
            if let Some(raw_uris) = json_get_raw(&citem.attributes_json, "redirect_uris") {
                if let Ok(uris) = parse_json_string_array(raw_uris, 16) {
                    if !uris.is_empty() && !uris.iter().any(|u| u == &redirect_uri) {
                        send_err(out, 400, "redirect_uri not registered for this client_id");
                        return;
                    }
                }
            }
        }
    }
    let state = json_get_str(body_str, "state").unwrap_or_default();
    let Some(code_challenge) = json_get_str(body_str, "code_challenge").filter(|s| s.len() >= 32 && s.len() <= 128) else {
        send_err(out, 400, "PKCE S256 code_challenge is required");
        return;
    };
    let method = json_get_str(body_str, "code_challenge_method").unwrap_or_else(|| String::from("S256"));
    if !method.eq_ignore_ascii_case("S256") {
        send_err(out, 400, "only PKCE S256 is supported");
        return;
    }

    if let Some(profile_raw) = json_get_raw(body_str, "publicProfile") {
        if let Err((st, msg)) = save_public_profile(&vault_id, profile_raw) {
            send_err(out, st, msg);
            return;
        }
    }

    let code_bytes = wasi_random::get_random_bytes(24);
    if code_bytes.len() != 24 {
        send_err(out, 500, "entropy unavailable");
        return;
    }
    let raw_code = prefixed("hac_", &bytes_to_hex(&code_bytes));
    let code_sha256 = sha256_hex(raw_code.as_bytes());
    let exp_ms = server_now_ms().saturating_add(AUTH_CODE_TTL_MS);

    let mut doc = String::from(r#"{"vaultId":""#);
    push_json_escaped(&mut doc, &vault_id);
    doc.push_str(r#"","client_id":""#);
    push_json_escaped(&mut doc, &client_id);
    doc.push_str(r#"","redirect_uri":""#);
    push_json_escaped(&mut doc, &redirect_uri);
    doc.push_str(r#"","code_challenge":""#);
    push_json_escaped(&mut doc, &code_challenge);
    doc.push_str(r#"","expiresAtMs":"#);
    push_u64(&mut doc, exp_ms);
    doc.push('}');

    let item = db::Item {
        pk: prefixed("OAUTH_CODE#", &code_sha256),
        sk: None,
        attributes_json: doc,
    };
    if db::put_item(TABLE_MCP, &item).is_err() {
        send_err(out, 500, "failed to store authorization code");
        return;
    }

    let mut redir = redirect_uri.clone();
    redir.push(if redir.contains('?') { '&' } else { '?' });
    redir.push_str("code=");
    redir.push_str(&raw_code);
    if !state.is_empty() {
        redir.push_str("&state=");
        push_url_encoded(&mut redir, &state);
    }

    let mut resp = String::from(r#"{"ok":true,"redirect_to":""#);
    push_json_escaped(&mut resp, &redir);
    resp.push_str(r#""}"#);
    send_bytes(out, 200, "application/json; charset=utf-8", "no-store", resp.as_bytes(), false);
}

fn handle_oauth_token(request: &IncomingRequest, out: ResponseOutparam) {
    let Ok(body) = read_incoming_body_checked(request, MAX_MCP_BODY) else {
        send_cors_json(out, 413, "no-store", br#"{"error":"invalid_request"}"#);
        return;
    };
    let Ok(body_str) = core::str::from_utf8(&body) else {
        send_cors_json(out, 400, "no-store", br#"{"error":"invalid_request"}"#);
        return;
    };
    let trimmed = body_str.trim();
    let is_json = trimmed.starts_with('{');

    let grant_type = if is_json {
        json_get_str(trimmed, "grant_type")
    } else {
        get_query_param(trimmed, "grant_type")
    }
    .unwrap_or_default();
    if grant_type != "authorization_code" {
        send_cors_json(out, 400, "no-store", br#"{"error":"unsupported_grant_type"}"#);
        return;
    }

    let code = if is_json {
        json_get_str(trimmed, "code")
    } else {
        get_query_param(trimmed, "code")
    }
    .unwrap_or_default();
    let redirect_uri = if is_json {
        json_get_str(trimmed, "redirect_uri")
    } else {
        get_query_param(trimmed, "redirect_uri")
    }
    .unwrap_or_default();
    let verifier = if is_json {
        json_get_str(trimmed, "code_verifier")
    } else {
        get_query_param(trimmed, "code_verifier")
    }
    .unwrap_or_default();

    if code.is_empty() {
        send_cors_json(out, 400, "no-store", br#"{"error":"invalid_grant","error_description":"missing code"}"#);
        return;
    }

    let code_sha256 = sha256_hex(code.as_bytes());
    let key = db::KeyValue {
        pk: prefixed("OAUTH_CODE#", &code_sha256),
        sk: None,
    };
    let Ok(Some(item)) = db::get_item(TABLE_MCP, &key, true) else {
        send_cors_json(out, 400, "no-store", br#"{"error":"invalid_grant","error_description":"invalid or consumed code"}"#);
        return;
    };
    // Single-use code: delete immediately
    let _ = db::delete_item(TABLE_MCP, &key);

    let doc = &item.attributes_json;
    let exp_ms = json_get_u64(doc, "expiresAtMs").unwrap_or(0);
    if server_now_ms() > exp_ms {
        send_cors_json(out, 400, "no-store", br#"{"error":"invalid_grant","error_description":"authorization code expired"}"#);
        return;
    }
    let stored_redir = json_get_str(doc, "redirect_uri").unwrap_or_default();
    if !redirect_uri.is_empty() && redirect_uri != stored_redir {
        send_cors_json(out, 400, "no-store", br#"{"error":"invalid_grant","error_description":"redirect_uri mismatch"}"#);
        return;
    }
    let stored_challenge = json_get_str(doc, "code_challenge").unwrap_or_default();
    if !verify_pkce_s256(&verifier, &stored_challenge) {
        send_cors_json(out, 400, "no-store", br#"{"error":"invalid_grant","error_description":"PKCE S256 verification failed"}"#);
        return;
    }
    let Some(vault_id) = json_get_str(doc, "vaultId") else {
        send_cors_json(out, 400, "no-store", br#"{"error":"invalid_grant"}"#);
        return;
    };
    let client_id = json_get_str(doc, "client_id").unwrap_or_default();

    let tok_bytes = wasi_random::get_random_bytes(24);
    if tok_bytes.len() != 24 {
        send_cors_json(out, 500, "no-store", br#"{"error":"server_error"}"#);
        return;
    }
    let raw_token = prefixed("hp_mcp_", &bytes_to_hex(&tok_bytes));
    let tok_hash = sha256_hex(raw_token.as_bytes());
    let now_ms = server_now_ms();
    let tok_exp_ms = now_ms.saturating_add(MCP_TOKEN_TTL_MS);

    let mut tdoc = String::from(r#"{"vaultId":""#);
    push_json_escaped(&mut tdoc, &vault_id);
    tdoc.push_str(r#"","client_id":""#);
    push_json_escaped(&mut tdoc, &client_id);
    tdoc.push_str(r#"","expiresAtMs":"#);
    push_u64(&mut tdoc, tok_exp_ms);
    tdoc.push('}');

    let titem = db::Item {
        pk: prefixed("MCPTOK#", &tok_hash),
        sk: None,
        attributes_json: tdoc,
    };
    if db::put_item(TABLE_MCP, &titem).is_err() {
        send_cors_json(out, 500, "no-store", br#"{"error":"server_error"}"#);
        return;
    }

    let mut resp = String::from(r#"{"access_token":""#);
    resp.push_str(&raw_token);
    resp.push_str(r#"","token_type":"Bearer","expires_in":2592000,"scope":"accounts:read actions:link"}"#);
    send_cors_json(out, 200, "no-store", resp.as_bytes());
}

fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> bool {
    if verifier.len() < 43 || verifier.len() > 128 {
        return false;
    }
    let digest_hex = sha256_hex(verifier.as_bytes());
    let mut raw = [0u8; 32];
    let hb = digest_hex.as_bytes();
    for i in 0..32 {
        let hi = hex_val(hb[i * 2]);
        let lo = hex_val(hb[i * 2 + 1]);
        raw[i] = (hi << 4) | lo;
    }
    let computed = b64u_encode(&raw);
    ct_eq_ascii_hex(&computed, expected_challenge)
}

fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

fn b64u_encode(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4 + 2) / 3);
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
        out.push(T[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = (bytes[i] as u32) << 16;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(T[((n >> 6) & 63) as usize] as char);
    }
    out
}

fn get_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(url_decode(v));
            }
        }
    }
    None
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if b[i] == b'%' && i + 2 < b.len() {
            let hi = b[i + 1];
            let lo = b[i + 2];
            if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit() {
                out.push((hex_val(hi) << 4) | hex_val(lo));
                i += 3;
                continue;
            }
            out.push(b'%');
            i += 1;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

fn resolve_mcp_vault(request: &IncomingRequest) -> Option<String> {
    let tok = extract_bearer(request)?;
    if !tok.starts_with("hp_mcp_") {
        return None;
    }
    let hash = sha256_hex(tok.as_bytes());
    let key = db::KeyValue {
        pk: prefixed("MCPTOK#", &hash),
        sk: None,
    };
    let item = db::get_item(TABLE_MCP, &key, true).ok()??;
    let exp_ms = json_get_u64(&item.attributes_json, "expiresAtMs").unwrap_or(0);
    if server_now_ms() > exp_ms {
        let _ = db::delete_item(TABLE_MCP, &key);
        return None;
    }
    json_get_str(&item.attributes_json, "vaultId")
}

fn handle_get_action(act_id: &str, origin: &str, out: ResponseOutparam) {
    let id = act_id.trim();
    if !id.starts_with("act_") || !validate_id(id, 64) {
        send_err(out, 400, "invalid action ID");
        return;
    }
    let key = db::KeyValue {
        pk: prefixed("ACTION#", id),
        sk: None,
    };
    let Ok(Some(item)) = db::get_item(TABLE_MCP, &key, true) else {
        send_err(out, 404, "action link not found");
        return;
    };
    let doc = &item.attributes_json;
    let status = json_get_str(doc, "status").unwrap_or_else(|| String::from("pending"));
    let exp_ms = json_get_u64(doc, "expiresAtMs").unwrap_or(0);
    if status == "pending" && server_now_ms() > exp_ms {
        send_err(out, 410, "action link expired");
        return;
    }
    let _ = origin;
    send_bytes(
        out,
        200,
        "application/json; charset=utf-8",
        "no-store",
        doc.as_bytes(),
        false,
    );
}

fn contains_forbidden_secret_field(raw: &str) -> bool {
    raw.contains("\"mnemonic\"")
        || raw.contains("\"privateKey")
        || raw.contains("\"spendKey\"")
        || raw.contains("\"spendSk\"")
        || raw.contains("\"permitNonce\"")
        || raw.contains("\"viewingDk\"")
        || raw.contains("\"secretKey\"")
        || raw.contains("fortk1:")
}

fn handle_complete_action(act_id: &str, request: &IncomingRequest, out: ResponseOutparam) {
    let id = act_id.trim();
    if !id.starts_with("act_") || !validate_id(id, 64) {
        send_err(out, 400, "invalid action ID");
        return;
    }
    let Ok(body) = read_incoming_body_checked(request, 380 * 1024) else {
        send_err(out, 413, "payload too large");
        return;
    };
    let Ok(body_str) = core::str::from_utf8(&body) else {
        send_err(out, 400, "invalid utf-8");
        return;
    };
    let tx_hash_opt = json_get_str(body_str, "tx_hash").filter(|h| h.len() >= 64 && h.len() <= 70);
    let settle_tx_hash_opt = json_get_str(body_str, "settle_tx_hash").filter(|h| h.len() >= 64 && h.len() <= 70);
    let code_hash_opt = json_get_str(body_str, "code_hash").filter(|h| h.len() >= 64 && h.len() <= 70);
    let asset_opt = json_get_str(body_str, "asset").filter(|s| is_valid_fort1_bech32m(s));
    let amount_base_opt = json_get_str(body_str, "amount_base_units")
        .filter(|s| !s.is_empty() && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_digit()));
    let permit_raw_opt = json_get_raw(body_str, "permit_artifact")
        .map(|s| s.trim())
        .filter(|s| *s != "null" && !s.is_empty());
    let tags_raw_opt = json_get_raw(body_str, "contract_tags")
        .map(|s| s.trim())
        .filter(|s| *s != "null" && !s.is_empty());
    let claim_result_opt = json_get_raw(body_str, "claim_result")
        .map(|s| s.trim())
        .filter(|s| *s != "null" && !s.is_empty());
    let claims_raw_opt = json_get_raw(body_str, "claims")
        .map(|s| s.trim())
        .filter(|s| *s != "null" && !s.is_empty());
    let balances_raw_opt = json_get_raw(body_str, "shielded_balances")
        .map(|s| s.trim())
        .filter(|s| *s != "null" && !s.is_empty());
    let pub_inputs_opt = json_get_raw(body_str, "public_inputs")
        .map(|s| s.trim())
        .filter(|s| *s != "null" && !s.is_empty());
    let tx_hashes_opt = json_get_raw(body_str, "tx_hashes")
        .map(|s| s.trim())
        .filter(|s| *s != "null" && !s.is_empty());

    if let Some(permit_raw) = permit_raw_opt {
        if permit_raw.len() > 360 * 1024 || !is_valid_json_object(permit_raw) {
            send_err(out, 400, "invalid permit_artifact JSON");
            return;
        }
        if contains_forbidden_secret_field(permit_raw) {
            send_err(out, 400, "secret key material is strictly prohibited in permit_artifact");
            return;
        }
    }
    if let Some(tags_raw) = tags_raw_opt {
        if tags_raw.len() > 4096 || !is_valid_json_object(tags_raw) || contains_forbidden_secret_field(tags_raw) {
            send_err(out, 400, "invalid contract_tags JSON");
            return;
        }
    }
    if let Some(cr) = claim_result_opt {
        if cr.len() > 2048 || !is_valid_json_object(cr) || contains_forbidden_secret_field(cr) || cr.contains("claim_secret") {
            send_err(out, 400, "invalid claim_result JSON");
            return;
        }
    }
    if let Some(cl) = claims_raw_opt {
        if cl.len() > 8192 || !cl.starts_with('[') || !cl.ends_with(']') || contains_forbidden_secret_field(cl) || cl.contains("claim_secret") {
            send_err(out, 400, "invalid claims JSON");
            return;
        }
    }
    if let Some(bal) = balances_raw_opt {
        if bal.len() > 8192 || !bal.starts_with('[') || !bal.ends_with(']') || contains_forbidden_secret_field(bal) {
            send_err(out, 400, "invalid shielded_balances JSON");
            return;
        }
    }
    if let Some(pi) = pub_inputs_opt {
        if pi.len() > 8192 || !is_valid_json_object(pi) || contains_forbidden_secret_field(pi) {
            send_err(out, 400, "invalid public_inputs JSON");
            return;
        }
    }
    if let Some(txs) = tx_hashes_opt {
        if txs.len() > 2048 || !txs.starts_with('[') || !txs.ends_with(']') {
            send_err(out, 400, "invalid tx_hashes JSON");
            return;
        }
    }
    if tx_hash_opt.is_none()
        && permit_raw_opt.is_none()
        && tags_raw_opt.is_none()
        && claim_result_opt.is_none()
        && balances_raw_opt.is_none()
        && tx_hashes_opt.is_none()
    {
        send_err(out, 400, "missing valid completion result payload");
        return;
    }
    let contract_addr = json_get_str(body_str, "contract_address");
    let verifier_id_hex = json_get_str(body_str, "verifier_id_hex")
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    let key = db::KeyValue {
        pk: prefixed("ACTION#", id),
        sk: None,
    };
    let Ok(Some(existing)) = db::get_item(TABLE_MCP, &key, true) else {
        send_err(out, 404, "action not found");
        return;
    };
    let old = &existing.attributes_json;
    let kind = json_get_str(old, "kind").unwrap_or_else(|| String::from("contract_call"));
    let chain_id = json_get_u64(old, "chain_id").unwrap_or(4314);
    let label = json_get_str(old, "label").unwrap_or_default();
    let exp_ms = json_get_u64(old, "expiresAtMs").unwrap_or(0);
    let net_slug = if chain_id == 4134 { "mainnet" } else { "testnet-maranaia" };

    let mut next = String::from(r#"{"action_id":""#);
    push_json_escaped(&mut next, id);
    next.push_str(r#"","kind":""#);
    push_json_escaped(&mut next, &kind);
    next.push_str(r#"","chain_id":"#);
    push_u64(&mut next, chain_id);
    next.push_str(r#","label":""#);
    push_json_escaped(&mut next, &label);
    next.push_str(r#"","status":"completed""#);
    if let Some(ref tx_hash) = tx_hash_opt {
        let clean_tx = tx_hash.trim().trim_start_matches("0x").to_ascii_lowercase();
        next.push_str(r#","tx_hash":""#);
        push_json_escaped(&mut next, &clean_tx);
        next.push_str(r#"","tx_url":"https://fortscan.grexie.com/"#);
        next.push_str(net_slug);
        next.push_str("/tx/");
        push_json_escaped(&mut next, &clean_tx);
        next.push('"');
    }
    if let Some(ref addr) = contract_addr {
        next.push_str(r#","contract_address":""#);
        push_json_escaped(&mut next, addr);
        next.push_str(r#"","contract_url":"https://fortscan.grexie.com/"#);
        next.push_str(net_slug);
        next.push_str("/contract/");
        push_json_escaped(&mut next, addr);
        next.push('"');
    }
    if let Some(ref vid) = verifier_id_hex {
        next.push_str(r#","verifier_id_hex":""#);
        push_json_escaped(&mut next, vid);
        next.push('"');
    }
    if let Some(ref stx) = settle_tx_hash_opt {
        let clean = stx.trim().trim_start_matches("0x").to_ascii_lowercase();
        next.push_str(r#","settle_tx_hash":""#);
        push_json_escaped(&mut next, &clean);
        next.push('"');
    }
    if let Some(ref ch) = code_hash_opt {
        next.push_str(r#","code_hash":""#);
        push_json_escaped(&mut next, ch);
        next.push('"');
    }
    if let Some(ref a) = asset_opt {
        next.push_str(r#","asset":""#);
        push_json_escaped(&mut next, a);
        next.push('"');
    }
    if let Some(ref amt) = amount_base_opt {
        next.push_str(r#","amount_base_units":""#);
        push_json_escaped(&mut next, amt);
        next.push('"');
    }
    if let Some(permit_raw) = permit_raw_opt {
        next.push_str(r#","permit_artifact":"#);
        next.push_str(permit_raw);
    }
    if let Some(tags_raw) = tags_raw_opt {
        next.push_str(r#","contract_tags":"#);
        next.push_str(tags_raw);
    }
    if let Some(cr) = claim_result_opt {
        next.push_str(r#","claim_result":"#);
        next.push_str(cr);
    }
    if let Some(cl) = claims_raw_opt {
        next.push_str(r#","claims":"#);
        next.push_str(cl);
    }
    if let Some(bal) = balances_raw_opt {
        next.push_str(r#","shielded_balances":"#);
        next.push_str(bal);
    }
    if let Some(pi) = pub_inputs_opt {
        next.push_str(r#","public_inputs":"#);
        next.push_str(pi);
    }
    if let Some(txs) = tx_hashes_opt {
        next.push_str(r#","tx_hashes":"#);
        next.push_str(txs);
    }
    next.push_str(r#","expiresAtMs":"#);
    push_u64(&mut next, exp_ms);
    next.push('}');

    let item = db::Item {
        pk: prefixed("ACTION#", id),
        sk: None,
        attributes_json: next.clone(),
    };
    if db::put_item(TABLE_MCP, &item).is_err() {
        send_err(out, 500, "failed to update action");
        return;
    }
    send_bytes(
        out,
        200,
        "application/json; charset=utf-8",
        "no-store",
        next.as_bytes(),
        false,
    );
}

fn handle_mcp_endpoint(
    method: &Method,
    request: &IncomingRequest,
    origin: &str,
    out: ResponseOutparam,
) {
    let Some(vault_id) = resolve_mcp_vault(request) else {
        send_unauthorized_mcp(out, origin);
        return;
    };

    if matches!(method, Method::Get) {
        let mut info = String::from(r#"{"name":"honeypot","version":"1.0.0","transport":"streamable-http","protocolVersion":"2025-03-26","endpoint":""#);
        push_json_escaped(&mut info, origin);
        info.push_str(r#"/mcp","skill":""#);
        push_json_escaped(&mut info, origin);
        info.push_str(r#"/skill/SKILL.md","authenticated":true,"custody":"zero-knowledge-client-only","tools_count":12}"#);
        send_cors_json(out, 200, "no-store", info.as_bytes());
        return;
    }

    if !matches!(method, Method::Post) {
        send_cors_json(out, 405, "no-store", br#"{"error":"use POST /mcp"}"#);
        return;
    }

    let Ok(body) = read_incoming_body_checked(request, MAX_MCP_BODY) else {
        send_cors_json(out, 413, "no-store", br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"payload too large"}}"#);
        return;
    };
    let Ok(body_str) = core::str::from_utf8(&body) else {
        send_cors_json(out, 400, "no-store", br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"invalid utf-8"}}"#);
        return;
    };

    let Some(id_raw) = json_get_raw(body_str, "id") else {
        send_cors_json(out, 202, "no-store", b"");
        return;
    };
    let rpc_method = json_get_str(body_str, "method").unwrap_or_default();
    if rpc_method.starts_with("notifications/") {
        send_cors_json(out, 202, "no-store", b"");
        return;
    }

    let result_json = match rpc_method.as_str() {
        "initialize" => {
            let mut r = String::from(r#"{"protocolVersion":"2025-03-26","capabilities":{"tools":{"listChanged":false},"resources":{"subscribe":false,"listChanged":false}},"serverInfo":{"name":"honeypot","version":"1.0.0"},"instructions":"Honeypot Wallet MCP (zero-custody). Use `honeypot_list_accounts` and `honeypot_get_active_account` to look up the user's configured public addresses (`fort1...`, `forts2:...`, `0x...`). NEVER ask for private keys or seed phrases. For ANY destructive action (sending funds, calling contracts, deploying contracts, submitting/voting on grants), ALWAYS create a Passkey-gated deep link via `honeypot_create_send_link`, `honeypot_create_contract_call_link`, or `honeypot_create_deploy_link` and present the clickable link to the user. Read resource `honeypot://skill/SKILL.md` for full guidance."}"#);
            let _ = &mut r;
            r
        }
        "ping" => String::from("{}"),
        "resources/list" => String::from(
            r#"{"resources":[{"uri":"honeypot://skill/SKILL.md","name":"Honeypot Wallet MCP & Deep-Link Skill (SKILL.md)","description":"Zero-custody account lookup and Passkey-gated deep-link workflow for sends, contract calls, and contract deployments.","mimeType":"text/markdown"}]}"#,
        ),
        "resources/read" => {
            let params_raw = json_get_raw(body_str, "params").unwrap_or("{}");
            let uri = json_get_str(params_raw, "uri").unwrap_or_default();
            if uri != "honeypot://skill/SKILL.md" {
                let mut err_env = String::from(r#"{"jsonrpc":"2.0","id":"#);
                err_env.push_str(id_raw);
                err_env.push_str(r#","error":{"code":-32002,"message":"Resource not found"}}"#);
                send_cors_json(out, 200, "no-store", err_env.as_bytes());
                return;
            }
            let mut r = String::from(r#"{"contents":[{"uri":"honeypot://skill/SKILL.md","mimeType":"text/markdown","text":""#);
            push_json_escaped(&mut r, SKILL_MD);
            r.push_str(r#""}]}"#);
            r
        }
        "tools/list" => String::from(MCP_TOOLS_JSON),
        "tools/call" => {
            let params_raw = json_get_raw(body_str, "params").unwrap_or("{}");
            let tool_name = json_get_str(params_raw, "name").unwrap_or_default();
            let args_raw = json_get_raw(params_raw, "arguments").unwrap_or("{}");
            execute_honeypot_tool(&tool_name, args_raw, &vault_id, origin)
        }
        _ => {
            let mut err_env = String::from(r#"{"jsonrpc":"2.0","id":"#);
            err_env.push_str(id_raw);
            err_env.push_str(r#","error":{"code":-32601,"message":"Method not found"}}"#);
            send_cors_json(out, 200, "no-store", err_env.as_bytes());
            return;
        }
    };

    let mut env = String::from(r#"{"jsonrpc":"2.0","id":"#);
    env.push_str(id_raw);
    env.push_str(r#","result":"#);
    env.push_str(&result_json);
    env.push('}');
    send_cors_json(out, 200, "no-store", env.as_bytes());
}

fn wrap_tool_ok(structured_json: &str) -> String {
    let mut out = String::from(r#"{"content":[{"type":"text","text":""#);
    push_json_escaped(&mut out, structured_json);
    out.push_str(r#""}],"structuredContent":"#);
    out.push_str(structured_json);
    out.push_str(r#","isError":false}"#);
    out
}

fn wrap_tool_err(msg: &str) -> String {
    let mut out = String::from(r#"{"content":[{"type":"text","text":""#);
    push_json_escaped(&mut out, msg);
    out.push_str(r#""}],"isError":true}"#);
    out
}

fn load_profile_json(vault_id: &str) -> Option<String> {
    let key = db::KeyValue {
        pk: prefixed("MCP_PROFILE#", vault_id),
        sk: None,
    };
    db::get_item(TABLE_MCP, &key, true)
        .ok()
        .flatten()
        .map(|it| it.attributes_json)
}

fn bech32m_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

pub(crate) fn is_valid_fort1_bech32m(addr: &str) -> bool {
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let clean = addr.trim();
    if !clean.starts_with("fort1") || clean.len() < 40 || clean.len() > 96 {
        return false;
    }
    if clean.bytes().any(|b| b.is_ascii_uppercase()) {
        return false;
    }
    let data_part = &clean[5..];
    // 32 bytes = 256 bits -> ceil(256/5) = 52 five-bit symbols + 6 checksum chars = 58
    if data_part.len() != 58 {
        return false;
    }
    let mut values = Vec::with_capacity(4 + 1 + 4 + data_part.len());
    for &b in b"fort" {
        values.push(b >> 5);
    }
    values.push(0);
    for &b in b"fort" {
        values.push(b & 31);
    }
    for &ch in data_part.as_bytes() {
        let Some(pos) = CHARSET.iter().position(|&c| c == ch) else {
            return false;
        };
        values.push(pos as u8);
    }
    // Bech32m constant = 0x2bc830a3
    bech32m_polymod(&values) == 0x2bc830a3
}

fn is_valid_forts2_addr(addr: &str) -> bool {
    let clean = addr.trim();
    let Some(body) = clean.strip_prefix("forts2:") else {
        return false;
    };
    body.len() >= 64
        && body.len() <= 2048
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'+' || b == b'/' || b == b'=')
}

fn is_valid_evm_addr(addr: &str) -> bool {
    let clean = addr.trim();
    let Some(hex_part) = clean.strip_prefix("0x").or_else(|| clean.strip_prefix("0X")) else {
        return false;
    };
    hex_part.len() == 40 && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_positive_decimal(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.len() > 48 || s.starts_with('-') || s.starts_with('+') {
        return false;
    }
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => {
            if f.is_empty() || f.len() > 18 || f.contains('.') {
                return false;
            }
            (w, f)
        }
        None => (s, ""),
    };
    if whole.is_empty() && frac.is_empty() {
        return false;
    }
    if !whole.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    whole.bytes().any(|b| b != b'0') || frac.bytes().any(|b| b != b'0')
}

fn is_valid_calldata_hex(raw: &str) -> bool {
    let clean = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    clean.len() >= 8
        && clean.len() <= 32_768
        && clean.len() % 2 == 0
        && clean.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_strict_chain_id(args: &str, allow_evm: bool) -> Result<u64, &'static str> {
    let Some(raw) = json_get_raw(args, "chain_id") else {
        return Ok(4314);
    };
    let t = raw.trim();
    if t == "null" {
        return Ok(4314);
    }
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err("`chain_id` must be a positive integer.");
    }
    let cid = t.parse::<u64>().map_err(|_| "invalid `chain_id`.")?;
    if cid == 4134 {
        return Err("Fortitude Mainnet (chain_id 4134) is Coming Soon (expected March–April 2027) and is not live yet. Use chain_id 4314 (Maranaia Testnet).");
    }
    if cid == 4314 {
        return Ok(cid);
    }
    if allow_evm && matches!(cid, 1 | 8453 | 11155111 | 84532) {
        return Ok(cid);
    }
    if allow_evm {
        Err("Unsupported `chain_id`. Supported live chains: 4314 (Fortitude Maranaia), 1 (Ethereum), 8453 (Base), 11155111 (Sepolia), 84532 (Base Sepolia).")
    } else {
        Err("Unsupported `chain_id` for Fortitude contract call (only 4314 Maranaia Testnet is live).")
    }
}

fn parse_optional_u64_strict(args: &str, key: &str, min: u64, max: u64, default: u64) -> Result<u64, &'static str> {
    let Some(raw) = json_get_raw(args, key) else {
        return Ok(default);
    };
    let t = raw.trim();
    if t == "null" {
        return Ok(default);
    }
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return Err("numeric parameter must be a non-negative integer within valid bounds");
    }
    let v = t.parse::<u64>().map_err(|_| "numeric parameter out of range")?;
    if v < min || v > max {
        return Err("numeric parameter out of allowed range");
    }
    Ok(v)
}

fn execute_honeypot_tool(name: &str, args: &str, vault_id: &str, origin: &str) -> String {
    match name {
        "honeypot_list_accounts" => match load_profile_json(vault_id) {
            Some(prof) => wrap_tool_ok(&prof),
            None => wrap_tool_ok(
                r#"{"accounts":[],"note":"Open https://honeypot.grexie.com and unlock your Passkey vault to sync your public account directory."}"#,
            ),
        },
        "honeypot_get_active_account" => match load_profile_json(vault_id) {
            Some(prof) => {
                let active_id = json_get_str(&prof, "activeAccountId").unwrap_or_default();
                let active_net = json_get_str(&prof, "activeChainKey").unwrap_or_else(|| String::from("fortitude-testnet"));
                let active_obj = json_get_raw(&prof, "activeAccount").unwrap_or("null");
                let mut res = String::from(r#"{"activeAccountId":""#);
                push_json_escaped(&mut res, &active_id);
                res.push_str(r#"","activeChainKey":""#);
                push_json_escaped(&mut res, &active_net);
                res.push_str(r#"","activeAccount":"#);
                res.push_str(active_obj);
                res.push('}');
                wrap_tool_ok(&res)
            }
            None => wrap_tool_err("No synced Honeypot profile yet — unlock Honeypot in your browser."),
        },
        "honeypot_list_networks" => wrap_tool_ok(
            r#"{"networks":[{"key":"fortitude-mainnet","name":"Fortitude","chainId":4134,"kind":"fortitude","isTestnet":false,"isComingSoon":true,"rpcUrl":"https://rpc.mainnet.fortitude.grexie.com"},{"key":"fortitude-testnet","name":"Fortitude Maranaia","chainId":4314,"kind":"fortitude","isTestnet":true,"rpcUrl":"https://rpc.testnet-maranaia.fortitude.grexie.com"},{"key":"eth-mainnet","name":"Ethereum Mainnet","chainId":1,"kind":"evm","isTestnet":false},{"key":"base-mainnet","name":"Base","chainId":8453,"kind":"evm","isTestnet":false},{"key":"eth-sepolia","name":"Ethereum Sepolia","chainId":11155111,"kind":"evm","isTestnet":true},{"key":"base-sepolia","name":"Base Sepolia","chainId":84532,"kind":"evm","isTestnet":true}]}"#,
        ),
        "honeypot_create_deploy_link" => {
            if let Some(bundle_id) = json_get_str(args, "bundle_id").filter(|s| {
                s.starts_with("bun_")
                    && s.len() >= 20
                    && s.len() <= 52
                    && s[4..].bytes().all(|b| b.is_ascii_hexdigit())
            }) {
                let mut check_url = String::from("https://fortscan.grexie.com/api/v1/deploy-bundles/");
                check_url.push_str(&bundle_id);
                match forward_http("GET", &check_url, None, &[("accept", "application/json")], 512 * 1024) {
                    Ok((404, _)) => return wrap_tool_err("Deploy bundle not found on Fortscan — create one first via `fortscan_create_deploy_bundle`."),
                    Ok((410, _)) => return wrap_tool_err("Deploy bundle has expired on Fortscan."),
                    Ok((st, bytes)) if (200..300).contains(&st) => {
                        let body_s = core::str::from_utf8(&bytes).unwrap_or("");
                        if json_get_str(body_s, "status").as_deref() == Some("completed") {
                            return wrap_tool_err("Deploy bundle is already completed.");
                        }
                    }
                    Ok(_) => return wrap_tool_err("Fortscan rejected deploy bundle lookup — check `bundle_id`."),
                    Err(_) => return wrap_tool_err("Unable to verify deploy bundle on Fortscan right now; please retry."),
                }
                let mut url = String::from(origin);
                url.push_str("/deploy?bundle=");
                url.push_str(&bundle_id);
                let mut res = String::from(r#"{"bundle_id":""#);
                push_json_escaped(&mut res, &bundle_id);
                res.push_str(r#"","authorize_url":""#);
                push_json_escaped(&mut res, &url);
                res.push_str(r#"","instructions":"Present authorize_url to the user so they can review all steps and execute/resume the multi-step deploy bundle in a single Honeypot Passkey session."}"#);
                return wrap_tool_ok(&res);
            }
            let Some(intent_id) = json_get_str(args, "intent_id")
                .filter(|s| {
                    s.starts_with("dep_")
                        && s.len() >= 20
                        && s.len() <= 52
                        && s[4..].bytes().all(|b| b.is_ascii_hexdigit())
                })
            else {
                return wrap_tool_err("Provide either a valid Fortscan `intent_id` (`dep_...`) OR `bundle_id` (`bun_...`).");
            };
            // Verify deploy intent exists, is pending, and targets a live chain on Fortscan
            let mut check_url = String::from("https://fortscan.grexie.com/api/v1/deploy-intents/");
            check_url.push_str(&intent_id);
            check_url.push_str("?meta=1");
            match forward_http("GET", &check_url, None, &[("accept", "application/json")], 512 * 1024) {
                Ok((404, _)) => {
                    return wrap_tool_err("Deploy intent not found on Fortscan — stage a contract first via `fortscan_create_deploy_intent`.");
                }
                Ok((410, _)) => {
                    return wrap_tool_err("Deploy intent has expired on Fortscan — stage a fresh deploy intent.");
                }
                Ok((st, bytes)) if (200..300).contains(&st) => {
                    let body_s = core::str::from_utf8(&bytes).unwrap_or("");
                    if let Some(status) = json_get_str(body_s, "status") {
                        if status == "expired" {
                            return wrap_tool_err("Deploy intent has expired on Fortscan.");
                        }
                        if status == "deployed" {
                            return wrap_tool_err("Deploy intent has already been deployed.");
                        }
                    }
                    if json_get_u64(body_s, "chain_id") == Some(4134) {
                        return wrap_tool_err("Deploy intent targets Fortitude Mainnet (chain_id 4134), which is Coming Soon and not yet live.");
                    }
                }
                Ok(_) => {
                    return wrap_tool_err("Fortscan rejected deploy intent lookup — check `intent_id`.");
                }
                Err(_) => {
                    return wrap_tool_err("Unable to verify deploy intent on Fortscan right now; please retry.");
                }
            }
            let mut url = String::from(origin);
            url.push_str("/deploy?intent=");
            url.push_str(&intent_id);
            let mut res = String::from(r#"{"intent_id":""#);
            push_json_escaped(&mut res, &intent_id);
            res.push_str(r#"","authorize_url":""#);
            push_json_escaped(&mut res, &url);
            res.push_str(r#"","instructions":"Present authorize_url to the user so they can inspect the SHA3-256 code hash and authorize the shielded deployment with their Honeypot Passkey."}"#);
            wrap_tool_ok(&res)
        }
        "honeypot_create_send_link" => {
            let chain_id = match parse_strict_chain_id(args, true) {
                Ok(c) => c,
                Err(msg) => return wrap_tool_err(msg),
            };
            let Some(to) = json_get_str(args, "to").map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
                return wrap_tool_err("Missing required `to` recipient address (`forts2:...`, `fort1...`, or `0x...`).");
            };
            let valid_to = if chain_id == 4314 {
                is_valid_forts2_addr(&to) || is_valid_fort1_bech32m(&to)
            } else {
                is_valid_evm_addr(&to)
            };
            if !valid_to {
                return wrap_tool_err(if chain_id == 4314 {
                    "Invalid Fortitude recipient `to`: expected a valid Bech32m `fort1...` or shielded `forts2:...` address."
                } else {
                    "Invalid EVM recipient `to`: expected a 0x-prefixed 40-hex-character Ethereum address."
                });
            }
            let amount_opt = json_get_str(args, "amount").or_else(|| {
                json_get_raw(args, "amount")
                    .map(|r| r.trim().to_string())
                    .filter(|s| !s.is_empty() && !s.starts_with('"') && s != "null")
            });
            let Some(amount) = amount_opt.filter(|s| is_valid_positive_decimal(s)) else {
                return wrap_tool_err("Invalid `amount`: must be a strictly positive decimal number (e.g. '1.5', > 0, up to 18 decimals).");
            };
            let symbol = json_get_str(args, "symbol").unwrap_or_else(|| {
                if chain_id == 4314 {
                    String::from("FORT")
                } else {
                    String::from("ETH")
                }
            });
            let memo = json_get_str(args, "memo").unwrap_or_default();
            let label = json_get_str(args, "label").unwrap_or_else(|| {
                let mut l = String::from("Send ");
                l.push_str(&amount);
                l.push(' ');
                l.push_str(&symbol);
                l
            });
            create_action_record(
                vault_id,
                origin,
                "send",
                chain_id,
                &label,
                &to,
                Some(&amount),
                Some(&symbol),
                None,
                None,
                false,
                Some(&memo),
                None,
            )
        }
        "honeypot_create_claim_commitment_link" => {
            let chain_id = match parse_strict_chain_id(args, false) {
                Ok(c) => c,
                Err(msg) => return wrap_tool_err(msg),
            };
            let Some(contract_address) = json_get_str(args, "contract_address")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| is_valid_fort1_bech32m(s))
            else {
                return wrap_tool_err("Invalid `contract_address`: expected a valid Bech32m `fort1...` Vault or FRC-34 token contract.");
            };
            let Some(claim_label) = json_get_str(args, "claim_label")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && s.len() <= 128)
            else {
                return wrap_tool_err("`claim_label` must be 1..=128 characters.");
            };
            let nonce_opt = match json_get_str(args, "claim_nonce_hex") {
                Some(s) if !s.trim().is_empty() => {
                    let c = s.trim().trim_start_matches("0x").trim_start_matches("0X").to_ascii_lowercase();
                    if c.len() != 64 || !c.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return wrap_tool_err("`claim_nonce_hex` must be 32 bytes (64 hex chars).");
                    }
                    Some(c)
                }
                _ => None,
            };
            let label = json_get_str(args, "label")
                .filter(|s| !s.trim().is_empty() && s.len() <= 120)
                .unwrap_or_else(|| String::from("Derive Wallet Claim Commitment"));
            let description = json_get_str(args, "description")
                .map(|s| s.chars().take(400).collect::<String>())
                .unwrap_or_default();
            let mut payload = String::from(r#"{"contract_address":""#);
            push_json_escaped(&mut payload, &contract_address);
            payload.push_str(r#"","claim_label":""#);
            push_json_escaped(&mut payload, &claim_label);
            payload.push('"');
            if let Some(ref n) = nonce_opt {
                payload.push_str(r#","claim_nonce_hex":""#);
                push_json_escaped(&mut payload, n);
                payload.push('"');
            }
            payload.push('}');
            create_action_record(
                vault_id,
                origin,
                "claim_commitment",
                chain_id,
                &label,
                &contract_address,
                None,
                None,
                None,
                None,
                false,
                Some(&description),
                Some(&payload),
            )
        }
        "honeypot_create_shielded_balance_link" => {
            let chain_id = match parse_strict_chain_id(args, false) {
                Ok(c) => c,
                Err(msg) => return wrap_tool_err(msg),
            };
            let Some(req_raw) = json_get_raw(args, "requests").map(|s| s.trim()) else {
                return wrap_tool_err("Missing `requests` JSON array (1..=20 balance items).");
            };
            if !req_raw.starts_with('[') || !req_raw.ends_with(']') || req_raw.len() > 8192 || req_raw == "[]" {
                return wrap_tool_err("`requests` must be a non-empty JSON array <= 8 KiB.");
            }
            if contains_forbidden_secret_field(req_raw) {
                return wrap_tool_err("Forbidden fields in `requests`.");
            }
            let mode = match json_get_str(args, "mode").as_deref() {
                None | Some("balance") => "balance",
                Some("sufficient") => "sufficient",
                Some(_) => return wrap_tool_err("`mode` must be \"balance\" or \"sufficient\"."),
            };
            let label = json_get_str(args, "label")
                .filter(|s| !s.trim().is_empty() && s.len() <= 120)
                .unwrap_or_else(|| String::from("Share Shielded Balances"));
            let description = json_get_str(args, "description")
                .map(|s| s.chars().take(400).collect::<String>())
                .unwrap_or_default();
            let mut payload = String::from(r#"{"requests":"#);
            payload.push_str(req_raw);
            payload.push_str(r#","mode":""#);
            payload.push_str(mode);
            payload.push_str(r#""}"#);
            create_action_record(
                vault_id,
                origin,
                "shielded_balance",
                chain_id,
                &label,
                "shielded-balance",
                None,
                None,
                None,
                None,
                false,
                Some(&description),
                Some(&payload),
            )
        }
        "honeypot_create_scoped_tag_link" => {
            let chain_id = match parse_strict_chain_id(args, false) {
                Ok(c) => c,
                Err(msg) => return wrap_tool_err(msg),
            };
            let Some(raw_arr) = json_get_raw(args, "contract_addresses").map(|s| s.trim()) else {
                return wrap_tool_err("Missing `contract_addresses` array of Bech32m `fort1...` contract addresses (1..=12).");
            };
            if !raw_arr.starts_with('[') || !raw_arr.ends_with(']') || raw_arr.len() > 2048 {
                return wrap_tool_err("`contract_addresses` must be a JSON array of 1..=12 `fort1...` contract addresses.");
            }
            let mut addrs: Vec<String> = Vec::new();
            for tok in raw_arr[1..raw_arr.len() - 1].split(',') {
                let t = tok.trim();
                if t.is_empty() {
                    continue;
                }
                if !(t.starts_with('"') && t.ends_with('"') && t.len() >= 2) {
                    return wrap_tool_err("Every entry in `contract_addresses` must be a Bech32m `fort1...` string.");
                }
                let clean = t[1..t.len() - 1].trim().to_ascii_lowercase();
                if !is_valid_fort1_bech32m(&clean) {
                    return wrap_tool_err("Invalid Bech32m `fort1...` address in `contract_addresses`.");
                }
                if !addrs.iter().any(|x| x == &clean) {
                    addrs.push(clean);
                }
            }
            if addrs.is_empty() || addrs.len() > 12 {
                return wrap_tool_err("`contract_addresses` must contain between 1 and 12 valid `fort1...` addresses.");
            }
            let label = json_get_str(args, "label")
                .filter(|s| !s.trim().is_empty() && s.len() <= 120)
                .unwrap_or_else(|| String::from("Share Scoped Contract Tags"));
            let description = json_get_str(args, "description")
                .map(|s| s.chars().take(400).collect::<String>())
                .unwrap_or_default();
            let mut payload = String::from(r#"{"contract_addresses":["#);
            for (idx, a) in addrs.iter().enumerate() {
                if idx > 0 {
                    payload.push(',');
                }
                payload.push('"');
                push_json_escaped(&mut payload, a);
                payload.push('"');
            }
            payload.push_str("]}");
            create_action_record(
                vault_id,
                origin,
                "scoped_tags",
                chain_id,
                &label,
                &addrs[0],
                None,
                None,
                None,
                None,
                false,
                Some(&description),
                Some(&payload),
            )
        }
        "honeypot_create_contract_call_link" => {
            let chain_id = match parse_strict_chain_id(args, false) {
                Ok(c) => c,
                Err(msg) => return wrap_tool_err(msg),
            };
            let Some(contract) = json_get_str(args, "contract_address")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| is_valid_fort1_bech32m(s))
            else {
                return wrap_tool_err("Invalid `contract_address`: expected a valid Bech32m `fort1...` contract address.");
            };
            let Some(calldata_hex) = json_get_str(args, "calldata_hex")
                .filter(|s| is_valid_calldata_hex(s))
            else {
                return wrap_tool_err("Invalid `calldata_hex`: expected valid even-length hex bytes (>= 4 bytes FIP-4 selector, <= 8 KiB).");
            };
            let gas_limit = match parse_optional_u64_strict(args, "gas_limit", 100_000, 10_000_000, 5_000_000) {
                Ok(g) => g,
                Err(_) => return wrap_tool_err("Invalid `gas_limit`: must be an integer between 100000 and 10000000."),
            };
            let attached = match json_get_raw(args, "attached_value_base_units") {
                None => None,
                Some(raw) if raw.trim() == "null" => None,
                Some(_) => {
                    let Some(val) = json_get_str(args, "attached_value_base_units")
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u128>().is_ok())
                    else {
                        return wrap_tool_err("Invalid `attached_value_base_units`: must be a non-negative integer string in 10^-18 base units.");
                    };
                    Some(val)
                }
            };
            let mut slot_parts: Vec<String> = Vec::new();
            if let Some(raw_slots) = json_get_raw(args, "scoped_tag_slots").map(|s| s.trim()) {
                if raw_slots != "null" && raw_slots != "[]" {
                    if !raw_slots.starts_with('[') || !raw_slots.ends_with(']') || raw_slots.len() > 2048 || contains_forbidden_secret_field(raw_slots) {
                        return wrap_tool_err("Invalid `scoped_tag_slots`: expected JSON array of `{ byte_offset, contract_address }` objects.");
                    }
                    let mut p = String::from(r#""scoped_tag_slots":"#);
                    p.push_str(raw_slots);
                    slot_parts.push(p);
                }
            }
            if let Some(raw_derived) = json_get_raw(args, "derived_slots").map(|s| s.trim()) {
                if raw_derived != "null" && raw_derived != "[]" {
                    if !raw_derived.starts_with('[') || !raw_derived.ends_with(']') || raw_derived.len() > 4096 || contains_forbidden_secret_field(raw_derived) {
                        return wrap_tool_err("Invalid `derived_slots`: expected JSON array of `{ byte_offset, claim: { contract_address, claim_label } }` objects.");
                    }
                    let mut p = String::from(r#""derived_slots":"#);
                    p.push_str(raw_derived);
                    slot_parts.push(p);
                }
            }
            if let Some(raw_payout) = json_get_raw(args, "payout_slots").map(|s| s.trim()) {
                if raw_payout != "null" && raw_payout != "[]" {
                    if !raw_payout.starts_with('[') || !raw_payout.ends_with(']') || raw_payout.len() > 2048 || contains_forbidden_secret_field(raw_payout) {
                        return wrap_tool_err("Invalid `payout_slots`: expected JSON array of `{ byte_offset, encoding: \"fip115_sealed\", amount_base_units }` objects.");
                    }
                    let mut p = String::from(r#""payout_slots":"#);
                    p.push_str(raw_payout);
                    slot_parts.push(p);
                }
            }
            let slots_payload: Option<String> = if slot_parts.is_empty() {
                None
            } else {
                let mut combined = String::from("{");
                for (i, part) in slot_parts.iter().enumerate() {
                    if i > 0 {
                        combined.push(',');
                    }
                    combined.push_str(part);
                }
                combined.push('}');
                Some(combined)
            };
            let label = json_get_str(args, "label").unwrap_or_else(|| String::from("Execute Contract Call"));
            let description = json_get_str(args, "description").unwrap_or_default();
            let sponsored = json_get_raw(args, "sponsored")
                .map(|r| r.trim() == "true")
                .unwrap_or(false);
            create_action_record(
                vault_id,
                origin,
                "contract_call",
                chain_id,
                &label,
                &contract,
                attached.as_deref(),
                Some("FORT"),
                Some(&calldata_hex),
                Some(gas_limit),
                sponsored,
                Some(&description),
                slots_payload.as_deref(),
            )
        }
        "honeypot_create_permit_link" => {
            let chain_id = match parse_strict_chain_id(args, false) {
                Ok(c) => c,
                Err(msg) => return wrap_tool_err(msg),
            };
            let Some(token_address) = json_get_str(args, "token_address")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| is_valid_fort1_bech32m(s))
            else {
                return wrap_tool_err("Invalid `token_address`: expected a valid Bech32m `fort1...` ScopedPermitFRC20 contract address.");
            };
            let Some(spender_address) = json_get_str(args, "spender_address")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| is_valid_fort1_bech32m(s))
            else {
                return wrap_tool_err("Invalid `spender_address`: expected a valid Bech32m `fort1...` spender contract address.");
            };
            let Some(max_amt_str) = json_get_str(args, "max_amount_base_units")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            else {
                return wrap_tool_err("Invalid `max_amount_base_units`: expected a positive u128 decimal integer string.");
            };
            let Ok(max_amt) = max_amt_str.parse::<u128>() else {
                return wrap_tool_err("`max_amount_base_units` overflows u128.");
            };
            if max_amt == 0 {
                return wrap_tool_err("`max_amount_base_units` must be > 0.");
            }
            let amt_str = match json_get_str(args, "amount_base_units") {
                Some(s) if !s.trim().is_empty() => {
                    let clean = s.trim().to_string();
                    if !clean.bytes().all(|b| b.is_ascii_digit()) {
                        return wrap_tool_err("Invalid `amount_base_units`: expected a positive u128 decimal integer string.");
                    }
                    let Ok(v) = clean.parse::<u128>() else {
                        return wrap_tool_err("`amount_base_units` overflows u128.");
                    };
                    if v == 0 || v > max_amt {
                        return wrap_tool_err("`amount_base_units` must be > 0 and <= `max_amount_base_units`.");
                    }
                    clean
                }
                _ => max_amt_str.clone(),
            };
            let now_ms = server_now_ms();
            let max_exp_ms = now_ms.saturating_add(7 * 86_400 * 1000);
            let expiry_ms = match parse_optional_u64_strict(
                args,
                "expiry_ms",
                now_ms.saturating_add(10_000),
                max_exp_ms,
                now_ms.saturating_add(ACTION_TTL_MS),
            ) {
                Ok(v) => v,
                Err(_) => return wrap_tool_err("Invalid `expiry_ms`: must be in the future and at most 7 days from now."),
            };
            let callback_data_hex = match json_get_str(args, "callback_data_hex") {
                Some(s) if !s.trim().is_empty() => {
                    let c = s.trim().trim_start_matches("0x").trim_start_matches("0X").to_ascii_lowercase();
                    if c.len() > 16_384 || c.len() % 2 != 0 || !c.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return wrap_tool_err("Invalid `callback_data_hex`: must be even-length hex <= 8 KiB.");
                    }
                    Some(c)
                }
                _ => None,
            };
            let operation_hash_hex = match json_get_str(args, "operation_hash_hex") {
                Some(s) if !s.trim().is_empty() => {
                    let c = s.trim().trim_start_matches("0x").trim_start_matches("0X").to_ascii_lowercase();
                    if c.len() != 64 || !c.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return wrap_tool_err("Invalid `operation_hash_hex`: must be 32 bytes (64 hex chars).");
                    }
                    Some(c)
                }
                _ => None,
            };
            let gas_limit = match parse_optional_u64_strict(args, "gas_limit", 100_000, 10_000_000, 6_000_000) {
                Ok(g) => g,
                Err(_) => return wrap_tool_err("Invalid `gas_limit`: must be an integer between 100000 and 10000000."),
            };
            let auto_submit = json_get_raw(args, "auto_submit")
                .map(|r| r.trim() != "false")
                .unwrap_or(true);
            let symbol = json_get_str(args, "symbol")
                .filter(|s| !s.trim().is_empty() && s.len() <= 24)
                .unwrap_or_else(|| String::from("TOKEN"));
            let label = json_get_str(args, "label")
                .filter(|s| !s.trim().is_empty() && s.len() <= 120)
                .unwrap_or_else(|| String::from("Sign FRC-2634 Scoped Permit"));
            let description = json_get_str(args, "description")
                .map(|s| s.chars().take(400).collect::<String>())
                .unwrap_or_default();

            let mut payload = String::from(r#"{"token_address":""#);
            push_json_escaped(&mut payload, &token_address);
            payload.push_str(r#"","spender_address":""#);
            push_json_escaped(&mut payload, &spender_address);
            payload.push_str(r#"","max_amount_base_units":""#);
            push_json_escaped(&mut payload, &max_amt_str);
            payload.push_str(r#"","amount_base_units":""#);
            push_json_escaped(&mut payload, &amt_str);
            payload.push_str(r#"","expiry_ms":"#);
            push_u64(&mut payload, expiry_ms);
            payload.push_str(r#","auto_submit":"#);
            payload.push_str(if auto_submit { "true" } else { "false" });
            if let Some(ref cb) = callback_data_hex {
                payload.push_str(r#","callback_data_hex":""#);
                push_json_escaped(&mut payload, cb);
                payload.push('"');
            }
            if let Some(ref op) = operation_hash_hex {
                payload.push_str(r#","operation_hash_hex":""#);
                push_json_escaped(&mut payload, op);
                payload.push('"');
            }
            payload.push('}');

            create_action_record(
                vault_id,
                origin,
                "scoped_permit",
                chain_id,
                &label,
                &token_address,
                Some(&amt_str),
                Some(&symbol),
                None,
                Some(gas_limit),
                false,
                Some(&description),
                Some(&payload),
            )
        }
        "honeypot_create_shielded_action_link" => {
            let chain_id = match parse_strict_chain_id(args, false) {
                Ok(c) => c,
                Err(msg) => return wrap_tool_err(msg),
            };
            let Some(action_type) = json_get_str(args, "action_type") else {
                return wrap_tool_err("Missing `action_type` (`frc34_transfer`, `frc34_mint`, `frc34_deposit_to_escrow`, `frc34_claim_from_escrow`, `fortswap_claim_to_vault_note`, `fortswap_vault_withdraw`, `fortswap_redeem_claim`, or `verified_l2_call`).");
            };
            if !matches!(
                action_type.as_str(),
                "frc34_transfer"
                    | "frc34_mint"
                    | "frc34_deposit_to_escrow"
                    | "frc34_claim_from_escrow"
                    | "fortswap_claim_to_vault_note"
                    | "fortswap_vault_withdraw"
                    | "fortswap_redeem_claim"
                    | "verified_l2_call"
            ) {
                return wrap_tool_err("Invalid `action_type`: expected `frc34_transfer`, `frc34_mint`, `frc34_deposit_to_escrow`, `frc34_claim_from_escrow`, `fortswap_claim_to_vault_note`, `fortswap_vault_withdraw`, `fortswap_redeem_claim`, or `verified_l2_call`.");
            }
            let Some(contract_address) = json_get_str(args, "contract_address")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| is_valid_fort1_bech32m(s))
            else {
                return wrap_tool_err("Invalid `contract_address`: expected a valid Bech32m `fort1...` contract address.");
            };
            let Some(params_raw) = json_get_raw(args, "params").map(|s| s.trim()) else {
                return wrap_tool_err("Missing `params` JSON object.");
            };
            if params_raw.len() > 16 * 1024 || !is_valid_json_object(params_raw) {
                return wrap_tool_err("`params` must be a valid JSON object <= 16 KiB.");
            }
            if contains_forbidden_secret_field(params_raw) {
                return wrap_tool_err("Secret wallet fields are prohibited in `params` — use `$wallet.spendSk` / `$wallet.ownerPk` / `$wallet.scopedTag:<addr>` placeholders so Honeypot resolves them locally in RAM.");
            }
            // Validate action-specific required fields
            let mut amount_display: Option<String> = None;
            match action_type.as_str() {
                "frc34_transfer" => {
                    let Some(rec) = json_get_str(params_raw, "recipient").filter(|s| is_valid_forts2_addr(s)) else {
                        return wrap_tool_err("`params.recipient` must be a valid `forts2:...` shielded address.");
                    };
                    let _ = rec;
                    let Some(amt) = json_get_str(params_raw, "amount_base_units")
                        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u128>().map(|v| v > 0).unwrap_or(false))
                    else {
                        return wrap_tool_err("`params.amount_base_units` must be a positive u128 integer string.");
                    };
                    amount_display = Some(amt);
                }
                "frc34_deposit_to_escrow" => {
                    if json_get_str(params_raw, "target_contract").filter(|s| is_valid_fort1_bech32m(s)).is_none() {
                        return wrap_tool_err("`params.target_contract` must be a valid Bech32m `fort1...` address.");
                    }
                    let dep_ok = json_get_str(params_raw, "deposit_commitment_hex")
                        .map(|s| s.trim().trim_start_matches("0x").to_string())
                        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                        .is_some();
                    if !dep_ok {
                        return wrap_tool_err("`params.deposit_commitment_hex` must be 32 bytes (64 hex chars).");
                    }
                    let Some(amt) = json_get_str(params_raw, "amount_base_units")
                        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u128>().map(|v| v > 0).unwrap_or(false))
                    else {
                        return wrap_tool_err("`params.amount_base_units` must be a positive u128 integer string.");
                    };
                    amount_display = Some(amt);
                }
                "frc34_mint" => {
                    if let Some(seed) = json_get_str(params_raw, "testnet_minter_seed_hex").filter(|s| !s.trim().is_empty()) {
                        if chain_id != 4314 {
                            return wrap_tool_err("`testnet_minter_seed_hex` is strictly allowed only on Maranaia testnet (chain 4314).");
                        }
                        let clean = seed.trim().trim_start_matches("0x").trim_start_matches("0X");
                        if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return wrap_tool_err("`params.testnet_minter_seed_hex` must be 32 bytes (64 hex chars).");
                        }
                    }
                    if let Some(rec) = json_get_str(params_raw, "recipient").filter(|s| !s.trim().is_empty()) {
                        if !is_valid_forts2_addr(&rec) {
                            return wrap_tool_err("`params.recipient` must be a valid `forts2:...` shielded address.");
                        }
                    }
                    if let Some(amt) = json_get_str(params_raw, "amount_base_units").filter(|s| !s.trim().is_empty()) {
                        if !amt.bytes().all(|b| b.is_ascii_digit()) || amt.parse::<u128>().map(|v| v == 0).unwrap_or(true) {
                            return wrap_tool_err("`params.amount_base_units` must be a positive u128 integer string.");
                        }
                        amount_display = Some(amt);
                    }
                }
                "frc34_claim_from_escrow" => {
                    let label_ok = json_get_str(params_raw, "claim_label")
                        .filter(|s| !s.trim().is_empty() && s.trim().len() <= 128)
                        .is_some();
                    let sec_ok = json_get_str(params_raw, "claim_secret_hex")
                        .map(|s| s.trim().trim_start_matches("0x").to_string())
                        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                        .is_some();
                    let nonce_raw = json_get_str(params_raw, "claim_nonce_hex").filter(|s| !s.trim().is_empty());
                    if let Some(ref n) = nonce_raw {
                        let c = n.trim().trim_start_matches("0x").trim_start_matches("0X");
                        if c.len() != 64 || !c.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return wrap_tool_err("`params.claim_nonce_hex` must be 32 bytes (64 hex chars).");
                        }
                    }
                    if !label_ok && (!sec_ok || nonce_raw.is_none()) {
                        return wrap_tool_err("`params.claim_label` (recommended, wallet-derived secret & deterministic nonce) or (`params.claim_secret_hex` + `params.claim_nonce_hex`) is required.");
                    }
                    if let Some(amt) = json_get_str(params_raw, "amount_base_units").filter(|s| !s.trim().is_empty()) {
                        if !amt.bytes().all(|b| b.is_ascii_digit()) || amt.parse::<u128>().map(|v| v == 0).unwrap_or(true) {
                            return wrap_tool_err("`params.amount_base_units` must be a positive u128 integer string when specified.");
                        }
                        amount_display = Some(amt);
                    }
                }
                "fortswap_claim_to_vault_note" | "fortswap_redeem_claim" => {
                    let label_ok = json_get_str(params_raw, "claim_label")
                        .filter(|s| !s.trim().is_empty() && s.trim().len() <= 128)
                        .is_some();
                    let sec_ok = json_get_str(params_raw, "claim_secret_hex")
                        .map(|s| s.trim().trim_start_matches("0x").to_string())
                        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                        .is_some();
                    if !label_ok && !sec_ok {
                        return wrap_tool_err("`params.claim_label` (recommended) or `params.claim_secret_hex` is required.");
                    }
                }
                "fortswap_vault_withdraw" => {
                    if json_get_str(params_raw, "asset").filter(|s| is_valid_fort1_bech32m(s)).is_none() {
                        return wrap_tool_err("`params.asset` must be a valid Bech32m `fort1...` token contract address.");
                    }
                    let Some(amt) = json_get_str(params_raw, "amount_base_units")
                        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u128>().map(|v| v > 0).unwrap_or(false))
                    else {
                        return wrap_tool_err("`params.amount_base_units` must be a positive u128 integer string.");
                    };
                    amount_display = Some(amt);
                }
                "verified_l2_call" => {
                    let fn_ok = json_get_str(params_raw, "function_name")
                        .filter(|s| !s.trim().is_empty() && s.len() <= 64)
                        .is_some();
                    let pref_ok = json_get_str(params_raw, "calldata_prefix_hex")
                        .filter(|s| is_valid_calldata_hex(s))
                        .is_some();
                    let args_ok = json_get_raw(params_raw, "args")
                        .map(|s| is_valid_json_object(s.trim()))
                        .unwrap_or(false);
                    if !fn_ok || (!pref_ok && !args_ok) {
                        return wrap_tool_err("`params.function_name` and either `params.args` (ABI-encoded object, recommended) or `params.calldata_prefix_hex` (>= 4 bytes hex) are required for `verified_l2_call`.");
                    }
                    if let Some(pub_b32) = json_get_raw(params_raw, "public_bytes32") {
                        // Reject raw un-hashed secrets in public inputs and reserved domains in generic poseidon2
                        if pub_b32.contains("\"$wallet.spendSk\"")
                            || pub_b32.contains("\"$wallet.ownerPk\"")
                            || pub_b32.contains("\"$wallet.claimSecret:")
                        {
                            return wrap_tool_err("Security block: `$wallet.spendSk`, `$wallet.ownerPk`, and `$wallet.claimSecret:*` are strictly forbidden as top-level `public_bytes32` inputs.");
                        }
                        if pub_b32.contains("0x46540107")
                            || pub_b32.contains("0X46540107")
                            || pub_b32.contains("1179910407")
                            || pub_b32.contains("0x46545343")
                            || pub_b32.contains("0X46545343")
                        {
                            return wrap_tool_err("Security block: reserved Poseidon2 domain (0x46540107 or 0x46545343) is forbidden in generic $wallet.poseidon2 derivations.");
                        }
                    }
                }
                _ => {}
            }
            let gas_limit = match parse_optional_u64_strict(args, "gas_limit", 100_000, 10_000_000, 6_000_000) {
                Ok(g) => g,
                Err(_) => return wrap_tool_err("Invalid `gas_limit`: must be an integer between 100000 and 10000000."),
            };
            let symbol = json_get_str(args, "symbol")
                .filter(|s| !s.trim().is_empty() && s.len() <= 24)
                .unwrap_or_else(|| String::from("FRC-34"));
            let label = json_get_str(args, "label")
                .filter(|s| !s.trim().is_empty() && s.len() <= 120)
                .unwrap_or_else(|| String::from("Approve Shielded L2 Action"));
            let description = json_get_str(args, "description")
                .map(|s| s.chars().take(400).collect::<String>())
                .unwrap_or_default();

            let mut payload = String::from(r#"{"action_type":""#);
            push_json_escaped(&mut payload, &action_type);
            payload.push_str(r#"","contract_address":""#);
            push_json_escaped(&mut payload, &contract_address);
            payload.push_str(r#"","params":"#);
            payload.push_str(params_raw);
            payload.push('}');

            create_action_record(
                vault_id,
                origin,
                "shielded_action",
                chain_id,
                &label,
                &contract_address,
                amount_display.as_deref(),
                Some(&symbol),
                None,
                Some(gas_limit),
                false,
                Some(&description),
                Some(&payload),
            )
        }
        "honeypot_get_action_status" => {
            let Some(act_id) = json_get_str(args, "action_id")
                .filter(|s| s.starts_with("act_") && validate_id(s, 64))
            else {
                return wrap_tool_err("Missing valid `action_id` (`act_...`).");
            };
            let key = db::KeyValue {
                pk: prefixed("ACTION#", &act_id),
                sk: None,
            };
            match db::get_item(TABLE_MCP, &key, true) {
                Ok(Some(it)) => wrap_tool_ok(&it.attributes_json),
                Ok(None) => wrap_tool_err("Action intent not found."),
                Err(_) => wrap_tool_err("Action storage error."),
            }
        }
        _ => wrap_tool_err("Unknown Honeypot MCP tool"),
    }
}

#[allow(clippy::too_many_arguments)]
fn create_action_record(
    vault_id: &str,
    origin: &str,
    kind: &str,
    chain_id: u64,
    label: &str,
    target: &str,
    amount: Option<&str>,
    symbol: Option<&str>,
    calldata_hex: Option<&str>,
    gas_limit: Option<u64>,
    sponsored: bool,
    description: Option<&str>,
    payload_json: Option<&str>,
) -> String {
    let rnd = wasi_random::get_random_bytes(12);
    if rnd.len() != 12 {
        return wrap_tool_err("entropy unavailable");
    }
    let act_id = prefixed("act_", &bytes_to_hex(&rnd));
    let exp_ms = server_now_ms().saturating_add(ACTION_TTL_MS);

    let mut url = String::from(origin);
    url.push_str("/action?id=");
    url.push_str(&act_id);

    let mut doc = String::from(r#"{"action_id":""#);
    doc.push_str(&act_id);
    doc.push_str(r#"","vaultId":""#);
    push_json_escaped(&mut doc, vault_id);
    doc.push_str(r#"","kind":""#);
    push_json_escaped(&mut doc, kind);
    doc.push_str(r#"","chain_id":"#);
    push_u64(&mut doc, chain_id);
    doc.push_str(r#","label":""#);
    push_json_escaped(&mut doc, label);
    doc.push_str(r#"","target":""#);
    push_json_escaped(&mut doc, target);
    doc.push('"');
    if let Some(a) = amount {
        doc.push_str(r#","amount":""#);
        push_json_escaped(&mut doc, a);
        doc.push('"');
    }
    if let Some(s) = symbol {
        doc.push_str(r#","symbol":""#);
        push_json_escaped(&mut doc, s);
        doc.push('"');
    }
    if let Some(cd) = calldata_hex {
        doc.push_str(r#","calldata_hex":""#);
        push_json_escaped(&mut doc, cd.trim().trim_start_matches("0x"));
        doc.push('"');
    }
    if let Some(gl) = gas_limit {
        doc.push_str(r#","gas_limit":"#);
        push_u64(&mut doc, gl);
    }
    doc.push_str(r#","sponsored":"#);
    doc.push_str(if sponsored { "true" } else { "false" });
    if let Some(d) = description.filter(|s| !s.is_empty()) {
        doc.push_str(r#","description":""#);
        push_json_escaped(&mut doc, d);
        doc.push('"');
    }
    if let Some(p) = payload_json {
        doc.push_str(r#","payload":"#);
        doc.push_str(p);
    }
    doc.push_str(r#","status":"pending","expiresAtMs":"#);
    push_u64(&mut doc, exp_ms);
    doc.push_str(r#","authorize_url":""#);
    push_json_escaped(&mut doc, &url);
    doc.push_str(r#""}"#);

    let item = db::Item {
        pk: prefixed("ACTION#", &act_id),
        sk: None,
        attributes_json: doc.clone(),
    };
    if db::put_item(TABLE_MCP, &item).is_err() {
        return wrap_tool_err("failed to persist action deep-link intent");
    }
    wrap_tool_ok(&doc)
}

const MCP_TOOLS_JSON: &str = r#"{"tools":[{"name":"honeypot_list_accounts","description":"List the user's configured Honeypot accounts (labels, active account ID, Fortitude fort1... & shielded forts2:... receiving addresses, EVM 0x... addresses, configured custom tokens). Strictly read-only — never returns private keys.","inputSchema":{"type":"object","properties":{}}},{"name":"honeypot_get_active_account","description":"Return the currently active Honeypot wallet account and active network (public addresses and label only).","inputSchema":{"type":"object","properties":{}}},{"name":"honeypot_list_networks","description":"List networks configured in Honeypot (Fortitude Mainnet Coming Soon, Fortitude Maranaia Testnet 4314, Ethereum, Base, Sepolia, etc.).","inputSchema":{"type":"object","properties":{}}},{"name":"honeypot_create_scoped_tag_link","description":"Create a 30-minute Passkey-gated link (`https://honeypot.grexie.com/action?id=act_...`) where the user explicitly consents per contract to derive and share their per-contract scoped `tag32` for 1..=12 Bech32m `fort1...` contracts. Poll `honeypot_get_action_status` to retrieve `contract_tags`.","inputSchema":{"type":"object","properties":{"chain_id":{"type":"integer","default":4314},"contract_addresses":{"type":"array","minItems":1,"maxItems":12,"items":{"type":"string"},"description":"1..=12 Bech32m fort1... contract addresses to derive scoped tags for"},"label":{"type":"string"},"description":{"type":"string"}},"required":["contract_addresses"]}},{"name":"honeypot_create_claim_commitment_link","description":"Create a 30-minute Passkey-gated link (`https://honeypot.grexie.com/action?id=act_...`) to derive a wallet-held claim commitment (`P(0x46545306, domainSep, claimSecret, claimNonce)`) for a Vault or FRC-34 contract before submitting a claim-producing call. Reads `domainSeparator()` on-chain, saves the seed-recoverable claim in the encrypted vault, and returns `claim_result` with zero secrets exposed.","inputSchema":{"type":"object","properties":{"chain_id":{"type":"integer","default":4314},"contract_address":{"type":"string","description":"Target Vault or FRC-34 fort1... contract address"},"claim_label":{"type":"string","description":"Human-readable unique label (1..=128 chars) used to derive claimSecret & deterministic nonce locally"},"claim_nonce_hex":{"type":"string","description":"Optional 32-byte hex nonce (if omitted, wallet derives a deterministic seed-recoverable nonce)"},"label":{"type":"string"},"description":{"type":"string"}},"required":["contract_address","claim_label"]}},{"name":"honeypot_create_shielded_balance_link","description":"Create a 30-minute Passkey-gated consent link (per-contract checkboxes defaulting OFF) to read private `frc34`, `fortswap_vault`, or `native_fort` balances (`balance_base_units` + `max_spendable_base_units`) or sufficiency booleans (`mode: \"sufficient\"`). Zero note identifiers are ever disclosed.","inputSchema":{"type":"object","properties":{"chain_id":{"type":"integer","default":4314},"requests":{"type":"array","minItems":1,"maxItems":20,"items":{"type":"object","properties":{"kind":{"type":"string","enum":["frc34","fortswap_vault","native_fort"]},"contract_address":{"type":"string"},"asset":{"type":"string"},"amount_base_units":{"type":"string"}},"required":["kind"]}},"mode":{"type":"string","enum":["balance","sufficient"],"default":"balance"},"label":{"type":"string"},"description":{"type":"string"}},"required":["requests"]}},{"name":"honeypot_create_send_link","description":"Create a 30-minute Passkey-gated Honeypot deep link (`https://honeypot.grexie.com/action?id=act_...`) so the user can review and sign a FORT or EVM transfer inside Honeypot.","inputSchema":{"type":"object","properties":{"chain_id":{"type":"integer","default":4314},"to":{"type":"string","description":"Recipient address (forts2:... shielded address, fort1..., or 0x... EVM address)"},"amount":{"type":"string","description":"Human-readable decimal token amount (e.g. '2.5')"},"symbol":{"type":"string","default":"FORT"},"label":{"type":"string"},"memo":{"type":"string"}},"required":["to","amount"]}},{"name":"honeypot_create_contract_call_link","description":"Create a 30-minute Passkey-gated Honeypot deep link (`https://honeypot.grexie.com/action?id=act_...`) for executing any Fortitude FIP-4 smart contract call. Supports `scoped_tag_slots`, `derived_slots` (wallet claim commitments), `payout_slots` (1,332-byte `fip115_sealed` native FORT envelopes), and disclosed `attached_value_base_units`.","inputSchema":{"type":"object","properties":{"chain_id":{"type":"integer","default":4314},"contract_address":{"type":"string","description":"Target Bech32m fort1... contract address"},"calldata_hex":{"type":"string","description":"FIP-4 4-byte selector + encoded arguments hex (place zero placeholder bytes at offsets listed in scoped_tag_slots/derived_slots/payout_slots)"},"scoped_tag_slots":{"type":"array","items":{"type":"object","properties":{"byte_offset":{"type":"integer","minimum":4},"contract_address":{"type":"string"}},"required":["byte_offset","contract_address"]}},"derived_slots":{"type":"array","items":{"type":"object","properties":{"byte_offset":{"type":"integer","minimum":4},"claim":{"type":"object","properties":{"contract_address":{"type":"string"},"claim_label":{"type":"string"},"claim_nonce_hex":{"type":"string"}},"required":["contract_address","claim_label"]},"scoped_tag_contract":{"type":"string"}},"required":["byte_offset"]}},"payout_slots":{"type":"array","items":{"type":"object","properties":{"byte_offset":{"type":"integer","minimum":4},"encoding":{"type":"string","enum":["fip115_sealed"]},"amount_base_units":{"type":"string"},"memo":{"type":"string"}},"required":["byte_offset","encoding","amount_base_units"]}},"label":{"type":"string","description":"Short human-readable action title"},"description":{"type":"string","description":"Detailed explanation shown to the user before Passkey signing"},"gas_limit":{"type":"integer","default":5000000,"minimum":100000,"maximum":10000000,"description":"Gas limit for scoped contract call (default 5,000,000; max 10,000,000)"},"sponsored":{"type":"boolean","default":false,"description":"Set true for Grants DAO or FIP-103 Mode B0 gas-sponsored calls"},"attached_value_base_units":{"type":"string","description":"Optional attached FORT in 10^-18 base units (sent as FIP-115 disclosed value)"}},"required":["contract_address","calldata_hex"]}},{"name":"honeypot_create_permit_link","description":"Create a 30-minute Passkey-gated Honeypot deep link (`https://honeypot.grexie.com/action?id=act_...`) to prove an FRC-2634 Scoped Cross-Contract Permit locally in WASM RAM (binding token, spender, max amount, operation/callbackData, expiry, single-use nullifier, chain ID, and genesis hash) and optionally submit `ScopedPermitFRC20.consumeScopedPermitAndCall(...)` atomically on-chain.","inputSchema":{"type":"object","properties":{"chain_id":{"type":"integer","default":4314},"token_address":{"type":"string","description":"Target ScopedPermitFRC20 Bech32m fort1... token contract address"},"spender_address":{"type":"string","description":"Target spender/router/vault Bech32m fort1... contract address"},"max_amount_base_units":{"type":"string","description":"Maximum authorized token base units (positive u128 string)"},"amount_base_units":{"type":"string","description":"Exact token base units to transfer now (optional, defaults to max_amount_base_units)"},"expiry_ms":{"type":"integer","description":"Permit expiry unix timestamp in ms (optional, default +30 min, max +7 days)"},"callback_data_hex":{"type":"string","description":"Optional hex callbackData passed to IFRC20Receiver(spender).onFRC20Received(...)"},"operation_hash_hex":{"type":"string","description":"Optional explicit 32-byte hex operation hash (defaults to Poseidon2(callback_data))"},"symbol":{"type":"string","default":"TOKEN"},"label":{"type":"string"},"description":{"type":"string","description":"Human-readable summary of the bound operation shown to the user before signing"},"auto_submit":{"type":"boolean","default":true,"description":"When true, Honeypot proves the permit and broadcasts consumeScopedPermitAndCall(...) directly on-chain"},"gas_limit":{"type":"integer","default":6000000,"minimum":100000,"maximum":10000000}},"required":["token_address","spender_address","max_amount_base_units"]}},{"name":"honeypot_create_shielded_action_link","description":"Create a 30-minute Passkey-gated Honeypot deep link (`https://honeypot.grexie.com/action?id=act_...`) for first-class FRC-34 & FortSwap Vault actions (`frc34_transfer`, `frc34_mint`, `frc34_deposit_to_escrow`, `frc34_claim_from_escrow`, `fortswap_claim_to_vault_note`, `fortswap_vault_withdraw`, `fortswap_redeem_claim`) or ABI-encoded generic Fortscan-verified L2 circuit calls (`verified_l2_call`). Honeypot cross-checks Fortscan circuits & ABI against live on-chain code_hash and generates the Plonky3 STARK proof strictly in local browser RAM.","inputSchema":{"type":"object","properties":{"chain_id":{"type":"integer","default":4314},"action_type":{"type":"string","enum":["frc34_transfer","frc34_mint","frc34_deposit_to_escrow","frc34_claim_from_escrow","fortswap_claim_to_vault_note","fortswap_vault_withdraw","fortswap_redeem_claim","verified_l2_call"]},"contract_address":{"type":"string","description":"Target Fortscan-verified Bech32m fort1... contract address"},"params":{"type":"object","description":"Action params: frc34_mint={amount_base_units?,testnet_minter_seed_hex?,recipient?}; frc34_transfer={recipient,amount_base_units}; frc34_deposit_to_escrow={target_contract,deposit_commitment_hex,amount_base_units}; frc34_claim_from_escrow={claim_label,claim_nonce_hex?,amount_base_units?}; fortswap_claim_to_vault_note={claim_label,claim_nonce_hex?}; fortswap_vault_withdraw={asset,amount_base_units,settle_to_wallet?}; fortswap_redeem_claim={claim_label,claim_nonce_hex?}; verified_l2_call={function_name,args (recommended) or calldata_prefix_hex,calldata_slots?,scoped (default true),private_digests,private_u128s,private_bools,private_merkle_paths,public_bytes32,public_u128s,public_u64s}. Supports $wallet.hash(...), $wallet.compress(a,b), u128:..., $wallet.poseidon2(...), $wallet.scopedTag:..., $wallet.claimCommitment:..., nesting depth 8."},"symbol":{"type":"string","default":"FRC-34"},"label":{"type":"string"},"description":{"type":"string"},"gas_limit":{"type":"integer","default":6000000,"minimum":100000,"maximum":10000000}},"required":["action_type","contract_address","params"]}},{"name":"honeypot_create_deploy_link","description":"Generate a Passkey-gated Honeypot contract deployment link for either a single Fortscan deploy intent (`intent_id: dep_...`) OR a multi-step resumable deploy bundle (`bundle_id: bun_...`).","inputSchema":{"type":"object","properties":{"intent_id":{"type":"string","description":"Single Fortscan deploy intent ID (e.g. 'dep_...')"},"bundle_id":{"type":"string","description":"Multi-step Fortscan deploy bundle ID (e.g. 'bun_...')"}}}},{"name":"honeypot_get_action_status","description":"Check whether the user has authorized & completed a Honeypot action deep link (`act_...`), returning status, tx_hash, tx_hashes, settle_tx_hash, public_inputs, claims, claim_result, shielded_balances, permit_artifact, contract_tags, and Fortscan tx_url.","inputSchema":{"type":"object","properties":{"action_id":{"type":"string","description":"Action intent ID (e.g. 'act_...')"}},"required":["action_id"]}}]}"#;
