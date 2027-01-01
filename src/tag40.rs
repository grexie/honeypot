#![cfg_attr(target_arch = "wasm32", allow(dead_code))]
//! Zero-dependency `#![no_std]` Fortitude `tag40` (`ft1...` Base36), NIST FIPS 202 SHA3-256,
//! Bech32m `fort1...` decoding, UTC ISO-8601 formatting, and strict SSRF webhook URL validation.
//!
//! Matches `crates/fort-crypto/src/tag40.rs` byte-for-byte:
//! - `tag40` (40 bytes) = `raw_tag[32] || checksum[8]`
//! - Zero sentinel: `[0u8; 40]` (`"ft1" + "0".repeat(62)`); `[0; 32] || nonzero` is rejected.
//! - Non-zero checksum: `SHA3-256("fort:tag40:v1:" || u64le(chain_id) || contract_addr[32] || raw_tag[32])[0..8]`
//! - Base36 string: `"ft1"` + 62-char lowercase Base36 (big-endian 320-bit uint, left-padded `'0'`).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::parse_safe_https_url;

pub const TAG40_DOMAIN_SEP: &[u8] = b"fort:tag40:v1:";
pub const TAG40_PREFIX: &str = "ft1";
pub const TAG40_BASE36_LEN: usize = 62;
pub const TAG40_STR_LEN: usize = 65;
pub const TAG40_BYTE_LEN: usize = 40;

const BASE36_ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

// --- NIST FIPS 202 SHA3-256 (Keccak-f[1600], rate = 136 bytes, domain pad = 0x06) ---

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const KECCAK_ROT: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    let mut bc = [0u64; 5];
    for &rc in &KECCAK_RC {
        // Theta
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }
        // Rho & Pi
        let mut t = st[1];
        for i in 0..24 {
            let j = KECCAK_PILN[i];
            let tmp = st[j];
            st[j] = t.rotate_left(KECCAK_ROT[i]);
            t = tmp;
        }
        // Chi
        for j in (0..25).step_by(5) {
            for i in 0..5 {
                bc[i] = st[j + i];
            }
            for i in 0..5 {
                st[j + i] ^= (!bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        // Iota
        st[0] ^= rc;
    }
}

/// Computes NIST FIPS 202 `SHA3-256` (NOT Keccak-256) over `data`.
pub(crate) fn sha3_256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136; // 1088 bits = 17 u64 lanes
    let mut st = [0u64; 25];
    let mut block = [0u8; RATE];

    let chunks = data.chunks_exact(RATE);
    let rem = chunks.remainder();
    for chunk in chunks {
        for (i, lane) in chunk.chunks_exact(8).enumerate() {
            st[i] ^= u64::from_le_bytes([
                lane[0], lane[1], lane[2], lane[3], lane[4], lane[5], lane[6], lane[7],
            ]);
        }
        keccak_f1600(&mut st);
    }

    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= 0x06; // FIPS 202 SHA-3 domain suffix
    block[RATE - 1] ^= 0x80; // pad10*1 final bit
    for (i, lane) in block.chunks_exact(8).enumerate() {
        st[i] ^= u64::from_le_bytes([
            lane[0], lane[1], lane[2], lane[3], lane[4], lane[5], lane[6], lane[7],
        ]);
    }
    keccak_f1600(&mut st);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&st[i].to_le_bytes());
    }
    out
}

// --- Bech32m `fort1...` decoder ---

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

/// Strictly decodes a lowercase Bech32m `fort1...` 32-byte address payload.
pub(crate) fn decode_fort1_bech32m(addr: &str) -> Option<[u8; 32]> {
    let clean = addr.trim();
    if !clean.starts_with("fort1") || clean.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let data_part = &clean[5..];
    // 32 bytes = 256 bits -> 52 5-bit symbols + 6 checksum chars = 58 chars
    if data_part.len() != 58 {
        return None;
    }
    let mut values = Vec::with_capacity(4 + 1 + 4 + 58);
    for &b in b"fort" {
        values.push(b >> 5);
    }
    values.push(0);
    for &b in b"fort" {
        values.push(b & 31);
    }
    let mut data5 = [0u8; 58];
    for (idx, &ch) in data_part.as_bytes().iter().enumerate() {
        let pos = BECH32_CHARSET.iter().position(|&c| c == ch)? as u8;
        data5[idx] = pos;
        values.push(pos);
    }
    if bech32m_polymod(&values) != 0x2bc830a3 {
        return None;
    }
    // Convert 52 5-bit symbols to 32 bytes (260 bits -> 256 bits + 4 zero pad bits)
    let mut out = [0u8; 32];
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out_idx = 0usize;
    for &v in &data5[..52] {
        acc = (acc << 5) | (v as u32);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            if out_idx >= 32 {
                return None;
            }
            out[out_idx] = ((acc >> bits) & 0xff) as u8;
            out_idx += 1;
        }
    }
    if out_idx != 32 || bits >= 5 || (acc & ((1u32 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

// --- `tag40` derivation, Base36 encoding/decoding, and verification ---

pub(crate) fn tag40_checksum(
    chain_id: u64,
    contract_addr: &[u8; 32],
    raw_tag: &[u8; 32],
) -> [u8; 8] {
    let mut preimage = [0u8; 14 + 8 + 32 + 32];
    preimage[0..14].copy_from_slice(TAG40_DOMAIN_SEP);
    preimage[14..22].copy_from_slice(&chain_id.to_le_bytes());
    preimage[22..54].copy_from_slice(contract_addr);
    preimage[54..86].copy_from_slice(raw_tag);
    let digest = sha3_256(&preimage);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[0..8]);
    out
}

pub(crate) fn derive_tag40(
    raw_tag: [u8; 32],
    chain_id: u64,
    contract_addr: &[u8; 32],
) -> [u8; 40] {
    if raw_tag == [0u8; 32] {
        return [0u8; 40];
    }
    let cksum = tag40_checksum(chain_id, contract_addr, &raw_tag);
    let mut out = [0u8; 40];
    out[0..32].copy_from_slice(&raw_tag);
    out[32..40].copy_from_slice(&cksum);
    out
}

pub(crate) fn verify_tag40(
    tag40: &[u8; 40],
    chain_id: u64,
    contract_addr: &[u8; 32],
) -> bool {
    let raw: &[u8; 32] = match tag40[0..32].try_into() {
        Ok(r) => r,
        Err(_) => return false,
    };
    if *raw == [0u8; 32] {
        return tag40[32..40] == [0u8; 8];
    }
    let expected = tag40_checksum(chain_id, contract_addr, raw);
    let mut diff = 0u8;
    for i in 0..8 {
        diff |= tag40[32 + i] ^ expected[i];
    }
    diff == 0
}

pub(crate) fn verify_tag40_nonzero(
    tag40: &[u8; 40],
    chain_id: u64,
    contract_addr: &[u8; 32],
) -> bool {
    tag40[0..32] != [0u8; 32] && verify_tag40(tag40, chain_id, contract_addr)
}

pub(crate) fn encode_tag40_base36(tag40: &[u8; 40]) -> String {
    let mut buf = *tag40;
    let mut digits = [b'0'; TAG40_BASE36_LEN];
    for pos in (0..TAG40_BASE36_LEN).rev() {
        let mut rem: u32 = 0;
        for byte in buf.iter_mut() {
            let acc = (rem << 8) | (*byte as u32);
            *byte = (acc / 36) as u8;
            rem = acc % 36;
        }
        digits[pos] = BASE36_ALPHABET[rem as usize];
    }
    let mut out = String::with_capacity(TAG40_STR_LEN);
    out.push_str(TAG40_PREFIX);
    for &d in &digits {
        out.push(d as char);
    }
    out
}

pub(crate) fn decode_tag40_base36_unchecked(s: &str) -> Result<[u8; 40], &'static str> {
    let trimmed = s.trim();
    let body = trimmed
        .strip_prefix(TAG40_PREFIX)
        .or_else(|| trimmed.strip_prefix("FT1"))
        .ok_or("tag40 must start with 'ft1' prefix")?;
    if body.len() != TAG40_BASE36_LEN {
        return Err("tag40 must be 65 characters ('ft1' + 62 base36 chars)");
    }
    let mut out = [0u8; 40];
    for ch in body.bytes() {
        let digit: u32 = match ch {
            b'0'..=b'9' => (ch - b'0') as u32,
            b'a'..=b'z' => (ch - b'a' + 10) as u32,
            b'A'..=b'Z' => (ch - b'A' + 10) as u32,
            _ => return Err("invalid base36 character in tag40"),
        };
        let mut carry = digit;
        for byte in out.iter_mut().rev() {
            let acc = (*byte as u32) * 36 + carry;
            *byte = (acc & 0xff) as u8;
            carry = acc >> 8;
        }
        if carry != 0 {
            return Err("tag40 base36 value overflows 40 bytes (320 bits)");
        }
    }
    Ok(out)
}

pub(crate) fn decode_tag40_base36(
    s: &str,
    chain_id: u64,
    contract_addr: &[u8; 32],
) -> Result<[u8; 40], &'static str> {
    let bytes = decode_tag40_base36_unchecked(s)?;
    if !verify_tag40(&bytes, chain_id, contract_addr) {
        return Err("tag40 checksum mismatch for target contract and chain_id");
    }
    Ok(bytes)
}

pub(crate) fn bytes_to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// --- UTC ISO-8601 Timestamp Formatting (`YYYY-MM-DDTHH:MM:SSZ`) ---

fn push_2digit(out: &mut String, n: u32) {
    out.push((b'0' + ((n / 10) % 10) as u8) as char);
    out.push((b'0' + (n % 10) as u8) as char);
}

fn push_4digit(out: &mut String, n: u32) {
    out.push((b'0' + ((n / 1000) % 10) as u8) as char);
    out.push((b'0' + ((n / 100) % 10) as u8) as char);
    out.push((b'0' + ((n / 10) % 10) as u8) as char);
    out.push((b'0' + (n % 10) as u8) as char);
}

/// Formats Unix epoch seconds into canonical UTC ISO-8601 `"YYYY-MM-DDTHH:MM:SSZ"`.
pub(crate) fn format_unix_s_iso8601(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant civil-from-days algorithm (exact for all proleptic Gregorian dates)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    let year = (if m <= 2 { y + 1 } else { y }).clamp(1970, 9999) as u32;

    let mut out = String::with_capacity(20);
    push_4digit(&mut out, year);
    out.push('-');
    push_2digit(&mut out, m);
    out.push('-');
    push_2digit(&mut out, d);
    out.push('T');
    push_2digit(&mut out, hour);
    out.push(':');
    push_2digit(&mut out, min);
    out.push(':');
    push_2digit(&mut out, sec);
    out.push('Z');
    out
}

// --- Strict SSRF Protection for Webhook URLs ---

fn parse_ipv4_octets(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.split('.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let v: u16 = p.parse().ok()?;
        if v > 255 {
            return None;
        }
        *slot = v as u8;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

pub(crate) fn is_private_or_special_ipv4(ip: [u8; 4]) -> bool {
    let [a, b, c, _d] = ip;
    // 0.0.0.0/8 (this network)
    if a == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC1918)
    if a == 10 {
        return true;
    }
    // 100.64.0.0/10 (CGNAT)
    if a == 100 && (64..=127).contains(&b) {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if a == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local & AWS/GCP/Azure IMDS)
    if a == 169 && b == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC1918)
    if a == 172 && (16..=31).contains(&b) {
        return true;
    }
    // 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16
    if a == 192 && ((b == 0 && (c == 0 || c == 2)) || b == 168) {
        return true;
    }
    // 198.18.0.0/15 (benchmark), 198.51.100.0/24 (TEST-NET-2)
    if a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)) {
        return true;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if a == 203 && b == 0 && c == 113 {
        return true;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved/broadcast)
    if a >= 224 {
        return true;
    }
    false
}

/// Checks whether a host string is any raw IPv4, IPv6, IPv4-mapped IPv6, or private/special IP literal.
pub(crate) fn is_raw_or_private_ip_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.is_empty() {
        return true;
    }
    // Standard dotted-quad IPv4
    if parse_ipv4_octets(trimmed).is_some() {
        return true;
    }
    // IPv6 or IPv4-mapped IPv6 (`::1`, `fc00::1`, `fe80::1`, `::ffff:127.0.0.1`, etc.)
    if trimmed.contains(':') {
        return true;
    }
    // Numeric/hex/octal IPv4 shorthand (`2130706433`, `0x7f000001`, `0177.0.0.1`)
    if trimmed
        .split('.')
        .all(|seg| !seg.is_empty() && (seg.bytes().all(|b| b.is_ascii_digit()) || seg.starts_with("0x") || seg.starts_with("0X")))
    {
        return true;
    }
    false
}

/// Checks whether a parsed IPv6 16-byte address is loopback, unique-local, link-local,
/// unspecified, multicast, or IPv4-mapped private IPv4.
pub(crate) fn is_private_or_special_ipv6(ip: [u8; 16]) -> bool {
    // :: (unspecified) or ::1 (loopback)
    if ip[..15] == [0u8; 15] && (ip[15] == 0 || ip[15] == 1) {
        return true;
    }
    // fc00::/7 (unique local)
    if (ip[0] & 0xfe) == 0xfc {
        return true;
    }
    // fe80::/10 (link-local)
    if ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80 {
        return true;
    }
    // ff00::/8 (multicast)
    if ip[0] == 0xff {
        return true;
    }
    // ::ffff:0:0/96 (IPv4-mapped IPv6)
    if ip[..10] == [0u8; 10] && ip[10] == 0xff && ip[11] == 0xff {
        return is_private_or_special_ipv4([ip[12], ip[13], ip[14], ip[15]]);
    }
    false
}

/// Strictly validates a user-approved `tag40` webhook URL against SSRF, scheme downgrade,
/// credential injection, non-443 ports, fragments, IP literals, internal/local domains,
/// wildcard DNS-rebinding domains, and self-loops.
pub(crate) fn validate_tag40_webhook_url(raw_url: &str) -> Result<String, &'static str> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("missing webhook_url");
    }
    if trimmed.len() > 2048 {
        return Err("webhook_url exceeds 2048-character limit");
    }
    if trimmed.contains('#') {
        return Err("webhook_url must not contain URL fragments");
    }
    let parsed = parse_safe_https_url(trimmed, 2048)
        .ok_or("webhook_url must be a valid public https:// URL (standard port 443, no IP literals or credentials)")?;

    let host = parsed.host_lower.as_str();
    if is_raw_or_private_ip_host(host) {
        return Err("webhook_url must not target raw IP literals");
    }
    // Reject local/internal/metadata/DNS-rebinding/self-loop hosts
    if host == "localhost"
        || host == "metadata"
        || host == "instance-data"
        || host == "honeypot.grexie.com"
        || host == "honeypot.grexie.dev"
        || host == "honeypot.solid.grexie.com"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".localdomain")
        || host.ends_with(".internal")
        || host.ends_with(".home.arpa")
        || host.ends_with(".arpa")
        || host.ends_with(".lan")
        || host.ends_with(".corp")
        || host.ends_with(".intranet")
        || host.ends_with(".nip.io")
        || host.ends_with(".sslip.io")
        || host.ends_with(".xip.io")
        || host.ends_with(".localtest.me")
        || host.ends_with(".lvh.me")
        || host.ends_with(".vcap.me")
    {
        return Err("webhook_url targets a disallowed internal, local, or loopback host");
    }
    Ok(trimmed.to_string())
}
