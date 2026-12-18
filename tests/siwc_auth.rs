//! PA-1-S Sign in with ChatGPT (SIWC) integration & boundary tests (C1-C12, A1-A19).
//!
//! All tests run strictly offline against localhost `127.0.0.1` stub servers using
//! in-test generated RSA-2048 keypair fixtures and an injected no-op browser opener.
//! No test ever contacts auth.openai.com/api.openai.com, opens a real browser,
//! or reads any real user credential file.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};

use vb_agent::config::{self, AuthKind, CliInput, ConfigFile, Profile, ProviderConfig, Snapshot};
use vb_agent::provider::{build_siwc_responses_body, ModelProvider, OpenAiCompatProvider};
use vb_agent::siwc::{
    account_fingerprint, default_protector, redact_authorize_url, BrowserOpener, EndpointPolicy,
    PendingRefreshCheckpoint, RegistrationStatus, SignInOptions, SiwcClient, SiwcError, SiwcStore,
    TokenSource, AGENT_NAME_HINT, DYNAMIC_CLIENT_ID, OFFICIAL_API_BASE_URL, PLAN_USAGE_SCOPE,
    SIWC_HOME_ENV, SIWC_TEST_API_BASE_ENV, SIWC_TEST_ISSUER_ENV,
};
use vb_agent::types::{CancellationToken, CompletionRequest, ProviderError};

// ---------------------------------------------------------------------------
// Pure-Rust in-test RSA-2048 keypair generator (zero static keys, zero extra crates)
// ---------------------------------------------------------------------------

mod test_rsa {
    use super::*;

    #[derive(Clone)]
    pub struct RsaFixture {
        pub kid: String,
        pub der_pkcs1: Vec<u8>,
        pub n_b64u: String,
        pub e_b64u: String,
    }

    impl RsaFixture {
        pub fn jwk(&self) -> Value {
            json!({
                "kty": "RSA",
                "kid": self.kid,
                "use": "sig",
                "alg": "RS256",
                "n": self.n_b64u,
                "e": self.e_b64u,
            })
        }

        pub fn sign_rs256(&self, claims: &Value) -> String {
            let mut header = Header::new(Algorithm::RS256);
            header.kid = Some(self.kid.clone());
            let key = EncodingKey::from_rsa_der(&self.der_pkcs1);
            jsonwebtoken::encode(&header, claims, &key).expect("RS256 sign with in-test RSA-2048")
        }

        pub fn sign_with_kid(&self, kid: Option<&str>, claims: &Value) -> String {
            let mut header = Header::new(Algorithm::RS256);
            header.kid = kid.map(str::to_string);
            let key = EncodingKey::from_rsa_der(&self.der_pkcs1);
            jsonwebtoken::encode(&header, claims, &key).expect("RS256 sign")
        }
    }

    #[derive(Clone, PartialEq, Eq)]
    struct BigUint {
        /// Little-endian 64-bit limbs, trimmed (no trailing zeros).
        limbs: Vec<u64>,
    }

    impl BigUint {
        fn zero() -> Self {
            Self { limbs: vec![] }
        }
        fn from_u64(v: u64) -> Self {
            if v == 0 {
                Self::zero()
            } else {
                Self { limbs: vec![v] }
            }
        }
        fn trim(&mut self) {
            while self.limbs.last() == Some(&0) {
                self.limbs.pop();
            }
        }
        fn is_zero(&self) -> bool {
            self.limbs.is_empty()
        }
        fn is_one(&self) -> bool {
            self.limbs.len() == 1 && self.limbs[0] == 1
        }
        fn bit_len(&self) -> usize {
            match self.limbs.last() {
                None => 0,
                Some(&top) => (self.limbs.len() - 1) * 64 + (64 - top.leading_zeros() as usize),
            }
        }
        fn bit(&self, idx: usize) -> bool {
            let limb = idx / 64;
            let shift = idx % 64;
            limb < self.limbs.len() && ((self.limbs[limb] >> shift) & 1) == 1
        }
        fn trailing_zeros(&self) -> usize {
            for (i, &w) in self.limbs.iter().enumerate() {
                if w != 0 {
                    return i * 64 + w.trailing_zeros() as usize;
                }
            }
            0
        }
        fn cmp_val(&self, other: &Self) -> std::cmp::Ordering {
            if self.limbs.len() != other.limbs.len() {
                return self.limbs.len().cmp(&other.limbs.len());
            }
            for i in (0..self.limbs.len()).rev() {
                if self.limbs[i] != other.limbs[i] {
                    return self.limbs[i].cmp(&other.limbs[i]);
                }
            }
            std::cmp::Ordering::Equal
        }
        fn add(&self, other: &Self) -> Self {
            let n = self.limbs.len().max(other.limbs.len());
            let mut out = Vec::with_capacity(n + 1);
            let mut carry = 0u128;
            for i in 0..n {
                let a = *self.limbs.get(i).unwrap_or(&0) as u128;
                let b = *other.limbs.get(i).unwrap_or(&0) as u128;
                let s = a + b + carry;
                out.push(s as u64);
                carry = s >> 64;
            }
            if carry != 0 {
                out.push(carry as u64);
            }
            let mut r = Self { limbs: out };
            r.trim();
            r
        }
        fn sub(&self, other: &Self) -> Self {
            debug_assert!(self.cmp_val(other) != std::cmp::Ordering::Less);
            let mut out = Vec::with_capacity(self.limbs.len());
            let mut borrow = 0i128;
            for i in 0..self.limbs.len() {
                let a = self.limbs[i] as i128;
                let b = *other.limbs.get(i).unwrap_or(&0) as i128;
                let mut diff = a - b - borrow;
                if diff < 0 {
                    diff += 1i128 << 64;
                    borrow = 1;
                } else {
                    borrow = 0;
                }
                out.push(diff as u64);
            }
            let mut r = Self { limbs: out };
            r.trim();
            r
        }
        fn mul(&self, other: &Self) -> Self {
            if self.is_zero() || other.is_zero() {
                return Self::zero();
            }
            let mut out = vec![0u64; self.limbs.len() + other.limbs.len()];
            for (i, &a) in self.limbs.iter().enumerate() {
                let mut carry = 0u128;
                for (j, &b) in other.limbs.iter().enumerate() {
                    let prod = (a as u128) * (b as u128) + (out[i + j] as u128) + carry;
                    out[i + j] = prod as u64;
                    carry = prod >> 64;
                }
                out[i + other.limbs.len()] = carry as u64;
            }
            let mut r = Self { limbs: out };
            r.trim();
            r
        }
        fn shr(&self, bits: usize) -> Self {
            if bits == 0 {
                return self.clone();
            }
            let word_shift = bits / 64;
            let bit_shift = bits % 64;
            if word_shift >= self.limbs.len() {
                return Self::zero();
            }
            let mut out = vec![0u64; self.limbs.len() - word_shift];
            for i in 0..out.len() {
                let lo = self.limbs[i + word_shift] >> bit_shift;
                let hi = if bit_shift > 0 && i + word_shift + 1 < self.limbs.len() {
                    self.limbs[i + word_shift + 1] << (64 - bit_shift)
                } else {
                    0
                };
                out[i] = lo | hi;
            }
            let mut r = Self { limbs: out };
            r.trim();
            r
        }
        fn shl(&self, bits: usize) -> Self {
            if self.is_zero() || bits == 0 {
                return self.clone();
            }
            let word_shift = bits / 64;
            let bit_shift = bits % 64;
            let mut out = vec![0u64; self.limbs.len() + word_shift + 1];
            for (i, &w) in self.limbs.iter().enumerate() {
                out[i + word_shift] |= w << bit_shift;
                if bit_shift > 0 {
                    out[i + word_shift + 1] |= w >> (64 - bit_shift);
                }
            }
            let mut r = Self { limbs: out };
            r.trim();
            r
        }
        fn rem_u64(&self, d: u64) -> u64 {
            let mut rem = 0u128;
            let d128 = d as u128;
            for &w in self.limbs.iter().rev() {
                rem = ((rem << 64) | (w as u128)) % d128;
            }
            rem as u64
        }
        fn div_rem(&self, d: &Self) -> (Self, Self) {
            assert!(!d.is_zero());
            if self.cmp_val(d) == std::cmp::Ordering::Less {
                return (Self::zero(), self.clone());
            }
            let mut q = Self::zero();
            let mut r = self.clone();
            let d_bits = d.bit_len();
            while r.cmp_val(d) != std::cmp::Ordering::Less {
                let r_bits = r.bit_len();
                let mut shift = r_bits.saturating_sub(d_bits);
                let mut shifted = d.shl(shift);
                if shifted.cmp_val(&r) == std::cmp::Ordering::Greater {
                    shift -= 1;
                    shifted = d.shl(shift);
                }
                r = r.sub(&shifted);
                let limb = shift / 64;
                if q.limbs.len() <= limb {
                    q.limbs.resize(limb + 1, 0);
                }
                q.limbs[limb] |= 1u64 << (shift % 64);
            }
            q.trim();
            r.trim();
            (q, r)
        }
        fn to_be_bytes(&self) -> Vec<u8> {
            if self.is_zero() {
                return vec![0];
            }
            let mut out = Vec::with_capacity(self.limbs.len() * 8);
            for &w in self.limbs.iter().rev() {
                out.extend_from_slice(&w.to_be_bytes());
            }
            let first = out.iter().position(|&b| b != 0).unwrap_or(out.len() - 1);
            out[first..].to_vec()
        }
        fn from_be_bytes(bytes: &[u8]) -> Self {
            let mut limbs = Vec::new();
            for chunk in bytes.rchunks(8) {
                let mut buf = [0u8; 8];
                buf[8 - chunk.len()..].copy_from_slice(chunk);
                limbs.push(u64::from_be_bytes(buf));
            }
            let mut r = Self { limbs };
            r.trim();
            r
        }
    }

    /// Montgomery context for fast modular exponentiation modulo odd `m`.
    struct MontCtx {
        m: Vec<u64>,
        k: usize,
        n0_inv: u64, // -m[0]^-1 mod 2^64
        r2: Vec<u64>,
    }

    impl MontCtx {
        fn new(m: &BigUint) -> Self {
            let k = m.limbs.len();
            // Newton-Raphson for m[0]^-1 mod 2^64
            let m0 = m.limbs[0];
            let mut inv = 1u64;
            for _ in 0..6 {
                inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
            }
            let n0_inv = inv.wrapping_neg();
            // R^2 mod m = 2^(128*k) mod m
            let r2_big = BigUint::from_u64(1).shl(128 * k).div_rem(m).1;
            let mut r2 = r2_big.limbs;
            r2.resize(k, 0);
            Self {
                m: m.limbs.clone(),
                k,
                n0_inv,
                r2,
            }
        }

        fn mont_mul(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
            let k = self.k;
            let mut t = vec![0u64; k + 2];
            for i in 0..k {
                let ai = a[i] as u128;
                let mut carry = 0u128;
                for j in 0..k {
                    let s = (t[j] as u128) + ai * (b[j] as u128) + carry;
                    t[j] = s as u64;
                    carry = s >> 64;
                }
                let s = (t[k] as u128) + carry;
                t[k] = s as u64;
                t[k + 1] = (s >> 64) as u64;

                let u = t[0].wrapping_mul(self.n0_inv) as u128;
                let s0 = (t[0] as u128) + u * (self.m[0] as u128);
                let mut c = s0 >> 64;
                for j in 1..k {
                    let s = (t[j] as u128) + u * (self.m[j] as u128) + c;
                    t[j - 1] = s as u64;
                    c = s >> 64;
                }
                let s = (t[k] as u128) + c;
                t[k - 1] = s as u64;
                t[k] = (t[k + 1] as u128 + (s >> 64)) as u64;
                t[k + 1] = 0;
            }
            // Conditional subtract m
            let mut ge = t[k] > 0;
            if !ge {
                ge = true;
                for i in (0..k).rev() {
                    if t[i] != self.m[i] {
                        ge = t[i] > self.m[i];
                        break;
                    }
                }
            }
            let mut res = t[..k].to_vec();
            if ge {
                let mut borrow = 0i128;
                for i in 0..k {
                    let mut diff = (res[i] as i128) - (self.m[i] as i128) - borrow;
                    if diff < 0 {
                        diff += 1i128 << 64;
                        borrow = 1;
                    } else {
                        borrow = 0;
                    }
                    res[i] = diff as u64;
                }
            }
            res
        }

        fn to_mont(&self, a: &BigUint) -> Vec<u64> {
            let mut limbs = a.limbs.clone();
            limbs.resize(self.k, 0);
            self.mont_mul(&limbs, &self.r2)
        }

        fn from_mont(&self, a: &[u64]) -> BigUint {
            let mut one = vec![0u64; self.k];
            one[0] = 1;
            let mut r = BigUint {
                limbs: self.mont_mul(a, &one),
            };
            r.trim();
            r
        }

        fn pow_mod(&self, base: &BigUint, exp: &BigUint) -> BigUint {
            let mut one = vec![0u64; self.k];
            one[0] = 1;
            let mut acc = self.mont_mul(&one, &self.r2);
            let mut b = self.to_mont(base);
            let bits = exp.bit_len();
            for i in 0..bits {
                if exp.bit(i) {
                    acc = self.mont_mul(&acc, &b);
                }
                b = self.mont_mul(&b, &b);
            }
            self.from_mont(&acc)
        }
    }

    const SMALL_PRIMES: &[u64] = &[
        3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89,
        97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181,
        191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281,
        283, 293, 307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397,
        401, 409, 419, 421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503,
        509, 521, 523, 541, 547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619,
        631, 641, 643, 647, 653, 659, 661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743,
        751, 757, 761, 769, 773, 787, 797, 809, 811, 821, 823, 827, 829, 839, 853, 857, 859, 863,
        877, 881, 883, 887, 907, 911, 919, 929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997,
    ];

    fn is_probable_prime(n: &BigUint) -> bool {
        for &p in SMALL_PRIMES {
            if n.rem_u64(p) == 0 {
                return false;
            }
        }
        let one = BigUint::from_u64(1);
        let n_minus_1 = n.sub(&one);
        let s = n_minus_1.trailing_zeros();
        let d = n_minus_1.shr(s);
        let ctx = MontCtx::new(n);
        for &a_u64 in &[2u64, 3, 5, 7, 11, 13, 17, 19] {
            let a = BigUint::from_u64(a_u64);
            let mut x = ctx.pow_mod(&a, &d);
            if x == one || x == n_minus_1 {
                continue;
            }
            let mut composite = true;
            for _ in 1..s {
                let xm = ctx.to_mont(&x);
                x = ctx.from_mont(&ctx.mont_mul(&xm, &xm));
                if x == n_minus_1 {
                    composite = false;
                    break;
                }
            }
            if composite {
                return false;
            }
        }
        true
    }

    fn gen_prime_1024(e: u64) -> BigUint {
        let mut buf = [0u8; 128]; // 1024 bits
        loop {
            getrandom::fill(&mut buf).expect("getrandom");
            // Set top 2 bits so p*q is guaranteed 2048 bits, and low bit so odd.
            buf[0] |= 0xC0;
            buf[127] |= 0x01;
            let mut cand = BigUint::from_be_bytes(&buf);
            let two = BigUint::from_u64(2);
            for _ in 0..64 {
                if cand.rem_u64(e) != 1 && is_probable_prime(&cand) {
                    return cand;
                }
                cand = cand.add(&two);
            }
        }
    }

    fn gcd(mut a: BigUint, mut b: BigUint) -> BigUint {
        while !b.is_zero() {
            let (_, r) = a.div_rem(&b);
            a = b;
            b = r;
        }
        a
    }

    fn mod_inv(a: &BigUint, m: &BigUint) -> BigUint {
        // Extended Euclidean algorithm with signed-track (value, negative)
        let (mut r0, mut r1) = (m.clone(), a.div_rem(m).1);
        let (mut t0, mut t0_neg) = (BigUint::zero(), false);
        let (mut t1, mut t1_neg) = (BigUint::from_u64(1), false);
        while !r1.is_zero() {
            let (q, r2) = r0.div_rem(&r1);
            let qt1 = q.mul(&t1);
            // t2 = t0 - q * t1
            let (t2, t2_neg) = match (t0_neg, t1_neg) {
                (false, false) => {
                    if t0.cmp_val(&qt1) != std::cmp::Ordering::Less {
                        (t0.sub(&qt1), false)
                    } else {
                        (qt1.sub(&t0), true)
                    }
                }
                (true, true) => {
                    if qt1.cmp_val(&t0) != std::cmp::Ordering::Less {
                        (qt1.sub(&t0), false)
                    } else {
                        (t0.sub(&qt1), true)
                    }
                }
                (false, true) => (t0.add(&qt1), false),
                (true, false) => (t0.add(&qt1), true),
            };
            r0 = r1;
            r1 = r2;
            t0 = t1;
            t0_neg = t1_neg;
            t1 = t2;
            t1_neg = t2_neg;
        }
        assert!(r0.is_one(), "mod_inv requires coprime inputs");
        if t0_neg {
            let (_, rem) = t0.div_rem(m);
            if rem.is_zero() {
                BigUint::zero()
            } else {
                m.sub(&rem)
            }
        } else {
            t0.div_rem(m).1
        }
    }

    fn der_len(len: usize, out: &mut Vec<u8>) {
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let mut bytes = Vec::new();
            let mut n = len;
            while n > 0 {
                bytes.push((n & 0xff) as u8);
                n >>= 8;
            }
            bytes.reverse();
            out.push(0x80 | (bytes.len() as u8));
            out.extend_from_slice(&bytes);
        }
    }

    fn der_int(val: &BigUint, out: &mut Vec<u8>) {
        let raw = val.to_be_bytes();
        let need_pad = raw[0] & 0x80 != 0;
        out.push(0x02);
        der_len(raw.len() + usize::from(need_pad), out);
        if need_pad {
            out.push(0x00);
        }
        out.extend_from_slice(&raw);
    }

    pub fn generate_rsa2048(kid: &str) -> RsaFixture {
        const E: u64 = 65537;
        let e = BigUint::from_u64(E);
        let (mut p, mut q) = (gen_prime_1024(E), gen_prime_1024(E));
        while p == q {
            q = gen_prime_1024(E);
        }
        if p.cmp_val(&q) == std::cmp::Ordering::Less {
            std::mem::swap(&mut p, &mut q);
        }
        let n = p.mul(&q);
        let one = BigUint::from_u64(1);
        let p1 = p.sub(&one);
        let q1 = q.sub(&one);
        let g = gcd(p1.clone(), q1.clone());
        let (p1_div_g, _) = p1.div_rem(&g);
        let lam = p1_div_g.mul(&q1);
        let d = mod_inv(&e, &lam);
        let (_, dp) = d.div_rem(&p1);
        let (_, dq) = d.div_rem(&q1);
        let qinv = mod_inv(&q, &p);

        let mut body = Vec::new();
        der_int(&BigUint::zero(), &mut body);
        der_int(&n, &mut body);
        der_int(&e, &mut body);
        der_int(&d, &mut body);
        der_int(&p, &mut body);
        der_int(&q, &mut body);
        der_int(&dp, &mut body);
        der_int(&dq, &mut body);
        der_int(&qinv, &mut body);

        let mut der_pkcs1 = vec![0x30];
        der_len(body.len(), &mut der_pkcs1);
        der_pkcs1.extend_from_slice(&body);

        RsaFixture {
            kid: kid.to_string(),
            der_pkcs1,
            n_b64u: URL_SAFE_NO_PAD.encode(n.to_be_bytes()),
            e_b64u: URL_SAFE_NO_PAD.encode(e.to_be_bytes()),
        }
    }

    pub fn primary_key() -> &'static RsaFixture {
        static KEY: OnceLock<RsaFixture> = OnceLock::new();
        KEY.get_or_init(|| generate_rsa2048("test-kid-primary"))
    }

    pub fn alternate_key() -> &'static RsaFixture {
        static KEY: OnceLock<RsaFixture> = OnceLock::new();
        KEY.get_or_init(|| generate_rsa2048("test-kid-alternate"))
    }
}

// ---------------------------------------------------------------------------
// Localhost stub OIDC server + stub Responses SSE / Models server
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct OidcStubConfig {
    override_issuer: Option<String>,
    override_auth_ep: Option<String>,
    override_token_ep: Option<String>,
    override_jwks_ep: Option<String>,
    override_revoke_ep: Option<String>,
    jwks_status: u16,
    jwks_keys: Vec<Value>,
    token_responses: Arc<Mutex<Vec<(u16, String)>>>,
    revoke_responses: Arc<Mutex<Vec<(u16, String)>>>,
    token_delay: Duration,
}

struct StubOidcServer {
    issuer: String,
    token_posts: Arc<AtomicUsize>,
    revoke_posts: Arc<AtomicUsize>,
    captured_token_bodies: Arc<Mutex<Vec<String>>>,
    captured_revoke_bodies: Arc<Mutex<Vec<String>>>,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    _handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for StubOidcServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> Option<(String, String, String)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return None,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
                    let cl: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")?
                                .trim()
                                .parse()
                                .ok()
                        })
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + cl {
                        header_end = pos;
                        break;
                    }
                }
            }
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let body = String::from_utf8_lossy(&buf[header_end + 4..]).into_owned();
    let first = head.lines().next().unwrap_or("").to_string();
    Some((first, head, body))
}

fn start_oidc_stub(cfg: OidcStubConfig) -> StubOidcServer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind oidc stub");
    let port = listener.local_addr().unwrap().port();
    let _ = listener.set_nonblocking(true);
    let issuer = format!("http://127.0.0.1:{port}");
    let issuer_cl = issuer.clone();
    let token_posts = Arc::new(AtomicUsize::new(0));
    let revoke_posts = Arc::new(AtomicUsize::new(0));
    let captured_token_bodies = Arc::new(Mutex::new(Vec::new()));
    let captured_revoke_bodies = Arc::new(Mutex::new(Vec::new()));
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let tp = token_posts.clone();
    let rp = revoke_posts.clone();
    let ctb = captured_token_bodies.clone();
    let crb = captured_revoke_bodies.clone();
    let sd = shutdown.clone();

    let handle = std::thread::spawn(move || {
        while !sd.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let Some((req_line, _head, body)) = read_http_request(&mut stream) else {
                        continue;
                    };
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let (status, resp_body) = match path {
                        "/.well-known/openid-configuration" => {
                            let doc = json!({
                                "issuer": cfg.override_issuer.clone().unwrap_or_else(|| issuer_cl.clone()),
                                "authorization_endpoint": cfg.override_auth_ep.clone().unwrap_or_else(|| format!("{issuer_cl}/oauth/authorize")),
                                "token_endpoint": cfg.override_token_ep.clone().unwrap_or_else(|| format!("{issuer_cl}/oauth/token")),
                                "jwks_uri": cfg.override_jwks_ep.clone().unwrap_or_else(|| format!("{issuer_cl}/jwks")),
                                "revocation_endpoint": cfg.override_revoke_ep.clone().unwrap_or_else(|| format!("{issuer_cl}/oauth/revoke")),
                            });
                            (200, doc.to_string())
                        }
                        "/jwks" => {
                            if cfg.jwks_status == 200 {
                                (200, json!({"keys": cfg.jwks_keys}).to_string())
                            } else {
                                (cfg.jwks_status, r#"{"error":"jwks_unavailable"}"#.to_string())
                            }
                        }
                        "/oauth/token" => {
                            tp.fetch_add(1, Ordering::SeqCst);
                            ctb.lock().unwrap().push(body);
                            if !cfg.token_delay.is_zero() {
                                std::thread::sleep(cfg.token_delay);
                            }
                            let mut q = cfg.token_responses.lock().unwrap();
                            if q.is_empty() {
                                (500, r#"{"error":"no_stub_response"}"#.to_string())
                            } else {
                                q.remove(0)
                            }
                        }
                        "/oauth/revoke" => {
                            rp.fetch_add(1, Ordering::SeqCst);
                            crb.lock().unwrap().push(body);
                            let mut q = cfg.revoke_responses.lock().unwrap();
                            if q.is_empty() {
                                (200, String::new())
                            } else {
                                q.remove(0)
                            }
                        }
                        _ => (404, "not found".to_string()),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nx-request-id: req-oidc-test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    StubOidcServer {
        issuer,
        token_posts,
        revoke_posts,
        captured_token_bodies,
        captured_revoke_bodies,
        shutdown,
        _handle: Some(handle),
    }
}

struct StubApiResponse {
    status: u16,
    content_type: String,
    request_id: Option<String>,
    body: String,
}

struct StubApiServer {
    base_url: String,
    captured_requests: Arc<Mutex<Vec<(String, String, String)>>>,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    _handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for StubApiServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

fn start_api_stub(responses: Vec<StubApiResponse>) -> StubApiServer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind api stub");
    let port = listener.local_addr().unwrap().port();
    let _ = listener.set_nonblocking(true);
    let base_url = format!("http://127.0.0.1:{port}/v1");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_cl = captured.clone();
    let queue = Arc::new(Mutex::new(responses));
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sd = shutdown.clone();

    let handle = std::thread::spawn(move || {
        while !sd.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let Some((req_line, head, body)) = read_http_request(&mut stream) else {
                        continue;
                    };
                    cap_cl.lock().unwrap().push((req_line, head, body));
                    let resp = {
                        let mut q = queue.lock().unwrap();
                        if q.is_empty() {
                            StubApiResponse {
                                status: 500,
                                content_type: "application/json".into(),
                                request_id: Some("req-empty".into()),
                                body: r#"{"error":{"message":"no queued response"}}"#.into(),
                            }
                        } else {
                            q.remove(0)
                        }
                    };
                    let rid_hdr = resp
                        .request_id
                        .as_deref()
                        .map(|r| format!("x-request-id: {r}\r\n"))
                        .unwrap_or_default();
                    let raw = format!(
                        "HTTP/1.1 {} OK\r\nContent-Type: {}\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp.status,
                        resp.content_type,
                        rid_hdr,
                        resp.body.len(),
                        resp.body
                    );
                    let _ = stream.write_all(raw.as_bytes());
                    let _ = stream.flush();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    StubApiServer {
        base_url,
        captured_requests: captured,
        shutdown,
        _handle: Some(handle),
    }
}

/// Opener that records the authorize URL and immediately sends a scripted HTTP
/// callback to the loopback `redirect_uri` (zero real browser spawning).
struct ScriptedOpener {
    opened_urls: Arc<Mutex<Vec<String>>>,
    callback_builder: Arc<dyn Fn(&str) -> String + Send + Sync>,
}

impl ScriptedOpener {
    fn new<F>(f: F) -> Self
    where
        F: Fn(&str) -> String + Send + Sync + 'static,
    {
        Self {
            opened_urls: Arc::new(Mutex::new(Vec::new())),
            callback_builder: Arc::new(f),
        }
    }
}

impl BrowserOpener for ScriptedOpener {
    fn open(&self, url: &str) -> Result<(), String> {
        self.opened_urls.lock().unwrap().push(url.to_string());
        let cb_url = (self.callback_builder)(url);
        std::thread::spawn(move || {
            // Simple raw HTTP GET to the loopback listener.
            let parsed = reqwest::Url::parse(&cb_url).expect("callback URL");
            let host = parsed.host_str().unwrap();
            let port = parsed.port().unwrap();
            let path_q = match parsed.query() {
                Some(q) => format!("{}?{}", parsed.path(), q),
                None => parsed.path().to_string(),
            };
            if let Ok(mut s) = std::net::TcpStream::connect((host, port)) {
                let req = format!("GET {path_q} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n");
                let _ = s.write_all(req.as_bytes());
                let _ = s.flush();
                let mut sink = [0u8; 512];
                let _ = s.read(&mut sink);
            }
        });
        Ok(())
    }
}

fn query_params(url: &str) -> HashMap<String, String> {
    reqwest::Url::parse(url)
        .expect("parse url")
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn valid_id_claims(issuer: &str, client_id: &str, sub: &str, nonce: Option<&str>) -> Value {
    let now = now_secs();
    let mut c = json!({
        "iss": issuer,
        "sub": sub,
        "aud": client_id,
        "iat": now.saturating_sub(5),
        "exp": now + 3600,
        "email": "sensitive-user@example.com",
    });
    if let Some(n) = nonce {
        c["nonce"] = json!(n);
    }
    c
}

fn make_token_response(
    access: &str,
    refresh: &str,
    id_token: &str,
    scope: &str,
    expires_in: u64,
    earliest_refresh_at: Option<u64>,
) -> String {
    let mut v = json!({
        "token_type": "Bearer",
        "access_token": access,
        "refresh_token": refresh,
        "id_token": id_token,
        "expires_in": expires_in,
        "scope": scope,
    });
    if let Some(era) = earliest_refresh_at {
        v["earliest_refresh_at"] = json!(era);
    }
    v.to_string()
}

fn clean_vb_cmd() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vb-agent"));
    for (key, _) in std::env::vars_os() {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("VB_")
            || upper.starts_with("OPENAI_")
            || matches!(
                upper.as_str(),
                "SUBQ_API_KEY" | "OPENROUTER_API_KEY" | "GEMINI_API_KEY"
            )
        {
            cmd.env_remove(key);
        }
    }
    cmd
}

// ---------------------------------------------------------------------------
// A1 / C1: Discovery validation + host identity persistence
// ---------------------------------------------------------------------------

#[test]
fn c1_a1_discovery_accepts_same_origin_and_rejects_mismatched_issuer_or_cross_origin() {
    let key = test_rsa::primary_key();
    let good = start_oidc_stub(OidcStubConfig {
        override_issuer: None,
        override_auth_ep: None,
        override_token_ep: None,
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 200,
        jwks_keys: vec![key.jwk()],
        token_responses: Arc::new(Mutex::new(vec![])),
        revoke_responses: Arc::new(Mutex::new(vec![])),
        token_delay: Duration::ZERO,
    });
    let dir = tempfile::tempdir().unwrap();
    let policy = EndpointPolicy::loopback_test(&good.issuer, "http://127.0.0.1:9/v1").unwrap();
    let client = SiwcClient::new(SiwcStore::new(dir.path().to_path_buf(), default_protector()), policy);
    let doc = client.discover().expect("valid same-origin discovery");
    assert_eq!(doc.issuer, good.issuer);

    // Mismatched issuer
    let bad_iss = start_oidc_stub(OidcStubConfig {
        override_issuer: Some("https://evil.example.com".into()),
        override_auth_ep: None,
        override_token_ep: None,
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 200,
        jwks_keys: vec![],
        token_responses: Arc::new(Mutex::new(vec![])),
        revoke_responses: Arc::new(Mutex::new(vec![])),
        token_delay: Duration::ZERO,
    });
    let bad_client = SiwcClient::new(
        SiwcStore::new(dir.path().to_path_buf(), default_protector()),
        EndpointPolicy::loopback_test(&bad_iss.issuer, "http://127.0.0.1:9/v1").unwrap(),
    );
    assert!(matches!(bad_client.discover(), Err(SiwcError::InvalidEndpoint(_))));

    // Cross-origin token endpoint
    let bad_ep = start_oidc_stub(OidcStubConfig {
        override_issuer: None,
        override_auth_ep: None,
        override_token_ep: Some("https://attacker.invalid/oauth/token".into()),
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 200,
        jwks_keys: vec![],
        token_responses: Arc::new(Mutex::new(vec![])),
        revoke_responses: Arc::new(Mutex::new(vec![])),
        token_delay: Duration::ZERO,
    });
    let bad_ep_client = SiwcClient::new(
        SiwcStore::new(dir.path().to_path_buf(), default_protector()),
        EndpointPolicy::loopback_test(&bad_ep.issuer, "http://127.0.0.1:9/v1").unwrap(),
    );
    assert!(matches!(bad_ep_client.discover(), Err(SiwcError::InvalidEndpoint(_))));

    // Official endpoint policy rejects non-official API base URLs
    let official = EndpointPolicy::official();
    assert!(official.validate_api_base_url(OFFICIAL_API_BASE_URL).is_ok());
    assert!(official.validate_api_base_url("https://evil.example/v1").is_err());
    assert!(official.validate_api_base_url("https://api.openai.com/backend-api").is_err());
    assert!(official.validate_api_base_url("http://api.openai.com/v1").is_err());
    assert!(official.validate_api_base_url("http://127.0.0.1:8080/v1").is_err());

    // Host ID generated once as urn:uuid:<v4>, persisted in chatgpt-host.json, reused across loads.
    let store = SiwcStore::new(dir.path().to_path_buf(), default_protector());
    let h1 = store.host_id().expect("create host id");
    let h2 = store.host_id().expect("reload host id");
    assert_eq!(h1, h2);
    assert!(h1.starts_with("urn:uuid:"), "host id format: {h1}");
    assert_eq!(h1.len(), "urn:uuid:".len() + 36);
    assert!(dir.path().join("chatgpt-host.json").is_file());

    // Corrupt chatgpt-host.json -> StorageInvalid (never silently reset)
    std::fs::write(dir.path().join("chatgpt-host.json"), r#"{"version":1,"ext_agent_host_id":"not-a-uuid"}"#).unwrap();
    assert!(matches!(store.host_id(), Err(SiwcError::StorageInvalid(_))));
}

// ---------------------------------------------------------------------------
// A2, A3, A4 / C2, C3: Authorization flow, callback rejections, pending client_id reuse
// ---------------------------------------------------------------------------

#[test]
fn c2_a2_first_signin_params_fresh_pkce_state_nonce_and_no_email_persisted() {
    let key = test_rsa::primary_key();
    let nonce_seen: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let token_queue = Arc::new(Mutex::new(Vec::new()));
    let oidc = start_oidc_stub(OidcStubConfig {
        override_issuer: None,
        override_auth_ep: None,
        override_token_ep: None,
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 200,
        jwks_keys: vec![key.jwk()],
        token_responses: token_queue.clone(),
        revoke_responses: Arc::new(Mutex::new(vec![])),
        token_delay: Duration::ZERO,
    });

    let dir = tempfile::tempdir().unwrap();
    let api_base = "http://127.0.0.1:49999/v1";
    let policy = EndpointPolicy::loopback_test(&oidc.issuer, api_base).unwrap();
    let client = SiwcClient::new(SiwcStore::new(dir.path().to_path_buf(), default_protector()), policy);

    let iss_cl = oidc.issuer.clone();
    let tq_cl = token_queue.clone();
    let ns_cl = nonce_seen.clone();
    let opener = ScriptedOpener::new(move |auth_url| {
        let q = query_params(auth_url);
        let state = q["state"].clone();
        let nonce = q["nonce"].clone();
        *ns_cl.lock().unwrap() = Some(nonce.clone());
        let id_tok = test_rsa::primary_key().sign_rs256(&valid_id_claims(
            &iss_cl,
            "oaiapp_issued_001",
            "user-sub-alpha",
            Some(&nonce),
        ));
        tq_cl.lock().unwrap().push((
            200,
            make_token_response(
                "SIWC-ACCESS-SECRET-A2",
                "SIWC-REFRESH-SECRET-A2",
                &id_tok,
                "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct",
                3600,
                None,
            ),
        ));
        format!(
            "{}?code=code-1&state={}&client_id=oaiapp_issued_001",
            q["redirect_uri"], state
        )
    });

    let mut stderr_buf = Vec::new();
    let res = client
        .sign_in(&opener, SignInOptions::default(), &mut stderr_buf)
        .expect("sign in succeeds");

    let urls = opener.opened_urls.lock().unwrap();
    assert_eq!(urls.len(), 1);
    let q = query_params(&urls[0]);
    assert_eq!(q.get("client_id").map(String::as_str), Some(DYNAMIC_CLIENT_ID));
    assert_eq!(q.get("agent_name_hint").map(String::as_str), Some(AGENT_NAME_HINT));
    assert!(q.get("ext_agent_host_id").is_some_and(|v| v.starts_with("urn:uuid:")));
    assert_eq!(q.get("response_type").map(String::as_str), Some("code"));
    assert_eq!(q.get("code_challenge_method").map(String::as_str), Some("S256"));
    assert_eq!(q.get("resource").map(String::as_str), Some(api_base));
    assert!(q["redirect_uri"].starts_with("http://127.0.0.1:"));
    assert!(q["redirect_uri"].ends_with("/auth/callback"));
    assert!(q.get("login_hint").is_none(), "owner amendment forbids login_hint");
    assert!(q.get("id_token_hint").is_none(), "no id_token_hint on first registration");
    assert!(q["scope"].contains(PLAN_USAGE_SCOPE));

    // Privacy check: account fingerprint only, NO email in result, stderr, or stored record!
    let expected_fp = account_fingerprint("user-sub-alpha");
    assert_eq!(res.account_fingerprint, expected_fp);
    assert!(res.account_fingerprint.starts_with("acct-"));
    assert_eq!(res.account_fingerprint.len(), "acct-".len() + 8);
    assert!(res.plan_usage_enabled);
    let stderr_str = String::from_utf8_lossy(&stderr_buf);
    assert!(!stderr_str.contains("sensitive-user@example.com"));
    assert!(!stderr_str.contains("SIWC-ACCESS-SECRET-A2"));
    assert!(!stderr_str.contains("SIWC-REFRESH-SECRET-A2"));

    // Store payload itself has NO email field or email address (only OAuth scope name "email" in scopes[])
    let store = SiwcStore::new(dir.path().to_path_buf(), default_protector());
    let data = store.load().unwrap();
    let serialized = serde_json::to_string(&data).unwrap();
    assert!(!serialized.contains("sensitive-user@example.com"));
    assert!(!serialized.contains("\"email\":"));

    // Verify token exchange form body: authorization_code, issued client_id, code_verifier, resource, NO client_secret
    let token_body = oidc.captured_token_bodies.lock().unwrap()[0].clone();
    assert!(token_body.contains("grant_type=authorization_code"), "{token_body}");
    assert!(token_body.contains("client_id=oaiapp_issued_001"), "{token_body}");
    assert!(token_body.contains("code_verifier="), "{token_body}");
    assert!(!token_body.contains("client_secret"), "public client must never send client_secret: {token_body}");

    // Second attempt (reauth) uses fresh state/nonce/PKCE, saved client_id, NO agent_name_hint,
    // includes id_token_hint to browser, and redacts id_token_hint on stderr!
    let iss_cl2 = oidc.issuer.clone();
    let tq_cl2 = token_queue.clone();
    let opener2 = ScriptedOpener::new(move |auth_url| {
        let q2 = query_params(auth_url);
        let id_tok = test_rsa::primary_key().sign_rs256(&valid_id_claims(
            &iss_cl2,
            "oaiapp_issued_001",
            "user-sub-alpha",
            Some(&q2["nonce"]),
        ));
        tq_cl2.lock().unwrap().push((
            200,
            make_token_response(
                "SIWC-ACCESS-SECRET-A2-REAUTH",
                "SIWC-REFRESH-SECRET-A2-REAUTH",
                &id_tok,
                "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct",
                3600,
                None,
            ),
        ));
        format!(
            "{}?code=code-2&state={}&client_id=oaiapp_issued_001",
            q2["redirect_uri"], q2["state"]
        )
    });
    let mut stderr_buf2 = Vec::new();
    client
        .sign_in(&opener2, SignInOptions::default(), &mut stderr_buf2)
        .expect("reauth succeeds");
    let urls2 = opener2.opened_urls.lock().unwrap();
    let q2 = query_params(&urls2[0]);
    assert_eq!(q2.get("client_id").map(String::as_str), Some("oaiapp_issued_001"));
    assert!(q2.get("agent_name_hint").is_none(), "no agent_name_hint on reauth");
    assert_eq!(q2.get("ext_agent_host_id"), q.get("ext_agent_host_id"));
    assert!(q2.get("id_token_hint").is_some(), "reauth passes id_token_hint to browser");
    assert_ne!(q2["state"], q["state"]);
    assert_ne!(q2["nonce"], q["nonce"]);
    assert_ne!(q2["code_challenge"], q["code_challenge"]);

    let stderr_str2 = String::from_utf8_lossy(&stderr_buf2);
    let hint_val = &q2["id_token_hint"];
    assert!(
        !stderr_str2.contains(hint_val),
        "id_token_hint must be redacted from stderr fallback: {stderr_str2}"
    );
    assert!(!redact_authorize_url(&urls2[0]).contains(hint_val));
}

#[test]
fn c2_a3_callback_wrong_state_access_denied_and_client_id_mismatch_zero_token_posts() {
    let key = test_rsa::primary_key();
    let oidc = start_oidc_stub(OidcStubConfig {
        override_issuer: None,
        override_auth_ep: None,
        override_token_ep: None,
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 200,
        jwks_keys: vec![key.jwk()],
        token_responses: Arc::new(Mutex::new(vec![])),
        revoke_responses: Arc::new(Mutex::new(vec![])),
        token_delay: Duration::ZERO,
    });
    let dir = tempfile::tempdir().unwrap();
    let policy = EndpointPolicy::loopback_test(&oidc.issuer, "http://127.0.0.1:49999/v1").unwrap();
    let client = SiwcClient::new(SiwcStore::new(dir.path().to_path_buf(), default_protector()), policy);

    // 1. Wrong state
    let bad_state = ScriptedOpener::new(|url| {
        let q = query_params(url);
        format!("{}?code=c1&state=WRONG_STATE&client_id=oaiapp_1", q["redirect_uri"])
    });
    let err = client.sign_in(&bad_state, SignInOptions::default(), &mut Vec::new()).unwrap_err();
    assert!(matches!(err, SiwcError::StateMismatch), "got {err:?}");
    assert_eq!(oidc.token_posts.load(Ordering::SeqCst), 0);

    // 2. error=access_denied
    let denied = ScriptedOpener::new(|url| {
        let q = query_params(url);
        format!("{}?error=access_denied&error_description=nope&state={}", q["redirect_uri"], q["state"])
    });
    let err = client.sign_in(&denied, SignInOptions::default(), &mut Vec::new()).unwrap_err();
    assert!(matches!(err, SiwcError::AuthorizationDenied { ref error, .. } if error == "access_denied"), "got {err:?}");
    assert_eq!(oidc.token_posts.load(Ordering::SeqCst), 0);

    // 3. Reauth client_id mismatch: seed pending client_id first, then return different client_id
    let store = SiwcStore::new(dir.path().to_path_buf(), default_protector());
    let host_id = store.host_id().unwrap();
    {
        let guard = store.lock().unwrap();
        let mut data = store.load().unwrap();
        data.pending_registrations.insert(
            oidc.issuer.clone(),
            vb_agent::siwc::PendingRegistration {
                issuer: oidc.issuer.clone(),
                client_id: "oaiapp_expected".into(),
                ext_agent_host_id: host_id,
                created_at_epoch_secs: now_secs(),
            },
        );
        store.save_locked(&guard, &data).unwrap();
    }
    let mismatch = ScriptedOpener::new(|url| {
        let q = query_params(url);
        format!("{}?code=c2&state={}&client_id=oaiapp_DIFFERENT", q["redirect_uri"], q["state"])
    });
    let err = client.sign_in(&mismatch, SignInOptions::default(), &mut Vec::new()).unwrap_err();
    assert!(matches!(err, SiwcError::ClientIdMismatch { .. }), "got {err:?}");
    assert_eq!(oidc.token_posts.load(Ordering::SeqCst), 0);
}

#[test]
fn c2_a4_pending_client_id_persisted_before_exchange_and_reused_after_expired_code() {
    let key = test_rsa::primary_key();
    let token_queue = Arc::new(Mutex::new(vec![(
        400,
        r#"{"error":"invalid_grant","error_description":"authorization code expired"}"#.to_string(),
    )]));
    let oidc = start_oidc_stub(OidcStubConfig {
        override_issuer: None,
        override_auth_ep: None,
        override_token_ep: None,
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 200,
        jwks_keys: vec![key.jwk()],
        token_responses: token_queue.clone(),
        revoke_responses: Arc::new(Mutex::new(vec![])),
        token_delay: Duration::ZERO,
    });
    let dir = tempfile::tempdir().unwrap();
    let policy = EndpointPolicy::loopback_test(&oidc.issuer, "http://127.0.0.1:49999/v1").unwrap();
    let client = SiwcClient::new(SiwcStore::new(dir.path().to_path_buf(), default_protector()), policy);

    // Attempt 1: callback issues oaiapp_persisted_before_exchange, token exchange fails with expired code.
    let opener1 = ScriptedOpener::new(|url| {
        let q = query_params(url);
        format!("{}?code=expired&state={}&client_id=oaiapp_persisted_before_exchange", q["redirect_uri"], q["state"])
    });
    assert!(client.sign_in(&opener1, SignInOptions::default(), &mut Vec::new()).is_err());

    // Attempt 2: MUST reuse oaiapp_persisted_before_exchange (NOT dynamic_agent_client) and omit agent_name_hint.
    let iss_cl = oidc.issuer.clone();
    let tq_cl = token_queue.clone();
    let opener2 = ScriptedOpener::new(move |url| {
        let q = query_params(url);
        let id_tok = test_rsa::primary_key().sign_rs256(&valid_id_claims(
            &iss_cl,
            "oaiapp_persisted_before_exchange",
            "user-sub-a4",
            Some(&q["nonce"]),
        ));
        tq_cl.lock().unwrap().push((
            200,
            make_token_response(
                "tok-a4",
                "ref-a4",
                &id_tok,
                "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct",
                3600,
                None,
            ),
        ));
        format!("{}?code=fresh&state={}&client_id=oaiapp_persisted_before_exchange", q["redirect_uri"], q["state"])
    });
    let res = client.sign_in(&opener2, SignInOptions::default(), &mut Vec::new()).expect("retry succeeds");
    assert_eq!(res.client_id, "oaiapp_persisted_before_exchange");
    let q2 = query_params(&opener2.opened_urls.lock().unwrap()[0]);
    assert_eq!(q2.get("client_id").map(String::as_str), Some("oaiapp_persisted_before_exchange"));
    assert!(q2.get("agent_name_hint").is_none());
}

// ---------------------------------------------------------------------------
// A5 / C3: ID-token negative classes + JWKS outage distinction
// ---------------------------------------------------------------------------

#[test]
fn c3_a5_id_token_negative_classes_and_jwks_outage_preserves_credentials() {
    let primary = test_rsa::primary_key();
    let alt = test_rsa::alternate_key();

    // Test every invalid ID token class -> InvalidIdToken
    let bad_cases: Vec<(&str, Box<dyn Fn(&str, &str) -> String + Send + Sync>)> = vec![
        ("bad_signature", Box::new(move |iss, nonce| {
            alt.sign_with_kid(Some(&primary.kid), &valid_id_claims(iss, "oaiapp_a5", "sub-1", Some(nonce)))
        })),
        ("wrong_iss", Box::new(move |_iss, nonce| {
            primary.sign_rs256(&valid_id_claims("https://wrong.issuer", "oaiapp_a5", "sub-1", Some(nonce)))
        })),
        ("wrong_aud", Box::new(move |iss, nonce| {
            primary.sign_rs256(&valid_id_claims(iss, "oaiapp_WRONG", "sub-1", Some(nonce)))
        })),
        ("expired_exp", Box::new(move |iss, nonce| {
            let mut c = valid_id_claims(iss, "oaiapp_a5", "sub-1", Some(nonce));
            c["exp"] = json!(now_secs().saturating_sub(600));
            primary.sign_rs256(&c)
        })),
        ("missing_iat", Box::new(move |iss, nonce| {
            let mut c = valid_id_claims(iss, "oaiapp_a5", "sub-1", Some(nonce));
            c.as_object_mut().unwrap().remove("iat");
            primary.sign_rs256(&c)
        })),
        ("wrong_nonce", Box::new(move |iss, _nonce| {
            primary.sign_rs256(&valid_id_claims(iss, "oaiapp_a5", "sub-1", Some("WRONG-NONCE")))
        })),
        ("wrong_azp", Box::new(move |iss, nonce| {
            let mut c = valid_id_claims(iss, "oaiapp_a5", "sub-1", Some(nonce));
            c["azp"] = json!("oaiapp_OTHER");
            primary.sign_rs256(&c)
        })),
    ];

    for (label, builder) in bad_cases {
        let tq = Arc::new(Mutex::new(Vec::new()));
        let oidc = start_oidc_stub(OidcStubConfig {
            override_issuer: None,
            override_auth_ep: None,
            override_token_ep: None,
            override_jwks_ep: None,
            override_revoke_ep: None,
            jwks_status: 200,
            jwks_keys: vec![primary.jwk()],
            token_responses: tq.clone(),
            revoke_responses: Arc::new(Mutex::new(vec![])),
            token_delay: Duration::ZERO,
        });
        let dir = tempfile::tempdir().unwrap();
        let policy = EndpointPolicy::loopback_test(&oidc.issuer, "http://127.0.0.1:49999/v1").unwrap();
        let client = SiwcClient::new(SiwcStore::new(dir.path().to_path_buf(), default_protector()), policy);
        let iss_cl = oidc.issuer.clone();
        let builder = Arc::new(builder);
        let opener = ScriptedOpener::new(move |url| {
            let q = query_params(url);
            let tok = builder(&iss_cl, &q["nonce"]);
            tq.lock().unwrap().push((
                200,
                make_token_response("acc", "ref", &tok, "openid offline_access chatgpt.tokens.use.direct", 3600, None),
            ));
            format!("{}?code=c&state={}&client_id=oaiapp_a5", q["redirect_uri"], q["state"])
        });
        let err = client.sign_in(&opener, SignInOptions::default(), &mut Vec::new()).unwrap_err();
        assert!(
            matches!(err, SiwcError::InvalidIdToken(_)),
            "case {label} expected InvalidIdToken, got {err:?}"
        );
    }

    // JWKS 503 outage after successful exchange -> IdentityVerificationUnavailable (distinct from InvalidIdToken!)
    let tq_outage = Arc::new(Mutex::new(Vec::new()));
    let oidc_outage = start_oidc_stub(OidcStubConfig {
        override_issuer: None,
        override_auth_ep: None,
        override_token_ep: None,
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 503,
        jwks_keys: vec![],
        token_responses: tq_outage.clone(),
        revoke_responses: Arc::new(Mutex::new(vec![])),
        token_delay: Duration::ZERO,
    });
    let dir = tempfile::tempdir().unwrap();
    let policy = EndpointPolicy::loopback_test(&oidc_outage.issuer, "http://127.0.0.1:49999/v1").unwrap();
    let client = SiwcClient::new(SiwcStore::new(dir.path().to_path_buf(), default_protector()), policy);
    let iss_cl = oidc_outage.issuer.clone();
    let opener = ScriptedOpener::new(move |url| {
        let q = query_params(url);
        let tok = primary.sign_rs256(&valid_id_claims(&iss_cl, "oaiapp_outage", "sub-outage", Some(&q["nonce"])));
        tq_outage.lock().unwrap().push((
            200,
            make_token_response("acc-preserved", "ref-preserved", &tok, "openid offline_access chatgpt.tokens.use.direct", 3600, None),
        ));
        format!("{}?code=c&state={}&client_id=oaiapp_outage", q["redirect_uri"], q["state"])
    });
    let err = client.sign_in(&opener, SignInOptions::default(), &mut Vec::new()).unwrap_err();
    assert!(
        matches!(err, SiwcError::IdentityVerificationUnavailable(_)),
        "expected IdentityVerificationUnavailable, got {err:?}"
    );
    // Pending registration is preserved on disk
    let store = SiwcStore::new(dir.path().to_path_buf(), default_protector());
    let data = store.load().unwrap();
    assert!(data.pending_registrations.contains_key(&oidc_outage.issuer));
}

// ---------------------------------------------------------------------------
// A6 / C3, C7, C10: Missing chatgpt.tokens.use.direct scope (no silent billing fallback)
// ---------------------------------------------------------------------------

#[test]
fn c3_a6_missing_plan_usage_scope_retains_registration_and_refuses_inference_no_fallback() {
    let primary = test_rsa::primary_key();
    let tq = Arc::new(Mutex::new(Vec::new()));
    let oidc = start_oidc_stub(OidcStubConfig {
        override_issuer: None,
        override_auth_ep: None,
        override_token_ep: None,
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 200,
        jwks_keys: vec![primary.jwk()],
        token_responses: tq.clone(),
        revoke_responses: Arc::new(Mutex::new(vec![])),
        token_delay: Duration::ZERO,
    });
    let dir = tempfile::tempdir().unwrap();
    let policy = EndpointPolicy::loopback_test(&oidc.issuer, "http://127.0.0.1:49999/v1").unwrap();
    let client = SiwcClient::new(SiwcStore::new(dir.path().to_path_buf(), default_protector()), policy);
    let iss_cl = oidc.issuer.clone();
    let opener = ScriptedOpener::new(move |url| {
        let q = query_params(url);
        let tok = primary.sign_rs256(&valid_id_claims(&iss_cl, "oaiapp_id_only", "sub-id-only", Some(&q["nonce"])));
        tq.lock().unwrap().push((
            200,
            make_token_response("acc-id-only", "ref-id-only", &tok, "openid profile email offline_access", 3600, None),
        ));
        format!("{}?code=c&state={}&client_id=oaiapp_id_only", q["redirect_uri"], q["state"])
    });
    let res = client.sign_in(&opener, SignInOptions::default(), &mut Vec::new()).expect("identity-only sign-in succeeds");
    assert!(!res.plan_usage_enabled);

    let st = client.status(None).expect("status available");
    assert!(!st.plan_usage_enabled);
    assert_eq!(st.status, RegistrationStatus::PlanUsageDisabled);

    // TokenSource refuses inference loudly
    let ts_err = client.token_source(None).unwrap_err();
    assert!(matches!(ts_err, SiwcError::PlanUsageDisabled { .. }), "got {ts_err:?}");

    // Even with OPENAI_API_KEY set in env, CLI --list-models refuses with exit 2 (no silent billing fallback!)
    let cfg = dir.path().join("siwc.yaml");
    std::fs::write(
        &cfg,
        "version: 1\nprofile: siwc\nprofiles:\n  siwc:\n    provider:\n      auth: siwc\n      wire: responses\n      base_url: \"http://127.0.0.1:49999/v1\"\n",
    )
    .unwrap();
    let out = clean_vb_cmd()
        .env(SIWC_HOME_ENV, dir.path())
        .env(SIWC_TEST_ISSUER_ENV, &oidc.issuer)
        .env(SIWC_TEST_API_BASE_ENV, "http://127.0.0.1:49999/v1")
        .env("OPENAI_API_KEY", "CANARY-NEVER-FALLBACK")
        .args(["--list-models", "--config", cfg.to_str().unwrap(), "--profile", "siwc"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("chatgpt.tokens.use.direct") || err.contains("plan usage"), "{err}");
    assert!(!err.contains("CANARY-NEVER-FALLBACK"));
}

// ---------------------------------------------------------------------------
// A7 / C4: Protector round-trip (DPAPI on Windows), atomic write, corrupt load validation
// ---------------------------------------------------------------------------

#[test]
fn c4_a7_protector_roundtrip_ciphertext_differs_and_corrupt_store_fails_closed() {
    let protector = default_protector();
    let secret = b"super-secret-siwc-token-bytes";
    let ct = protector.protect(secret).expect("protect");
    #[cfg(windows)]
    {
        assert_eq!(protector.provider_name(), "dpapi");
        assert_ne!(ct.as_slice(), secret, "DPAPI ciphertext must differ from plaintext");
    }
    let pt = protector.unprotect(&ct).expect("unprotect");
    assert_eq!(pt.as_slice(), secret);

    let dir = tempfile::tempdir().unwrap();
    let store = SiwcStore::new(dir.path().to_path_buf(), protector);
    let cred_file = dir.path().join("chatgpt-credentials.json");

    // Corrupt / truncated JSON -> StorageInvalid, never silent reset
    std::fs::write(&cred_file, b"{truncated").unwrap();
    assert!(matches!(store.load(), Err(SiwcError::StorageInvalid(_))));
    assert_eq!(std::fs::read(&cred_file).unwrap(), b"{truncated", "corrupt file preserved");

    // Wrong version -> StorageInvalid
    std::fs::write(&cred_file, r#"{"version":99,"provider":"dpapi","ciphertext":"AAAA"}"#).unwrap();
    assert!(matches!(store.load(), Err(SiwcError::StorageInvalid(_))));
}

// ---------------------------------------------------------------------------
// A8, A9 / C5: Refresh skew, earliest_refresh_at, pendingRefresh crash recovery,
// sub mismatch, invalid_grant family, invalid_client, bounded lock timeout,
// AND genuine two-process refresh race!
// ---------------------------------------------------------------------------

fn seed_registration(
    dir: &Path,
    issuer: &str,
    client_id: &str,
    sub: &str,
    access: &str,
    refresh: &str,
    expires_at: u64,
    earliest_refresh_at: Option<u64>,
    pending_refresh: Option<PendingRefreshCheckpoint>,
) -> String {
    let store = SiwcStore::new(dir.to_path_buf(), default_protector());
    let host_id = store.host_id().unwrap();
    let fp = account_fingerprint(sub);
    let guard = store.lock().unwrap();
    let mut data = store.load().unwrap();
    data.active_profile = Some(fp.clone());
    data.registrations.insert(
        fp.clone(),
        vb_agent::siwc::SiwcRegistration {
            profile_id: fp.clone(),
            issuer: issuer.to_string(),
            subject: sub.to_string(),
            account_fingerprint: fp.clone(),
            client_id: client_id.to_string(),
            ext_agent_host_id: host_id,
            id_token: None,
            access_token: Some(access.to_string()),
            refresh_token: Some(refresh.to_string()),
            expires_at_epoch_secs: Some(expires_at),
            earliest_refresh_at_epoch_secs: earliest_refresh_at,
            scopes: vec![
                "openid".into(),
                "offline_access".into(),
                "resource.invoke".into(),
                PLAN_USAGE_SCOPE.into(),
            ],
            saved_at_epoch_secs: now_secs().saturating_sub(100),
            status: RegistrationStatus::Active,
            pending_refresh,
        },
    );
    store.save_locked(&guard, &data).unwrap();
    fp
}

#[test]
fn c5_a9_refresh_skew_earliest_refresh_at_pending_recovery_sub_mismatch_and_errors() {
    let primary = test_rsa::primary_key();

    // 1. Respects earliest_refresh_at when token is within 60s skew but not expired and before earliest_refresh_at
    let now = now_secs();
    let oidc1 = start_oidc_stub(OidcStubConfig {
        override_issuer: None,
        override_auth_ep: None,
        override_token_ep: None,
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 200,
        jwks_keys: vec![primary.jwk()],
        token_responses: Arc::new(Mutex::new(vec![])),
        revoke_responses: Arc::new(Mutex::new(vec![])),
        token_delay: Duration::ZERO,
    });
    let dir1 = tempfile::tempdir().unwrap();
    seed_registration(dir1.path(), &oidc1.issuer, "oaiapp_r1", "sub-r1", "cached-still-ok", "ref-1", now + 30, Some(now + 20), None);
    let client1 = SiwcClient::new(
        SiwcStore::new(dir1.path().to_path_buf(), default_protector()),
        EndpointPolicy::loopback_test(&oidc1.issuer, "http://127.0.0.1:49999/v1").unwrap(),
    );
    let tok = client1.token_source(None).unwrap().access_token().unwrap();
    assert_eq!(tok, "cached-still-ok");
    assert_eq!(oidc1.token_posts.load(Ordering::SeqCst), 0);

    // 2. pendingRefresh crash-recovery fixture: crash between checkpoint persist and activation
    let dir2 = tempfile::tempdir().unwrap();
    let fresh_id = primary.sign_rs256(&valid_id_claims(&oidc1.issuer, "oaiapp_r2", "sub-r2", None));
    seed_registration(
        dir2.path(),
        &oidc1.issuer,
        "oaiapp_r2",
        "sub-r2",
        "old-expired",
        "old-spent-refresh",
        now.saturating_sub(10),
        None,
        Some(PendingRefreshCheckpoint {
            access_token: "recovered-access-token".into(),
            refresh_token: "recovered-refresh-token".into(),
            id_token: Some(fresh_id),
            expires_at_epoch_secs: now + 3600,
            earliest_refresh_at_epoch_secs: None,
            scopes: vec!["openid".into(), "offline_access".into(), PLAN_USAGE_SCOPE.into()],
            received_at_epoch_secs: now,
            expected_subject: "sub-r2".into(),
            client_id: "oaiapp_r2".into(),
        }),
    );
    let client2 = SiwcClient::new(
        SiwcStore::new(dir2.path().to_path_buf(), default_protector()),
        EndpointPolicy::loopback_test(&oidc1.issuer, "http://127.0.0.1:49999/v1").unwrap(),
    );
    let recovered = client2.token_source(None).unwrap().access_token().expect("recovers pendingRefresh without new POST");
    assert_eq!(recovered, "recovered-access-token");
    assert_eq!(oidc1.token_posts.load(Ordering::SeqCst), 0);
    let after = SiwcStore::new(dir2.path().to_path_buf(), default_protector()).load().unwrap();
    let reg = after.registrations.values().next().unwrap();
    assert!(reg.pending_refresh.is_none(), "checkpoint cleared after verified activation");
    assert_eq!(reg.refresh_token.as_deref(), Some("recovered-refresh-token"));

    // 3. Sub mismatch on refreshed ID token -> AccountMismatch, checkpoint retained, old credentials NOT overwritten!
    let dir3 = tempfile::tempdir().unwrap();
    let tq3 = Arc::new(Mutex::new(Vec::new()));
    let oidc3 = start_oidc_stub(OidcStubConfig {
        override_issuer: None,
        override_auth_ep: None,
        override_token_ep: None,
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 200,
        jwks_keys: vec![primary.jwk()],
        token_responses: tq3.clone(),
        revoke_responses: Arc::new(Mutex::new(vec![])),
        token_delay: Duration::ZERO,
    });
    let wrong_sub_id = primary.sign_rs256(&valid_id_claims(&oidc3.issuer, "oaiapp_r3", "DIFFERENT-SUB", None));
    tq3.lock().unwrap().push((
        200,
        make_token_response("bad-sub-access", "bad-sub-refresh", &wrong_sub_id, "openid offline_access chatgpt.tokens.use.direct", 3600, None),
    ));
    seed_registration(dir3.path(), &oidc3.issuer, "oaiapp_r3", "sub-r3", "orig-access", "orig-refresh", now.saturating_sub(10), None, None);
    let client3 = SiwcClient::new(
        SiwcStore::new(dir3.path().to_path_buf(), default_protector()),
        EndpointPolicy::loopback_test(&oidc3.issuer, "http://127.0.0.1:49999/v1").unwrap(),
    );
    let err = client3.token_source(None).unwrap().access_token().unwrap_err();
    assert!(matches!(err, SiwcError::AccountMismatch { .. }), "got {err:?}");
    let after3 = SiwcStore::new(dir3.path().to_path_buf(), default_protector()).load().unwrap();
    let reg3 = after3.registrations.values().next().unwrap();
    assert_eq!(reg3.access_token.as_deref(), Some("orig-access"), "old credentials must not be overwritten");
    assert!(reg3.pending_refresh.is_some(), "checkpoint retained for diagnosis");

    // 4. invalid_grant family (all 6 error codes) clears unusable tokens & retains client_id; invalid_client -> InvalidClient
    for code in [
        "invalid_grant",
        "invalid_refresh_token",
        "token_expired",
        "refresh_token_expired",
        "refresh_token_invalidated",
        "refresh_token_reused",
    ] {
        let tq = Arc::new(Mutex::new(vec![(400, json!({"error": code}).to_string())]));
        let oidc = start_oidc_stub(OidcStubConfig {
            override_issuer: None,
            override_auth_ep: None,
            override_token_ep: None,
            override_jwks_ep: None,
            override_revoke_ep: None,
            jwks_status: 200,
            jwks_keys: vec![primary.jwk()],
            token_responses: tq,
            revoke_responses: Arc::new(Mutex::new(vec![])),
            token_delay: Duration::ZERO,
        });
        let d = tempfile::tempdir().unwrap();
        seed_registration(d.path(), &oidc.issuer, "oaiapp_ig", "sub-ig", "old-a", "old-r", now.saturating_sub(10), None, None);
        let c = SiwcClient::new(
            SiwcStore::new(d.path().to_path_buf(), default_protector()),
            EndpointPolicy::loopback_test(&oidc.issuer, "http://127.0.0.1:49999/v1").unwrap(),
        );
        let e = c.token_source(None).unwrap().access_token().unwrap_err();
        assert!(matches!(e, SiwcError::ReauthRequired { ref client_id, .. } if client_id.as_deref() == Some("oaiapp_ig")), "code={code} got {e:?}");
        let loaded = SiwcStore::new(d.path().to_path_buf(), default_protector()).load().unwrap();
        let r = loaded.registrations.values().next().unwrap();
        assert!(r.access_token.is_none() && r.refresh_token.is_none());
        assert_eq!(r.client_id, "oaiapp_ig");
        assert_eq!(r.status, RegistrationStatus::ReauthRequired);
    }

    // invalid_client -> InvalidClient
    let tq_ic = Arc::new(Mutex::new(vec![(400, json!({"error": "invalid_client"}).to_string())]));
    let oidc_ic = start_oidc_stub(OidcStubConfig {
        override_issuer: None,
        override_auth_ep: None,
        override_token_ep: None,
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 200,
        jwks_keys: vec![primary.jwk()],
        token_responses: tq_ic,
        revoke_responses: Arc::new(Mutex::new(vec![])),
        token_delay: Duration::ZERO,
    });
    let d_ic = tempfile::tempdir().unwrap();
    seed_registration(d_ic.path(), &oidc_ic.issuer, "oaiapp_ic", "sub-ic", "old-a", "old-r", now.saturating_sub(10), None, None);
    let c_ic = SiwcClient::new(
        SiwcStore::new(d_ic.path().to_path_buf(), default_protector()),
        EndpointPolicy::loopback_test(&oidc_ic.issuer, "http://127.0.0.1:49999/v1").unwrap(),
    );
    assert!(matches!(c_ic.token_source(None).unwrap().access_token(), Err(SiwcError::InvalidClient(_))));

    // 5. Bounded lock timeout -> StorageLocked (never races a write)
    let d_lock = tempfile::tempdir().unwrap();
    let s1 = SiwcStore::new(d_lock.path().to_path_buf(), default_protector());
    let s2 = SiwcStore::new(d_lock.path().to_path_buf(), default_protector()).with_lock_timeout(Duration::from_millis(120));
    let _held = s1.lock().unwrap();
    assert!(matches!(s2.lock(), Err(SiwcError::StorageLocked(_))));
}

#[test]
fn c5_a8_two_process_concurrent_refresh_race_issues_exactly_one_token_post() {
    let primary = test_rsa::primary_key();
    let api = start_api_stub(vec![
        StubApiResponse {
            status: 200,
            content_type: "application/json".into(),
            request_id: Some("req-m1".into()),
            body: json!({"models": [{"slug": "gpt-5.4", "visibility": "list"}]}).to_string(),
        },
        StubApiResponse {
            status: 200,
            content_type: "application/json".into(),
            request_id: Some("req-m2".into()),
            body: json!({"models": [{"slug": "gpt-5.4", "visibility": "list"}]}).to_string(),
        },
    ]);
    let tq = Arc::new(Mutex::new(Vec::new()));
    let oidc = start_oidc_stub(OidcStubConfig {
        override_issuer: None,
        override_auth_ep: None,
        override_token_ep: None,
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 200,
        jwks_keys: vec![primary.jwk()],
        token_responses: tq.clone(),
        revoke_responses: Arc::new(Mutex::new(vec![])),
        token_delay: Duration::from_millis(300),
    });
    let fresh_id = primary.sign_rs256(&valid_id_claims(&oidc.issuer, "oaiapp_race", "sub-race", None));
    tq.lock().unwrap().push((
        200,
        make_token_response(
            "ROTATED-ACCESS-RACE",
            "ROTATED-REFRESH-RACE",
            &fresh_id,
            "openid offline_access resource.invoke chatgpt.tokens.use.direct",
            3600,
            None,
        ),
    ));
    let dir = tempfile::tempdir().unwrap();
    seed_registration(
        dir.path(),
        &oidc.issuer,
        "oaiapp_race",
        "sub-race",
        "EXPIRED-ACCESS-RACE",
        "INITIAL-REFRESH-RACE",
        now_secs().saturating_sub(30),
        None,
        None,
    );
    let cfg = dir.path().join("siwc.yaml");
    std::fs::write(
        &cfg,
        format!(
            "version: 1\nprofile: siwc\nprofiles:\n  siwc:\n    provider:\n      auth: siwc\n      wire: responses\n      base_url: \"{}\"\n",
            api.base_url
        ),
    )
    .unwrap();

    let spawn_one = || {
        clean_vb_cmd()
            .env(SIWC_HOME_ENV, dir.path())
            .env(SIWC_TEST_ISSUER_ENV, &oidc.issuer)
            .env(SIWC_TEST_API_BASE_ENV, &api.base_url)
            .args(["--list-models", "--config", cfg.to_str().unwrap(), "--profile", "siwc"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn vb-agent")
    };

    let c1 = spawn_one();
    let c2 = spawn_one();
    let o1 = c1.wait_with_output().unwrap();
    let o2 = c2.wait_with_output().unwrap();
    assert_eq!(o1.status.code(), Some(0), "p1 stderr={}", String::from_utf8_lossy(&o1.stderr));
    assert_eq!(o2.status.code(), Some(0), "p2 stderr={}", String::from_utf8_lossy(&o2.stderr));
    assert_eq!(String::from_utf8_lossy(&o1.stdout).trim(), "gpt-5.4");
    assert_eq!(String::from_utf8_lossy(&o2.stdout).trim(), "gpt-5.4");
    assert_eq!(
        oidc.token_posts.load(Ordering::SeqCst),
        1,
        "two concurrent processes must issue exactly ONE refresh POST"
    );
    let refresh_body = &oidc.captured_token_bodies.lock().unwrap()[0];
    assert!(refresh_body.contains("grant_type=refresh_token"), "{refresh_body}");
    assert!(refresh_body.contains("client_id=oaiapp_race"), "{refresh_body}");
    assert!(!refresh_body.contains("scope="), "refresh POST must omit scope: {refresh_body}");
    // Final store record is consistent with rotated token
    let store = SiwcStore::new(dir.path().to_path_buf(), default_protector());
    let loaded = store.load().unwrap();
    let reg = loaded.registrations.values().next().unwrap();
    assert_eq!(reg.access_token.as_deref(), Some("ROTATED-ACCESS-RACE"));
    assert_eq!(reg.refresh_token.as_deref(), Some("ROTATED-REFRESH-RACE"));
}

// ---------------------------------------------------------------------------
// A10 / C6: Revocation / sign-out (success, retry on 5xx, unconfirmed remedy)
// ---------------------------------------------------------------------------

#[test]
fn c6_a10_signout_revokes_retries_5xx_retains_client_mapping_and_reports_unconfirmed() {
    let primary = test_rsa::primary_key();
    // 1. 500 then 200 (retry once succeeds)
    let rq = Arc::new(Mutex::new(vec![(500, "err".into()), (200, String::new())]));
    let oidc = start_oidc_stub(OidcStubConfig {
        override_issuer: None,
        override_auth_ep: None,
        override_token_ep: None,
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 200,
        jwks_keys: vec![primary.jwk()],
        token_responses: Arc::new(Mutex::new(vec![])),
        revoke_responses: rq,
        token_delay: Duration::ZERO,
    });
    let dir = tempfile::tempdir().unwrap();
    seed_registration(dir.path(), &oidc.issuer, "oaiapp_so1", "sub-so1", "acc-so1", "ref-so1", now_secs() + 3600, None, None);
    let host_before = SiwcStore::new(dir.path().to_path_buf(), default_protector()).host_id().unwrap();
    let client = SiwcClient::new(
        SiwcStore::new(dir.path().to_path_buf(), default_protector()),
        EndpointPolicy::loopback_test(&oidc.issuer, "http://127.0.0.1:49999/v1").unwrap(),
    );
    let out = client.sign_out(None).expect("sign out after 1 retry");
    assert!(out.remote_revoked);
    assert_eq!(oidc.revoke_posts.load(Ordering::SeqCst), 2);
    let body = &oidc.captured_revoke_bodies.lock().unwrap()[0];
    assert!(body.contains("token=ref-so1"));
    assert!(body.contains("token_type_hint=refresh_token"));
    assert!(body.contains("client_id=oaiapp_so1"));

    let store = SiwcStore::new(dir.path().to_path_buf(), default_protector());
    let loaded = store.load().unwrap();
    let reg = loaded.registrations.values().next().unwrap();
    assert!(reg.access_token.is_none() && reg.refresh_token.is_none() && reg.id_token.is_none());
    assert_eq!(reg.client_id, "oaiapp_so1");
    assert_eq!(reg.status, RegistrationStatus::SignedOut);
    assert_eq!(store.host_id().unwrap(), host_before);

    // 2. Persistent 503 -> local tokens cleared, remote_revoked=false, honest message naming ChatGPT Settings
    let rq2 = Arc::new(Mutex::new(vec![(503, "down".into()), (503, "down".into())]));
    let oidc2 = start_oidc_stub(OidcStubConfig {
        override_issuer: None,
        override_auth_ep: None,
        override_token_ep: None,
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 200,
        jwks_keys: vec![primary.jwk()],
        token_responses: Arc::new(Mutex::new(vec![])),
        revoke_responses: rq2,
        token_delay: Duration::ZERO,
    });
    let dir2 = tempfile::tempdir().unwrap();
    seed_registration(dir2.path(), &oidc2.issuer, "oaiapp_so2", "sub-so2", "acc-so2", "ref-so2", now_secs() + 3600, None, None);
    let client2 = SiwcClient::new(
        SiwcStore::new(dir2.path().to_path_buf(), default_protector()),
        EndpointPolicy::loopback_test(&oidc2.issuer, "http://127.0.0.1:49999/v1").unwrap(),
    );
    let out2 = client2.sign_out(None).expect("local sign-out succeeds with honest warning");
    assert!(!out2.remote_revoked);
    assert!(out2.message.contains("ChatGPT Settings"), "msg={}", out2.message);
    assert_eq!(oidc2.revoke_posts.load(Ordering::SeqCst), 2);
}

// ---------------------------------------------------------------------------
// A12, A14, A15 / C8, C9: Streaming Responses SSE, allowlist body, tool namespacing,
// error taxonomy, incomplete, truncated stream
// ---------------------------------------------------------------------------

struct StaticTokenSource(String);
impl TokenSource for StaticTokenSource {
    fn access_token(&self) -> Result<String, SiwcError> {
        Ok(self.0.clone())
    }
}

#[test]
fn c8_c9_a12_a15_siwc_body_allowlist_tool_namespace_and_sse_completed() {
    let sse = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"status\":\"in_progress\"}}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"hel\"}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"lo\"}\n\n",
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"model\":\"gpt-5.4\",\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"hello\"}]},{\"type\":\"function_call\",\"call_id\":\"call_42\",\"namespace\":\"vb_agent\",\"name\":\"vb_agent.read_file\",\"arguments\":\"{\\\"path\\\":\\\"src/lib.rs\\\"}\"}],\"usage\":{\"input_tokens\":15,\"output_tokens\":7}}}\n\n",
    );
    let api = start_api_stub(vec![StubApiResponse {
        status: 200,
        content_type: "text/event-stream".into(),
        request_id: Some("req-sse-1".into()),
        body: sse.to_string(),
    }]);
    let provider = OpenAiCompatProvider::from_siwc(
        &api.base_url,
        "gpt-5.4",
        Arc::new(StaticTokenSource("SIWC-BEARER-A12".into())),
    )
    .expect("from_siwc");

    let req = CompletionRequest {
        messages: vec![
            json!({"role": "system", "content": "you are helpful"}),
            json!({"role": "user", "content": "hi"}),
        ],
        model_id: "gpt-5.4".into(),
        max_output_tokens: 4096, // local budget knob; MUST NOT be emitted on SIWC wire!
        deadline_secs: None,
        tools: vec![json!({
            "type": "function",
            "function": {
                "name": "read_file",
                "description": "read a file",
                "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}
            }
        })],
    };
    let resp = provider.complete(&req, &CancellationToken::new()).expect("SSE completed");
    assert_eq!(resp.text.as_deref(), Some("hello"));
    assert_eq!(resp.tool_calls.len(), 1);
    assert_eq!(resp.tool_calls[0].id, "call_42");
    assert_eq!(resp.tool_calls[0].name, "read_file");
    assert_eq!(resp.tool_calls[0].args["path"], "src/lib.rs");
    assert_eq!(resp.usage.prompt_tokens, 15);
    assert_eq!(resp.usage.completion_tokens, 7);

    // Inspect exact captured request body against C9 allowlist!
    let reqs = api.captured_requests.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].0.starts_with("POST /v1/responses "));
    assert!(reqs[0].1.to_ascii_lowercase().contains("authorization: bearer siwc-bearer-a12"));
    let body: Value = serde_json::from_str(&reqs[0].2).expect("request JSON");
    assert_eq!(body["model"], "gpt-5.4");
    assert_eq!(body["store"], false);
    assert_eq!(body["stream"], true);
    assert_eq!(body["input"][0]["role"], "developer", "system must map to developer, never system");
    for forbidden in [
        "background",
        "conversation",
        "max_output_tokens",
        "max_tool_calls",
        "metadata",
        "moderation",
        "multi_agent",
        "prompt",
        "prompt_cache_retention",
        "safety_identifier",
        "temperature",
        "top_logprobs",
        "top_p",
        "truncation",
        "user",
        "previous_response_id",
        "provider",
    ] {
        assert!(body.get(forbidden).is_none(), "forbidden SIWC field emitted: {forbidden}");
    }
    // Tool namespace shape
    let tools = body["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0]["type"], "namespace");
    assert_eq!(tools[0]["name"], "vb_agent");
    assert_eq!(tools[0]["tools"][0]["type"], "function");
    assert_eq!(tools[0]["tools"][0]["name"], "read_file");

    // Hosted tool schema rejected fail-closed
    let hosted = vec![json!({"type": "web_search_preview"})];
    assert!(build_siwc_responses_body("gpt-5.4", &[], &hosted).is_err());
}

#[test]
fn c8_a14_streaming_failed_error_table_incomplete_and_truncated_are_distinct_errors() {
    let error_codes = [
        ("subscription_sharing_usage_limit_exceeded", None, "Usage"),
        ("subscription_sharing_usage_unavailable", None, "unavailable"),
        ("subscription_sharing_user_not_eligible", None, "eligible"),
        ("subscription_sharing_unsupported_capability", Some("temperature"), "temperature"),
        ("subscription_sharing_route_not_supported", None, "route"),
        ("subscription_sharing_invalid_user", None, "sign-in"),
        ("chatpass_v2_quota_blocked", None, "chatpass_v2_quota_blocked"),
    ];
    for (code, param, needle) in error_codes {
        let mut err_obj = json!({"code": code, "message": format!("msg for {code}")});
        if let Some(p) = param {
            err_obj["param"] = json!(p);
        }
        let sse = format!(
            "event: response.failed\ndata: {}\n\n",
            json!({"type": "response.failed", "response": {"status": "failed", "error": err_obj}})
        );
        let api = start_api_stub(vec![StubApiResponse {
            status: 200,
            content_type: "text/event-stream".into(),
            request_id: Some("req-fail-42".into()),
            body: sse,
        }]);
        let provider = OpenAiCompatProvider::from_siwc(
            &api.base_url,
            "gpt-5.4",
            Arc::new(StaticTokenSource("tok".into())),
        )
        .unwrap()
        .with_retries(0);
        let err = provider
            .complete(
                &CompletionRequest {
                    messages: vec![json!({"role": "user", "content": "hi"})],
                    model_id: "gpt-5.4".into(),
                    max_output_tokens: 100,
                    deadline_secs: None,
                    tools: vec![],
                },
                &CancellationToken::new(),
            )
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains(code), "code={code} missing in {msg}");
        assert!(msg.contains("req-fail-42"), "request_id missing in {msg}");
        assert!(msg.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()), "needle={needle} missing in {msg}");
    }

    // Non-standard direct-admission HTTP error body (no nested `error` object)
    let api_nonstd = start_api_stub(vec![StubApiResponse {
        status: 429,
        content_type: "application/json".into(),
        request_id: Some("req-direct-429".into()),
        body: json!({"code": "subscription_sharing_usage_limit_exceeded", "detail": "plan limit reached"}).to_string(),
    }]);
    let p_nonstd = OpenAiCompatProvider::from_siwc(&api_nonstd.base_url, "gpt-5.4", Arc::new(StaticTokenSource("tok".into()))).unwrap();
    let e_nonstd = p_nonstd
        .complete(
            &CompletionRequest { messages: vec![json!({"role": "user", "content": "hi"})], model_id: "gpt-5.4".into(), max_output_tokens: 100, deadline_secs: None, tools: vec![] },
            &CancellationToken::new(),
        )
        .unwrap_err()
        .to_string();
    assert!(e_nonstd.contains("429") && e_nonstd.contains("req-direct-429") && e_nonstd.contains("subscription_sharing_usage_limit_exceeded"), "{e_nonstd}");

    // response.incomplete -> distinct InvalidResponse, never success
    let api_inc = start_api_stub(vec![StubApiResponse {
        status: 200,
        content_type: "text/event-stream".into(),
        request_id: Some("req-inc-1".into()),
        body: "event: response.incomplete\ndata: {\"type\":\"response.incomplete\",\"response\":{\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"content_filter\"}}}\n\n".into(),
    }]);
    let p_inc = OpenAiCompatProvider::from_siwc(&api_inc.base_url, "gpt-5.4", Arc::new(StaticTokenSource("tok".into()))).unwrap();
    let e_inc = p_inc
        .complete(
            &CompletionRequest { messages: vec![json!({"role": "user", "content": "hi"})], model_id: "gpt-5.4".into(), max_output_tokens: 100, deadline_secs: None, tools: vec![] },
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert!(matches!(e_inc, ProviderError::InvalidResponse(ref m) if m.contains("incomplete") && m.contains("content_filter")), "{e_inc:?}");

    // Premature EOF / truncated stream -> distinct InvalidResponse, never success
    let api_eof = start_api_stub(vec![StubApiResponse {
        status: 200,
        content_type: "text/event-stream".into(),
        request_id: Some("req-eof-1".into()),
        body: "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\n".into(),
    }]);
    let p_eof = OpenAiCompatProvider::from_siwc(&api_eof.base_url, "gpt-5.4", Arc::new(StaticTokenSource("tok".into()))).unwrap();
    let e_eof = p_eof
        .complete(
            &CompletionRequest { messages: vec![json!({"role": "user", "content": "hi"})], model_id: "gpt-5.4".into(), max_output_tokens: 100, deadline_secs: None, tools: vec![] },
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert!(matches!(e_eof, ProviderError::InvalidResponse(ref m) if m.contains("truncat") || m.contains("EOF")), "{e_eof:?}");
}

// ---------------------------------------------------------------------------
// A16 / C10: --list-models for auth=siwc (models[] visibility=list server order)
// ---------------------------------------------------------------------------

#[test]
fn c10_a16_list_models_siwc_parses_models_array_visibility_list_server_order() {
    let api = start_api_stub(vec![StubApiResponse {
        status: 200,
        content_type: "application/json".into(),
        request_id: Some("req-cat-1".into()),
        body: json!({
            "models": [
                {"slug": "gpt-5.4-zeta", "visibility": "list"},
                {"slug": "internal-hidden", "visibility": "hide"},
                {"slug": "gpt-5.4-alpha", "visibility": "list"},
                {"slug": "deprecated-only", "visibility": "none"}
            ]
        })
        .to_string(),
    }]);
    let dir = tempfile::tempdir().unwrap();
    let oidc = start_oidc_stub(OidcStubConfig {
        override_issuer: None,
        override_auth_ep: None,
        override_token_ep: None,
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 200,
        jwks_keys: vec![test_rsa::primary_key().jwk()],
        token_responses: Arc::new(Mutex::new(vec![])),
        revoke_responses: Arc::new(Mutex::new(vec![])),
        token_delay: Duration::ZERO,
    });
    seed_registration(dir.path(), &oidc.issuer, "oaiapp_cat", "sub-cat", "SIWC-CAT-TOK", "SIWC-CAT-REF", now_secs() + 3600, None, None);
    let cfg = dir.path().join("siwc.yaml");
    std::fs::write(
        &cfg,
        format!(
            "version: 1\nprofile: siwc\nprofiles:\n  siwc:\n    provider:\n      auth: siwc\n      wire: responses\n      base_url: \"{}\"\n",
            api.base_url
        ),
    )
    .unwrap();
    let out = clean_vb_cmd()
        .env(SIWC_HOME_ENV, dir.path())
        .env(SIWC_TEST_ISSUER_ENV, &oidc.issuer)
        .env(SIWC_TEST_API_BASE_ENV, &api.base_url)
        .args(["--list-models", "--config", cfg.to_str().unwrap(), "--profile", "siwc"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(lines, vec!["gpt-5.4-zeta", "gpt-5.4-alpha"], "must preserve server order & filter visibility==list");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("auth=siwc"), "{stderr}");
    assert!(stderr.contains(&format!("account={}", account_fingerprint("sub-cat"))), "{stderr}");
    assert!(!stderr.contains("SIWC-CAT-TOK") && !stderr.contains("SIWC-CAT-REF"));
}

// ---------------------------------------------------------------------------
// A11, A13, A17 / C7, C9: Resolve conflicts, token-free resolved.env,
// run/ask fail-before-provider/snapshot with no browser open, AND full leak scan
// including tool child-env capture!
// ---------------------------------------------------------------------------

#[test]
fn c7_c9_a13_a17_resolve_conflicts_and_token_free_env() {
    let no_env = |_: &str| -> Option<String> { None };

    // 1. auth=siwc + wire=chat refused
    let mut profiles = std::collections::BTreeMap::new();
    profiles.insert(
        "bad_wire".into(),
        Profile {
            provider: Some(ProviderConfig {
                auth: Some("siwc".into()),
                wire: Some("chat".into()),
                base_url: Some(OFFICIAL_API_BASE_URL.into()),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    let cf = ConfigFile { version: Some(1), profile: Some("bad_wire".into()), profiles: Some(profiles) };
    let err = config::resolve(&CliInput::default(), Some(&cf), no_env).unwrap_err().to_string();
    assert!(err.contains("wire") && err.contains("responses"), "{err}");

    // 2. auth=siwc + api_key_env refused
    let mut profiles = std::collections::BTreeMap::new();
    profiles.insert(
        "bad_key".into(),
        Profile {
            provider: Some(ProviderConfig {
                auth: Some("siwc".into()),
                wire: Some("responses".into()),
                base_url: Some(OFFICIAL_API_BASE_URL.into()),
                api_key_env: Some("OPENAI_API_KEY".into()),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    let cf = ConfigFile { version: Some(1), profile: Some("bad_key".into()), profiles: Some(profiles) };
    let err = config::resolve(&CliInput::default(), Some(&cf), no_env).unwrap_err().to_string();
    assert!(err.contains("api_key_env"), "{err}");

    // 3. auth=siwc + unsupported knobs (temperature, top_p, max_output_tokens, previous_response_id, provider_order) refused naming field
    for knob in ["temperature", "top_p", "max_output_tokens", "previous_response_id", "truncation"] {
        let yaml = format!(
            "version: 1\nprofile: bad\nprofiles:\n  bad:\n    provider:\n      auth: siwc\n      wire: responses\n      base_url: \"{}\"\n      {knob}: 1\n",
            OFFICIAL_API_BASE_URL
        );
        let cf: ConfigFile = serde_yaml::from_str(&yaml).unwrap();
        let err = config::resolve(&CliInput::default(), Some(&cf), no_env).unwrap_err().to_string();
        assert!(err.contains(knob), "must name refused knob {knob}: {err}");
    }
    // Non-official base_url refused at resolve time
    let bad_url_yaml = "version: 1\nprofile: bad\nprofiles:\n  bad:\n    provider:\n      auth: siwc\n      wire: responses\n      base_url: \"https://evil.example/v1\"\n";
    let cf_url: ConfigFile = serde_yaml::from_str(bad_url_yaml).unwrap();
    let err_url = config::resolve(&CliInput::default(), Some(&cf_url), no_env).unwrap_err().to_string();
    assert!(err_url.contains("base_url") && err_url.contains(OFFICIAL_API_BASE_URL), "{err_url}");

    // provider_order and strict refused at resolve time
    let bad_order_yaml = format!(
        "version: 1\nprofile: bad\nprofiles:\n  bad:\n    provider:\n      auth: siwc\n      wire: responses\n      base_url: \"{}\"\n      provider_order: [\"openai\"]\n",
        OFFICIAL_API_BASE_URL
    );
    let cf_order: ConfigFile = serde_yaml::from_str(&bad_order_yaml).unwrap();
    assert!(config::resolve(&CliInput::default(), Some(&cf_order), no_env).unwrap_err().to_string().contains("provider_order"));

    // 4. Valid siwc resolve produces token-free resolved.env and AuthKind::Siwc
    let yaml = format!(
        "version: 1\nprofile: ok\nprofiles:\n  ok:\n    provider:\n      auth: siwc\n      wire: responses\n      base_url: \"{}\"\n",
        OFFICIAL_API_BASE_URL
    );
    let cf: ConfigFile = serde_yaml::from_str(&yaml).unwrap();
    let r = config::resolve(&CliInput { model: Some("gpt-5.4".into()), ..Default::default() }, Some(&cf), no_env).unwrap();
    assert_eq!(r.auth, AuthKind::Siwc);
    assert!(r.api_key_env.is_empty());
    for (k, _) in &r.env {
        let u = k.to_ascii_uppercase();
        assert!(!u.contains("KEY") && !u.contains("TOKEN") && !u.contains("SECRET"), "credential env leaked: {k}");
    }
    let snap = Snapshot::from_resolved(&r, false, "deadbeef")
        .with_siwc_identity("acct-12345678".into(), "oaiapp_snap".into());
    let snap_json = snap.to_json();
    assert!(snap_json.contains("\"auth\":\"siwc\""));
    assert!(snap_json.contains("\"account\":\"acct-12345678\""));
    assert!(snap_json.contains("\"client_id\":\"oaiapp_snap\""));
    assert!(!snap_json.contains("OPENAI_API_KEY"));
    let banner = snap.provider_banner();
    assert!(banner.contains("auth=siwc") && banner.contains("account=acct-12345678") && banner.contains("client_id=oaiapp_snap"));
}

fn init_git_worktree(root: &Path) {
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/lib.rs"), "pub fn x() -> i32 { 1 }\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "t@t.t"],
        &["config", "user.name", "t"],
        &["add", "-A"],
        &["commit", "-q", "-m", "init"],
    ] {
        let out = Command::new("git").arg("-C").arg(root).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    }
}

#[test]
fn c7_a11_a17_run_ask_fail_before_snapshot_and_full_dogfood_leak_scan_incl_child_env() {
    let dir = tempfile::tempdir().unwrap();
    let wt = dir.path().join("wt");
    let sessions = dir.path().join("sessions");
    let siwc_home = dir.path().join("siwc-home");
    std::fs::create_dir_all(&siwc_home).unwrap();
    init_git_worktree(&wt);

    let cfg = dir.path().join("siwc.yaml");
    std::fs::write(
        &cfg,
        format!(
            "version: 1\nprofile: siwc\nprofiles:\n  siwc:\n    provider:\n      auth: siwc\n      wire: responses\n      base_url: \"{}\"\n",
            OFFICIAL_API_BASE_URL
        ),
    )
    .unwrap();

    // 1. Missing --model on ask fails exit 2 BEFORE snapshot/journal creation
    let out_no_model = clean_vb_cmd()
        .env(SIWC_HOME_ENV, &siwc_home)
        .args([
            "ask", "--worktree", wt.to_str().unwrap(), "--session-dir", sessions.to_str().unwrap(),
            "--config", cfg.to_str().unwrap(), "--profile", "siwc",
            "--approval-mode", "full", "--headless", "hello",
        ])
        .output()
        .unwrap();
    assert_eq!(out_no_model.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out_no_model.stderr).contains("--model"));
    assert!(!dir.path().join("wt.vb-agent").exists(), "no snapshot side dir before admission");

    // 2. Missing SIWC credentials fails exit 2 BEFORE snapshot/journal naming `vb-agent auth siwc sign-in`
    let out_no_creds = clean_vb_cmd()
        .env(SIWC_HOME_ENV, &siwc_home)
        .env("OPENAI_API_KEY", "CANARY-NO-FALLBACK")
        .args([
            "ask", "--worktree", wt.to_str().unwrap(), "--session-dir", sessions.to_str().unwrap(),
            "--config", cfg.to_str().unwrap(), "--profile", "siwc",
            "--model", "gpt-5.4", "--approval-mode", "full", "--headless", "hello",
        ])
        .output()
        .unwrap();
    assert_eq!(out_no_creds.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out_no_creds.stderr);
    assert!(err.contains("vb-agent auth siwc sign-in"), "must name sign-in remedy: {err}");
    assert!(!err.contains("CANARY-NO-FALLBACK"));
    assert!(!dir.path().join("wt.vb-agent").exists(), "no snapshot side dir on missing SIWC creds");

    // 3. Full dogfood `vb-agent ask` with tool execution (`run_command` printing env) + leak scan across
    //    snapshot, banner, journal, stderr, stdout, AND child-process env!
    let access_canary = "SIWC-ACCESS-CANARY-99887766";
    let refresh_canary = "SIWC-REFRESH-CANARY-55443322";
    let id_canary = "SIWC-ID-CANARY-11223344";

    #[cfg(windows)]
    let env_cmd = json!({"argv": ["cmd.exe", "/C", "set"]});
    #[cfg(not(windows))]
    let env_cmd = json!({"argv": ["env"]});

    let turn1_sse = format!(
        "event: response.completed\ndata: {}\n\n",
        json!({
            "type": "response.completed",
            "response": {
                "id": "resp_t1",
                "status": "completed",
                "model": "gpt-5.4",
                "output": [{
                    "type": "function_call",
                    "call_id": "call_env_1",
                    "namespace": "vb_agent",
                    "name": "run_command",
                    "arguments": env_cmd.to_string()
                }],
                "usage": {"input_tokens": 10, "output_tokens": 5}
            }
        })
    );
    let turn2_sse = format!(
        "event: response.completed\ndata: {}\n\n",
        json!({
            "type": "response.completed",
            "response": {
                "id": "resp_t2",
                "status": "completed",
                "model": "gpt-5.4",
                "output": [{
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "env-checked-ok"}]
                }],
                "usage": {"input_tokens": 20, "output_tokens": 5}
            }
        })
    );
    let api = start_api_stub(vec![
        StubApiResponse { status: 200, content_type: "text/event-stream".into(), request_id: Some("r1".into()), body: turn1_sse },
        StubApiResponse { status: 200, content_type: "text/event-stream".into(), request_id: Some("r2".into()), body: turn2_sse },
    ]);
    let oidc = start_oidc_stub(OidcStubConfig {
        override_issuer: None,
        override_auth_ep: None,
        override_token_ep: None,
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 200,
        jwks_keys: vec![test_rsa::primary_key().jwk()],
        token_responses: Arc::new(Mutex::new(vec![])),
        revoke_responses: Arc::new(Mutex::new(vec![])),
        token_delay: Duration::ZERO,
    });
    seed_registration(&siwc_home, &oidc.issuer, "oaiapp_dogfood", "sub-dogfood", access_canary, refresh_canary, now_secs() + 3600, None, None);
    // Also attach id_token canary in store to prove id_token never leaks either
    {
        let store = SiwcStore::new(siwc_home.clone(), default_protector());
        let g = store.lock().unwrap();
        let mut d = store.load().unwrap();
        d.registrations.values_mut().next().unwrap().id_token = Some(id_canary.into());
        store.save_locked(&g, &d).unwrap();
    }
    let cfg_stub = dir.path().join("siwc-stub.yaml");
    std::fs::write(
        &cfg_stub,
        format!(
            "version: 1\nprofile: siwc\nprofiles:\n  siwc:\n    provider:\n      auth: siwc\n      wire: responses\n      base_url: \"{}\"\n",
            api.base_url
        ),
    )
    .unwrap();

    let out = clean_vb_cmd()
        .env(SIWC_HOME_ENV, &siwc_home)
        .env(SIWC_TEST_ISSUER_ENV, &oidc.issuer)
        .env(SIWC_TEST_API_BASE_ENV, &api.base_url)
        .args([
            "ask", "--worktree", wt.to_str().unwrap(), "--session-dir", sessions.to_str().unwrap(),
            "--config", cfg_stub.to_str().unwrap(), "--profile", "siwc",
            "--model", "gpt-5.4", "--approval-mode", "full", "--headless", "check env",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stdout={stdout}\nstderr={stderr}");
    let doc: Value = serde_json::from_str(&stdout).expect("single JSON outcome");
    assert_eq!(doc["answer"], "env-checked-ok");

    // Check banner & snapshot & journal & turn-2 tool output (which contains child process `set`/`env`!)
    assert!(stderr.contains("auth=siwc"));
    assert!(stderr.contains(&format!("account={}", account_fingerprint("sub-dogfood"))));
    assert!(stderr.contains("client_id=oaiapp_dogfood"));

    let side = dir.path().join("wt.vb-agent");
    let mut all_artifacts = format!("{stdout}\n{stderr}\n");
    for entry in std::fs::read_dir(&side).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            all_artifacts.push_str(&std::fs::read_to_string(&p).unwrap_or_default());
        }
    }
    // Also inspect the captured turn-2 request body (contains the child tool's `set`/`env` output!)
    let captured_turn2 = &api.captured_requests.lock().unwrap()[1].2;
    all_artifacts.push_str(captured_turn2);

    for canary in [access_canary, refresh_canary, id_canary] {
        assert!(!all_artifacts.contains(canary), "TOKEN LEAKED ({canary}) in artifacts/child-env!");
    }

    // 4. `vb-agent auth siwc status` prints non-secret fields only
    let status_out = clean_vb_cmd()
        .env(SIWC_HOME_ENV, &siwc_home)
        .env(SIWC_TEST_ISSUER_ENV, &oidc.issuer)
        .env(SIWC_TEST_API_BASE_ENV, &api.base_url)
        .args(["auth", "siwc", "status"])
        .output()
        .unwrap();
    let st_stdout = String::from_utf8_lossy(&status_out.stdout);
    assert_eq!(status_out.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&status_out.stderr));
    assert!(st_stdout.contains(&account_fingerprint("sub-dogfood")), "{st_stdout}");
    assert!(st_stdout.contains("oaiapp_dogfood"), "{st_stdout}");
    assert!(st_stdout.contains("enabled"), "{st_stdout}");
    for canary in [access_canary, refresh_canary, id_canary] {
        assert!(!st_stdout.contains(canary), "status leaked {canary}");
    }

    // 5. `vb-agent auth siwc sign-out` revokes refresh token via CLI and clears local tokens
    let so_out = clean_vb_cmd()
        .env(SIWC_HOME_ENV, &siwc_home)
        .env(SIWC_TEST_ISSUER_ENV, &oidc.issuer)
        .env(SIWC_TEST_API_BASE_ENV, &api.base_url)
        .args(["auth", "siwc", "sign-out"])
        .output()
        .unwrap();
    assert_eq!(so_out.status.code(), Some(0), "stderr={}", String::from_utf8_lossy(&so_out.stderr));
    assert_eq!(oidc.revoke_posts.load(Ordering::SeqCst), 1);

    // 6. `vb-agent run` after sign-out fails exit 2 BEFORE snapshot creation naming sign-in remedy
    let wt_run = dir.path().join("wt-run");
    init_git_worktree(&wt_run);
    let run_out = clean_vb_cmd()
        .env(SIWC_HOME_ENV, &siwc_home)
        .env(SIWC_TEST_ISSUER_ENV, &oidc.issuer)
        .env(SIWC_TEST_API_BASE_ENV, &api.base_url)
        .args([
            "run", "--worktree", wt_run.to_str().unwrap(), "--session-dir", sessions.to_str().unwrap(),
            "--config", cfg_stub.to_str().unwrap(), "--profile", "siwc",
            "--model", "gpt-5.4", "--approval-mode", "full", "--headless",
            "--goal", "check", "--verify", "--", "git", "status",
        ])
        .output()
        .unwrap();
    assert_eq!(run_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&run_out.stderr).contains("vb-agent auth siwc sign-in"));
    assert!(!dir.path().join("wt-run.vb-agent").exists(), "run with signed-out SIWC creds must not create snapshot side dir");
}

// ---------------------------------------------------------------------------
// S3 live regression (2026-12-06): the provider calls the sync TokenSource
// from inside its async streaming function. An expired access token forces
// the refresh path, whose blocking run_async must not panic with
// "Cannot start a runtime from within a runtime" when already in a runtime.
// ---------------------------------------------------------------------------

#[test]
fn c5_s3_refresh_inside_async_runtime_does_not_panic_on_nested_block_on() {
    let primary = test_rsa::primary_key();
    let now = now_secs();
    let tq = Arc::new(Mutex::new(Vec::new()));
    let oidc = start_oidc_stub(OidcStubConfig {
        override_issuer: None,
        override_auth_ep: None,
        override_token_ep: None,
        override_jwks_ep: None,
        override_revoke_ep: None,
        jwks_status: 200,
        jwks_keys: vec![primary.jwk()],
        token_responses: tq.clone(),
        revoke_responses: Arc::new(Mutex::new(vec![])),
        token_delay: Duration::ZERO,
    });
    let fresh_id = primary.sign_rs256(&valid_id_claims(&oidc.issuer, "oaiapp_s3rt", "sub-s3rt", None));
    tq.lock().unwrap().push((
        200,
        make_token_response(
            "s3rt-new-access",
            "s3rt-new-refresh",
            &fresh_id,
            "openid offline_access chatgpt.tokens.use.direct",
            3600,
            None,
        ),
    ));
    let dir = tempfile::tempdir().unwrap();
    seed_registration(
        dir.path(),
        &oidc.issuer,
        "oaiapp_s3rt",
        "sub-s3rt",
        "s3rt-expired-access",
        "s3rt-refresh",
        now.saturating_sub(10),
        None,
        None,
    );
    let client = SiwcClient::new(
        SiwcStore::new(dir.path().to_path_buf(), default_protector()),
        EndpointPolicy::loopback_test(&oidc.issuer, "http://127.0.0.1:49999/v1").unwrap(),
    );
    let source = client.token_source(None).unwrap();
    // Mirror the provider: access_token() invoked from async context.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let tok = rt
        .block_on(async { source.access_token() })
        .expect("refresh inside async runtime must succeed, not panic on nested block_on");
    assert_eq!(tok, "s3rt-new-access");
    assert_eq!(oidc.token_posts.load(Ordering::SeqCst), 1);
}
