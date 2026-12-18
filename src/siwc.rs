//! Native Sign in with ChatGPT (SIWC) OIDC auth, modular credential store,
//! cross-process locked refresh, revocation, and official-endpoint enforcement (PA-1-S).
//!
//! Security & privacy invariants:
//! - NO email or personal identifiers are persisted or displayed anywhere.
//!   Account labels use a non-identifying fingerprint: `acct-<first 8 hex of sha256(sub)>`.
//! - `login_hint` is omitted; `id_token_hint` is sent only to the authorize endpoint
//!   during reauthorization and is always redacted from logs and stderr URLs.
//! - Credential transmission is restricted to discovery-validated official endpoints
//!   (`https://auth.openai.com` for OIDC, `https://api.openai.com/v1` for inference/models)
//!   with HTTP redirects disabled (`Policy::none()`).
//! - Tokens exist only in-process (`Authorization: Bearer`) and in the protected store
//!   (Windows DPAPI current-user envelope; Unix 0600 file / 0700 dir).

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::types::{sha256_hex, ProviderError};

pub const OFFICIAL_ISSUER: &str = "https://auth.openai.com";
pub const OFFICIAL_API_BASE_URL: &str = "https://api.openai.com/v1";
pub const DYNAMIC_CLIENT_ID: &str = "dynamic_agent_client";
pub const AGENT_NAME_HINT: &str = "vb-agent";
pub const PLAN_USAGE_SCOPE: &str = "chatgpt.tokens.use.direct";
pub const REQUIRED_SCOPES: &[&str] = &[
    "openid",
    "profile",
    "email",
    "offline_access",
    "resource.invoke",
    PLAN_USAGE_SCOPE,
];
pub const REFRESH_SKEW_SECS: u64 = 60;
pub const SIWC_HOME_ENV: &str = "VB_AGENT_SIWC_HOME";
pub const SIWC_TEST_ISSUER_ENV: &str = "VB_AGENT_SIWC_TEST_ISSUER";
pub const SIWC_TEST_API_BASE_ENV: &str = "VB_AGENT_SIWC_TEST_API_BASE";

const STORE_VERSION: u32 = 1;
const HOST_FILE_NAME: &str = "chatgpt-host.json";
const CREDENTIALS_FILE_NAME: &str = "chatgpt-credentials.json";
const LOCK_FILE_NAME: &str = "chatgpt-store.lock";
const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);

// ---------------------------------------------------------------------------
// Error taxonomy
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiwcError {
    InvalidEndpoint(String),
    DiscoveryFailed(String),
    StateMismatch,
    AuthorizationDenied {
        error: String,
        description: Option<String>,
    },
    ClientIdMismatch {
        expected: String,
        actual: String,
    },
    CallbackFailed(String),
    CallbackTimeout,
    TokenExchangeFailed {
        status: u16,
        error: Option<String>,
        description: Option<String>,
        request_id: Option<String>,
    },
    InvalidTokenResponse(String),
    InvalidIdToken(String),
    IdentityVerificationUnavailable(String),
    StorageInvalid(String),
    StorageLocked(String),
    ProtectionFailed(String),
    AuthNotConfigured(String),
    ReauthRequired {
        client_id: Option<String>,
        reason: String,
    },
    InvalidClient(String),
    PlanUsageDisabled {
        account: String,
    },
    AccountMismatch {
        expected: String,
        actual: String,
    },
    RefreshFailed {
        status: u16,
        error: Option<String>,
        description: Option<String>,
        request_id: Option<String>,
    },
    RevocationUnconfirmed(String),
    UsageLimitExceeded {
        status: u16,
        code: String,
        message: String,
        request_id: Option<String>,
        body_shape: String,
    },
    UsageUnavailable {
        status: u16,
        code: String,
        message: String,
        request_id: Option<String>,
        body_shape: String,
    },
    UserNotEligible {
        status: u16,
        code: String,
        message: String,
        request_id: Option<String>,
        body_shape: String,
    },
    UnsupportedCapability {
        status: u16,
        code: String,
        param: Option<String>,
        message: String,
        request_id: Option<String>,
        body_shape: String,
    },
    RouteNotSupported {
        status: u16,
        code: String,
        message: String,
        request_id: Option<String>,
        body_shape: String,
    },
    InvalidUser {
        status: u16,
        code: String,
        message: String,
        request_id: Option<String>,
        body_shape: String,
    },
    ChatPassError {
        status: u16,
        code: String,
        message: String,
        request_id: Option<String>,
        body_shape: String,
    },
    ResponsesFailed {
        status: u16,
        code: Option<String>,
        message: String,
        request_id: Option<String>,
        body_shape: String,
    },
    ResponseIncomplete {
        reason: String,
        request_id: Option<String>,
    },
    StreamTruncated {
        detail: String,
        request_id: Option<String>,
    },
}

impl std::fmt::Display for SiwcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidEndpoint(m) => write!(f, "SIWC invalid endpoint: {m}"),
            Self::DiscoveryFailed(m) => write!(f, "SIWC discovery failed: {m}"),
            Self::StateMismatch => write!(f, "SIWC callback rejected: state mismatch"),
            Self::AuthorizationDenied { error, description } => match description {
                Some(d) => write!(f, "SIWC authorization denied ({error}): {d}"),
                None => write!(f, "SIWC authorization denied ({error})"),
            },
            Self::ClientIdMismatch { expected, actual } => write!(
                f,
                "SIWC reauthorization callback client_id mismatch: expected {expected}, got {actual}"
            ),
            Self::CallbackFailed(m) => write!(f, "SIWC callback failed: {m}"),
            Self::CallbackTimeout => write!(f, "SIWC authorization callback timed out"),
            Self::TokenExchangeFailed {
                status,
                error,
                description,
                request_id,
            } => write!(
                f,
                "SIWC token exchange failed (HTTP {status}, error={}, request_id={}): {}",
                error.as_deref().unwrap_or("unknown"),
                request_id.as_deref().unwrap_or("-"),
                description.as_deref().unwrap_or("no details")
            ),
            Self::InvalidTokenResponse(m) => write!(f, "SIWC invalid token response: {m}"),
            Self::InvalidIdToken(m) => write!(f, "SIWC invalid ID token: {m}"),
            Self::IdentityVerificationUnavailable(m) => write!(
                f,
                "SIWC identity_verification_unavailable (credentials preserved; retry later): {m}"
            ),
            Self::StorageInvalid(m) => write!(
                f,
                "SIWC storage_invalid: {m} (restore or remove the store file and run `vb-agent auth siwc sign-in`)"
            ),
            Self::StorageLocked(m) => write!(f, "SIWC storage_locked: {m}"),
            Self::ProtectionFailed(m) => write!(f, "SIWC credential protection failed: {m}"),
            Self::AuthNotConfigured(m) => write!(
                f,
                "SIWC credentials not configured: {m}; run `vb-agent auth siwc sign-in`"
            ),
            Self::ReauthRequired { client_id, reason } => write!(
                f,
                "SIWC reauthorization required (client_id={}): {reason}; run `vb-agent auth siwc sign-in`",
                client_id.as_deref().unwrap_or("-")
            ),
            Self::InvalidClient(m) => {
                write!(f, "SIWC invalid_client configuration error: {m}")
            }
            Self::PlanUsageDisabled { account } => write!(
                f,
                "SIWC ChatGPT plan usage is disabled for {account} (missing `{PLAN_USAGE_SCOPE}` scope); re-consent with `vb-agent auth siwc sign-in` (no silent API-key fallback)"
            ),
            Self::AccountMismatch { expected, actual } => write!(
                f,
                "SIWC account_mismatch on refresh (expected {expected}, got {actual}); pendingRefresh checkpoint retained for diagnosis and existing credentials preserved"
            ),
            Self::RefreshFailed {
                status,
                error,
                description,
                request_id,
            } => write!(
                f,
                "SIWC token refresh failed (HTTP {status}, error={}, request_id={}): {}",
                error.as_deref().unwrap_or("unknown"),
                request_id.as_deref().unwrap_or("-"),
                description.as_deref().unwrap_or("no details")
            ),
            Self::RevocationUnconfirmed(m) => write!(
                f,
                "SIWC remote revocation unconfirmed: {m}; disconnect vb-agent in ChatGPT Settings"
            ),
            Self::UsageLimitExceeded {
                status,
                code,
                message,
                request_id,
                body_shape,
            } => write!(
                f,
                "SIWC error status={status} code={code} body_shape={body_shape} request_id={}: {message} (remedy: check ChatGPT Settings -> Usage; pause new plan requests; no silent API-key fallback)",
                request_id.as_deref().unwrap_or("-")
            ),
            Self::UsageUnavailable {
                status,
                code,
                message,
                request_id,
                body_shape,
            } => write!(
                f,
                "SIWC error status={status} code={code} body_shape={body_shape} request_id={}: {message} (remedy: ChatGPT plan usage temporarily unavailable; retry with backoff)",
                request_id.as_deref().unwrap_or("-")
            ),
            Self::UserNotEligible {
                status,
                code,
                message,
                request_id,
                body_shape,
            } => write!(
                f,
                "SIWC error status={status} code={code} body_shape={body_shape} request_id={}: {message} (remedy: ChatGPT account/plan is not eligible for direct token usage; no silent API-key fallback)",
                request_id.as_deref().unwrap_or("-")
            ),
            Self::UnsupportedCapability {
                status,
                code,
                param,
                message,
                request_id,
                body_shape,
            } => write!(
                f,
                "SIWC error status={status} code={code} param={} body_shape={body_shape} request_id={}: {message} (remedy: remove unsupported capability/parameter)",
                param.as_deref().unwrap_or("-"),
                request_id.as_deref().unwrap_or("-")
            ),
            Self::RouteNotSupported {
                status,
                code,
                message,
                request_id,
                body_shape,
            } => write!(
                f,
                "SIWC error status={status} code={code} body_shape={body_shape} request_id={}: {message} (remedy: route not supported for SIWC; use official /v1/responses or /v1/models)",
                request_id.as_deref().unwrap_or("-")
            ),
            Self::InvalidUser {
                status,
                code,
                message,
                request_id,
                body_shape,
            } => write!(
                f,
                "SIWC error status={status} code={code} body_shape={body_shape} request_id={}: {message} (remedy: run `vb-agent auth siwc sign-in`)",
                request_id.as_deref().unwrap_or("-")
            ),
            Self::ChatPassError {
                status,
                code,
                message,
                request_id,
                body_shape,
            } => write!(
                f,
                "SIWC error status={status} code={code} body_shape={body_shape} request_id={}: {message} (remedy: verify ChatGPT subscription status or run `vb-agent auth siwc sign-in`)",
                request_id.as_deref().unwrap_or("-")
            ),
            Self::ResponsesFailed {
                status,
                code,
                message,
                request_id,
                body_shape,
            } => write!(
                f,
                "SIWC responses.failed status={status} code={} body_shape={body_shape} request_id={}: {message}",
                code.as_deref().unwrap_or("unknown"),
                request_id.as_deref().unwrap_or("-")
            ),
            Self::ResponseIncomplete { reason, request_id } => write!(
                f,
                "SIWC response.incomplete (reason={reason}, request_id={}): generation did not reach response.completed",
                request_id.as_deref().unwrap_or("-")
            ),
            Self::StreamTruncated { detail, request_id } => write!(
                f,
                "SIWC SSE stream truncated / premature EOF (request_id={}): {detail}",
                request_id.as_deref().unwrap_or("-")
            ),
        }
    }
}

impl std::error::Error for SiwcError {}

pub fn siwc_error_to_provider_error(err: &SiwcError) -> ProviderError {
    match err {
        SiwcError::ResponseIncomplete { .. } | SiwcError::StreamTruncated { .. } => {
            ProviderError::InvalidResponse(err.to_string())
        }
        _ => ProviderError::Transport(err.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Privacy & URL helpers
// ---------------------------------------------------------------------------

/// Non-identifying stable account label: `acct-` + first 8 hex chars of sha256(sub).
pub fn account_fingerprint(sub: &str) -> String {
    let digest = sha256_hex(sub.as_bytes());
    format!("acct-{}", &digest[..8])
}

/// Remove sensitive query parameters (`id_token_hint`, `code`, `access_token`,
/// `refresh_token`) from any authorize URL before logging or printing to stderr.
pub fn redact_authorize_url(url: &str) -> String {
    let Ok(mut parsed) = reqwest::Url::parse(url) else {
        return "[unparseable-url-redacted]".to_string();
    };
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| {
            !matches!(
                k.as_ref(),
                "id_token_hint" | "code" | "access_token" | "refresh_token"
            )
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    {
        let mut qp = parsed.query_pairs_mut();
        qp.clear();
        for (k, v) in pairs {
            qp.append_pair(&k, &v);
        }
    }
    parsed.to_string()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn random_base64url_32() -> Result<String, SiwcError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|e| SiwcError::ProtectionFailed(format!("OS randomness failed: {e}")))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn generate_uuid_v4_urn() -> Result<String, SiwcError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b)
        .map_err(|e| SiwcError::ProtectionFailed(format!("OS randomness failed: {e}")))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!(
        "urn:uuid:{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

fn is_valid_host_id(s: &str) -> bool {
    let Some(u) = s.strip_prefix("urn:uuid:") else {
        return false;
    };
    if u.len() != 36 {
        return false;
    }
    for (i, ch) in u.bytes().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Endpoint policy & discovery validation (C1 + owner amendment)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointPolicy {
    pub issuer: String,
    pub api_base_url: String,
    require_https: bool,
}

impl EndpointPolicy {
    pub fn official() -> Self {
        Self {
            issuer: OFFICIAL_ISSUER.to_string(),
            api_base_url: OFFICIAL_API_BASE_URL.to_string(),
            require_https: true,
        }
    }

    /// Loopback-only test endpoint policy. Accepts strictly `http://127.0.0.1:<port>`
    /// (never `localhost`, never any external host, never non-loopback IP).
    pub fn loopback_test(issuer: &str, api_base_url: &str) -> Result<Self, SiwcError> {
        let iss = validate_loopback_http_url(issuer, false)?;
        let api = validate_loopback_http_url(api_base_url, true)?;
        Ok(Self {
            issuer: iss,
            api_base_url: api,
            require_https: false,
        })
    }

    /// Resolve endpoint policy from process environment.
    /// Production always uses `EndpointPolicy::official()`.
    /// Loopback test overrides require `VB_AGENT_SIWC_HOME` to ALSO be set so real
    /// user credentials in the default OS store directory can never be redirected.
    pub fn from_env() -> Result<Self, SiwcError> {
        let test_iss = std::env::var(SIWC_TEST_ISSUER_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty());
        let test_api = std::env::var(SIWC_TEST_API_BASE_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty());
        if test_iss.is_none() && test_api.is_none() {
            return Ok(Self::official());
        }
        let home_override = std::env::var(SIWC_HOME_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty());
        if home_override.is_none() {
            return Err(SiwcError::InvalidEndpoint(format!(
                "{SIWC_TEST_ISSUER_ENV}/{SIWC_TEST_API_BASE_ENV} require isolated {SIWC_HOME_ENV}"
            )));
        }
        let iss = test_iss.ok_or_else(|| {
            SiwcError::InvalidEndpoint(format!(
                "{SIWC_TEST_ISSUER_ENV} must be set when {SIWC_TEST_API_BASE_ENV} is set"
            ))
        })?;
        let api = test_api.unwrap_or_else(|| format!("{}/v1", iss.trim_end_matches('/')));
        Self::loopback_test(&iss, &api)
    }

    pub fn validate_api_base_url(&self, raw: &str) -> Result<String, SiwcError> {
        let trimmed = raw.trim().trim_end_matches('/');
        let parsed = reqwest::Url::parse(trimmed)
            .map_err(|e| SiwcError::InvalidEndpoint(format!("invalid API base_url {raw:?}: {e}")))?;
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(SiwcError::InvalidEndpoint(
                "SIWC base_url must not contain userinfo, query, or fragment".into(),
            ));
        }
        let expected = reqwest::Url::parse(self.api_base_url.trim_end_matches('/')).map_err(|e| {
            SiwcError::InvalidEndpoint(format!("invalid policy api_base_url: {e}"))
        })?;
        if self.require_https && parsed.scheme() != "https" {
            return Err(SiwcError::InvalidEndpoint(format!(
                "SIWC base_url must use https and official endpoint {OFFICIAL_API_BASE_URL}, got {raw:?}"
            )));
        }
        if parsed.scheme() != expected.scheme()
            || parsed.host_str() != expected.host_str()
            || parsed.port_or_known_default() != expected.port_or_known_default()
            || parsed.path().trim_end_matches('/') != expected.path().trim_end_matches('/')
        {
            return Err(SiwcError::InvalidEndpoint(format!(
                "SIWC bearer tokens are restricted to {}; refusing {raw:?}",
                self.api_base_url
            )));
        }
        Ok(self.api_base_url.trim_end_matches('/').to_string())
    }

    pub fn validate_discovery(&self, doc: &DiscoveryDocument) -> Result<(), SiwcError> {
        if doc.issuer != self.issuer {
            return Err(SiwcError::InvalidEndpoint(format!(
                "OIDC discovery issuer mismatch: expected {:?}, got {:?}",
                self.issuer, doc.issuer
            )));
        }
        let expected_origin = reqwest::Url::parse(&self.issuer)
            .map_err(|e| SiwcError::InvalidEndpoint(format!("invalid policy issuer: {e}")))?;
        for (name, raw) in [
            ("authorization_endpoint", doc.authorization_endpoint.as_str()),
            ("token_endpoint", doc.token_endpoint.as_str()),
            ("jwks_uri", doc.jwks_uri.as_str()),
            ("revocation_endpoint", doc.revocation_endpoint.as_str()),
        ] {
            let u = reqwest::Url::parse(raw).map_err(|e| {
                SiwcError::InvalidEndpoint(format!("invalid {name} URL {raw:?}: {e}"))
            })?;
            if self.require_https && u.scheme() != "https" {
                return Err(SiwcError::InvalidEndpoint(format!(
                    "{name} must use https: {raw:?}"
                )));
            }
            if !u.username().is_empty() || u.password().is_some() {
                return Err(SiwcError::InvalidEndpoint(format!(
                    "{name} must not include userinfo"
                )));
            }
            if u.scheme() != expected_origin.scheme()
                || u.host_str() != expected_origin.host_str()
                || u.port_or_known_default() != expected_origin.port_or_known_default()
            {
                return Err(SiwcError::InvalidEndpoint(format!(
                    "{name} origin mismatch (expected same origin as {}): {raw:?}",
                    self.issuer
                )));
            }
        }
        Ok(())
    }
}

fn validate_loopback_http_url(raw: &str, allow_path: bool) -> Result<String, SiwcError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let u = reqwest::Url::parse(trimmed)
        .map_err(|e| SiwcError::InvalidEndpoint(format!("invalid loopback URL {raw:?}: {e}")))?;
    if u.scheme() != "http"
        || u.host_str() != Some("127.0.0.1")
        || u.port().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err(SiwcError::InvalidEndpoint(format!(
            "test endpoint must be strictly http://127.0.0.1:<port>, got {raw:?}"
        )));
    }
    if !allow_path && !matches!(u.path(), "" | "/") {
        return Err(SiwcError::InvalidEndpoint(format!(
            "test issuer must not have a path: {raw:?}"
        )));
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub revocation_endpoint: String,
}

fn discovery_cache() -> &'static Mutex<HashMap<String, DiscoveryDocument>> {
    static CACHE: OnceLock<Mutex<HashMap<String, DiscoveryDocument>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn build_no_redirect_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30))
        .user_agent("vb-agent/0.2")
        .build()
        .expect("SIWC reqwest client")
}

// ---------------------------------------------------------------------------
// Credential protector & modular store (C4)
// ---------------------------------------------------------------------------

pub trait CredentialProtector: Send + Sync {
    fn provider_name(&self) -> &'static str;
    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, SiwcError>;
    fn unprotect(&self, ciphertext: &[u8]) -> Result<Vec<u8>, SiwcError>;
}

#[cfg(windows)]
pub struct DpapiProtector;

#[cfg(windows)]
impl CredentialProtector for DpapiProtector {
    fn provider_name(&self) -> &'static str {
        "dpapi"
    }

    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, SiwcError> {
        use windows::Win32::Foundation::LocalFree;
        use windows::Win32::Security::Cryptography::{
            CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };
        let input = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(plaintext.len())
                .map_err(|_| SiwcError::ProtectionFailed("plaintext too large for DPAPI".into()))?,
            pbData: plaintext.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB::default();
        // SAFETY: input points to valid plaintext slice for the duration of the call;
        // output is allocated by Windows DPAPI and freed with LocalFree below.
        unsafe {
            CryptProtectData(
                &input,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
            .map_err(|e| SiwcError::ProtectionFailed(format!("CryptProtectData failed: {e}")))?;
            let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
            let result = slice.to_vec();
            let _ = LocalFree(Some(windows::Win32::Foundation::HLOCAL(
                output.pbData as *mut std::ffi::c_void,
            )));
            Ok(result)
        }
    }

    fn unprotect(&self, ciphertext: &[u8]) -> Result<Vec<u8>, SiwcError> {
        use windows::Win32::Foundation::LocalFree;
        use windows::Win32::Security::Cryptography::{
            CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };
        let input = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(ciphertext.len()).map_err(|_| {
                SiwcError::StorageInvalid("ciphertext too large for DPAPI".into())
            })?,
            pbData: ciphertext.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB::default();
        // SAFETY: input points to valid ciphertext slice for the duration of the call;
        // output is allocated by Windows DPAPI and freed with LocalFree below.
        unsafe {
            CryptUnprotectData(
                &input,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
            .map_err(|e| SiwcError::StorageInvalid(format!("CryptUnprotectData failed: {e}")))?;
            let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
            let result = slice.to_vec();
            let _ = LocalFree(Some(windows::Win32::Foundation::HLOCAL(
                output.pbData as *mut std::ffi::c_void,
            )));
            Ok(result)
        }
    }
}

/// Unix owner-only file protector (0600 file, 0700 dir).
pub struct PlaintextFileProtector;

impl CredentialProtector for PlaintextFileProtector {
    fn provider_name(&self) -> &'static str {
        "plaintext-file"
    }

    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, SiwcError> {
        Ok(plaintext.to_vec())
    }

    fn unprotect(&self, ciphertext: &[u8]) -> Result<Vec<u8>, SiwcError> {
        Ok(ciphertext.to_vec())
    }
}

pub fn default_protector() -> Arc<dyn CredentialProtector> {
    #[cfg(windows)]
    {
        Arc::new(DpapiProtector)
    }
    #[cfg(not(windows))]
    {
        Arc::new(PlaintextFileProtector)
    }
}

pub fn resolve_store_dir() -> Result<PathBuf, SiwcError> {
    if let Ok(override_dir) = std::env::var(SIWC_HOME_ENV) {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    #[cfg(windows)]
    {
        let base = std::env::var("LOCALAPPDATA").map_err(|_| {
            SiwcError::StorageInvalid("LOCALAPPDATA is not set; cannot locate SIWC store".into())
        })?;
        Ok(PathBuf::from(base).join("vb-agent").join("chatgpt"))
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").map_err(|_| {
            SiwcError::StorageInvalid("HOME is not set; cannot locate SIWC store".into())
        })?;
        Ok(PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("vb-agent")
            .join("chatgpt"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.trim().is_empty() {
                return Ok(PathBuf::from(xdg).join("vb-agent").join("chatgpt"));
            }
        }
        let home = std::env::var("HOME").map_err(|_| {
            SiwcError::StorageInvalid("HOME is not set; cannot locate SIWC store".into())
        })?;
        Ok(PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("vb-agent")
            .join("chatgpt"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HostIdentityFile {
    version: u32,
    ext_agent_host_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreEnvelope {
    pub version: u32,
    pub provider: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationStatus {
    Active,
    PlanUsageDisabled,
    SignedOut,
    ReauthRequired,
}

impl RegistrationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::PlanUsageDisabled => "plan_usage_disabled",
            Self::SignedOut => "signed_out",
            Self::ReauthRequired => "reauth_required",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingRegistration {
    pub issuer: String,
    pub client_id: String,
    pub ext_agent_host_id: String,
    pub created_at_epoch_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingRefreshCheckpoint {
    pub access_token: String,
    pub refresh_token: String,
    pub id_token: Option<String>,
    pub expires_at_epoch_secs: u64,
    pub earliest_refresh_at_epoch_secs: Option<u64>,
    pub scopes: Vec<String>,
    pub received_at_epoch_secs: u64,
    pub expected_subject: String,
    pub client_id: String,
}

/// Stored SIWC registration record. Strictly NO email or personal identifiers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiwcRegistration {
    pub profile_id: String,
    pub issuer: String,
    pub subject: String,
    pub account_fingerprint: String,
    pub client_id: String,
    pub ext_agent_host_id: String,
    pub id_token: Option<String>,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub expires_at_epoch_secs: Option<u64>,
    pub earliest_refresh_at_epoch_secs: Option<u64>,
    pub scopes: Vec<String>,
    pub saved_at_epoch_secs: u64,
    pub status: RegistrationStatus,
    #[serde(default)]
    pub pending_refresh: Option<PendingRefreshCheckpoint>,
}

impl SiwcRegistration {
    pub fn plan_usage_enabled(&self) -> bool {
        self.scopes.iter().any(|s| s == PLAN_USAGE_SCOPE)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreData {
    pub version: u32,
    pub active_profile: Option<String>,
    pub registrations: BTreeMap<String, SiwcRegistration>,
    #[serde(default)]
    pub pending_registrations: BTreeMap<String, PendingRegistration>,
}

impl Default for StoreData {
    fn default() -> Self {
        Self {
            version: STORE_VERSION,
            active_profile: None,
            registrations: BTreeMap::new(),
            pending_registrations: BTreeMap::new(),
        }
    }
}

/// Non-secret status view for `auth siwc status`, snapshots, and banners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusSummary {
    pub profile_id: String,
    pub account_fingerprint: String,
    pub client_id: String,
    pub issuer: String,
    pub scopes: Vec<String>,
    pub expires_at_epoch_secs: Option<u64>,
    pub plan_usage_enabled: bool,
    pub status: RegistrationStatus,
}

pub struct StoreLockGuard {
    file: File,
}

impl Drop for StoreLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[derive(Clone)]
pub struct SiwcStore {
    dir: PathBuf,
    protector: Arc<dyn CredentialProtector>,
    lock_timeout: Duration,
}

impl SiwcStore {
    pub fn new(dir: PathBuf, protector: Arc<dyn CredentialProtector>) -> Self {
        Self {
            dir,
            protector,
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
        }
    }

    pub fn open_default() -> Result<Self, SiwcError> {
        let dir = resolve_store_dir()?;
        Ok(Self::new(dir, default_protector()))
    }

    pub fn with_lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = timeout;
        self
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn ensure_private_dir(&self) -> Result<(), SiwcError> {
        if let Ok(meta) = fs::symlink_metadata(&self.dir) {
            if meta.file_type().is_symlink() {
                return Err(SiwcError::StorageInvalid(format!(
                    "SIWC store directory must not be a symlink: {}",
                    self.dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(SiwcError::StorageInvalid(format!(
                    "SIWC store path is not a directory: {}",
                    self.dir.display()
                )));
            }
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.dir)
                .map_err(|e| {
                    SiwcError::StorageInvalid(format!(
                        "failed to create private store dir {}: {e}",
                        self.dir.display()
                    ))
                })?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(&self.dir).map_err(|e| {
                SiwcError::StorageInvalid(format!(
                    "failed to create store dir {}: {e}",
                    self.dir.display()
                ))
            })?;
        }
        Ok(())
    }

    fn reject_symlink(path: &Path) -> Result<(), SiwcError> {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(SiwcError::StorageInvalid(format!(
                    "refusing symlink in SIWC store: {}",
                    path.display()
                )));
            }
        }
        Ok(())
    }

    pub fn lock(&self) -> Result<StoreLockGuard, SiwcError> {
        self.ensure_private_dir()?;
        let lock_path = self.dir.join(LOCK_FILE_NAME);
        Self::reject_symlink(&lock_path)?;
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&lock_path).map_err(|e| {
            SiwcError::StorageLocked(format!(
                "cannot open lock file {}: {e}",
                lock_path.display()
            ))
        })?;
        let deadline = Instant::now() + self.lock_timeout;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(StoreLockGuard { file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(SiwcError::StorageLocked(format!(
                            "timed out after {:?} waiting for SIWC store lock {}",
                            self.lock_timeout,
                            lock_path.display()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(SiwcError::StorageLocked(format!(
                        "OS lock error on {}: {e}",
                        lock_path.display()
                    )));
                }
            }
        }
    }

    fn atomic_write_locked(
        &self,
        _lock: &StoreLockGuard,
        target: &Path,
        bytes: &[u8],
    ) -> Result<(), SiwcError> {
        self.ensure_private_dir()?;
        Self::reject_symlink(target)?;
        let suffix = random_base64url_32()?;
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("store");
        let tmp_path = self.dir.join(format!(
            "{file_name}.tmp.{}.{}",
            std::process::id(),
            &suffix[..12]
        ));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut tmp_file = opts.open(&tmp_path).map_err(|e| {
            SiwcError::StorageInvalid(format!(
                "failed to create temp file {}: {e}",
                tmp_path.display()
            ))
        })?;
        let write_res = (|| -> std::io::Result<()> {
            tmp_file.write_all(bytes)?;
            tmp_file.sync_all()?;
            Ok(())
        })();
        drop(tmp_file);
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(SiwcError::StorageInvalid(format!(
                "failed writing temp file {}: {e}",
                tmp_path.display()
            )));
        }
        if let Err(e) = fs::rename(&tmp_path, target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(SiwcError::StorageInvalid(format!(
                "atomic rename {} -> {} failed: {e}",
                tmp_path.display(),
                target.display()
            )));
        }
        // Best-effort stale temp cleanup under the exclusive lock.
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if name.contains(".tmp.") && entry.path() != tmp_path {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
        }
        Ok(())
    }

    pub fn host_id(&self) -> Result<String, SiwcError> {
        let guard = self.lock()?;
        self.host_id_locked(&guard)
    }

    fn host_id_locked(&self, lock: &StoreLockGuard) -> Result<String, SiwcError> {
        let host_path = self.dir.join(HOST_FILE_NAME);
        Self::reject_symlink(&host_path)?;
        if host_path.exists() {
            let raw = fs::read_to_string(&host_path).map_err(|e| {
                SiwcError::StorageInvalid(format!("failed reading {}: {e}", host_path.display()))
            })?;
            let parsed: HostIdentityFile = serde_json::from_str(&raw).map_err(|e| {
                SiwcError::StorageInvalid(format!("corrupt {}: {e}", host_path.display()))
            })?;
            if parsed.version != STORE_VERSION || !is_valid_host_id(&parsed.ext_agent_host_id) {
                return Err(SiwcError::StorageInvalid(format!(
                    "invalid host identity format or version in {}",
                    host_path.display()
                )));
            }
            return Ok(parsed.ext_agent_host_id);
        }
        let generated = generate_uuid_v4_urn()?;
        let doc = HostIdentityFile {
            version: STORE_VERSION,
            ext_agent_host_id: generated.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&doc)
            .map_err(|e| SiwcError::StorageInvalid(format!("serialize host id failed: {e}")))?;
        self.atomic_write_locked(lock, &host_path, &bytes)?;
        Ok(generated)
    }

    pub fn load(&self) -> Result<StoreData, SiwcError> {
        let path = self.dir.join(CREDENTIALS_FILE_NAME);
        Self::reject_symlink(&path)?;
        if !path.exists() {
            return Ok(StoreData::default());
        }
        let raw = fs::read_to_string(&path).map_err(|e| {
            SiwcError::StorageInvalid(format!("failed reading {}: {e}", path.display()))
        })?;
        let env: StoreEnvelope = serde_json::from_str(&raw).map_err(|e| {
            SiwcError::StorageInvalid(format!("corrupt credential envelope: {e}"))
        })?;
        if env.version != STORE_VERSION {
            return Err(SiwcError::StorageInvalid(format!(
                "unsupported credential envelope version {}",
                env.version
            )));
        }
        if env.provider != self.protector.provider_name() {
            return Err(SiwcError::StorageInvalid(format!(
                "credential protector mismatch: file has {:?}, expected {:?}",
                env.provider,
                self.protector.provider_name()
            )));
        }
        let cipher_bytes = BASE64_STD.decode(env.ciphertext.as_bytes()).map_err(|e| {
            SiwcError::StorageInvalid(format!("invalid base64 ciphertext in credential store: {e}"))
        })?;
        let plain_bytes = self.protector.unprotect(&cipher_bytes)?;
        let data: StoreData = serde_json::from_slice(&plain_bytes).map_err(|e| {
            SiwcError::StorageInvalid(format!("corrupt decrypted credential payload: {e}"))
        })?;
        validate_store_data(&data)?;
        Ok(data)
    }

    pub fn save_locked(&self, lock: &StoreLockGuard, data: &StoreData) -> Result<(), SiwcError> {
        validate_store_data(data)?;
        let plain = serde_json::to_vec(data)
            .map_err(|e| SiwcError::StorageInvalid(format!("serialize store data failed: {e}")))?;
        let cipher = self.protector.protect(&plain)?;
        let env = StoreEnvelope {
            version: STORE_VERSION,
            provider: self.protector.provider_name().to_string(),
            ciphertext: BASE64_STD.encode(cipher),
        };
        let bytes = serde_json::to_vec_pretty(&env).map_err(|e| {
            SiwcError::StorageInvalid(format!("serialize store envelope failed: {e}"))
        })?;
        let path = self.dir.join(CREDENTIALS_FILE_NAME);
        self.atomic_write_locked(lock, &path, &bytes)
    }

    pub fn select_registration<'a>(
        &self,
        data: &'a StoreData,
        account: Option<&str>,
    ) -> Result<&'a SiwcRegistration, SiwcError> {
        if let Some(sel) = account {
            if let Some(reg) = data.registrations.get(sel) {
                return Ok(reg);
            }
            if let Some(reg) = data
                .registrations
                .values()
                .find(|r| r.account_fingerprint == sel || r.profile_id == sel)
            {
                return Ok(reg);
            }
            return Err(SiwcError::AuthNotConfigured(format!(
                "no SIWC registration matching account {sel:?}"
            )));
        }
        if let Some(ref active) = data.active_profile {
            if let Some(reg) = data.registrations.get(active) {
                return Ok(reg);
            }
        }
        if data.registrations.len() == 1 {
            return Ok(data.registrations.values().next().unwrap());
        }
        if data.registrations.is_empty() {
            return Err(SiwcError::AuthNotConfigured(
                "no signed-in ChatGPT registration found".into(),
            ));
        }
        Err(SiwcError::AuthNotConfigured(
            "multiple SIWC registrations exist; specify provider.account".into(),
        ))
    }
}

fn validate_store_data(data: &StoreData) -> Result<(), SiwcError> {
    if data.version != STORE_VERSION {
        return Err(SiwcError::StorageInvalid(format!(
            "unsupported store payload version {}",
            data.version
        )));
    }
    for (k, reg) in &data.registrations {
        if reg.client_id.trim().is_empty() || reg.client_id == DYNAMIC_CLIENT_ID {
            return Err(SiwcError::StorageInvalid(format!(
                "registration {k:?} has invalid client_id"
            )));
        }
        if reg.subject.trim().is_empty() {
            return Err(SiwcError::StorageInvalid(format!(
                "registration {k:?} missing subject"
            )));
        }
        let expected_fp = account_fingerprint(&reg.subject);
        if reg.account_fingerprint != expected_fp {
            return Err(SiwcError::StorageInvalid(format!(
                "registration {k:?} account_fingerprint mismatch"
            )));
        }
        if !is_valid_host_id(&reg.ext_agent_host_id) {
            return Err(SiwcError::StorageInvalid(format!(
                "registration {k:?} invalid ext_agent_host_id"
            )));
        }
    }
    for (k, pend) in &data.pending_registrations {
        if pend.client_id.trim().is_empty() || pend.client_id == DYNAMIC_CLIENT_ID {
            return Err(SiwcError::StorageInvalid(format!(
                "pending registration {k:?} has invalid client_id"
            )));
        }
        if !is_valid_host_id(&pend.ext_agent_host_id) {
            return Err(SiwcError::StorageInvalid(format!(
                "pending registration {k:?} invalid ext_agent_host_id"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Browser opener abstraction (C2)
// ---------------------------------------------------------------------------

pub trait BrowserOpener {
    fn open(&self, url: &str) -> Result<(), String>;
}

/// Real system browser opener — used ONLY in `vb-agent auth siwc sign-in`.
pub struct PlatformBrowserOpener;

impl BrowserOpener for PlatformBrowserOpener {
    fn open(&self, url: &str) -> Result<(), String> {
        #[cfg(windows)]
        {
            std::process::Command::new("rundll32.exe")
                .args(["url.dll,FileProtocolHandler", url])
                .spawn()
                .map(|_| ())
                .map_err(|e| format!("failed to open browser: {e}"))
        }
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("open")
                .arg(url)
                .spawn()
                .map(|_| ())
                .map_err(|e| format!("failed to open browser: {e}"))
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            std::process::Command::new("xdg-open")
                .arg(url)
                .spawn()
                .map(|_| ())
                .map_err(|e| format!("failed to open browser: {e}"))
        }
    }
}

// ---------------------------------------------------------------------------
// TokenSource trait (modular boundary for provider.rs) (C4, C5)
// ---------------------------------------------------------------------------

pub trait TokenSource: Send + Sync {
    fn access_token(&self) -> Result<String, SiwcError>;
}

// ---------------------------------------------------------------------------
// OIDC wire types, JWKS verification, token validation (C3)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct JwksDocument {
    keys: Vec<JwkEntry>,
}

#[derive(Debug, Deserialize)]
struct JwkEntry {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(rename = "use", default)]
    use_: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AudClaim {
    Single(String),
    Multiple(Vec<String>),
}

impl AudClaim {
    fn contains(&self, target: &str) -> bool {
        match self {
            Self::Single(s) => s == target,
            Self::Multiple(v) => v.iter().any(|s| s == target),
        }
    }
    fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Multiple(v) => v.len(),
        }
    }
}

/// Strictly non-PII ID token claims (email is deliberately not extracted).
#[derive(Debug, Deserialize)]
struct IdTokenClaims {
    iss: String,
    sub: String,
    aud: AudClaim,
    exp: u64,
    iat: u64,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    azp: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawTokenResponse {
    token_type: Option<String>,
    access_token: Option<String>,
    refresh_token: Option<String>,
    id_token: Option<String>,
    expires_in: Option<i64>,
    scope: Option<String>,
    earliest_refresh_at: Option<Value>,
}

struct ValidatedTokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    id_token: Option<String>,
    expires_in: u64,
    scopes: Vec<String>,
    earliest_refresh_at_epoch_secs: Option<u64>,
}

fn parse_earliest_refresh_at(v: Option<&Value>) -> Result<Option<u64>, SiwcError> {
    let Some(v) = v else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    if let Some(n) = v.as_u64() {
        return Ok(Some(n));
    }
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if let Ok(n) = trimmed.parse::<u64>() {
            return Ok(Some(n));
        }
        if let Some(epoch) = parse_rfc3339_utc_secs(trimmed) {
            return Ok(Some(epoch));
        }
        return Err(SiwcError::InvalidTokenResponse(format!(
            "unparseable earliest_refresh_at: {trimmed:?}"
        )));
    }
    Err(SiwcError::InvalidTokenResponse(
        "earliest_refresh_at must be an integer or RFC 3339 string".into(),
    ))
}

/// Minimal RFC 3339 UTC/offset timestamp parser (`YYYY-MM-DDTHH:MM:SS[.fff](Z|±HH:MM)`).
fn parse_rfc3339_utc_secs(s: &str) -> Option<u64> {
    let bytes = s.as_bytes();
    if bytes.len() < 20 || (bytes[10] != b'T' && bytes[10] != b't') {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let min: i64 = s.get(14..16)?.parse().ok()?;
    let sec: i64 = s.get(17..19)?.parse().ok()?;
    if bytes[4] != b'-' || bytes[7] != b'-' || bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let rest = &s[19..];
    let tz = if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_end = after_dot
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_dot.len());
        &after_dot[digits_end..]
    } else {
        rest
    };
    let offset_secs: i64 = if tz == "Z" || tz == "z" {
        0
    } else if tz.len() == 6 && (tz.starts_with('+') || tz.starts_with('-')) && &tz[3..4] == ":" {
        let sign = if tz.starts_with('+') { 1 } else { -1 };
        let oh: i64 = tz[1..3].parse().ok()?;
        let om: i64 = tz[4..6].parse().ok()?;
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };
    // Howard Hinnant civil-from-days inverse (days since 1970-01-01).
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let total = days * 86400 + hour * 3600 + min * 60 + sec - offset_secs;
    u64::try_from(total).ok()
}

fn validate_token_response(
    body: &str,
    require_id_token: bool,
    fallback_scopes: Option<&[String]>,
) -> Result<ValidatedTokenResponse, SiwcError> {
    let raw: RawTokenResponse = serde_json::from_str(body)
        .map_err(|e| SiwcError::InvalidTokenResponse(format!("non-JSON token response: {e}")))?;
    let token_type = raw.token_type.unwrap_or_default();
    if !token_type.eq_ignore_ascii_case("Bearer") {
        return Err(SiwcError::InvalidTokenResponse(format!(
            "expected token_type Bearer, got {token_type:?}"
        )));
    }
    let access_token = raw
        .access_token
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| SiwcError::InvalidTokenResponse("missing access_token".into()))?;
    let expires_in = match raw.expires_in {
        Some(n) if n > 0 => n as u64,
        other => {
            return Err(SiwcError::InvalidTokenResponse(format!(
                "expires_in must be positive, got {other:?}"
            )));
        }
    };
    let scopes: Vec<String> = match raw.scope.as_deref() {
        Some(s) if !s.trim().is_empty() => s.split_whitespace().map(str::to_string).collect(),
        _ => match fallback_scopes {
            Some(fb) => fb.to_vec(),
            None => Vec::new(),
        },
    };
    let refresh_token = raw.refresh_token.filter(|s| !s.trim().is_empty());
    if require_id_token && scopes.iter().any(|s| s == "offline_access") && refresh_token.is_none() {
        return Err(SiwcError::InvalidTokenResponse(
            "offline_access granted but refresh_token missing".into(),
        ));
    }
    let id_token = raw.id_token.filter(|s| !s.trim().is_empty());
    if require_id_token && id_token.is_none() {
        return Err(SiwcError::InvalidTokenResponse(
            "missing id_token in authorization_code response".into(),
        ));
    }
    let earliest_refresh_at_epoch_secs =
        parse_earliest_refresh_at(raw.earliest_refresh_at.as_ref())?;
    Ok(ValidatedTokenResponse {
        access_token,
        refresh_token,
        id_token,
        expires_in,
        scopes,
        earliest_refresh_at_epoch_secs,
    })
}

fn is_invalid_grant_family(code: &str) -> bool {
    matches!(
        code,
        "invalid_grant"
            | "invalid_refresh_token"
            | "token_expired"
            | "refresh_token_expired"
            | "refresh_token_invalidated"
            | "refresh_token_reused"
    )
}

fn parse_oauth_error(body: &str) -> (Option<String>, Option<String>) {
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return (None, None);
    };
    let err = v
        .get("error")
        .and_then(|e| {
            e.as_str()
                .map(str::to_string)
                .or_else(|| e.get("code").and_then(Value::as_str).map(str::to_string))
        });
    let desc = v
        .get("error_description")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            v.get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .map(str::to_string)
        });
    (err, desc)
}

fn verify_id_token(
    jwks: &JwksDocument,
    id_token: &str,
    expected_issuer: &str,
    expected_client_id: &str,
    expected_nonce: Option<&str>,
    now_secs: u64,
) -> Result<IdTokenClaims, SiwcError> {
    let header = decode_header(id_token)
        .map_err(|e| SiwcError::InvalidIdToken(format!("malformed JWT header: {e}")))?;
    if header.alg != Algorithm::RS256 {
        return Err(SiwcError::InvalidIdToken(format!(
            "unsupported ID token alg {:?}; expected RS256",
            header.alg
        )));
    }
    let rsa_keys: Vec<&JwkEntry> = jwks
        .keys
        .iter()
        .filter(|k| {
            k.kty == "RSA"
                && k.use_.as_deref().is_none_or(|u| u == "sig")
                && k.alg.as_deref().is_none_or(|a| a == "RS256")
        })
        .collect();
    let jwk = match header.kid.as_deref() {
        Some(kid) => rsa_keys
            .iter()
            .copied()
            .find(|k| k.kid.as_deref() == Some(kid))
            .ok_or_else(|| {
                SiwcError::InvalidIdToken(format!("no matching RSA JWK for kid {kid:?}"))
            })?,
        None if rsa_keys.len() == 1 => rsa_keys[0],
        None => {
            return Err(SiwcError::InvalidIdToken(
                "ID token missing kid and JWKS does not have a unique RSA key".into(),
            ));
        }
    };
    let n = jwk
        .n
        .as_deref()
        .ok_or_else(|| SiwcError::InvalidIdToken("selected JWK missing modulus n".into()))?;
    let e = jwk
        .e
        .as_deref()
        .ok_or_else(|| SiwcError::InvalidIdToken("selected JWK missing exponent e".into()))?;
    let decoding_key = DecodingKey::from_rsa_components(n, e)
        .map_err(|err| SiwcError::InvalidIdToken(format!("invalid RSA JWK components: {err}")))?;

    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_exp = false; // checked explicitly below against injectable clock + skew
    validation.validate_aud = false; // checked explicitly below with azp rules
    validation.set_issuer(&[expected_issuer]);
    validation.set_required_spec_claims(&["exp", "iat", "sub", "iss", "aud"]);

    let data = decode::<IdTokenClaims>(id_token, &decoding_key, &validation)
        .map_err(|e| SiwcError::InvalidIdToken(format!("ID token verification failed: {e}")))?;
    let claims = data.claims;

    if claims.iss != expected_issuer {
        return Err(SiwcError::InvalidIdToken(format!(
            "iss mismatch: expected {expected_issuer:?}, got {:?}",
            claims.iss
        )));
    }
    if !claims.aud.contains(expected_client_id) {
        return Err(SiwcError::InvalidIdToken(
            "aud does not contain issued client_id".into(),
        ));
    }
    if claims.aud.len() > 1 && claims.azp.as_deref() != Some(expected_client_id) {
        return Err(SiwcError::InvalidIdToken(
            "multi-audience ID token missing matching azp".into(),
        ));
    }
    if let Some(ref azp) = claims.azp {
        if azp != expected_client_id {
            return Err(SiwcError::InvalidIdToken(format!(
                "azp mismatch: expected {expected_client_id:?}, got {azp:?}"
            )));
        }
    }
    if claims.exp.saturating_add(60) <= now_secs {
        return Err(SiwcError::InvalidIdToken("ID token expired".into()));
    }
    if claims.iat == 0 {
        return Err(SiwcError::InvalidIdToken("ID token iat must be positive".into()));
    }
    if claims.sub.trim().is_empty() {
        return Err(SiwcError::InvalidIdToken("ID token sub is empty".into()));
    }
    if let Some(exp_nonce) = expected_nonce {
        match claims.nonce.as_deref() {
            Some(actual) if ct_eq(actual.as_bytes(), exp_nonce.as_bytes()) => {}
            _ => return Err(SiwcError::InvalidIdToken("ID token nonce mismatch".into())),
        }
    }
    Ok(claims)
}

// ---------------------------------------------------------------------------
// SIWC Client: discovery, sign-in, status, sign-out, token_source (C1-C6)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SignInOptions {
    pub account: Option<String>,
    pub callback_timeout: Duration,
}

impl Default for SignInOptions {
    fn default() -> Self {
        Self {
            account: None,
            callback_timeout: DEFAULT_CALLBACK_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SignInResult {
    pub profile_id: String,
    pub account_fingerprint: String,
    pub client_id: String,
    pub plan_usage_enabled: bool,
    pub scopes: Vec<String>,
    pub expires_at_epoch_secs: u64,
    pub stderr_fallback_url: String,
}

#[derive(Debug, Clone)]
pub struct SignOutResult {
    pub account_fingerprint: String,
    pub client_id: String,
    pub remote_revoked: bool,
    pub message: String,
}

#[derive(Clone)]
pub struct SiwcClient {
    store: SiwcStore,
    policy: EndpointPolicy,
    http: reqwest::Client,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl SiwcClient {
    pub fn new(store: SiwcStore, policy: EndpointPolicy) -> Self {
        Self {
            store,
            policy,
            http: build_no_redirect_http_client(),
            clock: Arc::new(now_epoch_secs),
        }
    }

    pub fn from_env() -> Result<Self, SiwcError> {
        let policy = EndpointPolicy::from_env()?;
        let store = SiwcStore::open_default()?;
        Ok(Self::new(store, policy))
    }

    pub fn with_clock<F: Fn() -> u64 + Send + Sync + 'static>(mut self, clock: F) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    pub fn policy(&self) -> &EndpointPolicy {
        &self.policy
    }

    pub fn store(&self) -> &SiwcStore {
        &self.store
    }

    fn run_async<F>(&self, fut: F) -> F::Output
    where
        F: std::future::Future + Send,
        F::Output: Send,
    {
        fn block_on<F>(fut: F) -> F::Output
        where
            F: std::future::Future + Send,
            F::Output: Send,
        {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .expect("siwc tokio runtime");
            rt.block_on(fut)
        }
        if tokio::runtime::Handle::try_current().is_ok() {
            // Already on a tokio runtime thread (e.g. the provider calls the
            // synchronous TokenSource from its async streaming path):
            // block_on here panics with "Cannot start a runtime from
            // within a runtime". Run the future on a short-lived dedicated
            // thread with its own runtime instead; scoped so the future may
            // borrow self. A panic in that thread is resumed on this thread.
            std::thread::scope(|scope| {
                let handle = scope.spawn(move || block_on(fut));
                match handle.join() {
                    Ok(output) => output,
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            })
        } else {
            block_on(fut)
        }
    }

    pub fn discover(&self) -> Result<DiscoveryDocument, SiwcError> {
        if let Some(cached) = discovery_cache()
            .lock()
            .unwrap()
            .get(&self.policy.issuer)
            .cloned()
        {
            self.policy.validate_discovery(&cached)?;
            return Ok(cached);
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.policy.issuer.trim_end_matches('/')
        );
        let (status, body) = self.run_async(async {
            let resp = self
                .http
                .get(&url)
                .send()
                .await
                .map_err(|e| SiwcError::DiscoveryFailed(format!("GET {url} failed: {e}")))?;
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            Ok::<_, SiwcError>((status, body))
        })?;
        if status != 200 {
            return Err(SiwcError::DiscoveryFailed(format!(
                "GET {url} returned HTTP {status}"
            )));
        }
        let doc: DiscoveryDocument = serde_json::from_str(&body)
            .map_err(|e| SiwcError::DiscoveryFailed(format!("invalid discovery JSON: {e}")))?;
        self.policy.validate_discovery(&doc)?;
        discovery_cache()
            .lock()
            .unwrap()
            .insert(self.policy.issuer.clone(), doc.clone());
        Ok(doc)
    }

    fn fetch_jwks(&self, jwks_uri: &str) -> Result<JwksDocument, SiwcError> {
        let (status, body) = self.run_async(async {
            let resp = self.http.get(jwks_uri).send().await.map_err(|e| {
                SiwcError::IdentityVerificationUnavailable(format!("JWKS fetch failed: {e}"))
            })?;
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            Ok::<_, SiwcError>((status, body))
        })?;
        if status != 200 {
            return Err(SiwcError::IdentityVerificationUnavailable(format!(
                "JWKS endpoint returned HTTP {status}"
            )));
        }
        serde_json::from_str(&body).map_err(|e| {
            SiwcError::IdentityVerificationUnavailable(format!("invalid JWKS JSON: {e}"))
        })
    }

    /// Execute interactive OIDC PKCE loopback sign-in (C2 + C3).
    pub fn sign_in<O: BrowserOpener>(
        &self,
        opener: &O,
        opts: SignInOptions,
        stderr_sink: &mut dyn Write,
    ) -> Result<SignInResult, SiwcError> {
        let discovery = self.discover()?;

        // Read host ID and check whether we are reauthorizing an existing/pending client_id.
        let (host_id, reauth_client_id, retained_id_token) = {
            let guard = self.store.lock()?;
            let host_id = self.store.host_id_locked(&guard)?;
            let data = self.store.load()?;
            let existing = if let Some(ref acc) = opts.account {
                self.store.select_registration(&data, Some(acc)).ok()
            } else {
                data.active_profile
                    .as_deref()
                    .and_then(|k| data.registrations.get(k))
                    .filter(|r| r.issuer == self.policy.issuer)
                    .or_else(|| {
                        data.registrations
                            .values()
                            .find(|r| r.issuer == self.policy.issuer)
                    })
            };
            if let Some(reg) = existing {
                (
                    host_id,
                    Some(reg.client_id.clone()),
                    reg.id_token.clone(),
                )
            } else if let Some(pend) = data.pending_registrations.get(&self.policy.issuer) {
                (host_id, Some(pend.client_id.clone()), None)
            } else {
                (host_id, None, None)
            }
        };

        // Start loopback listener on 127.0.0.1 ephemeral port BEFORE opening browser!
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| SiwcError::CallbackFailed(format!("failed binding 127.0.0.1:0: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| SiwcError::CallbackFailed(format!("local_addr failed: {e}")))?
            .port();
        let redirect_uri = format!("http://127.0.0.1:{port}/auth/callback");

        // Fresh state, nonce, PKCE verifier/challenge per attempt.
        let state = random_base64url_32()?;
        let nonce = random_base64url_32()?;
        let code_verifier = random_base64url_32()?;
        let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
        let scope_str = REQUIRED_SCOPES.join(" ");

        let mut auth_url = reqwest::Url::parse(&discovery.authorization_endpoint)
            .map_err(|e| SiwcError::InvalidEndpoint(format!("bad authorization_endpoint: {e}")))?;
        {
            let mut qp = auth_url.query_pairs_mut();
            if let Some(ref cid) = reauth_client_id {
                qp.append_pair("client_id", cid);
                if let Some(ref id_tok) = retained_id_token {
                    qp.append_pair("id_token_hint", id_tok);
                }
            } else {
                qp.append_pair("client_id", DYNAMIC_CLIENT_ID);
                qp.append_pair("agent_name_hint", AGENT_NAME_HINT);
            }
            qp.append_pair("ext_agent_host_id", &host_id);
            qp.append_pair("response_type", "code");
            qp.append_pair("redirect_uri", &redirect_uri);
            qp.append_pair("scope", &scope_str);
            qp.append_pair("resource", &self.policy.api_base_url);
            qp.append_pair("state", &state);
            qp.append_pair("nonce", &nonce);
            qp.append_pair("code_challenge", &code_challenge);
            qp.append_pair("code_challenge_method", "S256");
        }
        let full_auth_url = auth_url.to_string();
        let fallback_url = redact_authorize_url(&full_auth_url);
        let _ = writeln!(
            stderr_sink,
            "Open this URL in your browser to sign in with ChatGPT:\n{fallback_url}"
        );
        let _ = stderr_sink.flush();

        if let Err(e) = opener.open(&full_auth_url) {
            let _ = writeln!(
                stderr_sink,
                "warning: automatic browser launch failed ({e}); use the URL above."
            );
        }

        // Wait for exact /auth/callback hit.
        let cb = wait_for_loopback_callback(
            listener,
            &state,
            reauth_client_id.as_deref(),
            opts.callback_timeout,
        )?;

        // Persist issued client_id immediately as pending registration BEFORE token exchange!
        {
            let guard = self.store.lock()?;
            let mut data = self.store.load()?;
            data.pending_registrations.insert(
                self.policy.issuer.clone(),
                PendingRegistration {
                    issuer: self.policy.issuer.clone(),
                    client_id: cb.client_id.clone(),
                    ext_agent_host_id: host_id.clone(),
                    created_at_epoch_secs: (self.clock)(),
                },
            );
            self.store.save_locked(&guard, &data)?;
        }

        // Exchange authorization code at discovered token_endpoint (no redirects, no client secret).
        let form = [
            ("grant_type", "authorization_code"),
            ("client_id", cb.client_id.as_str()),
            ("code", cb.code.as_str()),
            ("code_verifier", code_verifier.as_str()),
            ("redirect_uri", redirect_uri.as_str()),
            ("resource", self.policy.api_base_url.as_str()),
        ];
        let (status, request_id, resp_body) = self.run_async(async {
            let resp = self
                .http
                .post(&discovery.token_endpoint)
                .form(&form)
                .send()
                .await
                .map_err(|e| SiwcError::TokenExchangeFailed {
                    status: 0,
                    error: Some("network_error".into()),
                    description: Some(e.to_string()),
                    request_id: None,
                })?;
            let status = resp.status().as_u16();
            let request_id = extract_request_id(resp.headers());
            let body = resp.text().await.unwrap_or_default();
            Ok::<_, SiwcError>((status, request_id, body))
        })?;

        if status != 200 {
            let (err_code, desc) = parse_oauth_error(&resp_body);
            if err_code.as_deref() == Some("invalid_client") {
                return Err(SiwcError::InvalidClient(
                    desc.unwrap_or_else(|| "invalid_client during token exchange".into()),
                ));
            }
            if err_code.as_deref().is_some_and(is_invalid_grant_family) {
                return Err(SiwcError::ReauthRequired {
                    client_id: Some(cb.client_id),
                    reason: desc
                        .unwrap_or_else(|| err_code.unwrap_or_else(|| "invalid_grant".into())),
                });
            }
            return Err(SiwcError::TokenExchangeFailed {
                status,
                error: err_code,
                description: desc,
                request_id,
            });
        }

        let validated = validate_token_response(&resp_body, true, None)?;
        let id_token_str = validated.id_token.clone().expect("validated id_token");

        // Fetch JWKS & verify ID token (JWKS outage -> IdentityVerificationUnavailable, preserving pending reg).
        let jwks = self.fetch_jwks(&discovery.jwks_uri)?;
        let now = (self.clock)();
        let claims = verify_id_token(
            &jwks,
            &id_token_str,
            &discovery.issuer,
            &cb.client_id,
            Some(&nonce),
            now,
        )?;

        let fp = account_fingerprint(&claims.sub);
        let plan_usage_enabled = validated.scopes.iter().any(|s| s == PLAN_USAGE_SCOPE);
        let expires_at = now.saturating_add(validated.expires_in);
        let reg = SiwcRegistration {
            profile_id: fp.clone(),
            issuer: discovery.issuer,
            subject: claims.sub,
            account_fingerprint: fp.clone(),
            client_id: cb.client_id.clone(),
            ext_agent_host_id: host_id,
            id_token: Some(id_token_str),
            access_token: Some(validated.access_token),
            refresh_token: validated.refresh_token,
            expires_at_epoch_secs: Some(expires_at),
            earliest_refresh_at_epoch_secs: validated.earliest_refresh_at_epoch_secs,
            scopes: validated.scopes.clone(),
            saved_at_epoch_secs: now,
            status: if plan_usage_enabled {
                RegistrationStatus::Active
            } else {
                RegistrationStatus::PlanUsageDisabled
            },
            pending_refresh: None,
        };

        // Commit registration atomically under lock and clear pending registration.
        {
            let guard = self.store.lock()?;
            let mut data = self.store.load()?;
            data.active_profile = Some(fp.clone());
            data.registrations.insert(fp.clone(), reg);
            data.pending_registrations.remove(&self.policy.issuer);
            self.store.save_locked(&guard, &data)?;
        }

        Ok(SignInResult {
            profile_id: fp.clone(),
            account_fingerprint: fp,
            client_id: cb.client_id,
            plan_usage_enabled,
            scopes: validated.scopes,
            expires_at_epoch_secs: expires_at,
            stderr_fallback_url: fallback_url,
        })
    }

    pub fn status(&self, account: Option<&str>) -> Result<StatusSummary, SiwcError> {
        let _guard = self.store.lock()?;
        let data = self.store.load()?;
        let reg = self.store.select_registration(&data, account)?;
        Ok(StatusSummary {
            profile_id: reg.profile_id.clone(),
            account_fingerprint: reg.account_fingerprint.clone(),
            client_id: reg.client_id.clone(),
            issuer: reg.issuer.clone(),
            scopes: reg.scopes.clone(),
            expires_at_epoch_secs: reg.expires_at_epoch_secs,
            plan_usage_enabled: reg.plan_usage_enabled(),
            status: reg.status,
        })
    }

    /// Sign out: revoke refresh token at discovered `revocation_endpoint` (1 retry on 5xx/network),
    /// clear local tokens while retaining client mapping and host ID, report honestly if unconfirmed (C6).
    pub fn sign_out(&self, account: Option<&str>) -> Result<SignOutResult, SiwcError> {
        let guard = self.store.lock()?;
        let mut data = self.store.load()?;
        let selected_key = self.store.select_registration(&data, account)?.profile_id.clone();
        let reg = data.registrations.get_mut(&selected_key).unwrap();
        if reg.issuer != self.policy.issuer {
            return Err(SiwcError::InvalidEndpoint(format!(
                "registration issuer {:?} does not match active issuer {:?}",
                reg.issuer, self.policy.issuer
            )));
        }
        let refresh_tok = reg
            .pending_refresh
            .as_ref()
            .map(|p| p.refresh_token.clone())
            .or_else(|| reg.refresh_token.clone());
        let client_id = reg.client_id.clone();
        let account_fp = reg.account_fingerprint.clone();

        let mut remote_revoked = true;
        let mut revoke_err_detail: Option<String> = None;
        if let Some(ref rt) = refresh_tok {
            match self.discover() {
                Ok(doc) => {
                    remote_revoked = false;
                    for attempt in 0..2 {
                        let res = self.run_async(async {
                            self.http
                                .post(&doc.revocation_endpoint)
                                .form(&[
                                    ("token", rt.as_str()),
                                    ("token_type_hint", "refresh_token"),
                                    ("client_id", client_id.as_str()),
                                ])
                                .send()
                                .await
                        });
                        match res {
                            Ok(resp) if resp.status().as_u16() == 200 => {
                                remote_revoked = true;
                                revoke_err_detail = None;
                                break;
                            }
                            Ok(resp) if resp.status().is_server_error() && attempt == 0 => {
                                revoke_err_detail =
                                    Some(format!("HTTP {}", resp.status().as_u16()));
                                continue;
                            }
                            Ok(resp) => {
                                revoke_err_detail =
                                    Some(format!("HTTP {}", resp.status().as_u16()));
                                break;
                            }
                            Err(e) if attempt == 0 => {
                                revoke_err_detail = Some(e.to_string());
                                continue;
                            }
                            Err(e) => {
                                revoke_err_detail = Some(e.to_string());
                                break;
                            }
                        }
                    }
                }
                Err(e) => {
                    remote_revoked = false;
                    revoke_err_detail = Some(e.to_string());
                }
            }
        }

        // Always clear local tokens while retaining client_id, subject, fingerprint, and host ID.
        reg.access_token = None;
        reg.refresh_token = None;
        reg.id_token = None;
        reg.expires_at_epoch_secs = None;
        reg.earliest_refresh_at_epoch_secs = None;
        reg.pending_refresh = None;
        reg.status = RegistrationStatus::SignedOut;
        self.store.save_locked(&guard, &data)?;

        let message = if remote_revoked {
            format!(
                "Signed out {account_fp} (client_id={client_id}); remote refresh token revoked and local tokens cleared."
            )
        } else {
            format!(
                "Local tokens cleared for {account_fp} (client_id={client_id}), but remote revocation was unconfirmed ({}). Disconnect vb-agent in ChatGPT Settings if needed.",
                revoke_err_detail.as_deref().unwrap_or("request failed")
            )
        };
        Ok(SignOutResult {
            account_fingerprint: account_fp,
            client_id,
            remote_revoked,
            message,
        })
    }

    /// Validate that a usable SIWC registration exists for inference / catalog listing
    /// and construct a `SiwcTokenSource` (fails closed BEFORE provider construction!).
    pub fn token_source(&self, account: Option<&str>) -> Result<SiwcTokenSource, SiwcError> {
        let _guard = self.store.lock()?;
        let data = self.store.load()?;
        let reg = self.store.select_registration(&data, account)?;
        if reg.issuer != self.policy.issuer {
            return Err(SiwcError::InvalidEndpoint(format!(
                "stored registration issuer {:?} does not match authorized issuer {:?}",
                reg.issuer, self.policy.issuer
            )));
        }
        if matches!(
            reg.status,
            RegistrationStatus::SignedOut | RegistrationStatus::ReauthRequired
        ) {
            return Err(SiwcError::ReauthRequired {
                client_id: Some(reg.client_id.clone()),
                reason: format!("registration status is {}", reg.status.as_str()),
            });
        }
        let has_plan_scope = reg.plan_usage_enabled()
            || reg
                .pending_refresh
                .as_ref()
                .is_some_and(|p| p.scopes.iter().any(|s| s == PLAN_USAGE_SCOPE));
        if !has_plan_scope {
            return Err(SiwcError::PlanUsageDisabled {
                account: reg.account_fingerprint.clone(),
            });
        }
        if reg.access_token.is_none() && reg.pending_refresh.is_none() {
            return Err(SiwcError::ReauthRequired {
                client_id: Some(reg.client_id.clone()),
                reason: "no active access token".into(),
            });
        }
        Ok(SiwcTokenSource {
            client: self.clone(),
            profile_id: reg.profile_id.clone(),
        })
    }
}

pub struct SiwcTokenSource {
    client: SiwcClient,
    profile_id: String,
}

impl std::fmt::Debug for SiwcTokenSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SiwcTokenSource")
            .field("profile_id", &self.profile_id)
            .finish()
    }
}

impl SiwcTokenSource {
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    /// Try to verify & activate an existing `pending_refresh` checkpoint under the held lock.
    fn recover_pending_refresh_locked(
        &self,
        guard: &StoreLockGuard,
        data: &mut StoreData,
        now: u64,
    ) -> Result<(), SiwcError> {
        let Some(cp) = data
            .registrations
            .get(&self.profile_id)
            .and_then(|r| r.pending_refresh.clone())
        else {
            return Ok(());
        };
        let (reg_issuer, reg_subject, reg_client_id, reg_saved_at) = {
            let reg = data.registrations.get(&self.profile_id).unwrap();
            (
                reg.issuer.clone(),
                reg.subject.clone(),
                reg.client_id.clone(),
                reg.saved_at_epoch_secs,
            )
        };
        if cp.client_id != reg_client_id || cp.expected_subject != reg_subject {
            return Err(SiwcError::AccountMismatch {
                expected: account_fingerprint(&reg_subject),
                actual: account_fingerprint(&cp.expected_subject),
            });
        }
        if let Some(ref id_tok) = cp.id_token {
            let doc = self.client.discover().map_err(|e| {
                SiwcError::IdentityVerificationUnavailable(format!(
                    "discovery unavailable during pendingRefresh recovery: {e}"
                ))
            })?;
            let jwks = self.client.fetch_jwks(&doc.jwks_uri)?;
            let claims = verify_id_token(&jwks, id_tok, &reg_issuer, &reg_client_id, None, now)?;
            if claims.sub != reg_subject {
                return Err(SiwcError::AccountMismatch {
                    expected: account_fingerprint(&reg_subject),
                    actual: account_fingerprint(&claims.sub),
                });
            }
        } else if cp.received_at_epoch_secs < reg_saved_at {
            // Checkpoint is older than already-activated credentials; discard stale checkpoint.
            if let Some(reg) = data.registrations.get_mut(&self.profile_id) {
                reg.pending_refresh = None;
            }
            self.client.store.save_locked(guard, data)?;
            return Ok(());
        }

        // Verified (or checkpoint-newer without id_token): atomically activate checkpoint.
        let reg = data.registrations.get_mut(&self.profile_id).unwrap();
        reg.access_token = Some(cp.access_token);
        reg.refresh_token = Some(cp.refresh_token);
        if let Some(id_tok) = cp.id_token {
            reg.id_token = Some(id_tok);
        }
        reg.expires_at_epoch_secs = Some(cp.expires_at_epoch_secs);
        reg.earliest_refresh_at_epoch_secs = cp.earliest_refresh_at_epoch_secs;
        if !cp.scopes.is_empty() {
            reg.scopes = cp.scopes;
        }
        reg.saved_at_epoch_secs = cp.received_at_epoch_secs;
        reg.status = if reg.plan_usage_enabled() {
            RegistrationStatus::Active
        } else {
            RegistrationStatus::PlanUsageDisabled
        };
        reg.pending_refresh = None;
        self.client.store.save_locked(guard, data)
    }
}

impl TokenSource for SiwcTokenSource {
    fn access_token(&self) -> Result<String, SiwcError> {
        // Hold one cross-process OS lock across read -> decision -> POST -> checkpoint -> verify -> activate.
        let guard = self.client.store.lock()?;
        let mut data = self.client.store.load()?;
        if !data.registrations.contains_key(&self.profile_id) {
            return Err(SiwcError::AuthNotConfigured(format!(
                "SIWC registration {:?} no longer exists",
                self.profile_id
            )));
        }
        let now = (self.client.clock)();

        // 1. Recover any interrupted pendingRefresh checkpoint first.
        self.recover_pending_refresh_locked(&guard, &mut data, now)?;

        let reg = data.registrations.get(&self.profile_id).unwrap();
        if reg.issuer != self.client.policy.issuer {
            return Err(SiwcError::InvalidEndpoint(format!(
                "registration issuer {:?} != active issuer {:?}",
                reg.issuer, self.client.policy.issuer
            )));
        }
        if matches!(
            reg.status,
            RegistrationStatus::SignedOut | RegistrationStatus::ReauthRequired
        ) {
            return Err(SiwcError::ReauthRequired {
                client_id: Some(reg.client_id.clone()),
                reason: format!("status is {}", reg.status.as_str()),
            });
        }
        if !reg.plan_usage_enabled() {
            return Err(SiwcError::PlanUsageDisabled {
                account: reg.account_fingerprint.clone(),
            });
        }

        // 2. Check cached token freshness (60s skew + earliest_refresh_at gate).
        if let (Some(ref tok), Some(exp)) = (&reg.access_token, reg.expires_at_epoch_secs) {
            let not_within_skew = exp > now.saturating_add(REFRESH_SKEW_SECS);
            let before_earliest_refresh = exp > now
                && reg
                    .earliest_refresh_at_epoch_secs
                    .is_some_and(|era| now < era);
            if not_within_skew || before_earliest_refresh {
                return Ok(tok.clone());
            }
        }

        // 3. Perform locked refresh POST (double-checked under lock so concurrent processes do 1 POST).
        let client_id = reg.client_id.clone();
        let reg_subject = reg.subject.clone();
        let fallback_scopes = reg.scopes.clone();
        let refresh_token = reg.refresh_token.clone().ok_or_else(|| {
            SiwcError::ReauthRequired {
                client_id: Some(client_id.clone()),
                reason: "missing refresh_token".into(),
            }
        })?;

        let doc = self.client.discover()?;
        let form = [
            ("grant_type", "refresh_token"),
            ("client_id", client_id.as_str()),
            ("refresh_token", refresh_token.as_str()),
            ("resource", self.client.policy.api_base_url.as_str()),
        ];
        let (status, request_id, resp_body) = self.client.run_async(async {
            let resp = self
                .client
                .http
                .post(&doc.token_endpoint)
                .form(&form)
                .send()
                .await
                .map_err(|e| SiwcError::RefreshFailed {
                    status: 0,
                    error: Some("network_error".into()),
                    description: Some(e.to_string()),
                    request_id: None,
                })?;
            let status = resp.status().as_u16();
            let request_id = extract_request_id(resp.headers());
            let body = resp.text().await.unwrap_or_default();
            Ok::<_, SiwcError>((status, request_id, body))
        })?;

        if status != 200 {
            let (err_code, desc) = parse_oauth_error(&resp_body);
            if err_code.as_deref() == Some("invalid_client") {
                return Err(SiwcError::InvalidClient(
                    desc.unwrap_or_else(|| "invalid_client on refresh".into()),
                ));
            }
            if err_code.as_deref().is_some_and(is_invalid_grant_family) {
                // Clear unusable tokens, retain client_id + subject + host ID.
                let reg = data.registrations.get_mut(&self.profile_id).unwrap();
                reg.access_token = None;
                reg.refresh_token = None;
                reg.id_token = None;
                reg.expires_at_epoch_secs = None;
                reg.earliest_refresh_at_epoch_secs = None;
                reg.pending_refresh = None;
                reg.status = RegistrationStatus::ReauthRequired;
                self.client.store.save_locked(&guard, &data)?;
                return Err(SiwcError::ReauthRequired {
                    client_id: Some(client_id),
                    reason: desc
                        .unwrap_or_else(|| err_code.unwrap_or_else(|| "invalid_grant".into())),
                });
            }
            return Err(SiwcError::RefreshFailed {
                status,
                error: err_code,
                description: desc,
                request_id,
            });
        }

        let validated = validate_token_response(&resp_body, false, Some(&fallback_scopes))?;
        let new_refresh = validated.refresh_token.unwrap_or(refresh_token);
        let new_expires_at = now.saturating_add(validated.expires_in);

        // 4. Persist pendingRefresh checkpoint atomically BEFORE ID-token re-verification!
        let checkpoint = PendingRefreshCheckpoint {
            access_token: validated.access_token.clone(),
            refresh_token: new_refresh,
            id_token: validated.id_token.clone(),
            expires_at_epoch_secs: new_expires_at,
            earliest_refresh_at_epoch_secs: validated.earliest_refresh_at_epoch_secs,
            scopes: validated.scopes,
            received_at_epoch_secs: now,
            expected_subject: reg_subject,
            client_id,
        };
        {
            let reg = data.registrations.get_mut(&self.profile_id).unwrap();
            reg.pending_refresh = Some(checkpoint);
            self.client.store.save_locked(&guard, &data)?;
        }

        // 5. Verify & activate the checkpoint atomically (retains checkpoint on mismatch/JWKS outage).
        self.recover_pending_refresh_locked(&guard, &mut data, now)?;

        let reg = data.registrations.get(&self.profile_id).unwrap();
        if !reg.plan_usage_enabled() {
            return Err(SiwcError::PlanUsageDisabled {
                account: reg.account_fingerprint.clone(),
            });
        }
        Ok(reg
            .access_token
            .clone()
            .expect("activated access token present"))
    }
}

// ---------------------------------------------------------------------------
// Loopback callback server (C2)
// ---------------------------------------------------------------------------

struct CallbackOutcome {
    code: String,
    client_id: String,
}

fn wait_for_loopback_callback(
    listener: TcpListener,
    expected_state: &str,
    expected_reauth_client_id: Option<&str>,
    timeout: Duration,
) -> Result<CallbackOutcome, SiwcError> {
    let _ = listener.set_nonblocking(true);
    let deadline = Instant::now() + timeout;
    loop {
        if Instant::now() >= deadline {
            return Err(SiwcError::CallbackTimeout);
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let first_line = raw.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                let Ok(parsed) = reqwest::Url::parse(&format!("http://127.0.0.1{target}")) else {
                    send_html(&mut stream, 400, "Bad Request", "Malformed callback request.");
                    continue;
                };
                if method != "GET" || parsed.path() != "/auth/callback" {
                    send_html(&mut stream, 404, "Not Found", "Not found.");
                    continue;
                }
                let params: HashMap<String, String> = parsed
                    .query_pairs()
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();

                // 1. Validate state FIRST before inspecting anything else.
                match params.get("state") {
                    Some(st) if ct_eq(st.as_bytes(), expected_state.as_bytes()) => {}
                    _ => {
                        send_html(&mut stream, 400, "Bad Request", "Invalid authorization state.");
                        return Err(SiwcError::StateMismatch);
                    }
                }

                // 2. Check error param (incl. access_denied) before any token exchange.
                if let Some(err) = params.get("error") {
                    let desc = params.get("error_description").cloned();
                    send_html(
                        &mut stream,
                        400,
                        "Authorization Failed",
                        "Authorization was denied or cancelled. You may close this tab.",
                    );
                    return Err(SiwcError::AuthorizationDenied {
                        error: err.clone(),
                        description: desc,
                    });
                }

                // 3. Validate code and issued client_id.
                let code = match params.get("code").filter(|c| !c.trim().is_empty()) {
                    Some(c) => c.clone(),
                    None => {
                        send_html(&mut stream, 400, "Bad Request", "Missing authorization code.");
                        return Err(SiwcError::CallbackFailed(
                            "callback missing authorization code".into(),
                        ));
                    }
                };
                let returned_cid = params
                    .get("client_id")
                    .filter(|c| !c.trim().is_empty())
                    .cloned();
                let issued_cid = match (expected_reauth_client_id, returned_cid) {
                    (Some(exp), Some(actual)) if actual != exp => {
                        send_html(&mut stream, 400, "Bad Request", "Client ID mismatch.");
                        return Err(SiwcError::ClientIdMismatch {
                            expected: exp.to_string(),
                            actual,
                        });
                    }
                    (Some(exp), _) => exp.to_string(),
                    (None, Some(actual)) if actual != DYNAMIC_CLIENT_ID => actual,
                    (None, _) => {
                        send_html(&mut stream, 400, "Bad Request", "Missing issued client_id.");
                        return Err(SiwcError::CallbackFailed(
                            "first registration callback missing valid issued client_id".into(),
                        ));
                    }
                };

                send_html(
                    &mut stream,
                    200,
                    "OK",
                    "Sign in with ChatGPT complete. You may close this browser tab.",
                );
                return Ok(CallbackOutcome {
                    code,
                    client_id: issued_cid,
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                return Err(SiwcError::CallbackFailed(format!(
                    "loopback accept error: {e}"
                )));
            }
        }
    }
}

fn send_html(stream: &mut std::net::TcpStream, status: u16, reason: &str, body_text: &str) {
    let html = format!("<!doctype html><html><body><p>{body_text}</p></body></html>");
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
        html.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

// ---------------------------------------------------------------------------
// SIWC API & Responses streaming error classification (C8, C10)
// ---------------------------------------------------------------------------

pub fn extract_request_id(headers: &reqwest::header::HeaderMap) -> Option<String> {
    headers
        .get("x-request-id")
        .or_else(|| headers.get("openai-request-id"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn bounded_excerpt(s: &str) -> String {
    s.chars().take(400).collect()
}

pub fn classify_siwc_api_error(
    status: u16,
    body: &str,
    request_id: Option<String>,
) -> SiwcError {
    match serde_json::from_str::<Value>(body) {
        Ok(v) => {
            if let Some(err_obj) = v.get("error").filter(|e| e.is_object()) {
                return classify_error_fields(
                    status,
                    err_obj.get("code").and_then(Value::as_str),
                    err_obj.get("param").and_then(Value::as_str),
                    err_obj
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or_else(|| body.trim()),
                    request_id,
                    "standard_error_object",
                );
            }
            // Direct-admission non-standard JSON body (e.g. {"code": "...", "detail": "..."}).
            let code = v
                .get("code")
                .and_then(Value::as_str)
                .or_else(|| v.get("error").and_then(Value::as_str));
            let param = v.get("param").and_then(Value::as_str);
            let msg = v
                .get("message")
                .or_else(|| v.get("detail"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| bounded_excerpt(body));
            classify_error_fields(status, code, param, &msg, request_id, "nonstandard_json")
        }
        Err(_) => classify_error_fields(
            status,
            None,
            None,
            &bounded_excerpt(body),
            request_id,
            "plain_text",
        ),
    }
}

pub fn classify_responses_failed_event(
    error_obj: Option<&Value>,
    request_id: Option<String>,
) -> SiwcError {
    let Some(obj) = error_obj.filter(|v| v.is_object()) else {
        return SiwcError::ResponsesFailed {
            status: 200,
            code: None,
            message: error_obj
                .map(|v| bounded_excerpt(&v.to_string()))
                .unwrap_or_else(|| "response.failed with empty error".into()),
            request_id,
            body_shape: "sse_response_failed".into(),
        };
    };
    let code = obj.get("code").and_then(Value::as_str);
    let param = obj.get("param").and_then(Value::as_str);
    let message = obj
        .get("message")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| bounded_excerpt(&obj.to_string()));
    classify_error_fields(200, code, param, &message, request_id, "sse_response_failed")
}

fn classify_error_fields(
    status: u16,
    code: Option<&str>,
    param: Option<&str>,
    message: &str,
    request_id: Option<String>,
    body_shape: &str,
) -> SiwcError {
    let msg = bounded_excerpt(message);
    let shape = body_shape.to_string();
    match code {
        Some("subscription_sharing_usage_limit_exceeded") => SiwcError::UsageLimitExceeded {
            status,
            code: "subscription_sharing_usage_limit_exceeded".into(),
            message: msg,
            request_id,
            body_shape: shape,
        },
        Some("subscription_sharing_usage_unavailable") => SiwcError::UsageUnavailable {
            status,
            code: "subscription_sharing_usage_unavailable".into(),
            message: msg,
            request_id,
            body_shape: shape,
        },
        Some("subscription_sharing_user_not_eligible") => SiwcError::UserNotEligible {
            status,
            code: "subscription_sharing_user_not_eligible".into(),
            message: msg,
            request_id,
            body_shape: shape,
        },
        Some("subscription_sharing_unsupported_capability") => SiwcError::UnsupportedCapability {
            status,
            code: "subscription_sharing_unsupported_capability".into(),
            param: param.map(str::to_string),
            message: msg,
            request_id,
            body_shape: shape,
        },
        Some("subscription_sharing_route_not_supported") => SiwcError::RouteNotSupported {
            status,
            code: "subscription_sharing_route_not_supported".into(),
            message: msg,
            request_id,
            body_shape: shape,
        },
        Some("subscription_sharing_invalid_user") => SiwcError::InvalidUser {
            status,
            code: "subscription_sharing_invalid_user".into(),
            message: msg,
            request_id,
            body_shape: shape,
        },
        Some(c) if c.starts_with("chatpass_v2_") => SiwcError::ChatPassError {
            status,
            code: c.to_string(),
            message: msg,
            request_id,
            body_shape: shape,
        },
        other => {
            if status == 429 && other.is_none() {
                SiwcError::UsageLimitExceeded {
                    status,
                    code: "http_429".into(),
                    message: msg,
                    request_id,
                    body_shape: shape,
                }
            } else if status == 503 && other.is_none() {
                SiwcError::UsageUnavailable {
                    status,
                    code: "http_503".into(),
                    message: msg,
                    request_id,
                    body_shape: shape,
                }
            } else {
                SiwcError::ResponsesFailed {
                    status,
                    code: other.map(str::to_string),
                    message: msg,
                    request_id,
                    body_shape: shape,
                }
            }
        }
    }
}
