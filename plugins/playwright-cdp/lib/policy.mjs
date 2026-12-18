import dns from 'node:dns';
import net from 'node:net';

export const BUILTIN_IMDS_HOSTNAMES = Object.freeze([
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.internal',
  'instance-data',
  'instance-data.ec2.internal',
]);

export const QUALIFICATION_CAP_ENV = 'VB_AGENT_W4_QUALIFICATION_MAX_REQUESTS_TOTAL';
export const QUALIFICATION_CAP_REASON = 'qualification_request_cap_reached';
export const QUALIFICATION_CAP_MIN = 1;
export const QUALIFICATION_CAP_MAX = 15;

export function parseQualificationRequestCap(env = process.env) {
  if (!env || typeof env !== 'object') {
    return { ok: true, cap: null };
  }
  const raw = env[QUALIFICATION_CAP_ENV];
  if (raw === undefined) {
    return { ok: true, cap: null };
  }
  if (typeof raw !== 'string') {
    return {
      ok: false,
      error: `${QUALIFICATION_CAP_ENV} must be an integer in ${QUALIFICATION_CAP_MIN}..=${QUALIFICATION_CAP_MAX}`,
    };
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return {
      ok: false,
      error: `malformed ${QUALIFICATION_CAP_ENV}=${JSON.stringify(raw)}: expected integer in ${QUALIFICATION_CAP_MIN}..=${QUALIFICATION_CAP_MAX}`,
    };
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < QUALIFICATION_CAP_MIN || parsed > QUALIFICATION_CAP_MAX) {
    return {
      ok: false,
      error: `out-of-range ${QUALIFICATION_CAP_ENV}=${JSON.stringify(raw)}: expected integer in ${QUALIFICATION_CAP_MIN}..=${QUALIFICATION_CAP_MAX}`,
    };
  }
  return { ok: true, cap: parsed };
}

export function validateLoopbackAttachCdpUrl(raw) {
  if (typeof raw !== 'string' || !raw.trim() || hasControlChars(raw)) {
    return { ok: false, error: 'attach_cdp_url must be a non-empty loopback http:// or ws:// URL' };
  }
  const trimmed = raw.trim();
  const schemeSep = trimmed.indexOf('://');
  if (schemeSep <= 0) {
    return { ok: false, error: 'attach_cdp_url must include scheme http:// or ws://' };
  }
  const authority = trimmed.slice(schemeSep + 3).split(/[/?#]/, 1)[0] || '';
  if (authority.includes('\\') || authority.includes('@')) {
    return { ok: false, error: 'attach_cdp_url must not contain userinfo or ambiguous authority' };
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: `malformed attach_cdp_url: ${JSON.stringify(raw)}` };
  }
  const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
  if (scheme !== 'http' && scheme !== 'ws') {
    return { ok: false, error: `attach_cdp_url scheme ${JSON.stringify(scheme)} must be http or ws` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'attach_cdp_url must not contain userinfo' };
  }
  const hostNorm = stripBrackets(parsed.hostname);
  if (hostNorm !== '127.0.0.1' && hostNorm !== '::1' && hostNorm !== 'localhost') {
    return {
      ok: false,
      error: `attach_cdp_url host ${JSON.stringify(parsed.hostname)} must be loopback (127.0.0.1, [::1], or localhost)`,
    };
  }
  return { ok: true, url: trimmed };
}

export const SUPPORTED_W4_REQUEST_TYPES = Object.freeze([
  'document',
  'redirect',
  'subresource',
  'xhr_fetch',
  'form_post',
  'websocket_handshake',
]);

const SUBRESOURCE_CDP_TYPES = new Set([
  'Stylesheet',
  'Image',
  'Media',
  'Font',
  'Script',
  'TextTrack',
  'Manifest',
  'SignedExchange',
  'Ping',
  'CSPViolationReport',
  'Preflight',
  'Other',
  'Subresource',
  'FedCM',
]);

const XHR_FETCH_CDP_TYPES = new Set(['XHR', 'Fetch', 'EventSource']);

function hasControlChars(str) {
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c <= 0x1f || c === 0x7f) return true;
  }
  return false;
}

function stripBrackets(host) {
  let h = String(host || '').trim().toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) {
    h = h.slice(1, -1);
  }
  while (h.endsWith('.')) {
    h = h.slice(0, -1);
  }
  return h;
}

function parseIpv4(ipStr) {
  const s = stripBrackets(ipStr);
  if (net.isIPv4(s) === false) return null;
  const parts = s.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return parts;
}

function parseIpv6Segments(ipStr) {
  let s = stripBrackets(ipStr);
  const zoneIdx = s.indexOf('%');
  if (zoneIdx !== -1) s = s.slice(0, zoneIdx);
  if (!net.isIPv6(s)) return null;

  // Handle dotted-quad tail like ::ffff:169.254.169.254
  const lastColon = s.lastIndexOf(':');
  if (lastColon !== -1 && s.slice(lastColon + 1).includes('.')) {
    const v4 = parseIpv4(s.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    s = `${s.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && left.length !== 8) return null;
  if (missing < 0) return null;

  const full = [
    ...left,
    ...new Array(halves.length === 2 ? missing : 0).fill('0'),
    ...right,
  ];
  if (full.length !== 8) return null;
  const segs = full.map((h) => Number.parseInt(h, 16));
  if (segs.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff)) return null;
  return segs;
}

function extractEmbeddedIpv4FromV6(segs) {
  // IPv4-mapped ::ffff:a.b.c.d
  if (
    segs[0] === 0 &&
    segs[1] === 0 &&
    segs[2] === 0 &&
    segs[3] === 0 &&
    segs[4] === 0 &&
    segs[5] === 0xffff
  ) {
    return [segs[6] >> 8, segs[6] & 0xff, segs[7] >> 8, segs[7] & 0xff];
  }
  // IPv4-compatible ::a.b.c.d (excluding :: and ::1)
  if (
    segs[0] === 0 &&
    segs[1] === 0 &&
    segs[2] === 0 &&
    segs[3] === 0 &&
    segs[4] === 0 &&
    segs[5] === 0 &&
    !(segs[6] === 0 && segs[7] <= 1)
  ) {
    return [segs[6] >> 8, segs[6] & 0xff, segs[7] >> 8, segs[7] & 0xff];
  }
  // NAT64 64:ff9b::/96 and 64:ff9b:1::/48
  if (
    (segs[0] === 0x0064 && segs[1] === 0xff9b && segs[2] === 0 && segs[3] === 0 && segs[4] === 0 && segs[5] === 0) ||
    (segs[0] === 0x0064 && segs[1] === 0xff9b && segs[2] === 0x0001)
  ) {
    return [segs[6] >> 8, segs[6] & 0xff, segs[7] >> 8, segs[7] & 0xff];
  }
  // 6to4 2002:AABB:CCDD::/48
  if (segs[0] === 0x2002) {
    return [segs[1] >> 8, segs[1] & 0xff, segs[2] >> 8, segs[2] & 0xff];
  }
  // Teredo 2001:0000::/32 (client IPv4 bitwise-inverted in last 32 bits)
  if (segs[0] === 0x2001 && segs[1] === 0x0000) {
    return [
      (~(segs[6] >> 8)) & 0xff,
      (~segs[6]) & 0xff,
      (~(segs[7] >> 8)) & 0xff,
      (~segs[7]) & 0xff,
    ];
  }
  return null;
}

function isV4ImdsOrLinkLocal(o) {
  if (o[0] === 169 && o[1] === 254) return true;
  if (o[0] === 100 && o[1] === 100 && o[2] === 100 && o[3] === 200) return true;
  return false;
}

function isV4NonGlobal(o) {
  return (
    o[0] === 0 ||
    o[0] === 10 ||
    (o[0] === 100 && (o[1] & 0xc0) === 64) ||
    o[0] === 127 ||
    (o[0] === 169 && o[1] === 254) ||
    (o[0] === 172 && (o[1] & 0xf0) === 16) ||
    (o[0] === 192 && o[1] === 0 && o[2] === 0) ||
    (o[0] === 192 && o[1] === 0 && o[2] === 2) ||
    (o[0] === 192 && o[1] === 168) ||
    (o[0] === 198 && (o[1] & 0xfe) === 18) ||
    (o[0] === 198 && o[1] === 51 && o[2] === 100) ||
    (o[0] === 203 && o[1] === 0 && o[2] === 113) ||
    o[0] >= 224
  );
}

export function isImdsHostname(host, extraImdsHosts = []) {
  const norm = stripBrackets(host);
  if (!norm) return false;
  if (BUILTIN_IMDS_HOSTNAMES.includes(norm)) return true;
  for (const h of extraImdsHosts) {
    if (stripBrackets(h) === norm) return true;
  }
  return false;
}

export function isImdsOrLinkLocal(ipStr) {
  const v4 = parseIpv4(ipStr);
  if (v4) return isV4ImdsOrLinkLocal(v4);
  const segs = parseIpv6Segments(ipStr);
  if (!segs) return false;
  // AWS IPv6 IMDS fd00:ec2::254
  if (
    segs[0] === 0xfd00 &&
    segs[1] === 0x0ec2 &&
    segs[2] === 0 &&
    segs[3] === 0 &&
    segs[4] === 0 &&
    segs[5] === 0 &&
    segs[6] === 0 &&
    segs[7] === 0x0254
  ) {
    return true;
  }
  // Link-local fe80::/10
  if ((segs[0] & 0xffc0) === 0xfe80) return true;
  const embedded = extractEmbeddedIpv4FromV6(segs);
  if (embedded && isV4ImdsOrLinkLocal(embedded)) return true;
  return false;
}

export function isNonGlobalIp(ipStr) {
  const v4 = parseIpv4(ipStr);
  if (v4) return isV4NonGlobal(v4);
  const segs = parseIpv6Segments(ipStr);
  if (!segs) return true; // Fail closed on unparseable IP
  const allZero = segs.every((s) => s === 0);
  const isLoopback =
    segs[0] === 0 &&
    segs[1] === 0 &&
    segs[2] === 0 &&
    segs[3] === 0 &&
    segs[4] === 0 &&
    segs[5] === 0 &&
    segs[6] === 0 &&
    segs[7] === 1;
  const isMulticast = (segs[0] & 0xff00) === 0xff00;
  if (allZero || isLoopback || isMulticast) return true;
  // ULA fc00::/7
  if ((segs[0] & 0xfe00) === 0xfc00) return true;
  // Link-local fe80::/10
  if ((segs[0] & 0xffc0) === 0xfe80) return true;
  // Site-local fec0::/10
  if ((segs[0] & 0xffc0) === 0xfec0) return true;
  // Discard-only 100::/64
  if (segs[0] === 0x0100 && segs[1] === 0 && segs[2] === 0 && segs[3] === 0) return true;
  // Documentation 2001:db8::/32
  if (segs[0] === 0x2001 && segs[1] === 0x0db8) return true;
  const embedded = extractEmbeddedIpv4FromV6(segs);
  if (embedded && isV4NonGlobal(embedded)) return true;
  return false;
}

export function domainMatchesRule(host, port, rule) {
  if (typeof host !== 'string' || typeof rule !== 'string') return false;
  const hostNorm = stripBrackets(host);
  const ruleNorm = rule.trim().toLowerCase();
  if (!hostNorm || !ruleNorm) return false;

  let ruleHost = ruleNorm;
  let rulePort = null;

  if (ruleNorm.startsWith('[')) {
    const closeIdx = ruleNorm.indexOf(']');
    if (closeIdx === -1) return false;
    ruleHost = ruleNorm.slice(1, closeIdx);
    const rest = ruleNorm.slice(closeIdx + 1);
    if (rest.startsWith(':')) {
      const p = Number(rest.slice(1));
      if (!Number.isInteger(p) || p < 1 || p > 65535) return false;
      rulePort = p;
    } else if (rest.length > 0) {
      return false;
    }
  } else {
    const colonIdx = ruleNorm.lastIndexOf(':');
    if (colonIdx !== -1 && ruleNorm.indexOf(':') === colonIdx) {
      const pStr = ruleNorm.slice(colonIdx + 1);
      if (/^\d+$/.test(pStr)) {
        const p = Number(pStr);
        if (p >= 1 && p <= 65535) {
          ruleHost = ruleNorm.slice(0, colonIdx);
          rulePort = p;
        }
      }
    }
  }

  if (rulePort !== null && port !== rulePort) {
    return false;
  }

  ruleHost = stripBrackets(ruleHost);
  if (!ruleHost) return false;

  if (ruleHost.startsWith('*.')) {
    const suffix = ruleHost.slice(2);
    if (!suffix) return false;
    return (
      hostNorm.length > suffix.length + 1 &&
      hostNorm.endsWith(suffix) &&
      hostNorm[hostNorm.length - suffix.length - 1] === '.'
    );
  }
  return hostNorm === ruleHost;
}

function normalizeOriginFromUrl(parsed, schemeOverride) {
  const scheme = schemeOverride || parsed.protocol.replace(/:$/, '').toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') return null;
  const defaultPort = scheme === 'http' ? 80 : 443;
  const port = parsed.port ? Number(parsed.port) : defaultPort;
  const host = parsed.hostname.toLowerCase();
  const formattedHost = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
  return port === defaultPort
    ? `${scheme}://${formattedHost}`
    : `${scheme}://${formattedHost}:${port}`;
}

export function validateInitPolicy(params) {
  if (!params || typeof params !== 'object') {
    return { ok: false, error: 'init params missing' };
  }
  const pol = params.policy;
  if (!pol || typeof pol !== 'object' || Array.isArray(pol)) {
    return { ok: false, error: 'init params.policy must be an object' };
  }
  if (pol.egress_mode !== 'allowlist_only' && pol.egress_mode !== 'public_internet') {
    return {
      ok: false,
      error: `unknown or missing policy.egress_mode: ${JSON.stringify(pol.egress_mode)}`,
    };
  }
  const isStringArray = (v) => Array.isArray(v) && v.every((s) => typeof s === 'string');
  if (!isStringArray(pol.browser_allow)) {
    return { ok: false, error: 'policy.browser_allow must be an array of strings' };
  }
  if (!isStringArray(pol.browser_deny)) {
    return { ok: false, error: 'policy.browser_deny must be an array of strings' };
  }
  if (typeof pol.allow_private_urls !== 'boolean') {
    return { ok: false, error: 'policy.allow_private_urls must be a boolean' };
  }
  const imdsHosts = pol.imds_blocked_hosts === undefined ? [] : pol.imds_blocked_hosts;
  if (!isStringArray(imdsHosts)) {
    return { ok: false, error: 'policy.imds_blocked_hosts must be an array of strings' };
  }

  const rawOrigins = params.profile?.allowed_origins ?? [];
  if (!isStringArray(rawOrigins)) {
    return { ok: false, error: 'profile.allowed_origins must be an array of strings' };
  }
  const normalizedOrigins = [];
  for (const o of rawOrigins) {
    try {
      const parsed = new URL(o);
      const norm = normalizeOriginFromUrl(parsed);
      if (!norm) return { ok: false, error: `invalid allowed_origin: ${o}` };
      normalizedOrigins.push(norm);
    } catch {
      return { ok: false, error: `malformed allowed_origin: ${o}` };
    }
  }

  const probeMode = Boolean(params.probe_mode);
  return {
    ok: true,
    policy: {
      egress_mode: pol.egress_mode,
      browser_allow: [...pol.browser_allow],
      browser_deny: [...pol.browser_deny],
      allow_private_urls: pol.allow_private_urls,
      imds_blocked_hosts: [...imdsHosts],
      allowed_origins: normalizedOrigins,
      probe_mode: probeMode,
    },
  };
}

export function classifyCdpRequestType(event) {
  if (!event || typeof event !== 'object') {
    return { ok: false, reason: 'missing_request_event' };
  }
  const req = event.request;
  if (!req || typeof req.url !== 'string' || !req.url.trim()) {
    return { ok: false, reason: 'missing_request_url' };
  }
  const rtype = event.resourceType;
  if (typeof rtype !== 'string' || !rtype.trim()) {
    return { ok: false, reason: 'unknown_resource_type' };
  }
  if (event.redirectedRequestId) {
    return { ok: true, type: 'redirect' };
  }
  const method = typeof req.method === 'string' ? req.method.toUpperCase() : 'GET';
  if (rtype === 'Document') {
    return { ok: true, type: method === 'POST' ? 'form_post' : 'document' };
  }
  if (XHR_FETCH_CDP_TYPES.has(rtype)) {
    return { ok: true, type: 'xhr_fetch' };
  }
  if (rtype === 'WebSocket') {
    return { ok: true, type: 'websocket_handshake' };
  }
  if (SUBRESOURCE_CDP_TYPES.has(rtype)) {
    return { ok: true, type: 'subresource' };
  }
  return { ok: false, reason: `unsupported_resource_type:${rtype}` };
}

export function sanitizeUrlForTelemetry(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return '<redacted-invalid-url>';
  }
  try {
    const u = new URL(rawUrl);
    if (u.username || u.password) {
      u.username = '***';
      u.password = '';
    }
    if (u.search) {
      u.search = '?REDACTED';
    }
    if (u.hash) {
      u.hash = '#REDACTED';
    }
    return u.toString();
  } catch {
    return '<redacted-invalid-url>';
  }
}

async function defaultDnsLookup(host) {
  return dns.promises.lookup(host, { all: true });
}

export async function evaluateRequestPolicy(
  urlStr,
  requestType,
  policy,
  dnsLookup = defaultDnsLookup
) {
  // Fail closed on missing or invalid policy object
  if (
    !policy ||
    typeof policy !== 'object' ||
    (policy.egress_mode !== 'allowlist_only' && policy.egress_mode !== 'public_internet') ||
    !Array.isArray(policy.browser_allow) ||
    !Array.isArray(policy.browser_deny) ||
    typeof policy.allow_private_urls !== 'boolean'
  ) {
    return { allowed: false, reason: 'invalid_policy', errorCode: 'policy_denied' };
  }

  if (policy.probe_mode) {
    return { allowed: false, reason: 'probe_mode_network_denied', errorCode: 'policy_denied' };
  }

  if (typeof requestType !== 'string' || !SUPPORTED_W4_REQUEST_TYPES.includes(requestType)) {
    return { allowed: false, reason: 'unknown_request_type', errorCode: 'policy_denied' };
  }

  if (typeof urlStr !== 'string' || !urlStr.trim() || hasControlChars(urlStr)) {
    return { allowed: false, reason: 'invalid_url', errorCode: 'invalid_args' };
  }

  const trimmed = urlStr.trim();
  const schemeSep = trimmed.indexOf('://');
  if (schemeSep > 0) {
    const afterScheme = trimmed.slice(schemeSep + 3);
    const authority = afterScheme.split(/[/?#]/, 1)[0] || '';
    if (authority.includes('\\') || authority.includes('@')) {
      return { allowed: false, reason: 'ambiguous_authority', errorCode: 'invalid_args' };
    }
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { allowed: false, reason: 'invalid_url', errorCode: 'invalid_args' };
  }

  if (parsed.username || parsed.password) {
    return { allowed: false, reason: 'url_userinfo_prohibited', errorCode: 'invalid_args' };
  }

  const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
  let mappedHttpScheme;
  if (requestType === 'websocket_handshake') {
    if (scheme !== 'ws' && scheme !== 'wss') {
      return { allowed: false, reason: 'disallowed_scheme', errorCode: 'policy_denied' };
    }
    mappedHttpScheme = scheme === 'wss' ? 'https' : 'http';
  } else {
    if (scheme !== 'http' && scheme !== 'https') {
      return { allowed: false, reason: 'disallowed_scheme', errorCode: 'policy_denied' };
    }
    mappedHttpScheme = scheme;
  }

  const hostNorm = stripBrackets(parsed.hostname);
  if (!hostNorm) {
    return { allowed: false, reason: 'missing_host', errorCode: 'invalid_args' };
  }

  const defaultPort = mappedHttpScheme === 'https' ? 443 : 80;
  const port = parsed.port ? Number(parsed.port) : defaultPort;

  // 1. Unconditional IMDS floor (hostname & IP literal)
  if (isImdsHostname(hostNorm, policy.imds_blocked_hosts || [])) {
    return { allowed: false, reason: 'imds_blocked', errorCode: 'ssrf_blocked' };
  }
  const ipKind = net.isIP(hostNorm);
  if (ipKind !== 0 && isImdsOrLinkLocal(hostNorm)) {
    return { allowed: false, reason: 'imds_blocked', errorCode: 'ssrf_blocked' };
  }

  // 2. browser_deny takes precedence over browser_allow
  for (const rule of policy.browser_deny) {
    if (domainMatchesRule(hostNorm, port, rule)) {
      return { allowed: false, reason: 'in_browser_deny', errorCode: 'policy_denied' };
    }
  }

  // 3. egress_mode == allowlist_only requires browser_allow match
  if (policy.egress_mode === 'allowlist_only') {
    const matched = policy.browser_allow.some((rule) => domainMatchesRule(hostNorm, port, rule));
    if (!matched) {
      return { allowed: false, reason: 'not_in_allowlist', errorCode: 'policy_denied' };
    }
  }

  // 4. profile.allowed_origins (intersection when non-empty)
  if (Array.isArray(policy.allowed_origins) && policy.allowed_origins.length > 0) {
    const origin = normalizeOriginFromUrl(parsed, mappedHttpScheme);
    if (!origin || !policy.allowed_origins.includes(origin)) {
      return { allowed: false, reason: 'not_in_allowed_origins', errorCode: 'policy_denied' };
    }
  }

  // 5. Private / non-global IP & DNS resolution SSRF check
  if (ipKind !== 0) {
    if (!policy.allow_private_urls && isNonGlobalIp(hostNorm)) {
      return { allowed: false, reason: 'private_ip_blocked', errorCode: 'ssrf_blocked' };
    }
    return { allowed: true, reason: null, errorCode: null };
  }

  if (!policy.allow_private_urls && (hostNorm === 'localhost' || hostNorm.endsWith('.localhost'))) {
    return { allowed: false, reason: 'private_ip_blocked', errorCode: 'ssrf_blocked' };
  }

  let resolved;
  try {
    resolved = await dnsLookup(hostNorm);
  } catch {
    return { allowed: false, reason: 'dns_resolution_failed', errorCode: 'policy_denied' };
  }
  if (!Array.isArray(resolved) || resolved.length === 0) {
    return { allowed: false, reason: 'dns_no_addresses', errorCode: 'policy_denied' };
  }
  for (const entry of resolved) {
    const addr = typeof entry === 'string' ? entry : entry?.address;
    if (!addr || net.isIP(stripBrackets(addr)) === 0) {
      return { allowed: false, reason: 'dns_invalid_address', errorCode: 'ssrf_blocked' };
    }
    if (isImdsOrLinkLocal(addr)) {
      return { allowed: false, reason: 'imds_blocked', errorCode: 'ssrf_blocked' };
    }
    if (!policy.allow_private_urls && isNonGlobalIp(addr)) {
      return { allowed: false, reason: 'private_ip_blocked', errorCode: 'ssrf_blocked' };
    }
  }

  return { allowed: true, reason: null, errorCode: null };
}

function emptyByType() {
  return {
    document: 0,
    redirect: 0,
    subresource: 0,
    xhr_fetch: 0,
    form_post: 0,
    websocket_handshake: 0,
  };
}

export class NetworkTelemetryTracker {
  constructor() {
    this._seenIds = new Set();
    this._delta = this._newBucket();
    this._total = this._newBucket();
  }

  _newBucket() {
    return {
      by_type: emptyByType(),
      blocked_by_policy: 0,
      blocked_samples: [],
    };
  }

  record({ requestId, type, allowed, url, reason }) {
    if (requestId) {
      if (this._seenIds.has(requestId)) {
        return false;
      }
      this._seenIds.add(requestId);
      // Bound seen-id memory for very long sessions while keeping recent dedup exact
      if (this._seenIds.size > 10_000) {
        const first = this._seenIds.values().next().value;
        this._seenIds.delete(first);
      }
    }

    const bucketType = SUPPORTED_W4_REQUEST_TYPES.includes(type) ? type : 'subresource';
    this._delta.by_type[bucketType] += 1;
    this._total.by_type[bucketType] += 1;

    if (!allowed) {
      this._delta.blocked_by_policy += 1;
      this._total.blocked_by_policy += 1;
      const sample = {
        url: sanitizeUrlForTelemetry(url),
        resource_type: bucketType,
        reason: String(reason || 'policy_denied'),
      };
      const pushSample = (arr) => {
        if (arr.length < 16) {
          arr.push(sample);
        } else if (
          sample.reason === QUALIFICATION_CAP_REASON &&
          !arr.some((s) => s.reason === QUALIFICATION_CAP_REASON)
        ) {
          arr[arr.length - 1] = sample;
        }
      };
      pushSample(this._delta.blocked_samples);
      pushSample(this._total.blocked_samples);
    }
    return true;
  }

  _format(bucket) {
    const bt = bucket.by_type;
    const total =
      bt.document +
      bt.redirect +
      bt.subresource +
      bt.xhr_fetch +
      bt.form_post +
      bt.websocket_handshake;
    return {
      telemetry_available: true,
      requests_total: total,
      by_type: { ...bt },
      blocked_by_policy: bucket.blocked_by_policy,
      blocked_samples: bucket.blocked_samples.map((s) => ({ ...s })),
    };
  }

  drainDelta() {
    const out = this._format(this._delta);
    this._delta = this._newBucket();
    return out;
  }

  cumulative() {
    return this._format(this._total);
  }
}
