import test from 'node:test';
import assert from 'node:assert/strict';

import {
  validateInitPolicy,
  domainMatchesRule,
  isImdsHostname,
  isImdsOrLinkLocal,
  isNonGlobalIp,
  sanitizeUrlForTelemetry,
  classifyCdpRequestType,
  evaluateRequestPolicy,
  NetworkTelemetryTracker,
  parseQualificationRequestCap,
  validateLoopbackAttachCdpUrl,
  QUALIFICATION_CAP_ENV,
  QUALIFICATION_CAP_REASON,
} from '../lib/policy.mjs';

const PUBLIC_DNS = async (host) => {
  if (host === 'docs.example.com' || host === 'sub.example.com' || host === 'example.com') {
    return [{ address: '93.184.216.34', family: 4 }];
  }
  if (host === 'rebind-private.example.com') {
    return [{ address: '10.0.0.5', family: 4 }];
  }
  if (host === 'rebind-imds.example.com') {
    return [{ address: '169.254.169.254', family: 4 }];
  }
  throw new Error(`ENOTFOUND ${host}`);
};

test('domainMatchesRule matches exact, wildcard subdomain, and explicit host:port rules', () => {
  assert.equal(domainMatchesRule('docs.example.com', 443, 'docs.example.com'), true);
  assert.equal(domainMatchesRule('DOCS.EXAMPLE.COM.', 443, 'docs.example.com'), true);
  assert.equal(domainMatchesRule('sub.example.com', 443, '*.example.com'), true);
  assert.equal(domainMatchesRule('example.com', 443, '*.example.com'), false);
  assert.equal(domainMatchesRule('evilexample.com', 443, '*.example.com'), false);
  assert.equal(domainMatchesRule('127.0.0.1', 18080, '127.0.0.1:18080'), true);
  assert.equal(domainMatchesRule('127.0.0.1', 18081, '127.0.0.1:18080'), false);
  assert.equal(domainMatchesRule('::1', 8080, '[::1]:8080'), true);
  assert.equal(domainMatchesRule('::1', 8081, '[::1]:8080'), false);
});

test('IMDS and non-global IP checks cover IPv4, IPv6, and embedded IPv6 encodings', () => {
  assert.equal(isImdsHostname('metadata.google.internal'), true);
  assert.equal(isImdsHostname('METADATA.GOOGLE.INTERNAL.'), true);
  assert.equal(isImdsHostname('docs.example.com'), false);

  assert.equal(isImdsOrLinkLocal('169.254.169.254'), true);
  assert.equal(isImdsOrLinkLocal('100.100.100.200'), true);
  assert.equal(isImdsOrLinkLocal('fd00:ec2::254'), true);
  assert.equal(isImdsOrLinkLocal('fe80::1'), true);
  assert.equal(isImdsOrLinkLocal('::ffff:169.254.169.254'), true);
  assert.equal(isImdsOrLinkLocal('93.184.216.34'), false);

  assert.equal(isNonGlobalIp('127.0.0.1'), true);
  assert.equal(isNonGlobalIp('10.0.0.1'), true);
  assert.equal(isNonGlobalIp('172.16.0.1'), true);
  assert.equal(isNonGlobalIp('192.168.1.1'), true);
  assert.equal(isNonGlobalIp('::1'), true);
  assert.equal(isNonGlobalIp('fc00::1'), true);
  assert.equal(isNonGlobalIp('93.184.216.34'), false);
});

test('validateInitPolicy fails closed on unknown egress_mode or malformed fields', () => {
  assert.equal(validateInitPolicy({ policy: { egress_mode: 'unrestricted' } }).ok, false);
  assert.equal(validateInitPolicy({ policy: null }).ok, false);
  assert.equal(
    validateInitPolicy({
      policy: {
        egress_mode: 'allowlist_only',
        browser_allow: ['docs.example.com'],
        browser_deny: [],
        allow_private_urls: false,
        imds_blocked_hosts: ['169.254.169.254'],
      },
      profile: { allowed_origins: [] },
      probe_mode: false,
    }).ok,
    true
  );
});

test('classifyCdpRequestType classifies all 6 W4 request types and fails closed on unknown', () => {
  assert.deepEqual(
    classifyCdpRequestType({ resourceType: 'Document', request: { method: 'GET', url: 'https://a/' } }),
    { ok: true, type: 'document' }
  );
  assert.deepEqual(
    classifyCdpRequestType({
      resourceType: 'Document',
      redirectedRequestId: 'r1',
      request: { method: 'GET', url: 'https://b/' },
    }),
    { ok: true, type: 'redirect' }
  );
  assert.deepEqual(
    classifyCdpRequestType({ resourceType: 'Image', request: { method: 'GET', url: 'https://a/x.png' } }),
    { ok: true, type: 'subresource' }
  );
  assert.deepEqual(
    classifyCdpRequestType({ resourceType: 'Fetch', request: { method: 'POST', url: 'https://a/api' } }),
    { ok: true, type: 'xhr_fetch' }
  );
  assert.deepEqual(
    classifyCdpRequestType({ resourceType: 'XHR', request: { method: 'GET', url: 'https://a/api' } }),
    { ok: true, type: 'xhr_fetch' }
  );
  assert.deepEqual(
    classifyCdpRequestType({ resourceType: 'Document', request: { method: 'POST', url: 'https://a/form' } }),
    { ok: true, type: 'form_post' }
  );
  assert.deepEqual(
    classifyCdpRequestType({ resourceType: 'WebSocket', request: { method: 'GET', url: 'wss://a/ws' } }),
    { ok: true, type: 'websocket_handshake' }
  );
  assert.equal(classifyCdpRequestType({ resourceType: '', request: { method: 'GET' } }).ok, false);
  assert.equal(classifyCdpRequestType(null).ok, false);
});

test('evaluateRequestPolicy enforces allowlist, denylist, allowed_origins, IMDS, private IPs, schemes, and probe_mode', async () => {
  const basePolicy = {
    egress_mode: 'allowlist_only',
    browser_allow: ['docs.example.com', '*.example.com'],
    browser_deny: ['denied.example.com'],
    allow_private_urls: false,
    imds_blocked_hosts: ['169.254.169.254', 'metadata.google.internal', '100.100.100.200', 'fd00:ec2::254'],
    allowed_origins: ['https://docs.example.com'],
    probe_mode: false,
  };

  assert.equal((await evaluateRequestPolicy('https://docs.example.com/page', 'document', basePolicy, PUBLIC_DNS)).allowed, true);
  assert.equal((await evaluateRequestPolicy('wss://docs.example.com/ws', 'websocket_handshake', basePolicy, PUBLIC_DNS)).allowed, true);

  // Denied by browser_deny even though *.example.com matches
  const d1 = await evaluateRequestPolicy('https://denied.example.com/', 'document', basePolicy, PUBLIC_DNS);
  assert.equal(d1.allowed, false);
  assert.equal(d1.reason, 'in_browser_deny');

  // Denied by allowed_origins even though sub.example.com matches *.example.com
  const d2 = await evaluateRequestPolicy('https://sub.example.com/', 'subresource', basePolicy, PUBLIC_DNS);
  assert.equal(d2.allowed, false);
  assert.equal(d2.reason, 'not_in_allowed_origins');

  // Denied by allowlist_only
  const d3 = await evaluateRequestPolicy('https://evil.invalid/px.gif', 'subresource', basePolicy, PUBLIC_DNS);
  assert.equal(d3.allowed, false);
  assert.equal(d3.reason, 'not_in_allowlist');

  // IMDS blocked even with allow_private_urls=true and public_internet
  const privateOpen = {
    ...basePolicy,
    egress_mode: 'public_internet',
    allow_private_urls: true,
    allowed_origins: [],
  };
  const d4 = await evaluateRequestPolicy('http://169.254.169.254/latest/meta-data', 'xhr_fetch', privateOpen, PUBLIC_DNS);
  assert.equal(d4.allowed, false);
  assert.equal(d4.errorCode, 'ssrf_blocked');

  // DNS resolving to private IP blocked when allow_private_urls=false
  const dnsCheckPolicy = {
    ...basePolicy,
    allowed_origins: [],
  };
  const d5 = await evaluateRequestPolicy('https://rebind-private.example.com/x', 'xhr_fetch', dnsCheckPolicy, PUBLIC_DNS);
  assert.equal(d5.allowed, false);
  assert.equal(d5.errorCode, 'ssrf_blocked');

  // DNS resolving to IMDS blocked even when allow_private_urls=true
  const d6 = await evaluateRequestPolicy('https://rebind-imds.example.com/x', 'xhr_fetch', privateOpen, PUBLIC_DNS);
  assert.equal(d6.allowed, false);
  assert.equal(d6.errorCode, 'ssrf_blocked');

  // Disallowed scheme, userinfo, and probe_mode deny all
  assert.equal((await evaluateRequestPolicy('file:///etc/passwd', 'document', privateOpen, PUBLIC_DNS)).allowed, false);
  assert.equal((await evaluateRequestPolicy('https://user:pass@docs.example.com/', 'document', basePolicy, PUBLIC_DNS)).allowed, false);
  assert.equal(
    (await evaluateRequestPolicy('https://docs.example.com/', 'document', { ...basePolicy, probe_mode: true }, PUBLIC_DNS)).allowed,
    false
  );
});

test('sanitizeUrlForTelemetry redacts userinfo, query, and fragment', () => {
  const red = sanitizeUrlForTelemetry('https://alice:s3cr3t@docs.example.com/a/b?token=sk-proj-12345#frag');
  assert.equal(red.includes('s3cr3t'), false);
  assert.equal(red.includes('sk-proj-12345'), false);
  assert.equal(red.includes('frag'), false);
  assert.ok(red.includes('docs.example.com/a/b'));
});

test('NetworkTelemetryTracker counts deltas once per RPC, reconciles cumulatively, and deduplicates requestId', () => {
  const tracker = new NetworkTelemetryTracker();
  tracker.record({ requestId: 'r1', type: 'document', allowed: true });
  tracker.record({ requestId: 'r1', type: 'document', allowed: true }); // duplicate must be ignored
  tracker.record({
    requestId: 'r2',
    type: 'subresource',
    allowed: false,
    url: 'https://tracker.invalid/px.gif?secret=abc',
    reason: 'not_in_allowlist',
  });
  tracker.record({ requestId: 'r3', type: 'redirect', allowed: false, url: 'https://evil.invalid/', reason: 'not_in_allowlist' });

  const d1 = tracker.drainDelta();
  assert.equal(d1.telemetry_available, true);
  assert.equal(d1.requests_total, 3);
  assert.equal(d1.by_type.document, 1);
  assert.equal(d1.by_type.subresource, 1);
  assert.equal(d1.by_type.redirect, 1);
  assert.equal(d1.blocked_by_policy, 2);
  assert.equal(d1.blocked_samples.length, 2);
  assert.equal(d1.blocked_samples[0].url.includes('secret=abc'), false);

  // Second drain with no new requests yields zeros
  const d2 = tracker.drainDelta();
  assert.equal(d2.requests_total, 0);
  assert.equal(d2.blocked_by_policy, 0);
  assert.equal(d2.blocked_samples.length, 0);

  // Cumulative retains all prior counts
  const cum = tracker.cumulative();
  assert.equal(cum.requests_total, 3);
  assert.equal(cum.blocked_by_policy, 2);
});

test('parseQualificationRequestCap accepts absent or 1..=15 and fails closed on malformed/out-of-range values', () => {
  assert.deepEqual(parseQualificationRequestCap({}), { ok: true, cap: null });
  assert.deepEqual(parseQualificationRequestCap({ [QUALIFICATION_CAP_ENV]: '1' }), { ok: true, cap: 1 });
  assert.deepEqual(parseQualificationRequestCap({ [QUALIFICATION_CAP_ENV]: '15' }), { ok: true, cap: 15 });
  assert.deepEqual(parseQualificationRequestCap({ [QUALIFICATION_CAP_ENV]: ' 7 ' }), { ok: true, cap: 7 });

  for (const bad of ['', '   ', '0', '-1', '16', '999', '1.5', '10a', '+5', 'NaN']) {
    const res = parseQualificationRequestCap({ [QUALIFICATION_CAP_ENV]: bad });
    assert.equal(res.ok, false, `expected failure for ${JSON.stringify(bad)}`);
  }
});

test('validateLoopbackAttachCdpUrl admits only loopback http/ws without userinfo', () => {
  assert.equal(validateLoopbackAttachCdpUrl('http://127.0.0.1:9222').ok, true);
  assert.equal(validateLoopbackAttachCdpUrl('ws://127.0.0.1:9222/devtools/browser/abc').ok, true);
  assert.equal(validateLoopbackAttachCdpUrl('http://[::1]:9222').ok, true);
  assert.equal(validateLoopbackAttachCdpUrl('ws://localhost:9222/devtools/browser/1').ok, true);

  for (const bad of [
    '',
    'https://127.0.0.1:9222',
    'wss://127.0.0.1:9222',
    'http://10.0.0.1:9222',
    'ws://example.com:9222',
    'http://user:pass@127.0.0.1:9222',
    'http://127.0.0.1\\@evil.com:9222',
    'http://127.0.0.1:9222\n',
  ]) {
    assert.equal(validateLoopbackAttachCdpUrl(bad).ok, false, `expected refusal for ${JSON.stringify(bad)}`);
  }
});

test('NetworkTelemetryTracker preserves qualification_request_cap_reached sample even when 16 other blocks preceded it', () => {
  const tracker = new NetworkTelemetryTracker();
  for (let i = 0; i < 16; i++) {
    tracker.record({
      requestId: `blk_${i}`,
      type: 'subresource',
      allowed: false,
      url: `http://127.0.0.1:18081/denied-${i}.png`,
      reason: 'not_in_allowlist',
    });
  }
  tracker.record({
    requestId: 'cap_blk',
    type: 'xhr_fetch',
    allowed: false,
    url: 'http://127.0.0.1:18080/over-cap',
    reason: QUALIFICATION_CAP_REASON,
  });
  const delta = tracker.drainDelta();
  assert.equal(delta.blocked_samples.length, 16);
  assert.equal(
    delta.blocked_samples.some((s) => s.reason === QUALIFICATION_CAP_REASON),
    true,
    'cap-specific block must be preserved in blocked_samples'
  );
});
