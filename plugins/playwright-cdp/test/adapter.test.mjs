import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { ADAPTER_CAPABILITIES } from '../lib/capabilities.mjs';
import { PlaywrightAdapterSession } from '../lib/session.mjs';
import { runNdjsonServer } from '../lib/protocol.mjs';
import { createMockPlaywrightRuntime, MINIMAL_PNG_1X1 } from './mock_playwright.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_DIR = path.resolve(__dirname, '..');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeMissingRuntimePluginDir() {
  const pluginDir = makeTempDir('vb-pw-plugin-no-runtime-');
  fs.copyFileSync(path.join(PLUGIN_DIR, 'adapter.mjs'), path.join(pluginDir, 'adapter.mjs'));
  fs.cpSync(path.join(PLUGIN_DIR, 'lib'), path.join(pluginDir, 'lib'), { recursive: true });
  assert.equal(fs.existsSync(path.join(pluginDir, 'node_modules')), false);
  return pluginDir;
}

function makeInitParams(overrides = {}) {
  const profileDir = overrides.profile_dir !== undefined ? overrides.profile_dir : makeTempDir('vb-pw-prof-');
  return {
    protocol_version: '1',
    roles: ['web_browser'],
    probe_mode: false,
    allow_loopback_override: false,
    plugin: { id: 'playwright-cdp', version: '0.1.0' },
    ownership: 'owned',
    attach_cdp_url: null,
    profile: {
      profile_id: 'ephemeral-test',
      kind: 'ephemeral',
      profile_dir: profileDir,
      allowed_origins: [],
      ...(overrides.profile || {}),
    },
    download_policy: {
      mode: 'deny',
      quarantine_dir: null,
      max_download_bytes: 1024 * 1024,
      ...(overrides.download_policy || {}),
    },
    policy: {
      egress_mode: 'allowlist_only',
      browser_allow: ['127.0.0.1:18080'],
      browser_deny: [],
      allow_private_urls: true,
      imds_blocked_hosts: ['169.254.169.254', 'metadata.google.internal', '100.100.100.200', 'fd00:ec2::254'],
      ...(overrides.policy || {}),
    },
    ...(overrides.top || {}),
  };
}

test('P1/P6/B7: plugin.json manifest matches runtime ADAPTER_CAPABILITIES with empty api_key_env/endpoints and supports_attach_cdp=true', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(PLUGIN_DIR, 'plugin.json'), 'utf8'));
  assert.equal(manifest.id, 'playwright-cdp');
  assert.equal(manifest.protocol_version, '1');
  assert.deepEqual(manifest.roles, ['web_browser']);
  assert.equal(manifest.backend, 'subprocess');
  assert.deepEqual(manifest.api_key_env, []);
  assert.deepEqual(manifest.endpoints, []);
  assert.equal(manifest.browser_capabilities.supports_attach_cdp, true);
  assert.deepEqual(manifest.browser_capabilities, ADAPTER_CAPABILITIES);
});

test('P1/B7: public adapter.mjs subprocess emits NDJSON-only stdout and rejects malformed/remote-attach/bad-protocol/missing-runtime fail-closed', async () => {
  const isolatedPluginDir = makeMissingRuntimePluginDir();
  try {
    const child = spawn(process.execPath, [path.join(isolatedPluginDir, 'adapter.mjs')], {
      cwd: isolatedPluginDir,
      env: { ...process.env, NODE_PATH: '', NODE_OPTIONS: '' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (c) => (stdout += c));
    child.stderr.on('data', (c) => (stderr += c));

    const lines = [
      '{not-json',
      JSON.stringify({ id: 1, method: 'browser.open', params: {} }), // pre-init
      JSON.stringify({
        id: 0,
        method: 'init',
        params: makeInitParams({ top: { ownership: 'attached', attach_cdp_url: 'http://10.0.0.5:9222' } }),
      }),
      JSON.stringify({
        id: 2,
        method: 'init',
        params: makeInitParams({ top: { protocol_version: '99' } }),
      }),
      JSON.stringify({
        id: 3,
        method: 'init',
        params: makeInitParams({ profile_dir: '', top: { probe_mode: true } }),
      }),
    ];
    for (const line of lines) {
      child.stdin.write(line + '\n');
    }
    child.stdin.end();

    const exitCode = await new Promise((resolve) => child.on('close', resolve));
    assert.equal(exitCode, 0);

    const outLines = stdout.trim().split('\n').filter(Boolean);
    assert.equal(outLines.length, 5, `expected 5 NDJSON lines, got stdout=${stdout} stderr=${stderr}`);
    const parsed = outLines.map((l) => JSON.parse(l));
    assert.equal(parsed[0].ok, false);
    assert.equal(parsed[0].error.code, 'invalid_args');
    assert.equal(parsed[1].ok, false);
    assert.equal(parsed[1].error.code, 'invalid_args');
    assert.equal(parsed[2].ok, false);
    assert.equal(parsed[2].error.code, 'attach_failed');
    assert.equal(parsed[3].ok, false);
    assert.equal(parsed[3].error.code, 'invalid_args');
    // The child is copied without node_modules, so this negative is independent of the test workspace install state.
    assert.equal(parsed[4].ok, false);
    assert.equal(parsed[4].error.code, 'adapter_unavailable');
  } finally {
    fs.rmSync(isolatedPluginDir, { recursive: true, force: true });
  }
});

test('P1/P2: init fails closed on missing profile_dir, missing runtime, or browser version mismatch; probe_mode creates & cleans temp dir', async () => {
  // Missing profile_dir in non-probe mode
  const rt1 = createMockPlaywrightRuntime();
  const s1 = new PlaywrightAdapterSession({ runtime: rt1 });
  const r1 = await s1.handleRequest({ id: 0, method: 'init', params: makeInitParams({ profile_dir: '' }) });
  assert.equal(r1.ok, false);
  assert.equal(r1.error.code, 'invalid_args');

  // Missing playwright-core / browser binary in runtime check
  const rt2 = createMockPlaywrightRuntime({
    verifyResult: { ok: false, error: 'playwright-core@1.63.0 not installed' },
  });
  const s2 = new PlaywrightAdapterSession({ runtime: rt2 });
  const r2 = await s2.handleRequest({ id: 0, method: 'init', params: makeInitParams() });
  assert.equal(r2.ok, false);
  assert.equal(r2.error.code, 'adapter_unavailable');

  // Browser version mismatch at launch fails closed and closes context
  const rt3 = createMockPlaywrightRuntime({ browserVersion: '140.0.0.0' });
  const s3 = new PlaywrightAdapterSession({ runtime: rt3 });
  const r3Init = await s3.handleRequest({ id: 0, method: 'init', params: makeInitParams() });
  assert.equal(r3Init.ok, true);
  const r3Open = await s3.handleRequest({ id: 1, method: 'browser.open', params: { url: 'about:blank' } });
  assert.equal(r3Open.ok, false);
  assert.equal(r3Open.error.code, 'adapter_unavailable');
  assert.equal(rt3.contextClosed, true);

  // Probe mode with empty profile_dir creates temp probe dir, denies network, cleans temp dir on close
  const rt4 = createMockPlaywrightRuntime();
  const s4 = new PlaywrightAdapterSession({ runtime: rt4 });
  const r4Init = await s4.handleRequest({
    id: 0,
    method: 'init',
    params: makeInitParams({ profile_dir: '', top: { probe_mode: true } }),
  });
  assert.equal(r4Init.ok, true);
  const r4OpenBlank = await s4.handleRequest({
    id: 1,
    method: 'browser.open',
    params: { url: 'about:blank', viewport: { width: 1280, height: 720 } },
  });
  assert.equal(r4OpenBlank.ok, true);
  assert.equal(rt4.launchCalls.length, 1);
  const probeDirUsed = rt4.launchCalls[0].userDataDir;
  assert.ok(probeDirUsed && fs.existsSync(probeDirUsed));
  assert.equal(rt4.launchCalls[0].launchOptions.serviceWorkers, 'block');
  assert.equal(rt4.launchCalls[0].launchOptions.headless, true);

  // Probe mode denies network navigation
  const r4Nav = await s4.handleRequest({
    id: 2,
    method: 'browser.navigate',
    params: { tab_id: r4OpenBlank.result.tab_id, url: 'http://127.0.0.1:18080/page' },
  });
  assert.equal(r4Nav.ok, false);
  assert.equal(r4Nav.error.code, 'policy_denied');
  assert.equal(rt4.allowedSink.requests.length, 0);
  assert.equal(rt4.deniedSink.requests.length, 0);

  const r4Close = await s4.handleRequest({
    id: 3,
    method: 'browser.close',
    params: { reason: 'probe_complete', detach_only: false, timeout_ms: 1000 },
  });
  assert.equal(r4Close.ok, true);
  assert.equal(fs.existsSync(probeDirUsed), false, 'probe-only temp dir must be cleaned on close');
});

test('P3: strict interception blocks denied image, redirect hop, fetch, form POST, and WebSocket with ZERO hits at denied sink and exact per-type counts', async () => {
  const allowedUrl = 'http://127.0.0.1:18080/page';
  const deniedOrigin = 'http://127.0.0.1:18081';

  const rt = createMockPlaywrightRuntime({
    allowedOrigins: ['http://127.0.0.1:18080'],
    pageBehaviors: {
      [allowedUrl]: {
        status: 200,
        title: 'Mixed Page',
        finalUrl: allowedUrl,
        requests: [
          { requestId: 'req_doc', url: allowedUrl, method: 'GET', resourceType: 'Document', fatal: true },
          { requestId: 'req_ok_img', url: 'http://127.0.0.1:18080/ok.png', method: 'GET', resourceType: 'Image' },
          { requestId: 'req_bad_img', url: `${deniedOrigin}/denied.png?token=secret123`, method: 'GET', resourceType: 'Image' },
          { requestId: 'req_ok_fetch', url: 'http://127.0.0.1:18080/api/ok', method: 'GET', resourceType: 'Fetch' },
          { requestId: 'req_bad_fetch', url: `${deniedOrigin}/api/steal`, method: 'POST', resourceType: 'Fetch', postData: 'body=secret' },
          { requestId: 'req_bad_form', url: `${deniedOrigin}/form`, method: 'POST', resourceType: 'Document', postData: 'pw=123' },
          { requestId: 'req_ok_form', url: 'http://127.0.0.1:18080/form', method: 'POST', resourceType: 'Document' },
          { kind: 'websocket', url: 'ws://127.0.0.1:18080/ws-ok' },
          { kind: 'websocket', url: 'ws://127.0.0.1:18081/ws-denied' },
        ],
      },
      'http://127.0.0.1:18080/redir-bad': {
        status: 302,
        finalUrl: `${deniedOrigin}/landed`,
        requests: [
          { requestId: 'req_r_doc', url: 'http://127.0.0.1:18080/redir-bad', method: 'GET', resourceType: 'Document', fatal: true },
          {
            requestId: 'req_r_hop',
            redirectedRequestId: 'req_r_doc',
            url: `${deniedOrigin}/landed`,
            method: 'GET',
            resourceType: 'Document',
            fatal: true,
          },
        ],
      },
      'http://127.0.0.1:18080/redir-ok': {
        status: 200,
        title: 'Redirected OK',
        finalUrl: 'http://127.0.0.1:18080/dest',
        requests: [
          { requestId: 'req_ro_doc', url: 'http://127.0.0.1:18080/redir-ok', method: 'GET', resourceType: 'Document', fatal: true },
          {
            requestId: 'req_ro_hop',
            redirectedRequestId: 'req_ro_doc',
            url: 'http://127.0.0.1:18080/dest',
            method: 'GET',
            resourceType: 'Document',
            fatal: true,
          },
        ],
      },
    },
  });

  const hostProfileDir = makeTempDir('vb-pw-host-prof-');
  const session = new PlaywrightAdapterSession({ runtime: rt });
  const initRes = await session.handleRequest({
    id: 0,
    method: 'init',
    params: makeInitParams({ profile_dir: hostProfileDir }),
  });
  assert.equal(initRes.ok, true);

  // Open mixed page
  const openRes = await session.handleRequest({
    id: 1,
    method: 'browser.open',
    params: { url: allowedUrl, viewport: { width: 1280, height: 720 }, timeout_ms: 5000 },
  });
  assert.equal(openRes.ok, true);
  assert.equal(rt.launchCalls[0].userDataDir, hostProfileDir, 'must use exact host profile_dir');
  assert.equal(rt.deniedSink.requests.length, 0, 'ZERO requests may reach denied sink');
  assert.equal(rt.allowedSink.requests.length, 5, 'expected 5 allowed requests (doc, img, fetch, form, ws)');

  const s1 = openRes.result.network_events_summary;
  assert.equal(s1.telemetry_available, true);
  assert.equal(s1.requests_total, 9);
  assert.deepEqual(s1.by_type, {
    document: 1,
    redirect: 0,
    subresource: 2,
    xhr_fetch: 2,
    form_post: 2,
    websocket_handshake: 2,
  });
  assert.equal(s1.blocked_by_policy, 4);
  for (const sample of s1.blocked_samples) {
    assert.equal(sample.url.includes('secret123'), false, 'blocked_samples must redact query secrets');
  }

  // Navigate to denied redirect target -> MUST block hop before denied sink!
  const navBad = await session.handleRequest({
    id: 2,
    method: 'browser.navigate',
    params: { tab_id: openRes.result.tab_id, url: 'http://127.0.0.1:18080/redir-bad', timeout_ms: 5000 },
  });
  assert.equal(navBad.ok, false);
  assert.equal(navBad.error.code, 'policy_denied');
  assert.equal(rt.deniedSink.requests.length, 0, 'denied redirect hop must NEVER reach denied sink');
  assert.equal(navBad.error.network_events_summary.requests_total, 2);
  assert.equal(navBad.error.network_events_summary.by_type.document, 1);
  assert.equal(navBad.error.network_events_summary.by_type.redirect, 1);
  assert.equal(navBad.error.network_events_summary.blocked_by_policy, 1);

  // Navigate to allowed redirect target -> succeeds and reports redirects[]
  const navOk = await session.handleRequest({
    id: 3,
    method: 'browser.navigate',
    params: { tab_id: openRes.result.tab_id, url: 'http://127.0.0.1:18080/redir-ok', timeout_ms: 5000 },
  });
  assert.equal(navOk.ok, true);
  assert.equal(navOk.result.final_url, 'http://127.0.0.1:18080/dest');
  assert.deepEqual(navOk.result.redirects, ['http://127.0.0.1:18080/dest']);
  assert.equal(navOk.result.network_events_summary.by_type.document, 1);
  assert.equal(navOk.result.network_events_summary.by_type.redirect, 1);
  assert.equal(navOk.result.network_events_summary.blocked_by_policy, 0);

  // Close does NOT delete host-provided profile_dir
  const closeRes = await session.handleRequest({
    id: 4,
    method: 'browser.close',
    params: { reason: 'explicit_close', detach_only: false, timeout_ms: 1000 },
  });
  assert.equal(closeRes.ok, true);
  assert.equal(fs.existsSync(hostProfileDir), true, 'must never delete host-provided profile_dir');
  fs.rmSync(hostProfileDir, { recursive: true, force: true });
});

test('P4: CDP AX snapshot redacts passwords, respects mode/max_nodes; resize_viewport enforces strict CAS; screenshot & eval respect bounds', async () => {
  let externalVp = null;
  const rt = createMockPlaywrightRuntime({
    externalViewportOverride: () => externalVp,
  });
  const hostProfileDir = makeTempDir('vb-pw-ops-');
  const outDir = makeTempDir('vb-pw-out-');
  const session = new PlaywrightAdapterSession({ runtime: rt });
  await session.handleRequest({ id: 0, method: 'init', params: makeInitParams({ profile_dir: hostProfileDir }) });

  const openRes = await session.handleRequest({
    id: 1,
    method: 'browser.open',
    params: { url: 'about:blank', viewport: { width: 1280, height: 720 } },
  });
  assert.equal(openRes.ok, true);
  const tabId = openRes.result.tab_id;

  // Interactive snapshot omits StaticText and hidden nodes, redacts password
  const snapInt = await session.handleRequest({
    id: 2,
    method: 'browser.snapshot',
    params: { tab_id: tabId, mode: 'interactive', max_nodes: 50 },
  });
  assert.equal(snapInt.ok, true);
  assert.equal(snapInt.result.truncated, false);
  assert.equal(snapInt.result.nodes.length, 4);
  const pwNode = snapInt.result.nodes.find((n) => n.name === 'Secret Passphrase');
  assert.ok(pwNode);
  assert.equal(pwNode.is_password, true);
  assert.equal(pwNode.value_redacted, '[REDACTED]');

  // Full snapshot with max_nodes=2 truncates cleanly
  const snapFull = await session.handleRequest({
    id: 3,
    method: 'browser.snapshot',
    params: { tab_id: tabId, mode: 'full', max_nodes: 2 },
  });
  assert.equal(snapFull.ok, true);
  assert.equal(snapFull.result.nodes.length, 2);
  assert.equal(snapFull.result.truncated, true);

  // Stale/unknown ref fails with stale_ref
  const staleAct = await session.handleRequest({
    id: 4,
    method: 'browser.act',
    params: { tab_id: tabId, action: 'click', ref: '@e999' },
  });
  assert.equal(staleAct.ok, false);
  assert.equal(staleAct.error.code, 'stale_ref');

  // resize_viewport rejects missing expected_viewport
  const badResize = await session.handleRequest({
    id: 5,
    method: 'browser.act',
    params: { tab_id: tabId, action: 'resize_viewport', delta_x: 100, delta_y: 0 },
  });
  assert.equal(badResize.ok, false);
  assert.equal(badResize.error.code, 'invalid_args');

  // resize_viewport CAS mismatch returns retryable viewport_changed with actual_viewport without mutating
  externalVp = { width: 1000, height: 600 };
  const casMismatch = await session.handleRequest({
    id: 6,
    method: 'browser.act',
    params: {
      tab_id: tabId,
      action: 'resize_viewport',
      expected_viewport: { width: 1280, height: 720 },
      delta_x: 100,
      delta_y: 50,
    },
  });
  assert.equal(casMismatch.ok, false);
  assert.equal(casMismatch.error.code, 'viewport_changed');
  assert.equal(casMismatch.error.retryable, true);
  assert.deepEqual(casMismatch.error.actual_viewport, { width: 1000, height: 600 });

  // Out-of-observation-domain viewport returns viewport_outside_observation_domain
  externalVp = { width: 10001, height: 600 };
  const ood = await session.handleRequest({
    id: 7,
    method: 'browser.snapshot',
    params: { tab_id: tabId, mode: 'interactive', max_nodes: 50 },
  });
  assert.equal(ood.ok, false);
  assert.equal(ood.error.code, 'viewport_outside_observation_domain');

  // Valid resize succeeds
  externalVp = null;
  const goodResize = await session.handleRequest({
    id: 8,
    method: 'browser.act',
    params: {
      tab_id: tabId,
      action: 'resize_viewport',
      expected_viewport: { width: 1280, height: 720 },
      delta_x: 120,
      delta_y: -20,
    },
  });
  assert.equal(goodResize.ok, true);
  assert.deepEqual(goodResize.result.viewport, { width: 1400, height: 700 });

  // Screenshot writes valid PNG with dimensions + sha256, rejects max_bytes overflow
  const shotPath = path.join(outDir, 'shot.png');
  const shotRes = await session.handleRequest({
    id: 9,
    method: 'browser.screenshot',
    params: { tab_id: tabId, full_page: false, format: 'png', output_path: shotPath, max_bytes: 1024 },
  });
  assert.equal(shotRes.ok, true);
  assert.equal(shotRes.result.width, 1);
  assert.equal(shotRes.result.height, 1);
  assert.equal(shotRes.result.bytes, MINIMAL_PNG_1X1.length);
  assert.equal(fs.existsSync(shotPath), true);

  const shotOverflowPath = path.join(outDir, 'too-big.png');
  const shotBig = await session.handleRequest({
    id: 10,
    method: 'browser.screenshot',
    params: { tab_id: tabId, full_page: false, format: 'png', output_path: shotOverflowPath, max_bytes: 8 },
  });
  assert.equal(shotBig.ok, false);
  assert.equal(shotBig.error.code, 'invalid_args');
  assert.equal(fs.existsSync(shotOverflowPath), false);

  // browser.eval returns result, handles exceptions, and truncates oversized output
  const evalOk = await session.handleRequest({
    id: 11,
    method: 'browser.eval',
    params: { tab_id: tabId, expression: '1+1', timeout_ms: 1000, max_result_bytes: 1024 },
  });
  assert.equal(evalOk.ok, true);
  assert.equal(evalOk.result.result_json, 2);
  assert.equal(evalOk.result.truncated, false);

  const evalErr = await session.handleRequest({
    id: 12,
    method: 'browser.eval',
    params: { tab_id: tabId, expression: 'throw new Error("boom")', timeout_ms: 1000, max_result_bytes: 1024 },
  });
  assert.equal(evalErr.ok, false);
  assert.equal(evalErr.error.code, 'eval_error');

  const evalTrunc = await session.handleRequest({
    id: 13,
    method: 'browser.eval',
    params: { tab_id: tabId, expression: '"x".repeat(500)', timeout_ms: 1000, max_result_bytes: 64 },
  });
  assert.equal(evalTrunc.ok, true);
  assert.equal(evalTrunc.result.truncated, true);

  // Reject detach_only: true on browser.close
  const badClose = await session.handleRequest({
    id: 14,
    method: 'browser.close',
    params: { reason: 'detach', detach_only: true, timeout_ms: 1000 },
  });
  assert.equal(badClose.ok, false);
  assert.equal(badClose.error.code, 'attach_failed');

  await session.handleRequest({
    id: 15,
    method: 'browser.close',
    params: { reason: 'explicit_close', detach_only: false, timeout_ms: 1000 },
  });
  fs.rmSync(hostProfileDir, { recursive: true, force: true });
  fs.rmSync(outDir, { recursive: true, force: true });
});

test('P5: downloads honor deny and quarantine (+ max_download_bytes); uploads validate staging files', async () => {
  // 1. Deny mode cancels download and returns download_blocked
  const rtDeny = createMockPlaywrightRuntime({
    pageBehaviors: {
      __click__: { download: { filename: '../../evil.exe', bytes: 32 } },
    },
  });
  const prof1 = makeTempDir('vb-pw-dl1-');
  const sDeny = new PlaywrightAdapterSession({ runtime: rtDeny });
  await sDeny.handleRequest({ id: 0, method: 'init', params: makeInitParams({ profile_dir: prof1 }) });
  const o1 = await sDeny.handleRequest({ id: 1, method: 'browser.open', params: { url: 'about:blank' } });
  await sDeny.handleRequest({ id: 2, method: 'browser.snapshot', params: { tab_id: o1.result.tab_id } });
  const actDeny = await sDeny.handleRequest({
    id: 3,
    method: 'browser.act',
    params: { tab_id: o1.result.tab_id, action: 'click', ref: '@e2' },
  });
  assert.equal(actDeny.ok, false);
  assert.equal(actDeny.error.code, 'download_blocked');
  await sDeny.handleRequest({ id: 4, method: 'browser.close', params: { detach_only: false } });
  fs.rmSync(prof1, { recursive: true, force: true });

  // 2. Quarantine mode sanitizes filename inside quarantine_dir and enforces max_download_bytes
  const qdir = makeTempDir('vb-pw-qdir-');
  const prof2 = makeTempDir('vb-pw-dl2-');
  const rtQ = createMockPlaywrightRuntime({
    pageBehaviors: {
      __click__: { download: { filename: '../report (1).txt', bytes: 24 } },
    },
  });
  const sQ = new PlaywrightAdapterSession({ runtime: rtQ });
  await sQ.handleRequest({
    id: 0,
    method: 'init',
    params: makeInitParams({
      profile_dir: prof2,
      download_policy: { mode: 'quarantine', quarantine_dir: qdir, max_download_bytes: 128 },
    }),
  });
  const o2 = await sQ.handleRequest({ id: 1, method: 'browser.open', params: { url: 'about:blank' } });
  await sQ.handleRequest({ id: 2, method: 'browser.snapshot', params: { tab_id: o2.result.tab_id } });
  const actQ = await sQ.handleRequest({
    id: 3,
    method: 'browser.act',
    params: { tab_id: o2.result.tab_id, action: 'click', ref: '@e2' },
  });
  assert.equal(actQ.ok, true);
  assert.equal(actQ.result.downloads.length, 1);
  assert.equal(actQ.result.downloads[0].filename_sanitized, 'report__1_.txt');
  assert.equal(actQ.result.downloads[0].bytes, 24);
  assert.ok(path.resolve(actQ.result.downloads[0].quarantine_path).startsWith(path.resolve(qdir)));
  assert.equal(fs.existsSync(actQ.result.downloads[0].quarantine_path), true);

  // 3. Upload validates regular existing files and rejects missing paths
  const stagedFile = path.join(qdir, 'upload.txt');
  fs.writeFileSync(stagedFile, 'hello');
  const upOk = await sQ.handleRequest({
    id: 4,
    method: 'browser.act',
    params: { tab_id: o2.result.tab_id, action: 'upload', ref: '@e1', upload_paths: [stagedFile] },
  });
  assert.equal(upOk.ok, true);
  assert.deepEqual(rtQ.uploadedFiles[0].files, [stagedFile]);

  const upMissing = await sQ.handleRequest({
    id: 5,
    method: 'browser.act',
    params: { tab_id: o2.result.tab_id, action: 'upload', ref: '@e1', upload_paths: [path.join(qdir, 'nope.txt')] },
  });
  assert.equal(upMissing.ok, false);
  assert.equal(upMissing.error.code, 'invalid_args');

  await sQ.handleRequest({ id: 6, method: 'browser.close', params: { detach_only: false } });
  fs.rmSync(prof2, { recursive: true, force: true });
  fs.rmSync(qdir, { recursive: true, force: true });

  // 4. Oversized download in quarantine mode deletes temp file and returns download_blocked
  const qdirBig = makeTempDir('vb-pw-qbig-');
  const prof3 = makeTempDir('vb-pw-dl3-');
  const rtBig = createMockPlaywrightRuntime({
    pageBehaviors: {
      __click__: { download: { filename: 'huge.bin', bytes: 512 } },
    },
  });
  const sBig = new PlaywrightAdapterSession({ runtime: rtBig });
  await sBig.handleRequest({
    id: 0,
    method: 'init',
    params: makeInitParams({
      profile_dir: prof3,
      download_policy: { mode: 'quarantine', quarantine_dir: qdirBig, max_download_bytes: 64 },
    }),
  });
  const o3 = await sBig.handleRequest({ id: 1, method: 'browser.open', params: { url: 'about:blank' } });
  await sBig.handleRequest({ id: 2, method: 'browser.snapshot', params: { tab_id: o3.result.tab_id } });
  const actBig = await sBig.handleRequest({
    id: 3,
    method: 'browser.act',
    params: { tab_id: o3.result.tab_id, action: 'click', ref: '@e2' },
  });
  assert.equal(actBig.ok, false);
  assert.equal(actBig.error.code, 'download_blocked');
  assert.equal(fs.readdirSync(qdirBig).length, 0, 'oversized download must leave zero files in quarantine_dir');
  await sBig.handleRequest({ id: 4, method: 'browser.close', params: { detach_only: false } });
  fs.rmSync(prof3, { recursive: true, force: true });
  fs.rmSync(qdirBig, { recursive: true, force: true });
});

test('P4: browser.navigate supports back/forward/reload and form submit enforces policy before denied sink', async () => {
  const deniedOrigin = 'http://127.0.0.1:18081';
  const rt = createMockPlaywrightRuntime({
    allowedOrigins: ['http://127.0.0.1:18080'],
    pageBehaviors: {
      'http://127.0.0.1:18080/a': {
        status: 200,
        title: 'Page A',
        finalUrl: 'http://127.0.0.1:18080/a',
        requests: [{ requestId: 'nav_a', url: 'http://127.0.0.1:18080/a', method: 'GET', resourceType: 'Document', fatal: true }],
      },
      'http://127.0.0.1:18080/b': {
        status: 200,
        title: 'Page B',
        finalUrl: 'http://127.0.0.1:18080/b',
        requests: [{ requestId: 'nav_b', url: 'http://127.0.0.1:18080/b', method: 'GET', resourceType: 'Document', fatal: true }],
      },
      __form_submit__: {
        requests: [
          { requestId: 'form_denied_submit', url: `${deniedOrigin}/post`, method: 'POST', resourceType: 'Document', fatal: true },
        ],
      },
    },
  });
  const prof = makeTempDir('vb-pw-nav-');
  const s = new PlaywrightAdapterSession({ runtime: rt });
  await s.handleRequest({ id: 0, method: 'init', params: makeInitParams({ profile_dir: prof }) });
  const o = await s.handleRequest({ id: 1, method: 'browser.open', params: { url: 'http://127.0.0.1:18080/a' } });
  assert.equal(o.ok, true);
  const tid = o.result.tab_id;

  const navB = await s.handleRequest({ id: 2, method: 'browser.navigate', params: { tab_id: tid, url: 'http://127.0.0.1:18080/b' } });
  assert.equal(navB.ok, true);
  assert.equal(navB.result.final_url, 'http://127.0.0.1:18080/b');

  const navBack = await s.handleRequest({ id: 3, method: 'browser.navigate', params: { tab_id: tid, direction: 'back' } });
  assert.equal(navBack.ok, true);
  assert.equal(navBack.result.final_url, 'http://127.0.0.1:18080/a');

  const navFwd = await s.handleRequest({ id: 4, method: 'browser.navigate', params: { tab_id: tid, direction: 'forward' } });
  assert.equal(navFwd.ok, true);
  assert.equal(navFwd.result.final_url, 'http://127.0.0.1:18080/b');

  const navRel = await s.handleRequest({ id: 5, method: 'browser.navigate', params: { tab_id: tid, direction: 'reload' } });
  assert.equal(navRel.ok, true);
  assert.equal(navRel.result.final_url, 'http://127.0.0.1:18080/b');

  await s.handleRequest({ id: 6, method: 'browser.snapshot', params: { tab_id: tid } });
  const subDenied = await s.handleRequest({ id: 7, method: 'browser.act', params: { tab_id: tid, action: 'submit', ref: '@e2' } });
  assert.equal(subDenied.ok, false);
  assert.equal(subDenied.error.code, 'policy_denied');
  assert.equal(subDenied.error.network_events_summary.by_type.form_post, 1);
  assert.equal(subDenied.error.network_events_summary.blocked_by_policy, 1);
  assert.equal(rt.deniedSink.requests.length, 0);

  await s.handleRequest({ id: 8, method: 'browser.close', params: { detach_only: false } });
  fs.rmSync(prof, { recursive: true, force: true });
});

test('P1: NdjsonProtocolServer enforces 4 MiB line cap and clean single-line NDJSON framing', async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  let outStr = '';
  output.setEncoding('utf8');
  output.on('data', (c) => (outStr += c));

  const rt = createMockPlaywrightRuntime();
  const session = new PlaywrightAdapterSession({ runtime: rt });
  const serverPromise = runNdjsonServer({ input, output, session });

  const prof = makeTempDir('vb-pw-proto-');
  input.write(JSON.stringify({ id: 0, method: 'init', params: makeInitParams({ profile_dir: prof }) }) + '\n');
  input.write(JSON.stringify({ id: 1, method: 'unknown.rpc', params: {} }) + '\n');
  // Oversized line (> 4 MiB)
  input.write('{"id":9,"method":"browser.eval","params":{"expression":"' + 'a'.repeat(4 * 1024 * 1024 + 64) + '"}}\n');
  input.write(JSON.stringify({ id: 2, method: 'browser.close', params: { detach_only: false } }) + '\n');
  input.end();

  await serverPromise;
  const replies = outStr.trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(replies.length, 4);
  assert.equal(replies[0].ok, true);
  assert.equal(replies[1].ok, false);
  assert.equal(replies[1].error.code, 'invalid_args');
  assert.equal(replies[2].ok, false);
  assert.equal(replies[2].error.code, 'invalid_args');
  assert.ok(replies[2].error.message.includes('4 MiB'));
  assert.equal(replies[3].ok, true);
  fs.rmSync(prof, { recursive: true, force: true });
});

// ============================================================================
// A02 Blocker Regression Tests (B1, B3, B4, B5, B7, CTRL-CAP-01)
// ============================================================================

test('B1: init never reports Node adapter process.pid as browser_pid; runtime rejects wrong package/browsers.json metadata fail-closed', async () => {
  const rt = createMockPlaywrightRuntime();
  const prof = makeTempDir('vb-pw-b1-');
  const session = new PlaywrightAdapterSession({ runtime: rt });
  const initRes = await session.handleRequest({
    id: 0,
    method: 'init',
    params: makeInitParams({ profile_dir: prof }),
  });
  assert.equal(initRes.ok, true);
  assert.notEqual(initRes.result.browser_pid, process.pid, 'must never report Node adapter PID as browser_pid');
  assert.equal(initRes.result.browser_pid, undefined, 'omit browser_pid when real browser PID is not directly available');
  await session.handleRequest({ id: 1, method: 'browser.close', params: { detach_only: false } });
  fs.rmSync(prof, { recursive: true, force: true });

  // Subprocess checks with tampered local playwright-core package.json and browsers.json
  const runSubprocessInit = async (pkgVersion, browsersJsonObj) => {
    const dir = makeMissingRuntimePluginDir();
    try {
      const pwDir = path.join(dir, 'node_modules', 'playwright-core');
      fs.mkdirSync(pwDir, { recursive: true });
      fs.writeFileSync(path.join(pwDir, 'package.json'), JSON.stringify({ name: 'playwright-core', version: pkgVersion }));
      if (browsersJsonObj !== null) {
        fs.writeFileSync(path.join(pwDir, 'browsers.json'), JSON.stringify(browsersJsonObj));
      }
      const child = spawn(process.execPath, [path.join(dir, 'adapter.mjs')], {
        cwd: dir,
        env: { ...process.env, NODE_PATH: '', NODE_OPTIONS: '', PLAYWRIGHT_BROWSERS_PATH: path.join(dir, 'empty-browsers') },
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let stdout = '';
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', (c) => (stdout += c));
      child.stdin.write(
        JSON.stringify({ id: 0, method: 'init', params: makeInitParams({ profile_dir: '', top: { probe_mode: true } }) }) + '\n'
      );
      child.stdin.end();
      await new Promise((resolve) => child.on('close', resolve));
      return JSON.parse(stdout.trim().split('\n')[0]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  };

  const wrongPkg = await runSubprocessInit('1.62.0', {
    browsers: [{ name: 'chromium-headless-shell', revision: '1243', browserVersion: '153.0.8010.12' }],
  });
  assert.equal(wrongPkg.ok, false);
  assert.equal(wrongPkg.error.code, 'adapter_unavailable');
  assert.match(wrongPkg.error.message, /version mismatch/i);

  const wrongRev = await runSubprocessInit('1.63.0', {
    browsers: [{ name: 'chromium-headless-shell', revision: '1243', browserVersion: '148.0.7778.96' }],
  });
  assert.equal(wrongRev.ok, false);
  assert.equal(wrongRev.error.code, 'adapter_unavailable');
  assert.match(wrongRev.error.message, /pin mismatch/i);

  const missingExe = await runSubprocessInit('1.63.0', {
    browsers: [{ name: 'chromium-headless-shell', revision: '1243', browserVersion: '153.0.8010.12' }],
  });
  assert.equal(missingExe.ok, false);
  assert.equal(missingExe.error.code, 'adapter_unavailable');
  assert.match(missingExe.error.message, /binary missing/i);
});

test('B3: transactional fail-closed instrumentation tears down partial context on Fetch.enable, routeWebSocket, newCDPSession, and popup setup failures', async () => {
  const targetUrl = 'http://127.0.0.1:18080/protected';
  const deniedUrl = 'http://127.0.0.1:18081/leak.png';

  // 1. Fetch.enable failure on first open: zero requests hit server, partial context closed, retry launches fresh context and succeeds
  {
    const rt = createMockPlaywrightRuntime({
      failureInjectors: { 'Fetch.enable': { remaining: 1, message: 'Fetch.enable boom' } },
      pageBehaviors: {
        [targetUrl]: {
          status: 200,
          title: 'Protected',
          finalUrl: targetUrl,
          requests: [
            { requestId: 'b3_doc', url: targetUrl, method: 'GET', resourceType: 'Document', fatal: true },
            { requestId: 'b3_leak', url: deniedUrl, method: 'GET', resourceType: 'Image' },
          ],
        },
      },
    });
    const prof = makeTempDir('vb-pw-b3-fetch-');
    const s = new PlaywrightAdapterSession({ runtime: rt });
    await s.handleRequest({ id: 0, method: 'init', params: makeInitParams({ profile_dir: prof }) });

    const rFail = await s.handleRequest({ id: 1, method: 'browser.open', params: { url: targetUrl } });
    assert.equal(rFail.ok, false, 'failed Fetch.enable must fail browser.open closed');
    assert.equal(rFail.error.code, 'adapter_unavailable');
    assert.equal(rt.allowedSink.requests.length, 0, 'zero requests may reach server after Fetch.enable failure');
    assert.equal(rt.deniedSink.requests.length, 0, 'zero requests may reach denied sink after Fetch.enable failure');
    assert.equal(rt.contextClosed, true, 'partial context must be closed on setup failure');

    // Retry must create a fresh context (never reuse partial context) and enforce policy
    const rOk = await s.handleRequest({ id: 2, method: 'browser.open', params: { url: targetUrl } });
    assert.equal(rOk.ok, true, `positive control retry must succeed: ${JSON.stringify(rOk)}`);
    assert.equal(rt.launchCalls.length, 2, 'retry must launch a fresh context, not reuse invalidated partial state');
    assert.equal(rt.allowedSink.requests.length, 1);
    assert.equal(rt.deniedSink.requests.length, 0, 'retry must still block denied subresources');

    await s.handleRequest({ id: 3, method: 'browser.close', params: { detach_only: false } });
    fs.rmSync(prof, { recursive: true, force: true });
  }

  // 2. routeWebSocket failure: fails closed, closes partial context, retry must re-create context
  {
    const rt = createMockPlaywrightRuntime({
      failureInjectors: { routeWebSocket: { remaining: 1, message: 'routeWebSocket boom' } },
      pageBehaviors: {
        [targetUrl]: {
          status: 200,
          finalUrl: targetUrl,
          requests: [
            { requestId: 'b3_ws_doc', url: targetUrl, method: 'GET', resourceType: 'Document', fatal: true },
            { kind: 'websocket', url: 'ws://127.0.0.1:18081/ws-leak' },
          ],
        },
      },
    });
    const prof = makeTempDir('vb-pw-b3-ws-');
    const s = new PlaywrightAdapterSession({ runtime: rt });
    await s.handleRequest({ id: 0, method: 'init', params: makeInitParams({ profile_dir: prof }) });

    const rFail = await s.handleRequest({ id: 1, method: 'browser.open', params: { url: targetUrl } });
    assert.equal(rFail.ok, false);
    assert.equal(rt.contextClosed, true, 'partial context must be closed on routeWebSocket failure');
    assert.equal(rt.allowedSink.requests.length, 0);
    assert.equal(rt.deniedSink.requests.length, 0);

    const rOk = await s.handleRequest({ id: 2, method: 'browser.open', params: { url: targetUrl } });
    assert.equal(rOk.ok, true);
    assert.equal(rt.launchCalls.length, 2);
    assert.equal(rt.deniedSink.requests.length, 0, 'WebSocket route must be active after retry');

    await s.handleRequest({ id: 3, method: 'browser.close', params: { detach_only: false } });
    fs.rmSync(prof, { recursive: true, force: true });
  }

  // 3. newCDPSession failure: fails closed, closes partial context, zero requests reach server
  {
    const rt = createMockPlaywrightRuntime({
      failureInjectors: { newCDPSession: { remaining: 1, message: 'newCDPSession boom' } },
    });
    const prof = makeTempDir('vb-pw-b3-cdp-');
    const s = new PlaywrightAdapterSession({ runtime: rt });
    await s.handleRequest({ id: 0, method: 'init', params: makeInitParams({ profile_dir: prof }) });

    const rFail = await s.handleRequest({ id: 1, method: 'browser.open', params: { url: targetUrl } });
    assert.equal(rFail.ok, false);
    assert.equal(rt.contextClosed, true);
    assert.equal(rt.allowedSink.requests.length, 0);
    assert.equal(rt.deniedSink.requests.length, 0);

    await s.handleRequest({ id: 2, method: 'browser.close', params: { detach_only: false } });
    fs.rmSync(prof, { recursive: true, force: true });
  }

  // 4. Popup instrumentation failure is FATAL (not swallowed) and invalidates session
  {
    const rt = createMockPlaywrightRuntime({
      failureInjectors: {
        newCDPSession: ({ isPopup }) => (isPopup ? new Error('popup CDP attach failed') : null),
      },
      pageBehaviors: {
        [targetUrl]: {
          status: 200,
          finalUrl: targetUrl,
          requests: [
            { requestId: 'b3_pop_doc', url: targetUrl, method: 'GET', resourceType: 'Document', fatal: true },
            {
              kind: 'popup',
              requests: [
                { requestId: 'b3_pop_denied', url: deniedUrl, method: 'GET', resourceType: 'Image' },
              ],
            },
          ],
        },
      },
    });
    const prof = makeTempDir('vb-pw-b3-popup-');
    const s = new PlaywrightAdapterSession({ runtime: rt });
    await s.handleRequest({ id: 0, method: 'init', params: makeInitParams({ profile_dir: prof }) });

    const rOpen = await s.handleRequest({ id: 1, method: 'browser.open', params: { url: targetUrl } });
    assert.equal(rOpen.ok, false, 'popup instrumentation failure must be fatal, not swallowed');
    assert.equal(rOpen.error.code, 'adapter_unavailable');
    assert.equal(rt.deniedSink.requests.length, 0, 'denied popup request must be blocked even when popup page setup fails');

    await s.handleRequest({ id: 2, method: 'browser.close', params: { detach_only: false } });
    fs.rmSync(prof, { recursive: true, force: true });
  }
});

test('B4: OOPIF and popup targets are paused before network activity; child-target setup failure or unknown target type never resumes', async () => {
  const mainUrl = 'http://127.0.0.1:18080/oopif-host';
  const oopifAllowed = 'http://127.0.0.2:18082/oopif-ok';
  const popupAllowed = 'http://127.0.0.1:18080/popup-ok';
  const deniedUrl = 'http://127.0.0.1:18081/denied-sub';

  // 1. Positive + denied OOPIF & popup: Target.setAutoAttach pauses OOPIF until Fetch.enable succeeds, then blocks denied & allows positive
  {
    const rt = createMockPlaywrightRuntime({
      allowedOrigins: ['http://127.0.0.1:18080', 'http://127.0.0.2:18082'],
      pageBehaviors: {
        [mainUrl]: {
          status: 200,
          finalUrl: mainUrl,
          requests: [
            { requestId: 'b4_main', url: mainUrl, method: 'GET', resourceType: 'Document', fatal: true },
            {
              kind: 'popup',
              requests: [
                { requestId: 'b4_pop_ok', url: popupAllowed, method: 'GET', resourceType: 'Document' },
                { requestId: 'b4_pop_bad', url: deniedUrl, method: 'GET', resourceType: 'Fetch' },
              ],
            },
            {
              kind: 'child_target',
              sessionId: 'oopif_sess_1',
              targetInfo: { targetId: 't_oopif_1', type: 'iframe', url: 'http://127.0.0.2:18082/' },
              waitingForDebugger: true,
              requests: [
                { requestId: 'b4_oopif_ok', networkId: 'net_oopif_ok', url: oopifAllowed, method: 'GET', resourceType: 'Fetch' },
                { requestId: 'b4_oopif_bad', networkId: 'net_oopif_bad', url: deniedUrl, method: 'GET', resourceType: 'Fetch' },
              ],
            },
          ],
        },
      },
    });
    const prof = makeTempDir('vb-pw-b4-pos-');
    const s = new PlaywrightAdapterSession({ runtime: rt });
    await s.handleRequest({
      id: 0,
      method: 'init',
      params: makeInitParams({
        profile_dir: prof,
        policy: { browser_allow: ['127.0.0.1:18080', '127.0.0.2:18082'] },
      }),
    });

    const rOpen = await s.handleRequest({ id: 1, method: 'browser.open', params: { url: mainUrl } });
    assert.equal(rOpen.ok, true, `expected B4 positive open to succeed, got ${JSON.stringify(rOpen)}`);

    // Verify Target.setAutoAttach was enabled with waitForDebuggerOnStart: true
    const autoAttachCall = rt.cdpCalls.find((c) => c.method === 'Target.setAutoAttach');
    assert.ok(autoAttachCall, 'must call Target.setAutoAttach on page CDP session');
    assert.equal(autoAttachCall.params.autoAttach, true);
    assert.equal(autoAttachCall.params.waitForDebuggerOnStart, true);

    // Verify OOPIF was NOT resumed before Fetch.enable completed
    const oopifState = rt.childTargetStates.get('oopif_sess_1');
    assert.ok(oopifState, 'OOPIF target must have been attached');
    assert.equal(oopifState.fetchEnabled, true, 'OOPIF Fetch.enable must be active');
    assert.equal(oopifState.resumedBeforeFetch, false, 'OOPIF must NEVER resume before Fetch.enable');
    assert.equal(oopifState.resumed, true, 'OOPIF must resume after instrumentation completes');

    assert.equal(rt.deniedSink.requests.length, 0, 'ZERO denied requests from popup or OOPIF may reach sink');
    assert.equal(rt.allowedSink.requests.length, 3, 'main + popup allowed + OOPIF allowed must reach sink');
    assert.equal(rOpen.result.network_events_summary.by_type.document, 2);
    assert.equal(rOpen.result.network_events_summary.by_type.xhr_fetch, 3);
    assert.equal(rOpen.result.network_events_summary.blocked_by_policy, 2);

    await s.handleRequest({ id: 2, method: 'browser.close', params: { detach_only: false } });
    fs.rmSync(prof, { recursive: true, force: true });
  }

  // 2. Negative: OOPIF Fetch.enable failure does NOT resume target and fails closed
  {
    const rt = createMockPlaywrightRuntime({
      failureInjectors: { 'child.Fetch.enable': { remaining: 1, message: 'OOPIF Fetch failed' } },
      pageBehaviors: {
        [mainUrl]: {
          status: 200,
          finalUrl: mainUrl,
          requests: [
            { requestId: 'b4_neg_main', url: mainUrl, method: 'GET', resourceType: 'Document', fatal: true },
            {
              kind: 'child_target',
              sessionId: 'oopif_sess_fail',
              targetInfo: { targetId: 't_oopif_fail', type: 'iframe', url: 'http://127.0.0.2:18082/' },
              waitingForDebugger: true,
              requests: [
                { requestId: 'b4_never_sent', url: deniedUrl, method: 'GET', resourceType: 'Fetch' },
              ],
            },
          ],
        },
      },
    });
    const prof = makeTempDir('vb-pw-b4-fail-');
    const s = new PlaywrightAdapterSession({ runtime: rt });
    await s.handleRequest({ id: 0, method: 'init', params: makeInitParams({ profile_dir: prof }) });

    const rOpen = await s.handleRequest({ id: 1, method: 'browser.open', params: { url: mainUrl } });
    assert.equal(rOpen.ok, false, 'OOPIF instrumentation failure must fail closed');
    const st = rt.childTargetStates.get('oopif_sess_fail');
    assert.equal(st.resumed, false, 'failed OOPIF target must NEVER be resumed');
    assert.equal(rt.deniedSink.requests.length, 0);

    await s.handleRequest({ id: 2, method: 'browser.close', params: { detach_only: false } });
    fs.rmSync(prof, { recursive: true, force: true });
  }

  // 3. Negative: Unknown target type does NOT resume target and fails closed
  {
    const rt = createMockPlaywrightRuntime({
      pageBehaviors: {
        [mainUrl]: {
          status: 200,
          finalUrl: mainUrl,
          requests: [
            { requestId: 'b4_unk_main', url: mainUrl, method: 'GET', resourceType: 'Document', fatal: true },
            {
              kind: 'child_target',
              sessionId: 'unknown_sess_1',
              targetInfo: { targetId: 't_unk_1', type: 'unknown_exotic_target', url: 'http://127.0.0.1:18081/' },
              waitingForDebugger: true,
              requests: [
                { requestId: 'b4_unk_never', url: deniedUrl, method: 'GET', resourceType: 'Fetch' },
              ],
            },
          ],
        },
      },
    });
    const prof = makeTempDir('vb-pw-b4-unk-');
    const s = new PlaywrightAdapterSession({ runtime: rt });
    await s.handleRequest({ id: 0, method: 'init', params: makeInitParams({ profile_dir: prof }) });

    const rOpen = await s.handleRequest({ id: 1, method: 'browser.open', params: { url: mainUrl } });
    assert.equal(rOpen.ok, false, 'unknown target type must fail closed');
    const st = rt.childTargetStates.get('unknown_sess_1');
    assert.equal(st.resumed, false, 'unknown target type must NEVER be resumed');
    assert.equal(rt.deniedSink.requests.length, 0);

    await s.handleRequest({ id: 2, method: 'browser.close', params: { detach_only: false } });
    fs.rmSync(prof, { recursive: true, force: true });
  }
});

test('B5: dedicated-worker fetches and WebSockets enforce policy with exact single-count (no WebSocket double-count); worker setup failure fails closed', async () => {
  const pageUrl = 'http://127.0.0.1:18080/worker-page';
  const deniedOrigin = 'http://127.0.0.1:18081';

  // 1. Positive + denied worker fetch, positive + denied worker WS, and WebSocket double-count negative
  {
    const rt = createMockPlaywrightRuntime({
      allowedOrigins: ['http://127.0.0.1:18080'],
      pageBehaviors: {
        [pageUrl]: {
          status: 200,
          finalUrl: pageUrl,
          requests: [
            { requestId: 'b5_doc', url: pageUrl, method: 'GET', resourceType: 'Document', fatal: true },
            // Page WebSocket that ALSO emits CDP Fetch WebSocket upgrade -> must be counted ONCE, not twice!
            { kind: 'websocket', url: 'ws://127.0.0.1:18080/page-ws-ok', alsoEmitCdpWebSocket: true },
            {
              kind: 'child_target',
              sessionId: 'worker_sess_1',
              targetInfo: { targetId: 't_worker_1', type: 'worker', url: 'blob:http://127.0.0.1:18080/w1' },
              waitingForDebugger: true,
              requests: [
                { requestId: 'b5_wf_ok', networkId: 'net_wf_ok', url: 'http://127.0.0.1:18080/worker-allowed', method: 'GET', resourceType: 'Fetch' },
                { requestId: 'b5_wf_bad', networkId: 'net_wf_bad', url: `${deniedOrigin}/worker-denied`, method: 'GET', resourceType: 'Fetch' },
                { kind: 'worker_websocket', url: 'ws://127.0.0.1:18080/worker-ws-ok' },
                { kind: 'worker_websocket', url: 'ws://127.0.0.1:18081/worker-ws-denied' },
              ],
            },
          ],
        },
      },
    });
    const prof = makeTempDir('vb-pw-b5-pos-');
    const s = new PlaywrightAdapterSession({ runtime: rt });
    await s.handleRequest({ id: 0, method: 'init', params: makeInitParams({ profile_dir: prof }) });

    const rOpen = await s.handleRequest({ id: 1, method: 'browser.open', params: { url: pageUrl } });
    assert.equal(rOpen.ok, true, `expected B5 open to succeed, got ${JSON.stringify(rOpen)}`);
    // Dedicated-worker targets expose no per-target Fetch domain in real
    // Chromium; the worker must resume under browser-level Fetch instead.
    const workerState = rt.childTargetStates.get('worker_sess_1');
    assert.equal(workerState.fetchEnabled, false, 'worker target must not require per-target Fetch.enable');
    assert.equal(workerState.resumed, true, 'worker target must be resumed after browser-level Fetch check');
    assert.equal(rt.deniedSink.requests.length, 0, 'ZERO worker denied fetch or WS may reach denied sink');
    // Allowed sink receives: doc + page-ws-ok + worker-allowed + worker-ws-ok = 4 (note: alsoEmitCdpWebSocket also calls simulateFetchPaused -> sink in mock, so check telemetry counts strictly!)
    const summary = rOpen.result.network_events_summary;
    assert.equal(summary.by_type.document, 1);
    assert.equal(summary.by_type.xhr_fetch, 2, 'worker allowed + denied fetch must be counted exactly once each');
    assert.equal(
      summary.by_type.websocket_handshake,
      3,
      `expected exact 3 WS handshakes (1 page allowed with no double-count + 1 worker allowed + 1 worker denied), got ${JSON.stringify(summary.by_type)}`
    );
    assert.equal(summary.blocked_by_policy, 2, '1 denied worker fetch + 1 denied worker WS');

    await s.handleRequest({ id: 2, method: 'browser.close', params: { detach_only: false } });
    fs.rmSync(prof, { recursive: true, force: true });
  }

  // 2. Negative: worker resume (Runtime.runIfWaitingForDebugger) failure never
  // resumes the worker and fails closed. Per-target Fetch.enable is not used
  // for worker targets (unsupported by Chromium worker targets); a generic
  // setup failure must still poison the session.
  {
    const rt = createMockPlaywrightRuntime({
      failureInjectors: { 'child.Runtime.runIfWaitingForDebugger': { remaining: 1, message: 'worker resume failed' } },
      pageBehaviors: {
        [pageUrl]: {
          status: 200,
          finalUrl: pageUrl,
          requests: [
            { requestId: 'b5_neg_doc', url: pageUrl, method: 'GET', resourceType: 'Document', fatal: true },
            {
              kind: 'child_target',
              sessionId: 'worker_sess_fail',
              targetInfo: { targetId: 't_worker_fail', type: 'worker', url: 'blob:http://127.0.0.1:18080/w2' },
              waitingForDebugger: true,
              requests: [
                { requestId: 'b5_never', url: `${deniedOrigin}/worker-escape`, method: 'GET', resourceType: 'Fetch' },
              ],
            },
          ],
        },
      },
    });
    const prof = makeTempDir('vb-pw-b5-fail-');
    const s = new PlaywrightAdapterSession({ runtime: rt });
    await s.handleRequest({ id: 0, method: 'init', params: makeInitParams({ profile_dir: prof }) });

    const rOpen = await s.handleRequest({ id: 1, method: 'browser.open', params: { url: pageUrl } });
    assert.equal(rOpen.ok, false, 'worker instrumentation failure must fail closed');
    assert.equal(rt.childTargetStates.get('worker_sess_fail').resumed, false);
    assert.equal(rt.deniedSink.requests.length, 0);

    await s.handleRequest({ id: 2, method: 'browser.close', params: { detach_only: false } });
    fs.rmSync(prof, { recursive: true, force: true });
  }
});

test('B7: attached-CDP accepts loopback only, rejects remote/userinfo URLs, opens adapter-owned tab without resizing, and detaches without closing external browser', async () => {
  // 1. Reject invalid remote/userinfo attach URLs fail-closed
  for (const badUrl of [
    'http://10.0.0.5:9222',
    'ws://example.com:9222/devtools/browser/1',
    'http://user:pass@127.0.0.1:9222',
    'ftp://127.0.0.1:9222',
    '',
  ]) {
    const rtBad = createMockPlaywrightRuntime();
    const sBad = new PlaywrightAdapterSession({ runtime: rtBad });
    const prof = makeTempDir('vb-pw-b7-bad-');
    const res = await sBad.handleRequest({
      id: 0,
      method: 'init',
      params: makeInitParams({
        profile_dir: prof,
        top: { ownership: 'attached', attach_cdp_url: badUrl },
      }),
    });
    assert.equal(res.ok, false, `expected attach refusal for ${badUrl}`);
    assert.equal(res.error.code, 'attach_failed');
    fs.rmSync(prof, { recursive: true, force: true });
  }

  // 2. Valid loopback attach connects via connectOverCDP, preserves existing tab & viewport, detaches cleanly
  const pageUrl = 'http://127.0.0.1:18080/attached-ok';
  const rt = createMockPlaywrightRuntime({
    attachedInitialViewport: { width: 1024, height: 768 },
    pageBehaviors: {
      [pageUrl]: {
        status: 200,
        title: 'Attached Page',
        finalUrl: pageUrl,
        requests: [
          { requestId: 'b7_doc', url: pageUrl, method: 'GET', resourceType: 'Document', fatal: true },
          { requestId: 'b7_bad', url: 'http://127.0.0.1:18081/blocked.png', method: 'GET', resourceType: 'Image' },
        ],
      },
    },
  });
  const prof = makeTempDir('vb-pw-b7-ok-');
  const s = new PlaywrightAdapterSession({ runtime: rt });
  const initRes = await s.handleRequest({
    id: 0,
    method: 'init',
    params: makeInitParams({
      profile_dir: prof,
      top: { ownership: 'attached', attach_cdp_url: 'http://127.0.0.1:9222' },
    }),
  });
  assert.equal(initRes.ok, true, `expected loopback attach init ok, got ${JSON.stringify(initRes)}`);

  // Open without explicit viewport -> must NOT call setViewportSize on attached tab
  const openRes = await s.handleRequest({
    id: 1,
    method: 'browser.open',
    params: { url: pageUrl, timeout_ms: 5000 },
  });
  assert.equal(openRes.ok, true, `expected attached browser.open ok, got ${JSON.stringify(openRes)}`);
  assert.equal(rt.launchCalls.length, 0, 'attached mode must NEVER call launchPersistentContext');
  assert.equal(rt.connectOverCdpCalls.length, 1);
  assert.equal(rt.connectOverCdpCalls[0].endpointURL, 'http://127.0.0.1:9222');
  assert.deepEqual(openRes.result.viewport, { width: 1024, height: 768 });
  assert.equal(rt.deniedSink.requests.length, 0, 'attached mode still enforces request policy');

  // Attached mode rejects detach_only: false (must never kill external browser!)
  const badClose = await s.handleRequest({
    id: 2,
    method: 'browser.close',
    params: { reason: 'bad_kill', detach_only: false, timeout_ms: 1000 },
  });
  assert.equal(badClose.ok, false);
  assert.equal(badClose.error.code, 'attach_failed');
  assert.equal(rt.externalBrowserAlive, true);

  // Valid detach_only: true closes ONLY adapter-owned tab, disables Fetch, disconnects CDP, keeps external browser & pre-existing tab alive
  const detachRes = await s.handleRequest({
    id: 3,
    method: 'browser.close',
    params: { reason: 'explicit_close', detach_only: true, timeout_ms: 1000 },
  });
  assert.equal(detachRes.ok, true, `expected detach close ok, got ${JSON.stringify(detachRes)}`);
  assert.equal(detachRes.result.detached, true);
  assert.equal(detachRes.result.closed_tabs, 1);
  assert.equal(rt.browserDisconnected, true);
  assert.equal(rt.externalBrowserAlive, true, 'attached detach must NEVER terminate external browser');
  assert.equal(rt.browserCloseProtocolSent, false, 'attached detach must NEVER send Browser.close');
  assert.equal(rt.preExistingAttachedPage.closed, false, 'pre-existing external user tab must NEVER be closed');
  assert.equal(rt.lastBrowser._browserCdp.fetchDisabledCount >= 1, true, 'Fetch.disable must be called before detaching');
  assert.equal(fs.existsSync(prof), true, 'host profile_dir must NEVER be deleted');
  fs.rmSync(prof, { recursive: true, force: true });
});

test('CTRL-CAP-01: VB_AGENT_W4_QUALIFICATION_MAX_REQUESTS_TOTAL enforces in-flight cap (1..=15), fails closed on invalid values, and aborts fan-out before sink', async () => {
  // 1. Malformed or out-of-range values fail closed at init (never silently disable guard)
  for (const badVal of ['', '   ', '0', '-1', '16', '100', '5.5', '15px', 'abc']) {
    const rtBad = createMockPlaywrightRuntime();
    const prof = makeTempDir('vb-pw-cap-bad-');
    const sBad = new PlaywrightAdapterSession({
      runtime: rtBad,
      env: { VB_AGENT_W4_QUALIFICATION_MAX_REQUESTS_TOTAL: badVal },
    });
    const res = await sBad.handleRequest({
      id: 0,
      method: 'init',
      params: makeInitParams({ profile_dir: prof }),
    });
    assert.equal(res.ok, false, `malformed cap ${JSON.stringify(badVal)} must fail closed`);
    assert.equal(res.error.code, 'invalid_args');
    fs.rmSync(prof, { recursive: true, force: true });
  }

  // 2. Positive control below cap succeeds and forwards all requests
  {
    const okUrl = 'http://127.0.0.1:18080/small';
    const rt = createMockPlaywrightRuntime({
      pageBehaviors: {
        [okUrl]: {
          status: 200,
          finalUrl: okUrl,
          requests: [
            { requestId: 'cap_ok_1', url: okUrl, method: 'GET', resourceType: 'Document', fatal: true },
            { requestId: 'cap_ok_2', url: 'http://127.0.0.1:18080/a.png', method: 'GET', resourceType: 'Image' },
            { requestId: 'cap_ok_3', url: 'http://127.0.0.1:18080/api', method: 'GET', resourceType: 'Fetch' },
          ],
        },
      },
    });
    const prof = makeTempDir('vb-pw-cap-ok-');
    const s = new PlaywrightAdapterSession({
      runtime: rt,
      env: { VB_AGENT_W4_QUALIFICATION_MAX_REQUESTS_TOTAL: '5' },
    });
    const initRes = await s.handleRequest({ id: 0, method: 'init', params: makeInitParams({ profile_dir: prof }) });
    assert.equal(initRes.ok, true);
    const openRes = await s.handleRequest({ id: 1, method: 'browser.open', params: { url: okUrl } });
    assert.equal(openRes.ok, true);
    assert.equal(rt.allowedSink.requests.length, 3);
    assert.equal(openRes.result.network_events_summary.blocked_by_policy, 0);
    await s.handleRequest({ id: 2, method: 'browser.close', params: { detach_only: false } });
    fs.rmSync(prof, { recursive: true, force: true });
  }

  // 3. Fan-out negative: 12 allowed requests + 1 allowed WS with cap=5 -> AT MOST 5 reach sink, cap block in blocked_samples, RPC fails closed
  {
    const fanoutUrl = 'http://127.0.0.1:18080/fanout';
    const fanoutRequests = [
      { requestId: 'fo_1', url: fanoutUrl, method: 'GET', resourceType: 'Document', fatal: true },
    ];
    for (let i = 2; i <= 12; i++) {
      fanoutRequests.push({
        requestId: `fo_${i}`,
        url: `http://127.0.0.1:18080/sub-${i}.png`,
        method: 'GET',
        resourceType: 'Image',
      });
    }
    fanoutRequests.push({ kind: 'websocket', url: 'ws://127.0.0.1:18080/ws-after-cap' });

    const rt = createMockPlaywrightRuntime({
      pageBehaviors: {
        [fanoutUrl]: { status: 200, finalUrl: fanoutUrl, requests: fanoutRequests },
      },
    });
    const prof = makeTempDir('vb-pw-cap-fanout-');
    const s = new PlaywrightAdapterSession({
      runtime: rt,
      env: { VB_AGENT_W4_QUALIFICATION_MAX_REQUESTS_TOTAL: '5' },
    });
    const initRes = await s.handleRequest({ id: 0, method: 'init', params: makeInitParams({ profile_dir: prof }) });
    assert.equal(initRes.ok, true);

    const openRes = await s.handleRequest({ id: 1, method: 'browser.open', params: { url: fanoutUrl } });
    assert.equal(openRes.ok, false, 'fan-out exceeding cap must fail closed');
    assert.equal(openRes.error.code, 'policy_denied');
    assert.match(openRes.error.message, /qualification_request_cap_reached/);
    // Critical proof vs post-probe clamp: actual sink hits MUST NOT exceed cap (5)!
    assert.equal(
      rt.allowedSink.requests.length,
      5,
      `expected exact 5 requests to reach sink before in-flight abort, got ${rt.allowedSink.requests.length}`
    );
    const capSamples = (openRes.error.network_events_summary?.blocked_samples || []).filter(
      (b) => b.reason === 'qualification_request_cap_reached'
    );
    assert.ok(capSamples.length >= 1, 'blocked_samples must contain distinct qualification_request_cap_reached entry');

    // Subsequent request after cap abort must also fail closed with zero new sink hits
    const afterCap = await s.handleRequest({ id: 2, method: 'browser.open', params: { url: fanoutUrl } });
    assert.equal(afterCap.ok, false);
    assert.match(afterCap.error.message, /qualification_request_cap_reached/);
    assert.equal(rt.allowedSink.requests.length, 5, 'zero additional requests may reach sink after cap abort');

    await s.handleRequest({ id: 3, method: 'browser.close', params: { detach_only: false } });
    fs.rmSync(prof, { recursive: true, force: true });
  }

  // 4. Subprocess process-scoped env check: malformed VB_AGENT_W4_QUALIFICATION_MAX_REQUESTS_TOTAL fails closed
  {
    const dir = makeMissingRuntimePluginDir();
    try {
      const child = spawn(process.execPath, [path.join(dir, 'adapter.mjs')], {
        cwd: dir,
        env: {
          ...process.env,
          NODE_PATH: '',
          NODE_OPTIONS: '',
          VB_AGENT_W4_QUALIFICATION_MAX_REQUESTS_TOTAL: '16',
        },
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let stdout = '';
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', (c) => (stdout += c));
      child.stdin.write(
        JSON.stringify({ id: 0, method: 'init', params: makeInitParams({ profile_dir: '', top: { probe_mode: true } }) }) + '\n'
      );
      child.stdin.end();
      const exitCode = await new Promise((resolve) => child.on('close', resolve));
      assert.equal(exitCode, 0);
      const reply = JSON.parse(stdout.trim().split('\n')[0]);
      assert.equal(reply.ok, false);
      assert.equal(reply.error.code, 'invalid_args');
      assert.match(reply.error.message, /VB_AGENT_W4_QUALIFICATION_MAX_REQUESTS_TOTAL/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

test('B5: injected dedicated-worker WebSocket wrapper init script parses cleanly and gates classic/module worker bootstrap without syntax errors', async () => {
  const rt = createMockPlaywrightRuntime();
  const prof = makeTempDir('vb-pw-b5-script-');
  const s = new PlaywrightAdapterSession({ runtime: rt });
  await s.handleRequest({ id: 0, method: 'init', params: makeInitParams({ profile_dir: prof }) });
  const o = await s.handleRequest({ id: 1, method: 'browser.open', params: { url: 'about:blank' } });
  assert.equal(o.ok, true);
  const initScripts = rt.lastContext._initScripts;
  assert.equal(initScripts.length, 1, 'must register worker WebSocket wrapper init script on context');

  // Verify outer init script parses cleanly as JS
  const outerFn = new Function('globalThis', 'Blob', 'URL', 'MessageChannel', initScripts[0]);
  const capturedBlobs = [];
  const fakeGlobal = {
    location: { href: 'http://127.0.0.1:18080/page' },
    Worker: class FakeNativeWorker {
      constructor(url, opts) {
        this.url = url;
        this.opts = opts;
      }
      postMessage() {}
    },
    __vbWorkerWsCheck: async () => ({ allowed: false, reason: 'not_in_allowlist' }),
  };
  class FakeBlob {
    constructor(parts) {
      this.source = parts.join('');
      capturedBlobs.push(this.source);
    }
  }
  const FakeURL = class extends URL {
    static createObjectURL(blob) {
      return `blob:http://127.0.0.1:18080/${capturedBlobs.length}`;
    }
  };
  class FakeMessageChannel {
    constructor() {
      this.port1 = { postMessage() {}, onmessage: null };
      this.port2 = {};
    }
  }

  outerFn(fakeGlobal, FakeBlob, FakeURL, FakeMessageChannel);
  assert.equal(typeof fakeGlobal.Worker, 'function');

  // Exercise classic and module bootstrap generation and verify BOTH parse cleanly as JS
  new fakeGlobal.Worker('blob:http://127.0.0.1:18080/orig-classic');
  new fakeGlobal.Worker('http://127.0.0.1:18080/orig-mod.mjs', { type: 'module' });
  assert.equal(capturedBlobs.length, 2);
  assert.doesNotThrow(() => new Function(capturedBlobs[0]), 'classic worker bootstrap must parse cleanly');
  assert.doesNotThrow(() => new Function(capturedBlobs[1]), 'module worker bootstrap must parse cleanly');
  assert.ok(capturedBlobs[0].includes('importScripts('));
  assert.ok(capturedBlobs[1].includes('import('));

  await s.handleRequest({ id: 2, method: 'browser.close', params: { detach_only: false } });
  fs.rmSync(prof, { recursive: true, force: true });
});
