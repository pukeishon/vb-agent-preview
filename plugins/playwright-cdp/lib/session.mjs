import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  ADAPTER_CAPABILITIES,
  PINNED_BROWSER_VERSION,
  PROTOCOL_VERSION,
} from './capabilities.mjs';
import {
  NetworkTelemetryTracker,
  QUALIFICATION_CAP_REASON,
  classifyCdpRequestType,
  evaluateRequestPolicy,
  parseQualificationRequestCap,
  validateInitPolicy,
  validateLoopbackAttachCdpUrl,
} from './policy.mjs';
import { buildAxSnapshotNodes } from './ax_snapshot.mjs';

const SUPPORTED_CHILD_TARGET_TYPES = new Set(['iframe', 'worker', 'page']);

const WORKER_WS_WRAPPER_INIT_SCRIPT = `(() => {
  if (globalThis.__vbWorkerWrapperInstalled) return;
  globalThis.__vbWorkerWrapperInstalled = true;
  const NativeWorker = globalThis.Worker;
  if (typeof NativeWorker !== 'function') return;

  function buildBootstrapSource(origUrl, isModule) {
    const urlLit = JSON.stringify(origUrl);
    const loaderCode = isModule
      ? \`
      const __vbBuffered = [];
      let __vbLoaded = false;
      function __vbBufferHandler(ev) {
        if (ev.data && ev.data.__vbInitPort === true) return;
        if (!__vbLoaded) {
          ev.stopImmediatePropagation();
          __vbBuffered.push(ev.data);
        }
      }
      self.addEventListener('message', __vbBufferHandler);
      import(\${urlLit}).then(() => {
        __vbLoaded = true;
        self.removeEventListener('message', __vbBufferHandler);
        for (const data of __vbBuffered) {
          self.dispatchEvent(new MessageEvent('message', { data }));
        }
        __vbBuffered.length = 0;
      }).catch((err) => {
        __vbLoaded = true;
        self.removeEventListener('message', __vbBufferHandler);
        setTimeout(() => { throw err; }, 0);
      });
    \`
      : \`importScripts(\${urlLit});\`;

    return \`(() => {
      const NativeWebSocket = globalThis.WebSocket;
      let __vbPort = null;
      let __vbSeq = 0;
      const __vbPending = new Map();
      const __vbQueueBeforePort = [];

      function __vbSendCheck(id, url) {
        if (__vbPort) {
          __vbPort.postMessage({ __vbWsReq: true, id, url });
        } else {
          __vbQueueBeforePort.push({ id, url });
        }
      }

      function __vbHandleResp(msg) {
        if (!msg || msg.__vbWsResp !== true) return;
        const entry = __vbPending.get(msg.id);
        if (!entry) return;
        __vbPending.delete(msg.id);
        entry(Boolean(msg.allowed), msg.reason || 'Blocked by policy');
      }

      if (typeof NativeWebSocket === 'function') {
        class PolicyGatedWebSocket extends EventTarget {
          static CONNECTING = 0;
          static OPEN = 1;
          static CLOSING = 2;
          static CLOSED = 3;
          CONNECTING = 0;
          OPEN = 1;
          CLOSING = 2;
          CLOSED = 3;

          constructor(url, protocols) {
            super();
            let resolvedUrl;
            try {
              resolvedUrl = new URL(String(url), globalThis.location ? globalThis.location.href : undefined).toString();
            } catch {
              resolvedUrl = String(url);
            }
            this._url = resolvedUrl;
            this._protocols = protocols;
            this._readyState = 0;
            this._native = null;
            this._queuedSends = [];
            this._pendingClose = null;
            this._protocol = '';
            this._extensions = '';
            this._binaryType = 'blob';
            this.onopen = null;
            this.onmessage = null;
            this.onerror = null;
            this.onclose = null;

            const id = 'wws_' + (++__vbSeq);
            __vbPending.set(id, (allowed, reason) => {
              if (!allowed) {
                this._readyState = 3;
                const errEv = new Event('error');
                this.dispatchEvent(errEv);
                if (typeof this.onerror === 'function') { try { this.onerror(errEv); } catch {} }
                const closeEv = new CloseEvent('close', { code: 1008, reason: String(reason), wasClean: false });
                this.dispatchEvent(closeEv);
                if (typeof this.onclose === 'function') { try { this.onclose(closeEv); } catch {} }
                return;
              }
              if (this._pendingClose) {
                this._readyState = 3;
                const closeEv = new CloseEvent('close', { code: this._pendingClose.code || 1000, reason: this._pendingClose.reason || '', wasClean: true });
                this.dispatchEvent(closeEv);
                if (typeof this.onclose === 'function') { try { this.onclose(closeEv); } catch {} }
                return;
              }
              try {
                const real = this._protocols !== undefined
                  ? new NativeWebSocket(this._url, this._protocols)
                  : new NativeWebSocket(this._url);
                real.binaryType = this._binaryType;
                this._native = real;
                real.addEventListener('open', () => {
                  this._readyState = real.readyState;
                  this._protocol = real.protocol;
                  this._extensions = real.extensions;
                  for (const data of this._queuedSends) { try { real.send(data); } catch {} }
                  this._queuedSends = [];
                  const e = new Event('open');
                  this.dispatchEvent(e);
                  if (typeof this.onopen === 'function') { try { this.onopen(e); } catch {} }
                });
                real.addEventListener('message', (ev) => {
                  const e = new MessageEvent('message', { data: ev.data, origin: ev.origin });
                  this.dispatchEvent(e);
                  if (typeof this.onmessage === 'function') { try { this.onmessage(e); } catch {} }
                });
                real.addEventListener('error', () => {
                  this._readyState = real.readyState;
                  const e = new Event('error');
                  this.dispatchEvent(e);
                  if (typeof this.onerror === 'function') { try { this.onerror(e); } catch {} }
                });
                real.addEventListener('close', (ev) => {
                  this._readyState = 3;
                  const e = new CloseEvent('close', { code: ev.code, reason: ev.reason, wasClean: ev.wasClean });
                  this.dispatchEvent(e);
                  if (typeof this.onclose === 'function') { try { this.onclose(e); } catch {} }
                });
              } catch {
                this._readyState = 3;
                const errEv = new Event('error');
                this.dispatchEvent(errEv);
                if (typeof this.onerror === 'function') { try { this.onerror(errEv); } catch {} }
              }
            });
            __vbSendCheck(id, resolvedUrl);
          }

          get url() { return this._url; }
          get readyState() { return this._native ? this._native.readyState : this._readyState; }
          get bufferedAmount() { return this._native ? this._native.bufferedAmount : 0; }
          get protocol() { return this._native ? this._native.protocol : this._protocol; }
          get extensions() { return this._native ? this._native.extensions : this._extensions; }
          get binaryType() { return this._native ? this._native.binaryType : this._binaryType; }
          set binaryType(v) { this._binaryType = v; if (this._native) this._native.binaryType = v; }
          send(data) {
            if (this._native) return this._native.send(data);
            if (this._readyState === 0) this._queuedSends.push(data);
            else throw new DOMException('WebSocket is closed', 'InvalidStateError');
          }
          close(code, reason) {
            if (this._native) return this._native.close(code, reason);
            this._pendingClose = { code, reason };
            this._readyState = 2;
          }
        }
        Object.defineProperty(globalThis, 'WebSocket', {
          value: PolicyGatedWebSocket,
          writable: false,
          configurable: false,
        });
      }

      if (typeof globalThis.Worker === 'function') {
        Object.defineProperty(globalThis, 'Worker', {
          value: function BlockedNestedWorker() {
            throw new DOMException('Nested Worker creation is blocked by policy', 'SecurityError');
          },
          writable: false,
          configurable: false,
        });
      }

      function __vbInitPortHandler(ev) {
        if (ev.data && ev.data.__vbInitPort === true && ev.ports && ev.ports[0]) {
          ev.stopImmediatePropagation();
          self.removeEventListener('message', __vbInitPortHandler);
          __vbPort = ev.ports[0];
          __vbPort.onmessage = (pe) => __vbHandleResp(pe.data);
          for (const item of __vbQueueBeforePort) {
            __vbPort.postMessage({ __vbWsReq: true, id: item.id, url: item.url });
          }
          __vbQueueBeforePort.length = 0;
        }
      }
      self.addEventListener('message', __vbInitPortHandler);
      \${loaderCode}
    })();\`;
  }

  class PolicyGatedWorker extends NativeWorker {
    constructor(scriptURL, options) {
      const resolvedScriptUrl = new URL(String(scriptURL), globalThis.location ? globalThis.location.href : undefined).toString();
      const isModule = Boolean(options && options.type === 'module');
      const bootstrapSource = buildBootstrapSource(resolvedScriptUrl, isModule);
      const bootstrapBlob = new Blob([bootstrapSource], { type: 'text/javascript' });
      const bootstrapUrl = URL.createObjectURL(bootstrapBlob);
      const channel = new MessageChannel();
      super(bootstrapUrl, options);
      channel.port1.onmessage = async (ev) => {
        const msg = ev.data;
        if (!msg || msg.__vbWsReq !== true) return;
        let allowed = false;
        let reason = 'worker_ws_binding_unavailable';
        try {
          if (typeof globalThis.__vbWorkerWsCheck === 'function') {
            const res = await globalThis.__vbWorkerWsCheck({ id: msg.id, url: msg.url });
            allowed = Boolean(res && res.allowed);
            reason = res && res.reason ? String(res.reason) : (allowed ? '' : 'Blocked by policy');
          }
        } catch {
          allowed = false;
          reason = 'worker_ws_check_error';
        }
        try {
          channel.port1.postMessage({ __vbWsResp: true, id: msg.id, allowed, reason });
        } catch {}
      };
      this.postMessage({ __vbInitPort: true }, [channel.port2]);
    }
  }

  Object.defineProperty(globalThis, 'Worker', {
    value: PolicyGatedWorker,
    writable: false,
    configurable: false,
  });
})();`;

class ChildTargetCdpSession extends EventEmitter {
  constructor(parentCdp, sessionId, targetInfo) {
    super();
    this.parentCdp = parentCdp;
    this.sessionId = sessionId;
    this.targetInfo = targetInfo || {};
    this.detached = false;
    this._seq = 0;
    this._pending = new Map();
    this._onMessage = (ev) => {
      if (!ev || ev.sessionId !== this.sessionId || typeof ev.message !== 'string') return;
      let parsed;
      try {
        parsed = JSON.parse(ev.message);
      } catch {
        return;
      }
      if (parsed.id !== undefined && this._pending.has(parsed.id)) {
        const entry = this._pending.get(parsed.id);
        this._pending.delete(parsed.id);
        if (parsed.error) {
          entry.reject(new Error(parsed.error.message || JSON.stringify(parsed.error)));
        } else {
          entry.resolve(parsed.result || {});
        }
      } else if (typeof parsed.method === 'string') {
        this.emit(parsed.method, parsed.params || {});
      }
    };
    this._onDetached = (ev) => {
      if (ev && ev.sessionId === this.sessionId) {
        this._markDetached('target detached');
      }
    };
    parentCdp.on('Target.receivedMessageFromTarget', this._onMessage);
    parentCdp.on('Target.detachedFromTarget', this._onDetached);
  }

  _markDetached(reason) {
    if (this.detached) return;
    this.detached = true;
    if (typeof this.parentCdp.off === 'function') {
      this.parentCdp.off('Target.receivedMessageFromTarget', this._onMessage);
      this.parentCdp.off('Target.detachedFromTarget', this._onDetached);
    }
    for (const [, entry] of this._pending) {
      entry.reject(new Error(reason));
    }
    this._pending.clear();
  }

  async send(method, params = {}) {
    if (this.detached) {
      throw new Error('child target CDP session detached');
    }
    const id = ++this._seq;
    const message = JSON.stringify({ id, method, params });
    return new Promise((resolve, reject) => {
      this._pending.set(id, { resolve, reject });
      this.parentCdp
        .send('Target.sendMessageToTarget', { sessionId: this.sessionId, message })
        .catch((err) => {
          if (this._pending.has(id)) {
            this._pending.delete(id);
            reject(err);
          }
        });
    });
  }

  async detach() {
    this._markDetached('detached by adapter');
  }
}

const MIN_VIEWPORT_OBS = 1;
const MAX_VIEWPORT_OBS = 10_000;
const MIN_RESIZE_W = 320;
const MAX_RESIZE_W = 3_840;
const MIN_RESIZE_H = 240;
const MAX_RESIZE_H = 2_160;
const MAX_RELATIVE_DELTA = 10_000;

const LAUNCH_HARDENING_ARGS = Object.freeze([
  '--disable-background-networking',
  '--disable-component-update',
  '--disable-sync',
  '--metrics-recording-only',
  '--no-default-browser-check',
  '--no-first-run',
  '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
  '--disable-features=Translate,OptimizationHints,MediaRouter,CalculateNativeWinOcclusion',
]);

function isStrictInteger(v) {
  return typeof v === 'number' && Number.isSafeInteger(v);
}

function parseStrictViewportObject(vp) {
  if (!vp || typeof vp !== 'object' || Array.isArray(vp)) return null;
  const keys = Object.keys(vp);
  if (keys.length !== 2 || !keys.includes('width') || !keys.includes('height')) return null;
  const w = vp.width;
  const h = vp.height;
  if (!isStrictInteger(w) || !isStrictInteger(h)) return null;
  if (w < MIN_VIEWPORT_OBS || w > MAX_VIEWPORT_OBS || h < MIN_VIEWPORT_OBS || h > MAX_VIEWPORT_OBS) {
    return null;
  }
  return { width: w, height: h };
}

function sanitizeFilename(raw) {
  const base = path.basename(String(raw || 'download.bin'));
  let cleaned = '';
  for (const ch of base) {
    if (/[A-Za-z0-9.\-_]/.test(ch)) {
      cleaned += ch;
    } else {
      cleaned += '_';
    }
  }
  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return 'download.bin';
  }
  return cleaned;
}

function parseImageDimensions(buf, format) {
  if (!Buffer.isBuffer(buf)) return { width: 0, height: 0 };
  if (format === 'png') {
    if (
      buf.length >= 24 &&
      buf[0] === 0x89 &&
      buf[1] === 0x50 &&
      buf[2] === 0x4e &&
      buf[3] === 0x47
    ) {
      return {
        width: buf.readUInt32BE(16),
        height: buf.readUInt32BE(20),
      };
    }
    return { width: 0, height: 0 };
  }
  if (format === 'jpeg') {
    if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) {
      return { width: 0, height: 0 };
    }
    let off = 2;
    while (off + 9 < buf.length) {
      if (buf[off] !== 0xff) break;
      const marker = buf[off + 1];
      off += 2;
      if (marker === 0xd9 || marker === 0xda) break;
      if (off + 2 > buf.length) break;
      const segLen = buf.readUInt16BE(off);
      if (segLen < 2 || off + segLen > buf.length) break;
      // SOF0..SOF3, SOF5..SOF7, SOF9..SOF11, SOF13..SOF15
      const isSof =
        (marker >= 0xc0 && marker <= 0xc3) ||
        (marker >= 0xc5 && marker <= 0xc7) ||
        (marker >= 0xc9 && marker <= 0xcb) ||
        (marker >= 0xcd && marker <= 0xcf);
      if (isSof && off + 7 <= buf.length) {
        return {
          height: buf.readUInt16BE(off + 3),
          width: buf.readUInt16BE(off + 5),
        };
      }
      off += segLen;
    }
  }
  return { width: 0, height: 0 };
}

function truncateUtf8String(str, maxBytes) {
  const buf = Buffer.from(str, 'utf8');
  if (buf.length <= maxBytes) return str;
  // Walk back from UTF-8 continuation bytes so we never split a codepoint
  let end = maxBytes;
  while (end > 0 && (buf[end] & 0xc0) === 0x80) {
    end -= 1;
  }
  return buf.subarray(0, end).toString('utf8');
}

export class PlaywrightAdapterSession {
  constructor({ runtime, dnsLookup, env } = {}) {
    this.runtime = runtime;
    this.dnsLookup = dnsLookup;
    this.env = env || process.env;
    this.telemetry = new NetworkTelemetryTracker();

    this.initialized = false;
    this.closed = false;
    this.probeMode = false;
    this.ownership = 'owned';
    this.attachCdpUrl = null;
    this.profileDir = null;
    this.ownsTempProbeDir = false;
    this.policy = null;
    this.downloadPolicy = { mode: 'deny', quarantine_dir: null, max_download_bytes: 10 * 1024 * 1024 };

    // CTRL-CAP-01 process-scoped qualification request cap (null when env var absent)
    this._qualificationCap = null;
    this._qualificationUsed = 0;
    this._qualificationCapAborted = false;

    this.browser = null;
    this.context = null;
    this.browserCdp = null;
    this._browserFetchCdp = null;
    this._contextReady = false;
    this._fatalInstrumentationError = null;

    this.cdpSessions = new Set();
    this.fetchEnabledSessions = new Set();
    this.ownedPages = new Set();
    this.instrumentedPages = new WeakMap();
    this._inProgressPageSetups = new WeakMap();
    this.instrumentedFrames = new WeakSet();
    this.tabs = new Map();
    this.nextTabNum = 1;
    this.wsSeq = 0;

    // Exact single-count deduplication across browser-level & child-target Fetch + WebSocket shims
    this._seenNetworkDecisions = new Map();
    this._wsAllowedByShim = new Map();

    this._activeRedirects = null;
    this._lastBlockDecision = null;
    this._pendingDownloads = [];
    this._pendingDownloadError = null;
    this._inFlightDownloads = new Set();
    this._inFlightIntercepts = new Set();
    this._pendingTargetSetups = new Set();
  }

  _diag(msg) {
    try {
      process.stderr.write(`[playwright-cdp] ${msg}\n`);
    } catch {
      // ignore broken stderr
    }
  }

  async _settlePendingTargetSetups() {
    while (this._pendingTargetSetups.size > 0) {
      const batch = [...this._pendingTargetSetups];
      await Promise.allSettled(batch);
    }
  }

  async _settleInFlightIntercepts() {
    await this._settlePendingTargetSetups();
    if (this._inFlightIntercepts.size > 0) {
      await Promise.allSettled([...this._inFlightIntercepts]);
    }
  }

  _markFatalInstrumentationError(err) {
    if (!this._fatalInstrumentationError) {
      this._fatalInstrumentationError = err instanceof Error ? err : new Error(String(err || 'instrumentation failed'));
      this._diag(`fatal_instrumentation_error: ${this._fatalInstrumentationError.message}`);
    }
    this._contextReady = false;
  }

  _recordSeenNetworkDecision(key, decision) {
    if (!key) return;
    this._seenNetworkDecisions.set(key, decision);
    if (this._seenNetworkDecisions.size > 10_000) {
      const first = this._seenNetworkDecisions.keys().next().value;
      this._seenNetworkDecisions.delete(first);
    }
  }

  _addAllowedWsShimToken(url) {
    if (!url) return;
    this._wsAllowedByShim.set(url, (this._wsAllowedByShim.get(url) || 0) + 1);
  }

  _consumeAllowedWsShimToken(url) {
    if (!url) return false;
    const count = this._wsAllowedByShim.get(url) || 0;
    if (count <= 0) return false;
    if (count === 1) this._wsAllowedByShim.delete(url);
    else this._wsAllowedByShim.set(url, count - 1);
    return true;
  }

  /**
   * CTRL-CAP-01 synchronous in-flight qualification budget reservation.
   * Returns { allowed: true } if no cap or slot reserved; returns { allowed: false, ... }
   * when cap is reached (stopping further requests before they reach any network sink).
   */
  _tryReserveQualificationBudget(url, requestType, requestId) {
    if (this._qualificationCap === null) {
      return { allowed: true };
    }
    if (this._qualificationCapAborted || this._qualificationUsed >= this._qualificationCap) {
      if (!this._qualificationCapAborted) {
        this._qualificationCapAborted = true;
        this._diag(
          `${QUALIFICATION_CAP_REASON} cap=${this._qualificationCap} used=${this._qualificationUsed}`
        );
      }
      const decision = {
        allowed: false,
        reason: QUALIFICATION_CAP_REASON,
        errorCode: 'policy_denied',
      };
      this.telemetry.record({
        requestId,
        type: requestType,
        allowed: false,
        url,
        reason: QUALIFICATION_CAP_REASON,
      });
      this._lastBlockDecision = decision;
      return decision;
    }
    this._qualificationUsed += 1;
    return { allowed: true };
  }

  _capAbortError(id) {
    return this._err(
      id,
      'policy_denied',
      `${QUALIFICATION_CAP_REASON}: in-flight request ceiling (${this._qualificationCap}) reached`
    );
  }

  _fatalInstrumentationErr(id) {
    return this._err(
      id,
      'adapter_unavailable',
      `instrumentation failed closed: ${this._fatalInstrumentationError?.message || 'unknown error'}`
    );
  }

  _assertContextAndTabReady(tab) {
    if (this._fatalInstrumentationError) {
      return {
        ok: false,
        code: 'adapter_unavailable',
        message: `instrumentation failed closed: ${this._fatalInstrumentationError.message}`,
      };
    }
    if (this._qualificationCapAborted) {
      return {
        ok: false,
        code: 'policy_denied',
        message: `${QUALIFICATION_CAP_REASON}: in-flight request ceiling (${this._qualificationCap}) reached`,
      };
    }
    if (!this._contextReady || !this.context || !this.browserCdp || !this.fetchEnabledSessions.has(this.browserCdp)) {
      return {
        ok: false,
        code: 'adapter_unavailable',
        message: 'browser context instrumentation is not ready',
      };
    }
    if (tab) {
      const info = this.instrumentedPages.get(tab.page);
      if (!info || !info.ready || !tab.cdp) {
        return {
          ok: false,
          code: 'adapter_unavailable',
          message: 'page target instrumentation is not ready',
        };
      }
    }
    return { ok: true };
  }

  _ok(id, result) {
    return { id, ok: true, result };
  }

  _err(id, code, message, extra = {}) {
    return {
      id,
      ok: false,
      error: {
        code,
        message: String(message || code),
        retryable: false,
        ...extra,
        network_events_summary: this.telemetry.drainDelta(),
      },
    };
  }

  async handleRequest(req) {
    if (!req || typeof req !== 'object' || Array.isArray(req)) {
      return this._err(null, 'invalid_args', 'request must be a JSON object');
    }
    const id = req.id !== undefined ? req.id : null;
    const method = req.method;
    const params = req.params && typeof req.params === 'object' && !Array.isArray(req.params) ? req.params : {};

    if (typeof method !== 'string' || !method) {
      return this._err(id, 'invalid_args', 'request missing method');
    }

    if (method === 'init') {
      return this._handleInit(id, params);
    }

    if (!this.initialized) {
      return this._err(id, 'invalid_args', 'init must precede browser RPC calls');
    }

    switch (method) {
      case 'browser.open':
        return this._handleOpen(id, params);
      case 'browser.navigate':
        return this._handleNavigate(id, params);
      case 'browser.snapshot':
        return this._handleSnapshot(id, params);
      case 'browser.act':
        return this._handleAct(id, params);
      case 'browser.screenshot':
        return this._handleScreenshot(id, params);
      case 'browser.eval':
        return this._handleEval(id, params);
      case 'browser.close':
        return this._handleClose(id, params);
      default:
        return this._err(id, 'invalid_args', `unknown method ${JSON.stringify(method)}`);
    }
  }

  async _handleInit(id, params) {
    if (this.initialized) {
      return this._err(id, 'invalid_args', 'init already completed');
    }
    if (params.protocol_version !== PROTOCOL_VERSION) {
      return this._err(
        id,
        'invalid_args',
        `unsupported protocol_version ${JSON.stringify(params.protocol_version)}`
      );
    }
    if (params.roles !== undefined) {
      if (!Array.isArray(params.roles) || !params.roles.includes('web_browser')) {
        return this._err(id, 'invalid_args', 'roles must include web_browser');
      }
    }

    // CTRL-CAP-01: parse controller-scoped qualification cap (fail closed on malformed/out-of-range)
    const capRes = parseQualificationRequestCap(this.env);
    if (!capRes.ok) {
      return this._err(id, 'invalid_args', capRes.error);
    }

    // B7: Ownership & loopback-only attach_cdp_url validation
    const ownership = params.ownership ?? 'owned';
    if (ownership !== 'owned' && ownership !== 'attached') {
      return this._err(
        id,
        'attach_failed',
        `unsupported ownership ${JSON.stringify(ownership)}`
      );
    }
    let validatedAttachUrl = null;
    if (ownership === 'owned') {
      if (params.attach_cdp_url !== null && params.attach_cdp_url !== undefined) {
        return this._err(
          id,
          'attach_failed',
          'attach_cdp_url must be null in owned mode'
        );
      }
    } else {
      const attachCheck = validateLoopbackAttachCdpUrl(params.attach_cdp_url);
      if (!attachCheck.ok) {
        return this._err(id, 'attach_failed', attachCheck.error);
      }
      validatedAttachUrl = attachCheck.url;
    }

    // Validate policy fail-closed
    const polRes = validateInitPolicy(params);
    if (!polRes.ok) {
      return this._err(id, 'invalid_args', polRes.error);
    }

    // Validate download policy
    const dp = params.download_policy || { mode: 'deny', quarantine_dir: null, max_download_bytes: 10 * 1024 * 1024 };
    if (dp.mode !== 'deny' && dp.mode !== 'quarantine') {
      return this._err(id, 'invalid_args', `unknown download_policy.mode ${JSON.stringify(dp.mode)}`);
    }
    if (dp.mode === 'quarantine') {
      if (typeof dp.quarantine_dir !== 'string' || !dp.quarantine_dir.trim() || dp.quarantine_dir.includes('\0')) {
        return this._err(id, 'invalid_args', 'download_policy.quarantine_dir is required in quarantine mode');
      }
    }
    const maxDownloadBytes =
      isStrictInteger(dp.max_download_bytes) && dp.max_download_bytes > 0
        ? dp.max_download_bytes
        : 10 * 1024 * 1024;

    // Validate profile directory (use host profile_dir; in probe_mode handle empty path with temp probe dir)
    const probeMode = Boolean(params.probe_mode);
    const rawProfileDir = params.profile?.profile_dir;
    if (typeof rawProfileDir !== 'string' || rawProfileDir.includes('\0')) {
      return this._err(id, 'invalid_args', 'profile.profile_dir must be a valid path string');
    }
    let resolvedProfileDir = rawProfileDir.trim();
    let ownsTempProbeDir = false;
    if (!resolvedProfileDir && ownership === 'owned') {
      if (!probeMode) {
        return this._err(
          id,
          'invalid_args',
          'profile.profile_dir must be non-empty in non-probe owned mode (never falls back to default browser profile)'
        );
      }
      resolvedProfileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vb-pw-probe-'));
      ownsTempProbeDir = true;
    }

    // Verify pinned Playwright runtime + Chromium binary presence fail-closed (zero auto-download)
    if (!this.runtime || typeof this.runtime.verifyInstalled !== 'function') {
      if (ownsTempProbeDir) this._removeDirSafe(resolvedProfileDir);
      return this._err(id, 'adapter_unavailable', 'Playwright runtime unavailable');
    }
    const verify = this.runtime.verifyInstalled({ requireBinary: ownership === 'owned' });
    if (!verify || !verify.ok) {
      if (ownsTempProbeDir) this._removeDirSafe(resolvedProfileDir);
      return this._err(
        id,
        'adapter_unavailable',
        verify?.error || 'pinned playwright-core or Chromium binary missing'
      );
    }

    this.ownership = ownership;
    this.attachCdpUrl = validatedAttachUrl;
    this.probeMode = probeMode;
    this.profileDir = resolvedProfileDir;
    this.ownsTempProbeDir = ownsTempProbeDir;
    this.policy = polRes.policy;
    this._qualificationCap = capRes.cap;
    this.downloadPolicy = {
      mode: dp.mode,
      quarantine_dir: dp.mode === 'quarantine' ? dp.quarantine_dir.trim() : null,
      max_download_bytes: maxDownloadBytes,
    };
    this.initialized = true;

    // B1: never report Node adapter process.pid as browser_pid; omit when actual browser PID is unavailable
    return this._ok(id, {
      ready: true,
      capabilities: { ...ADAPTER_CAPABILITIES, interception_scope: [...ADAPTER_CAPABILITIES.interception_scope] },
    });
  }

  async _teardownObjects({ browser, context, cdpSessions, ownedPages, ownership }) {
    for (const cdp of cdpSessions || []) {
      if (this.fetchEnabledSessions.has(cdp)) {
        await cdp.send('Fetch.disable').catch(() => {});
        this.fetchEnabledSessions.delete(cdp);
      }
      await cdp.detach().catch(() => {});
      this.cdpSessions.delete(cdp);
    }

    if (ownership === 'attached') {
      // B7: Close ONLY adapter-owned tabs; NEVER close context or send Browser.close!
      for (const page of ownedPages || []) {
        await page.close().catch(() => {});
        this.ownedPages.delete(page);
      }
      if (browser && typeof browser.close === 'function') {
        await browser.close().catch(() => {});
      }
    } else {
      if (context && typeof context.close === 'function') {
        await context.close().catch(() => {});
      } else if (browser && typeof browser.close === 'function') {
        await browser.close().catch(() => {});
      }
    }
  }

  async _invalidateAndTeardownContext() {
    const browser = this.browser;
    const context = this.context;
    const cdpSessions = [...this.cdpSessions];
    const ownedPages = [...this.ownedPages];
    this.browser = null;
    this.context = null;
    this.browserCdp = null;
    this._contextReady = false;
    this.tabs.clear();
    await this._teardownObjects({
      browser,
      context,
      cdpSessions,
      ownedPages,
      ownership: this.ownership,
    });
  }

  async _evaluateWebSocketDecision(url, reqId) {
    // CTRL-CAP-01 budget check first (synchronous reservation before any await)
    const budget = this._tryReserveQualificationBudget(url, 'websocket_handshake', reqId);
    if (!budget.allowed) {
      return budget;
    }

    const decision = await evaluateRequestPolicy(
      url,
      'websocket_handshake',
      this.policy,
      this.dnsLookup
    );
    this.telemetry.record({
      requestId: reqId,
      type: 'websocket_handshake',
      allowed: decision.allowed,
      url,
      reason: decision.reason,
    });
    if (decision.allowed) {
      this._addAllowedWsShimToken(url);
    } else {
      this._lastBlockDecision = decision;
    }
    return decision;
  }

  async _ensureContext(initialViewport) {
    if (this._fatalInstrumentationError) {
      throw Object.assign(
        new Error(`instrumentation failed closed: ${this._fatalInstrumentationError.message}`),
        { adapterCode: 'adapter_unavailable' }
      );
    }
    if (this._contextReady && this.context && this.browserCdp) {
      return this.context;
    }

    let browser = null;
    let context = null;
    let browserCdp = null;
    const createdCdpSessions = [];

    try {
      if (this.ownership === 'attached') {
        if (typeof this.runtime.connectOverCDP !== 'function') {
          throw Object.assign(new Error('runtime does not support connectOverCDP'), {
            adapterCode: 'attach_failed',
          });
        }
        browser = await this.runtime.connectOverCDP(this.attachCdpUrl, {});
        const contexts = typeof browser.contexts === 'function' ? browser.contexts() : [];
        context = contexts[0] || (typeof browser.newContext === 'function' ? await browser.newContext() : null);
        if (!context) {
          throw Object.assign(new Error('attached CDP browser exposed no usable context'), {
            adapterCode: 'attach_failed',
          });
        }
      } else {
        context = await this.runtime.launchPersistentContext(this.profileDir, {
          headless: true,
          viewport: initialViewport || { width: 1280, height: 720 },
          acceptDownloads: this.downloadPolicy.mode === 'quarantine',
          serviceWorkers: 'block',
          args: [...LAUNCH_HARDENING_ARGS],
        });
        browser = typeof context.browser === 'function' ? context.browser() : null;
      }

      // B1: Verify actual Chromium version matches pinned version
      const reportedVersion =
        browser && typeof browser.version === 'function' ? String(browser.version() || '') : '';
      if (!reportedVersion.includes(PINNED_BROWSER_VERSION)) {
        throw Object.assign(
          new Error(
            `Chromium version mismatch: expected ${PINNED_BROWSER_VERSION}, got ${JSON.stringify(reportedVersion)}`
          ),
          { adapterCode: 'adapter_unavailable' }
        );
      }

      // B3/B4/B5: Install browser-level Fetch.enable BEFORE any page navigation or popup/OOPIF/worker creation
      if (!browser || typeof browser.newBrowserCDPSession !== 'function') {
        throw Object.assign(new Error('Playwright browser.newBrowserCDPSession() unavailable'), {
          adapterCode: 'adapter_unavailable',
        });
      }
      browserCdp = await browser.newBrowserCDPSession();
      createdCdpSessions.push(browserCdp);
      this.cdpSessions.add(browserCdp);
      await this._attachFetchInterceptor(browserCdp);
      this._browserFetchCdp = browserCdp;

      // Intercept page/frame/popup WebSocket handshakes BEFORE any socket connects
      await context.routeWebSocket(/.*/, (wsRoute) => {
        const p = (async () => {
          const reqId = `ws_${++this.wsSeq}`;
          let url = '';
          try {
            url = typeof wsRoute.url === 'function' ? String(wsRoute.url() || '') : '';
            const decision = await this._evaluateWebSocketDecision(url, reqId);
            if (decision.allowed) {
              wsRoute.connectToServer();
            } else {
              wsRoute.close({ code: 1008, reason: decision.reason || 'Blocked by policy' });
            }
          } catch {
            this.telemetry.record({
              requestId: reqId,
              type: 'websocket_handshake',
              allowed: false,
              url,
              reason: 'ws_handler_error',
            });
            this._lastBlockDecision = { allowed: false, reason: 'ws_handler_error', errorCode: 'policy_denied' };
            try {
              wsRoute.close({ code: 1008, reason: 'Blocked by policy' });
            } catch {
              // ignore
            }
          }
        })().finally(() => {
          this._inFlightIntercepts.delete(p);
        });
        this._inFlightIntercepts.add(p);
        return p;
      });

      // B5: Install dedicated-worker WebSocket pre-network gate via context binding + init script
      if (typeof context.exposeBinding === 'function' && typeof context.addInitScript === 'function') {
        await context.exposeBinding('__vbWorkerWsCheck', async (_source, payload) => {
          const reqId = `wws_${++this.wsSeq}`;
          const url = typeof payload?.url === 'string' ? payload.url : '';
          try {
            const decision = await this._evaluateWebSocketDecision(url, reqId);
            return { allowed: Boolean(decision.allowed), reason: decision.reason || null };
          } catch {
            this.telemetry.record({
              requestId: reqId,
              type: 'websocket_handshake',
              allowed: false,
              url,
              reason: 'worker_ws_handler_error',
            });
            this._lastBlockDecision = {
              allowed: false,
              reason: 'worker_ws_handler_error',
              errorCode: 'policy_denied',
            };
            return { allowed: false, reason: 'worker_ws_handler_error' };
          }
        });
        await context.addInitScript(WORKER_WS_WRAPPER_INIT_SCRIPT);
      }

      // Temporarily bind context for initial page instrumentation in owned mode; cleared on catch
      if (this.ownership === 'owned') {
        for (const p of context.pages()) {
          const pageCdp = await this._instrumentPage(p, { context });
          createdCdpSessions.push(pageCdp);
        }
      }

      // B3/B4: Instrument future popup/new pages; popup setup failure is FATAL (never swallowed!)
      if (typeof context.on === 'function') {
        context.on('page', (newPage) => {
          if (this.ownership === 'attached') {
            this.ownedPages.add(newPage);
          }
          this._diag(`popup_attached url=${typeof newPage.url === 'function' ? newPage.url() : ''}`);
          const setupPromise = this._instrumentPage(newPage, { context })
            .catch(async (err) => {
              this._markFatalInstrumentationError(
                new Error(`popup instrumentation failed: ${err?.message || err}`)
              );
              await newPage.close().catch(() => {});
              await this._invalidateAndTeardownContext().catch(() => {});
            })
            .finally(() => {
              this._pendingTargetSetups.delete(setupPromise);
            });
          this._pendingTargetSetups.add(setupPromise);
        });
      }

      // Transactional commit: ONLY mark context ready after ALL setup steps succeed!
      this.browser = browser;
      this.context = context;
      this.browserCdp = browserCdp;
      this._contextReady = true;
      return context;
    } catch (err) {
      this.browser = null;
      this.context = null;
      this.browserCdp = null;
      this._contextReady = false;
      await this._teardownObjects({
        browser,
        context,
        cdpSessions: createdCdpSessions,
        ownedPages: [],
        ownership: this.ownership,
      });
      if (!err?.adapterCode) {
        err = Object.assign(err instanceof Error ? err : new Error(String(err)), {
          adapterCode: this.ownership === 'attached' && /connect/i.test(String(err)) ? 'attach_failed' : 'adapter_unavailable',
        });
      }
      throw err;
    }
  }

  async _attachFetchInterceptor(cdp) {
    // Register Fetch.requestPaused listener BEFORE Fetch.enable so no early request can slip or hang
    cdp.on('Fetch.requestPaused', (event) => {
      const p = (async () => {
        const requestId = event?.requestId;
        if (!requestId) return;
        const rawUrl = event?.request?.url;
        const method = event?.request?.method || 'GET';
        const networkId = typeof event?.networkId === 'string' && event.networkId ? event.networkId : null;
        const isRedirect = Boolean(event?.redirectedRequestId);
        const dedupKey = networkId ? `net:${networkId}:${method}:${rawUrl || ''}:${isRedirect ? '1' : '0'}` : null;

        try {
          // Single-count dedup when both child-target Fetch and browser-level Fetch see the same networkId
          if (dedupKey && this._seenNetworkDecisions.has(dedupKey)) {
            const prior = this._seenNetworkDecisions.get(dedupKey);
            if (prior.allowed) {
              await cdp.send('Fetch.continueRequest', { requestId }).catch(() => {});
            } else {
              await cdp.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }).catch(() => {});
            }
            return;
          }

          const cls = classifyCdpRequestType(event);
          if (!cls.ok) {
            const failDec = { allowed: false, reason: cls.reason, errorCode: 'policy_denied' };
            this._recordSeenNetworkDecision(dedupKey, failDec);
            this.telemetry.record({
              requestId,
              type: 'subresource',
              allowed: false,
              url: rawUrl,
              reason: cls.reason,
            });
            this._lastBlockDecision = failDec;
            await cdp.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }).catch(() => {});
            return;
          }

          // B5/N8: If a WebSocket handshake was already allowed & counted by routeWebSocket or worker WS gate,
          // do NOT double-count or double-charge budget when Fetch also pauses the upgrade.
          if (cls.type === 'websocket_handshake' && this._consumeAllowedWsShimToken(rawUrl)) {
            this._recordSeenNetworkDecision(dedupKey, { allowed: true, reason: null, errorCode: null });
            await cdp.send('Fetch.continueRequest', { requestId }).catch(() => {});
            return;
          }

          // CTRL-CAP-01: Synchronous budget reservation before any await / forwarding
          const budget = this._tryReserveQualificationBudget(rawUrl, cls.type, requestId);
          if (!budget.allowed) {
            this._recordSeenNetworkDecision(dedupKey, budget);
            await cdp.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }).catch(() => {});
            return;
          }

          const decision = await evaluateRequestPolicy(rawUrl, cls.type, this.policy, this.dnsLookup);
          this._recordSeenNetworkDecision(dedupKey, decision);
          this.telemetry.record({
            requestId,
            type: cls.type,
            allowed: decision.allowed,
            url: rawUrl,
            reason: decision.reason,
          });

          if (decision.allowed) {
            if (cls.type === 'redirect' && Array.isArray(this._activeRedirects)) {
              this._activeRedirects.push(rawUrl);
            }
            await cdp.send('Fetch.continueRequest', { requestId }).catch(() => {});
          } else {
            this._lastBlockDecision = decision;
            await cdp.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }).catch(() => {});
          }
        } catch {
          // Fail closed on unexpected interception error
          const errDec = { allowed: false, reason: 'interception_error', errorCode: 'policy_denied' };
          this._recordSeenNetworkDecision(dedupKey, errDec);
          this.telemetry.record({
            requestId,
            type: 'subresource',
            allowed: false,
            url: rawUrl,
            reason: 'interception_error',
          });
          this._lastBlockDecision = errDec;
          await cdp.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }).catch(() => {});
        }
      })().finally(() => {
        this._inFlightIntercepts.delete(p);
      });
      this._inFlightIntercepts.add(p);
    });

    await cdp.send('Fetch.enable', {
      patterns: [{ urlPattern: '*', requestStage: 'Request' }],
    });
    this.fetchEnabledSessions.add(cdp);
  }

  _wireChildTargetAutoAttach(parentCdp) {
    parentCdp.on('Target.attachedToTarget', (event) => {
      const setupPromise = this._handleChildTargetAttached(parentCdp, event).finally(() => {
        this._pendingTargetSetups.delete(setupPromise);
      });
      this._pendingTargetSetups.add(setupPromise);
    });
  }

  async _handleChildTargetAttached(parentCdp, event) {
    const sessionId = event?.sessionId;
    const targetInfo = event?.targetInfo || {};
    const targetType = targetInfo.type || 'unknown';
    const waitingForDebugger = event?.waitingForDebugger !== false;

    this._diag(`target_attached type=${targetType} targetId=${targetInfo.targetId || ''}`);

    // B4/B5: Unknown target type MUST NOT be resumed; fail closed!
    if (!sessionId || !SUPPORTED_CHILD_TARGET_TYPES.has(targetType)) {
      this._markFatalInstrumentationError(
        new Error(`unknown or unsupported child target type ${JSON.stringify(targetType)}`)
      );
      return;
    }

    const childCdp = new ChildTargetCdpSession(parentCdp, sessionId, targetInfo);
    this.cdpSessions.add(childCdp);

    try {
      if (targetType === 'worker') {
        // Chromium dedicated-worker targets do not expose the Fetch CDP
        // domain (live Chromium 153 gate: "'Fetch.enable' wasn't found").
        // Worker fetches are paused by the browser-level Fetch session that
        // _ensureContext enables before any target exists. Never resume a
        // worker unless that browser-level interception is active; any
        // other worker setup failure below still fails closed.
        const browserFetchCdp = this._browserFetchCdp || this.browserCdp;
        if (!browserFetchCdp || !this.fetchEnabledSessions.has(browserFetchCdp)) {
          throw new Error('browser-level Fetch interception is not active for worker target');
        }
        this._diag(
          `worker_target_browser_fetch type=${targetType} targetId=${targetInfo.targetId || ''}`
        );
      } else {
        await this._attachFetchInterceptor(childCdp);
      }
      if (targetType === 'iframe' || targetType === 'page') {
        this._wireChildTargetAutoAttach(childCdp);
        await childCdp.send('Target.setAutoAttach', {
          autoAttach: true,
          waitForDebuggerOnStart: true,
          flatten: false,
        });
      }
      if (waitingForDebugger) {
        await childCdp.send('Runtime.runIfWaitingForDebugger');
      }
    } catch (err) {
      // If the child target cleanly detached/exited before setup completed, don't poison the session;
      // otherwise DO NOT resume the target and fail the session closed!
      if (!childCdp.detached) {
        this._markFatalInstrumentationError(
          new Error(`child target (${targetType}) instrumentation failed: ${err?.message || err}`)
        );
      }
    }
  }

  async _instrumentPage(page, { context = this.context } = {}) {
    const existing = this.instrumentedPages.get(page);
    if (existing && existing.ready) {
      return existing.cdp;
    }
    if (this._inProgressPageSetups.has(page)) {
      return this._inProgressPageSetups.get(page);
    }

    const setupPromise = (async () => {
      let cdp = null;
      const frameCdps = [];
      try {
        cdp = await context.newCDPSession(page);
        this.cdpSessions.add(cdp);

        // B4/B5: Pause child targets (OOPIFs + dedicated workers) before network activity!
        this._wireChildTargetAutoAttach(cdp);
        await cdp.send('Target.setAutoAttach', {
          autoAttach: true,
          waitForDebuggerOnStart: true,
          flatten: false,
        });

        // B4: Enumerate any existing child OOPIF frames (for attached or already-loaded pages)
        if (typeof page.frames === 'function') {
          const mainFrame = typeof page.mainFrame === 'function' ? page.mainFrame() : null;
          for (const frame of page.frames()) {
            if (!frame || frame === mainFrame || this.instrumentedFrames.has(frame)) continue;
            try {
              const frameCdp = await context.newCDPSession(frame);
              this.cdpSessions.add(frameCdp);
              frameCdps.push(frameCdp);
              await this._attachFetchInterceptor(frameCdp);
              this._wireChildTargetAutoAttach(frameCdp);
              await frameCdp.send('Target.setAutoAttach', {
                autoAttach: true,
                waitForDebuggerOnStart: true,
                flatten: false,
              });
              this.instrumentedFrames.add(frame);
            } catch (err) {
              // Same-process frames share the page CDP session; only ignore that exact Playwright message
              if (!/does not have a separate CDP session/i.test(String(err?.message || ''))) {
                throw err;
              }
            }
          }
        }

        if (typeof page.on === 'function') {
          page.on('download', (download) => {
            const p = this._handleDownloadEvent(download).finally(() => {
              this._inFlightDownloads.delete(p);
            });
            this._inFlightDownloads.add(p);
          });
        }

        // B3: Mark page instrumented ONLY AFTER all required setup succeeds!
        page._vbCdp = cdp;
        this.instrumentedPages.set(page, { cdp, ready: true });
        return cdp;
      } catch (err) {
        for (const fcdp of frameCdps) {
          if (this.fetchEnabledSessions.has(fcdp)) {
            await fcdp.send('Fetch.disable').catch(() => {});
            this.fetchEnabledSessions.delete(fcdp);
          }
          await fcdp.detach().catch(() => {});
          this.cdpSessions.delete(fcdp);
        }
        if (cdp) {
          await cdp.detach().catch(() => {});
          this.cdpSessions.delete(cdp);
        }
        delete page._vbCdp;
        this.instrumentedPages.delete(page);
        throw Object.assign(err instanceof Error ? err : new Error(String(err)), {
          adapterCode: 'adapter_unavailable',
        });
      } finally {
        this._inProgressPageSetups.delete(page);
      }
    })();

    this._inProgressPageSetups.set(page, setupPromise);
    return setupPromise;
  }

  async _handleDownloadEvent(download) {
    if (this.downloadPolicy.mode === 'deny') {
      await download.cancel().catch(() => {});
      this._pendingDownloadError = 'download denied by policy';
      return;
    }
    const qdir = this.downloadPolicy.quarantine_dir;
    if (!qdir) {
      await download.cancel().catch(() => {});
      this._pendingDownloadError = 'quarantine_dir not configured';
      return;
    }
    fs.mkdirSync(qdir, { recursive: true });
    const sanitized = sanitizeFilename(
      typeof download.suggestedFilename === 'function' ? download.suggestedFilename() : 'download.bin'
    );
    const tempName = `.tmp-${Date.now()}-${crypto.randomBytes(6).toString('hex')}`;
    const tempPath = path.join(qdir, tempName);
    try {
      await download.saveAs(tempPath);
      const stat = fs.lstatSync(tempPath);
      if (stat.isSymbolicLink() || !stat.isFile()) {
        fs.rmSync(tempPath, { force: true });
        this._pendingDownloadError = 'quarantined download is not a regular file';
        return;
      }
      if (stat.size > this.downloadPolicy.max_download_bytes) {
        fs.rmSync(tempPath, { force: true });
        this._pendingDownloadError = `download exceeds max_download_bytes (${stat.size} > ${this.downloadPolicy.max_download_bytes})`;
        return;
      }
      const bytesBuf = fs.readFileSync(tempPath);
      const sha256 = crypto.createHash('sha256').update(bytesBuf).digest('hex');

      let destPath = path.join(qdir, sanitized);
      if (fs.existsSync(destPath)) {
        const ext = path.extname(sanitized);
        const stem = path.basename(sanitized, ext);
        destPath = path.join(qdir, `${stem}-${crypto.randomBytes(4).toString('hex')}${ext}`);
      }
      fs.renameSync(tempPath, destPath);
      this._pendingDownloads.push({
        filename_sanitized: path.basename(destPath),
        quarantine_path: destPath,
        bytes: bytesBuf.length,
        sha256,
      });
    } catch (e) {
      fs.rmSync(tempPath, { force: true });
      this._pendingDownloadError = `download quarantine failed: ${e.message}`;
    }
  }

  async _drainDownloads() {
    if (this._inFlightDownloads.size > 0) {
      await Promise.allSettled([...this._inFlightDownloads]);
    }
    const downloads = this._pendingDownloads;
    const error = this._pendingDownloadError;
    this._pendingDownloads = [];
    this._pendingDownloadError = null;
    return { downloads, error };
  }

  async _readLiveViewport(page) {
    let vp = typeof page.viewportSize === 'function' ? page.viewportSize() : null;
    if (!vp || !isStrictInteger(vp.width) || !isStrictInteger(vp.height)) {
      try {
        vp = await page.evaluate(() => ({
          width: Math.round(window.innerWidth),
          height: Math.round(window.innerHeight),
        }));
      } catch {
        return { ok: false, code: 'adapter_unavailable', message: 'failed to read live viewport' };
      }
    }
    const w = vp?.width;
    const h = vp?.height;
    if (!isStrictInteger(w) || !isStrictInteger(h) || w < MIN_VIEWPORT_OBS || h < MIN_VIEWPORT_OBS) {
      return { ok: false, code: 'adapter_unavailable', message: 'invalid live viewport dimensions' };
    }
    if (w > MAX_VIEWPORT_OBS || h > MAX_VIEWPORT_OBS) {
      return {
        ok: false,
        code: 'viewport_outside_observation_domain',
        message: `live viewport ${w}x${h} exceeds observation domain 1..=${MAX_VIEWPORT_OBS}`,
      };
    }
    return { ok: true, viewport: { width: w, height: h } };
  }

  _mapNavError(err) {
    if (this._lastBlockDecision && !this._lastBlockDecision.allowed) {
      const code = this._lastBlockDecision.errorCode || 'policy_denied';
      const reason = this._lastBlockDecision.reason || 'blocked_by_policy';
      return { code, message: `request blocked by adapter policy (${reason})` };
    }
    const msg = String(err?.message || err || 'navigation failed');
    if (err?.adapterCode) {
      return { code: err.adapterCode, message: msg };
    }
    if (/ERR_BLOCKED_BY_CLIENT/i.test(msg)) {
      return { code: 'policy_denied', message: 'navigation blocked by policy' };
    }
    if (/Timeout/i.test(msg)) {
      return { code: 'timeout', message: msg };
    }
    return { code: 'navigation_failed', message: msg };
  }

  async _handleOpen(id, params) {
    if (this._fatalInstrumentationError) {
      return this._fatalInstrumentationErr(id);
    }
    if (this._qualificationCapAborted) {
      return this._capAbortError(id);
    }

    const explicitViewport = params.viewport !== undefined && params.viewport !== null;
    let targetViewport = { width: 1280, height: 720 };
    if (explicitViewport) {
      const parsedVp = parseStrictViewportObject(params.viewport);
      if (!parsedVp) {
        return this._err(id, 'invalid_args', 'viewport must be {width: 1..=10000, height: 1..=10000}');
      }
      targetViewport = parsedVp;
    }

    const reqUrl = typeof params.url === 'string' && params.url.trim() ? params.url.trim() : 'about:blank';
    const timeoutMs = isStrictInteger(params.timeout_ms) && params.timeout_ms > 0 ? params.timeout_ms : 20_000;

    // Pre-validate URL before launching or navigating
    if (reqUrl !== 'about:blank') {
      if (this._qualificationCap !== null && this._qualificationUsed >= this._qualificationCap) {
        this._tryReserveQualificationBudget(reqUrl, 'document', null);
        return this._capAbortError(id);
      }
      const preCheck = await evaluateRequestPolicy(reqUrl, 'document', this.policy, this.dnsLookup);
      if (!preCheck.allowed) {
        this.telemetry.record({
          requestId: null,
          type: 'document',
          allowed: false,
          url: reqUrl,
          reason: preCheck.reason,
        });
        return this._err(
          id,
          preCheck.errorCode || 'policy_denied',
          `URL blocked by policy (${preCheck.reason})`
        );
      }
    }

    let context;
    try {
      context = await this._ensureContext(explicitViewport ? targetViewport : null);
    } catch (e) {
      return this._err(id, e?.adapterCode || 'adapter_unavailable', e?.message || 'failed to launch Chromium');
    }

    let page;
    let cdp;
    try {
      if (this.ownership === 'attached') {
        // B7: Never hijack a pre-existing user tab; always open an adapter-owned tab
        page = await context.newPage();
        this.ownedPages.add(page);
      } else {
        const reusedPages = new Set([...this.tabs.values()].map((t) => t.page));
        const existingUnused = context.pages().find((p) => !reusedPages.has(p));
        if (existingUnused) {
          page = existingUnused;
        } else {
          page = await context.newPage();
        }
        this.ownedPages.add(page);
      }
      cdp = await this._instrumentPage(page, { context });
      // B7: In attached mode without explicit viewport, NEVER force resize onto external browser
      if (
        typeof page.setViewportSize === 'function' &&
        (this.ownership === 'owned' || explicitViewport)
      ) {
        await page.setViewportSize(targetViewport);
      }
    } catch (e) {
      if (page) {
        await page.close().catch(() => {});
        this.ownedPages.delete(page);
      }
      if (this.tabs.size === 0) {
        await this._invalidateAndTeardownContext().catch(() => {});
      }
      return this._err(id, e?.adapterCode || 'adapter_unavailable', e?.message || 'page instrumentation failed');
    }

    const tabId = `tab_${this.nextTabNum++}`;
    const tabState = {
      tabId,
      page,
      cdp,
      navigationEpoch: 1,
      refMap: new Map(),
      axEnabled: false,
    };

    const readyCheck = this._assertContextAndTabReady(tabState);
    if (!readyCheck.ok) {
      await page.close().catch(() => {});
      this.ownedPages.delete(page);
      return this._err(id, readyCheck.code, readyCheck.message);
    }

    if (typeof page.on === 'function') {
      page.on('framenavigated', (frame) => {
        if (typeof page.mainFrame === 'function' && frame === page.mainFrame()) {
          tabState.navigationEpoch += 1;
          tabState.refMap.clear();
        }
      });
    }

    this._lastBlockDecision = null;
    this._activeRedirects = [];
    let statusCode = null;
    if (reqUrl !== 'about:blank') {
      try {
        const resp = await page.goto(reqUrl, { waitUntil: 'load', timeout: timeoutMs });
        statusCode = resp && typeof resp.status === 'function' ? resp.status() : null;
      } catch (e) {
        this._activeRedirects = null;
        await this._settleInFlightIntercepts();
        if (this._fatalInstrumentationError) {
          return this._fatalInstrumentationErr(id);
        }
        if (this._qualificationCapAborted) {
          return this._capAbortError(id);
        }
        const mapped = this._mapNavError(e);
        this._lastBlockDecision = null;
        return this._err(id, mapped.code, mapped.message);
      }
    }
    this._activeRedirects = null;
    await this._settleInFlightIntercepts();

    if (this._fatalInstrumentationError) {
      return this._fatalInstrumentationErr(id);
    }
    if (this._qualificationCapAborted) {
      return this._capAbortError(id);
    }

    const dl = await this._drainDownloads();
    if (dl.error) {
      return this._err(id, 'download_blocked', dl.error);
    }

    const vpCheck = await this._readLiveViewport(page);
    if (!vpCheck.ok) {
      await page.close().catch(() => {});
      this.ownedPages.delete(page);
      return this._err(id, vpCheck.code, vpCheck.message);
    }

    this.tabs.set(tabId, tabState);
    const title = await page.title().catch(() => '');
    const finalUrl = page.url() || reqUrl;

    return this._ok(id, {
      tab_id: tabId,
      url: reqUrl,
      final_url: finalUrl,
      viewport: vpCheck.viewport,
      status_code: statusCode,
      title,
      navigation_epoch: tabState.navigationEpoch,
      network_events_summary: this.telemetry.drainDelta(),
    });
  }

  async _handleNavigate(id, params) {
    const tabId = params.tab_id;
    if (typeof tabId !== 'string' || !this.tabs.has(tabId)) {
      return this._err(id, 'invalid_args', `unknown tab_id ${JSON.stringify(tabId)}`);
    }
    const tab = this.tabs.get(tabId);
    const readyCheck = this._assertContextAndTabReady(tab);
    if (!readyCheck.ok) {
      return this._err(id, readyCheck.code, readyCheck.message);
    }
    const hasUrl = typeof params.url === 'string' && params.url.trim().length > 0;
    const hasDir = typeof params.direction === 'string' && params.direction.trim().length > 0;
    if (hasUrl === hasDir) {
      return this._err(id, 'invalid_args', 'browser.navigate requires exactly one of url or direction');
    }
    const timeoutMs = isStrictInteger(params.timeout_ms) && params.timeout_ms > 0 ? params.timeout_ms : 20_000;

    if (hasUrl) {
      const targetUrl = params.url.trim();
      if (this._qualificationCap !== null && this._qualificationUsed >= this._qualificationCap) {
        this._tryReserveQualificationBudget(targetUrl, 'document', null);
        return this._capAbortError(id);
      }
      const preCheck = await evaluateRequestPolicy(targetUrl, 'document', this.policy, this.dnsLookup);
      if (!preCheck.allowed) {
        this.telemetry.record({
          requestId: null,
          type: 'document',
          allowed: false,
          url: targetUrl,
          reason: preCheck.reason,
        });
        return this._err(
          id,
          preCheck.errorCode || 'policy_denied',
          `URL blocked by policy (${preCheck.reason})`
        );
      }
    }

    this._lastBlockDecision = null;
    this._activeRedirects = [];
    const epochBefore = tab.navigationEpoch;
    let statusCode = null;
    try {
      let resp = null;
      if (hasUrl) {
        resp = await tab.page.goto(params.url.trim(), { waitUntil: 'load', timeout: timeoutMs });
      } else {
        const dir = params.direction.trim();
        if (dir === 'back') {
          resp = await tab.page.goBack({ waitUntil: 'load', timeout: timeoutMs });
        } else if (dir === 'forward') {
          resp = await tab.page.goForward({ waitUntil: 'load', timeout: timeoutMs });
        } else if (dir === 'reload') {
          resp = await tab.page.reload({ waitUntil: 'load', timeout: timeoutMs });
        } else {
          this._activeRedirects = null;
          return this._err(id, 'invalid_args', `invalid direction ${JSON.stringify(dir)}`);
        }
      }
      statusCode = resp && typeof resp.status === 'function' ? resp.status() : null;
    } catch (e) {
      this._activeRedirects = null;
      await this._settleInFlightIntercepts();
      if (this._fatalInstrumentationError) {
        return this._fatalInstrumentationErr(id);
      }
      if (this._qualificationCapAborted) {
        return this._capAbortError(id);
      }
      const mapped = this._mapNavError(e);
      this._lastBlockDecision = null;
      return this._err(id, mapped.code, mapped.message);
    }

    const redirects = [...this._activeRedirects];
    this._activeRedirects = null;
    await this._settleInFlightIntercepts();
    if (this._fatalInstrumentationError) {
      return this._fatalInstrumentationErr(id);
    }
    if (this._qualificationCapAborted) {
      return this._capAbortError(id);
    }
    const dl = await this._drainDownloads();
    if (dl.error) {
      return this._err(id, 'download_blocked', dl.error);
    }

    if (tab.navigationEpoch === epochBefore) {
      tab.navigationEpoch += 1;
    }
    tab.refMap.clear();
    const title = await tab.page.title().catch(() => '');

    return this._ok(id, {
      tab_id: tabId,
      final_url: tab.page.url(),
      status_code: statusCode,
      title,
      navigation_epoch: tab.navigationEpoch,
      redirects,
      network_events_summary: this.telemetry.drainDelta(),
    });
  }

  async _handleSnapshot(id, params) {
    const tabId = params.tab_id;
    if (typeof tabId !== 'string' || !this.tabs.has(tabId)) {
      return this._err(id, 'invalid_args', `unknown tab_id ${JSON.stringify(tabId)}`);
    }
    const mode = params.mode === undefined ? 'interactive' : params.mode;
    if (mode !== 'interactive' && mode !== 'full') {
      return this._err(id, 'invalid_args', `invalid snapshot mode ${JSON.stringify(mode)}`);
    }
    const maxNodes = isStrictInteger(params.max_nodes) && params.max_nodes > 0 ? params.max_nodes : 500;
    const tab = this.tabs.get(tabId);
    const readyCheck = this._assertContextAndTabReady(tab);
    if (!readyCheck.ok) {
      return this._err(id, readyCheck.code, readyCheck.message);
    }

    const vpCheck = await this._readLiveViewport(tab.page);
    if (!vpCheck.ok) {
      return this._err(id, vpCheck.code, vpCheck.message);
    }

    let axResult;
    try {
      if (!tab.axEnabled) {
        await tab.cdp.send('Accessibility.enable');
        tab.axEnabled = true;
      }
      axResult = await tab.cdp.send('Accessibility.getFullAXTree');
    } catch (e) {
      return this._err(id, 'adapter_unavailable', `CDP Accessibility.getFullAXTree failed: ${e.message}`);
    }

    const { nodes, truncated, refMap } = await buildAxSnapshotNodes({
      axNodes: axResult?.nodes || [],
      mode,
      maxNodes,
      cdp: tab.cdp,
    });
    tab.refMap = refMap;
    const title = await tab.page.title().catch(() => '');

    return this._ok(id, {
      tab_id: tabId,
      final_url: tab.page.url(),
      title,
      viewport: vpCheck.viewport,
      navigation_epoch: tab.navigationEpoch,
      nodes,
      truncated,
      network_events_summary: this.telemetry.drainDelta(),
    });
  }

  async _resolveRefTarget(tab, ref) {
    if (typeof ref !== 'string' || !tab.refMap.has(ref)) {
      return { ok: false, code: 'stale_ref', message: `ref ${JSON.stringify(ref)} not found in current snapshot` };
    }
    const entry = tab.refMap.get(ref);
    if (typeof entry.backendDOMNodeId !== 'number') {
      return { ok: false, code: 'element_not_found', message: `ref ${ref} has no backend DOM node` };
    }
    return { ok: true, entry };
  }

  async _getNodeCenter(cdp, backendDOMNodeId) {
    await cdp.send('DOM.scrollIntoViewIfNeeded', { backendNodeId: backendDOMNodeId }).catch(() => {});
    const resolved = await cdp.send('DOM.resolveNode', { backendNodeId: backendDOMNodeId });
    const objectId = resolved?.object?.objectId;
    if (!objectId) {
      throw Object.assign(new Error('failed to resolve DOM node'), { adapterCode: 'element_not_found' });
    }
    const rectRes = await cdp.send('Runtime.callFunctionOn', {
      objectId,
      functionDeclaration: `function() {
        const r = this.getBoundingClientRect();
        return { x: r.left, y: r.top, width: r.width, height: r.height };
      }`,
      returnByValue: true,
    });
    const rect = rectRes?.result?.value;
    if (!rect || typeof rect.x !== 'number' || typeof rect.y !== 'number') {
      throw Object.assign(new Error('element has no bounding box'), { adapterCode: 'element_not_found' });
    }
    return {
      objectId,
      cx: rect.x + (rect.width || 0) / 2,
      cy: rect.y + (rect.height || 0) / 2,
    };
  }

  async _handleAct(id, params) {
    const tabId = params.tab_id;
    if (typeof tabId !== 'string' || !this.tabs.has(tabId)) {
      return this._err(id, 'invalid_args', `unknown tab_id ${JSON.stringify(tabId)}`);
    }
    const action = params.action;
    if (typeof action !== 'string' || !action) {
      return this._err(id, 'invalid_args', 'browser.act requires action');
    }
    const tab = this.tabs.get(tabId);
    const readyCheck = this._assertContextAndTabReady(tab);
    if (!readyCheck.ok) {
      return this._err(id, readyCheck.code, readyCheck.message);
    }
    const timeoutMs = isStrictInteger(params.timeout_ms) && params.timeout_ms > 0 ? params.timeout_ms : 20_000;

    // Special A04 CAS contract for resize_viewport (zero legacy bypass)
    if (action === 'resize_viewport') {
      const expected = parseStrictViewportObject(params.expected_viewport);
      if (!expected) {
        return this._err(
          id,
          'invalid_args',
          'resize_viewport requires valid expected_viewport {width: 1..=10000, height: 1..=10000}'
        );
      }
      const dx = params.delta_x;
      const dy = params.delta_y;
      if (
        !isStrictInteger(dx) ||
        !isStrictInteger(dy) ||
        dx < -MAX_RELATIVE_DELTA ||
        dx > MAX_RELATIVE_DELTA ||
        dy < -MAX_RELATIVE_DELTA ||
        dy > MAX_RELATIVE_DELTA
      ) {
        return this._err(id, 'invalid_args', 'resize_viewport requires integer delta_x/delta_y in -10000..=10000');
      }

      const liveCheck = await this._readLiveViewport(tab.page);
      if (!liveCheck.ok) {
        return this._err(id, liveCheck.code, liveCheck.message);
      }
      const live = liveCheck.viewport;
      if (live.width !== expected.width || live.height !== expected.height) {
        return this._err(
          id,
          'viewport_changed',
          `viewport changed: expected ${expected.width}x${expected.height}, live ${live.width}x${live.height}`,
          { retryable: true, actual_viewport: { width: live.width, height: live.height } }
        );
      }

      const nextW = Math.min(MAX_RESIZE_W, Math.max(MIN_RESIZE_W, live.width + dx));
      const nextH = Math.min(MAX_RESIZE_H, Math.max(MIN_RESIZE_H, live.height + dy));
      await tab.page.setViewportSize({ width: nextW, height: nextH });

      const postCheck = await this._readLiveViewport(tab.page);
      if (!postCheck.ok) {
        return this._err(id, postCheck.code, postCheck.message);
      }
      const title = await tab.page.title().catch(() => '');
      return this._ok(id, {
        tab_id: tabId,
        final_url: tab.page.url(),
        title,
        viewport: postCheck.viewport,
        navigation_epoch: tab.navigationEpoch,
        outcome: 'ok',
        downloads: [],
        network_events_summary: this.telemetry.drainDelta(),
      });
    }

    this._lastBlockDecision = null;
    try {
      switch (action) {
        case 'wait': {
          const ms = isStrictInteger(params.wait_ms) && params.wait_ms >= 0 ? Math.min(params.wait_ms, timeoutMs) : 0;
          if (ms > 0) await new Promise((r) => setTimeout(r, ms));
          break;
        }
        case 'scroll': {
          const dx = isStrictInteger(params.delta_x) ? params.delta_x : 0;
          const dy = isStrictInteger(params.delta_y) ? params.delta_y : 0;
          await tab.page.mouse.wheel(dx, dy);
          break;
        }
        case 'clear_cookies': {
          await this.context.clearCookies();
          break;
        }
        case 'switch_tab': {
          const targetTab = typeof params.value === 'string' && params.value ? params.value : tabId;
          if (!this.tabs.has(targetTab)) {
            return this._err(id, 'invalid_args', `unknown target tab ${JSON.stringify(targetTab)}`);
          }
          break;
        }
        case 'press': {
          if (typeof params.key !== 'string' || !params.key) {
            return this._err(id, 'invalid_args', 'press requires key');
          }
          if (params.ref !== undefined) {
            const target = await this._resolveRefTarget(tab, params.ref);
            if (!target.ok) return this._err(id, target.code, target.message);
            await tab.cdp.send('DOM.focus', { backendNodeId: target.entry.backendDOMNodeId }).catch(() => {});
          }
          await tab.page.keyboard.press(params.key);
          break;
        }
        case 'hover':
        case 'focus':
        case 'click':
        case 'double_click':
        case 'type':
        case 'fill':
        case 'select':
        case 'check':
        case 'uncheck':
        case 'submit':
        case 'drag_and_drop':
        case 'upload': {
          const target = await this._resolveRefTarget(tab, params.ref);
          if (!target.ok) return this._err(id, target.code, target.message);
          const backendNodeId = target.entry.backendDOMNodeId;

          if (action === 'focus') {
            await tab.cdp.send('DOM.focus', { backendNodeId });
          } else if (action === 'hover') {
            const { cx, cy } = await this._getNodeCenter(tab.cdp, backendNodeId);
            await tab.page.mouse.move(cx, cy);
          } else if (action === 'click') {
            const { cx, cy } = await this._getNodeCenter(tab.cdp, backendNodeId);
            await tab.page.mouse.click(cx, cy);
          } else if (action === 'double_click') {
            const { cx, cy } = await this._getNodeCenter(tab.cdp, backendNodeId);
            await tab.page.mouse.dblclick(cx, cy);
          } else if (action === 'type') {
            if (typeof params.text !== 'string') {
              return this._err(id, 'invalid_args', 'type requires text');
            }
            await tab.cdp.send('DOM.focus', { backendNodeId });
            await tab.page.keyboard.type(params.text);
          } else if (action === 'fill') {
            const val = typeof params.text === 'string' ? params.text : params.value;
            if (typeof val !== 'string') {
              return this._err(id, 'invalid_args', 'fill requires text or value');
            }
            const { objectId } = await this._getNodeCenter(tab.cdp, backendNodeId);
            await tab.cdp.send('Runtime.callFunctionOn', {
              objectId,
              arguments: [{ value: val }],
              functionDeclaration: `function(v) {
                this.focus();
                if ('value' in this) { this.value = v; }
                this.dispatchEvent(new Event('input', { bubbles: true }));
                this.dispatchEvent(new Event('change', { bubbles: true }));
              }`,
              returnByValue: true,
            });
          } else if (action === 'select') {
            if (typeof params.value !== 'string') {
              return this._err(id, 'invalid_args', 'select requires value');
            }
            const { objectId } = await this._getNodeCenter(tab.cdp, backendNodeId);
            await tab.cdp.send('Runtime.callFunctionOn', {
              objectId,
              arguments: [{ value: params.value }],
              functionDeclaration: `function(v) {
                this.value = v;
                this.dispatchEvent(new Event('input', { bubbles: true }));
                this.dispatchEvent(new Event('change', { bubbles: true }));
              }`,
              returnByValue: true,
            });
          } else if (action === 'check' || action === 'uncheck') {
            const want = action === 'check';
            const { objectId, cx, cy } = await this._getNodeCenter(tab.cdp, backendNodeId);
            const curRes = await tab.cdp.send('Runtime.callFunctionOn', {
              objectId,
              functionDeclaration: 'function() { return Boolean(this.checked); }',
              returnByValue: true,
            });
            if (Boolean(curRes?.result?.value) !== want) {
              await tab.page.mouse.click(cx, cy);
            }
          } else if (action === 'submit') {
            const { objectId } = await this._getNodeCenter(tab.cdp, backendNodeId);
            await tab.cdp.send('Runtime.callFunctionOn', {
              objectId,
              functionDeclaration: `function() {
                const form = this.tagName === 'FORM' ? this : (this.form || this.closest('form'));
                if (form && typeof form.requestSubmit === 'function') { form.requestSubmit(); return true; }
                if (form && typeof form.submit === 'function') { form.submit(); return true; }
                this.click();
                return true;
              }`,
              returnByValue: true,
            });
          } else if (action === 'drag_and_drop') {
            const { cx, cy } = await this._getNodeCenter(tab.cdp, backendNodeId);
            const dx = isStrictInteger(params.delta_x) ? params.delta_x : 0;
            const dy = isStrictInteger(params.delta_y) ? params.delta_y : 0;
            await tab.page.mouse.move(cx, cy);
            await tab.page.mouse.down();
            await tab.page.mouse.move(cx + dx, cy + dy);
            await tab.page.mouse.up();
          } else if (action === 'upload') {
            const files = params.upload_paths;
            if (!Array.isArray(files) || files.length === 0) {
              return this._err(id, 'invalid_args', 'upload requires non-empty upload_paths array');
            }
            for (const f of files) {
              if (typeof f !== 'string' || !f.trim() || f.includes('\0')) {
                return this._err(id, 'invalid_args', 'upload_paths contains invalid file path');
              }
              let st;
              try {
                st = fs.lstatSync(f);
              } catch {
                return this._err(id, 'invalid_args', 'upload file does not exist or is unreadable');
              }
              if (st.isSymbolicLink() || !st.isFile()) {
                return this._err(id, 'invalid_args', 'upload file must be a regular non-symlink file');
              }
            }
            await tab.cdp.send('DOM.setFileInputFiles', { backendNodeId, files });
          }
          break;
        }
        default:
          return this._err(id, 'invalid_args', `unsupported browser.act action ${JSON.stringify(action)}`);
      }
    } catch (e) {
      await this._settleInFlightIntercepts();
      if (this._fatalInstrumentationError) {
        return this._fatalInstrumentationErr(id);
      }
      if (this._qualificationCapAborted) {
        return this._capAbortError(id);
      }
      const mapped = this._mapNavError(e);
      this._lastBlockDecision = null;
      return this._err(id, mapped.code, mapped.message);
    }

    if (action === 'submit' || action === 'click') {
      await new Promise((r) => setTimeout(r, 25));
      if (typeof tab.page.waitForLoadState === 'function') {
        await tab.page.waitForLoadState('load', { timeout: Math.min(timeoutMs, 1500) }).catch(() => {});
      }
    }
    await this._settleInFlightIntercepts();

    if (this._fatalInstrumentationError) {
      return this._fatalInstrumentationErr(id);
    }
    if (this._qualificationCapAborted) {
      return this._capAbortError(id);
    }

    const dl = await this._drainDownloads();
    if (dl.error) {
      return this._err(id, 'download_blocked', dl.error);
    }

    const title = await tab.page.title().catch(() => '');
    return this._ok(id, {
      tab_id: tabId,
      final_url: tab.page.url(),
      title,
      navigation_epoch: tab.navigationEpoch,
      outcome: 'ok',
      downloads: dl.downloads,
      network_events_summary: this.telemetry.drainDelta(),
    });
  }

  async _handleScreenshot(id, params) {
    const tabId = params.tab_id;
    if (typeof tabId !== 'string' || !this.tabs.has(tabId)) {
      return this._err(id, 'invalid_args', `unknown tab_id ${JSON.stringify(tabId)}`);
    }
    const outputPath = params.output_path;
    if (typeof outputPath !== 'string' || !outputPath.trim() || outputPath.includes('\0')) {
      return this._err(id, 'invalid_args', 'browser.screenshot requires valid output_path');
    }
    const format = params.format === undefined ? 'png' : params.format;
    if (format !== 'png' && format !== 'jpeg') {
      return this._err(id, 'invalid_args', `unsupported screenshot format ${JSON.stringify(format)}`);
    }
    const maxBytes = isStrictInteger(params.max_bytes) && params.max_bytes > 0 ? params.max_bytes : 5 * 1024 * 1024;
    const timeoutMs = isStrictInteger(params.timeout_ms) && params.timeout_ms > 0 ? params.timeout_ms : 20_000;
    const tab = this.tabs.get(tabId);
    const readyCheck = this._assertContextAndTabReady(tab);
    if (!readyCheck.ok) {
      return this._err(id, readyCheck.code, readyCheck.message);
    }

    let buf;
    try {
      buf = await tab.page.screenshot({
        fullPage: Boolean(params.full_page),
        type: format,
        timeout: timeoutMs,
      });
    } catch (e) {
      const code = /Timeout/i.test(String(e?.message || '')) ? 'timeout' : 'adapter_unavailable';
      return this._err(id, code, `screenshot failed: ${e?.message || e}`);
    }

    if (!Buffer.isBuffer(buf)) {
      buf = Buffer.from(buf);
    }
    if (buf.length > maxBytes) {
      return this._err(
        id,
        'invalid_args',
        `screenshot size ${buf.length} exceeds max_bytes ${maxBytes}`
      );
    }

    try {
      fs.mkdirSync(path.dirname(outputPath), { recursive: true });
      fs.writeFileSync(outputPath, buf);
    } catch (e) {
      return this._err(id, 'adapter_unavailable', `failed to write screenshot: ${e.message}`);
    }

    const { width, height } = parseImageDimensions(buf, format);
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex');

    return this._ok(id, {
      tab_id: tabId,
      final_url: tab.page.url(),
      bytes: buf.length,
      width,
      height,
      mime_type: format === 'jpeg' ? 'image/jpeg' : 'image/png',
      sha256,
      network_events_summary: this.telemetry.drainDelta(),
    });
  }

  async _handleEval(id, params) {
    const tabId = params.tab_id;
    if (typeof tabId !== 'string' || !this.tabs.has(tabId)) {
      return this._err(id, 'invalid_args', `unknown tab_id ${JSON.stringify(tabId)}`);
    }
    const expr = params.expression;
    if (typeof expr !== 'string' || !expr.length || Buffer.byteLength(expr, 'utf8') > 8_192) {
      return this._err(id, 'invalid_args', 'expression must be 1..=8192 UTF-8 bytes');
    }
    const timeoutMs = isStrictInteger(params.timeout_ms) && params.timeout_ms > 0 ? params.timeout_ms : 5_000;
    const maxResultBytes =
      isStrictInteger(params.max_result_bytes) && params.max_result_bytes > 0
        ? params.max_result_bytes
        : 65_536;
    const tab = this.tabs.get(tabId);
    const readyCheck = this._assertContextAndTabReady(tab);
    if (!readyCheck.ok) {
      return this._err(id, readyCheck.code, readyCheck.message);
    }

    let evalRes;
    try {
      let timer;
      const timeoutPromise = new Promise((_, reject) => {
        timer = setTimeout(() => reject(Object.assign(new Error('eval timed out'), { adapterCode: 'timeout' })), timeoutMs);
      });
      try {
        evalRes = await Promise.race([
          tab.cdp.send('Runtime.evaluate', {
            expression: expr,
            returnByValue: true,
            awaitPromise: true,
            timeout: timeoutMs,
          }),
          timeoutPromise,
        ]);
      } finally {
        clearTimeout(timer);
      }
    } catch (e) {
      const code = e?.adapterCode === 'timeout' || /timeout/i.test(String(e?.message || '')) ? 'timeout' : 'eval_error';
      return this._err(id, code, e?.message || 'eval failed');
    }

    if (evalRes?.exceptionDetails) {
      const exMsg = evalRes.exceptionDetails.text || 'uncaught exception during eval';
      return this._err(id, 'eval_error', exMsg);
    }

    const rawVal = evalRes?.result?.value === undefined ? null : evalRes.result.value;
    let serialized;
    try {
      serialized = JSON.stringify(rawVal);
      if (serialized === undefined) serialized = 'null';
    } catch {
      return this._err(id, 'eval_error', 'eval result is not JSON-serializable');
    }

    let resultJson = rawVal;
    let truncated = false;
    if (Buffer.byteLength(serialized, 'utf8') > maxResultBytes) {
      resultJson = truncateUtf8String(serialized, maxResultBytes);
      truncated = true;
    }

    await this._settleInFlightIntercepts();
    if (this._fatalInstrumentationError) {
      return this._fatalInstrumentationErr(id);
    }
    if (this._qualificationCapAborted) {
      return this._capAbortError(id);
    }

    return this._ok(id, {
      tab_id: tabId,
      final_url: tab.page.url(),
      result_json: resultJson,
      truncated,
      network_events_summary: this.telemetry.drainDelta(),
    });
  }

  async _handleClose(id, params) {
    const detachOnly = params.detach_only === undefined ? this.ownership === 'attached' : params.detach_only;
    if (typeof detachOnly !== 'boolean') {
      return this._err(id, 'invalid_args', 'detach_only must be a boolean');
    }
    if (this.ownership === 'owned' && detachOnly === true) {
      return this._err(id, 'attach_failed', 'detach_only=true is only valid for attached sessions');
    }
    if (this.ownership === 'attached' && detachOnly === false) {
      return this._err(id, 'attach_failed', 'attached sessions must close with detach_only=true (never terminate external browser)');
    }
    const closedTabs = this.tabs.size;
    await this.dispose();
    return this._ok(id, {
      closed_tabs: closedTabs,
      detached: this.ownership === 'attached',
      network_events_summary: this.telemetry.drainDelta(),
    });
  }

  _removeDirSafe(dirPath) {
    try {
      if (dirPath && fs.existsSync(dirPath)) {
        fs.rmSync(dirPath, { recursive: true, force: true });
      }
    } catch {
      // Best effort cleanup for temp probe directory only
    }
  }

  async dispose() {
    if (this.closed) return;
    this.closed = true;

    await this._settleInFlightIntercepts().catch(() => {});

    const browser = this.browser;
    const context = this.context;
    const cdpSessions = [...this.cdpSessions];
    const ownedPages = [...this.ownedPages];

    this.tabs.clear();
    this.browser = null;
    this.context = null;
    this.browserCdp = null;
    this._contextReady = false;

    await this._teardownObjects({
      browser,
      context,
      cdpSessions,
      ownedPages,
      ownership: this.ownership,
    });

    this.cdpSessions.clear();
    this.fetchEnabledSessions.clear();
    this.ownedPages.clear();

    // ONLY remove temp dir created by adapter in probe_mode; NEVER delete host-provided profile_dir!
    if (this.ownsTempProbeDir && this.profileDir && this.ownership === 'owned') {
      this._removeDirSafe(this.profileDir);
      this.ownsTempProbeDir = false;
    }
  }
}
