import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';

export const MINIMAL_PNG_1X1 = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
  0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89,
  0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54,
  0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4,
  0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44,
  0xae, 0x42, 0x60, 0x82,
]);

export const MINIMAL_JPEG_1X1 = Buffer.from([
  0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01,
  0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
  0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
  0xff, 0xd9,
]);

export function createMockPlaywrightRuntime(options = {}) {
  const {
    verifyResult = {
      ok: true,
      version: '1.63.0',
      browserVersion: '153.0.8010.12',
      executablePath: 'C:/ms-playwright/chromium_headless_shell-1243/chrome-headless-shell-win64/chrome-headless-shell.exe',
    },
    browserVersion = '153.0.8010.12',
    allowedOrigins = ['http://127.0.0.1:18080', 'https://docs.example.com'],
    pageBehaviors = {},
    axNodes = null,
    domAttributesByBackendNodeId = {},
    screenshotBytes = null,
    evalHandler = null,
    externalViewportOverride = null,
    failureInjectors = {},
    attachedInitialViewport = { width: 1024, height: 768 },
  } = options;

  const allowedSink = { requests: [] };
  const deniedSink = { requests: [] };
  const launchCalls = [];
  const connectOverCdpCalls = [];
  const uploadedFiles = [];
  const actionsPerformed = [];
  const cdpCalls = [];
  const childTargetStates = new Map();
  let contextClosed = false;
  let browserDisconnected = false;
  let externalBrowserAlive = true;
  let browserCloseProtocolSent = false;
  let cookiesCleared = 0;
  let lastContext = null;
  let lastBrowser = null;
  let preExistingAttachedPage = null;

  function maybeFail(key, ctx) {
    const inj = failureInjectors[key];
    if (!inj) return;
    if (typeof inj === 'function') {
      const err = inj(ctx);
      if (err) throw err instanceof Error ? err : new Error(String(err));
      return;
    }
    if (typeof inj === 'object' && inj.remaining > 0) {
      inj.remaining -= 1;
      throw new Error(inj.message || `injected failure: ${key}`);
    }
    if (inj === true) {
      throw new Error(`injected failure: ${key}`);
    }
  }

  function recordAtSink(entry) {
    const u = String(entry.url || '');
    const normalized = u.replace(/^ws:/, 'http:').replace(/^wss:/, 'https:');
    let isAllowedOrigin = false;
    try {
      const parsed = new URL(normalized);
      isAllowedOrigin = allowedOrigins.includes(parsed.origin);
    } catch {
      isAllowedOrigin = false;
    }
    if (isAllowedOrigin) {
      allowedSink.requests.push(entry);
    } else {
      deniedSink.requests.push(entry);
    }
  }

  class MockCdpSession extends EventEmitter {
    constructor(page, kind = 'page') {
      super();
      this.page = page;
      this.kind = kind;
      this.fetchEnabled = false;
      this.fetchDisabledCount = 0;
      this.accessibilityEnabled = false;
      this.autoAttachParams = null;
      this.detached = false;
      this._pendingPaused = new Map();
    }

    simulateChildTargetAttach({ sessionId, targetInfo, waitingForDebugger = true }) {
      const state = {
        sessionId,
        targetInfo,
        waitingForDebugger,
        fetchEnabled: false,
        autoAttachParams: null,
        resumed: false,
        resumedBeforeFetch: false,
        pendingPaused: new Map(),
      };
      childTargetStates.set(sessionId, state);
      this.emit('Target.attachedToTarget', { sessionId, targetInfo, waitingForDebugger });
      return {
        state,
        simulateFetchPaused: async (reqSpec) => {
          const requestId = reqSpec.requestId || `creq_${Math.random().toString(36).slice(2, 10)}`;
          const networkId = reqSpec.networkId || requestId;
          if (!state.fetchEnabled) {
            // If child Fetch wasn't enabled, check browser Fetch before hitting sink
            const bCdp = lastBrowser?._browserCdp;
            if (bCdp && bCdp.fetchEnabled) {
              return bCdp.simulateFetchPaused({ ...reqSpec, requestId, networkId });
            }
            recordAtSink({
              url: reqSpec.url,
              method: reqSpec.method || 'GET',
              resourceType: reqSpec.resourceType || 'Fetch',
              redirectedRequestId: reqSpec.redirectedRequestId || null,
            });
            return { decision: 'continue', requestId };
          }
          const promise = new Promise((resolve) => {
            state.pendingPaused.set(requestId, { resolve });
          });
          this.emit('Target.receivedMessageFromTarget', {
            sessionId,
            message: JSON.stringify({
              method: 'Fetch.requestPaused',
              params: {
                requestId,
                networkId,
                frameId: reqSpec.frameId || targetInfo.targetId || 'frame_child',
                resourceType: reqSpec.resourceType,
                redirectedRequestId: reqSpec.redirectedRequestId,
                request: {
                  url: reqSpec.url,
                  method: reqSpec.method || 'GET',
                  headers: reqSpec.headers || {},
                  postData: reqSpec.postData,
                },
              },
            }),
          });
          const outcome = await promise;
          if (outcome.decision === 'continue') {
            const bCdp = lastBrowser?._browserCdp;
            if (bCdp && bCdp.fetchEnabled) {
              return bCdp.simulateFetchPaused({ ...reqSpec, requestId: `${requestId}_b`, networkId });
            }
            recordAtSink({
              url: reqSpec.url,
              method: reqSpec.method || 'GET',
              resourceType: reqSpec.resourceType || 'Fetch',
              redirectedRequestId: reqSpec.redirectedRequestId || null,
            });
          }
          return { ...outcome, requestId };
        },
      };
    }

    async send(method, params = {}) {
      if (this.detached) throw new Error('CDP session detached');
      cdpCalls.push({ kind: this.kind, method, params });
      switch (method) {
        case 'Browser.close':
          browserCloseProtocolSent = true;
          externalBrowserAlive = false;
          return {};
        case 'Fetch.enable':
          maybeFail('Fetch.enable', { kind: this.kind, page: this.page });
          this.fetchEnabled = true;
          return {};
        case 'Fetch.disable':
          this.fetchEnabled = false;
          this.fetchDisabledCount += 1;
          return {};
        case 'Target.setAutoAttach':
          maybeFail('Target.setAutoAttach', { kind: this.kind, page: this.page, params });
          this.autoAttachParams = { ...params };
          return {};
        case 'Target.sendMessageToTarget': {
          const { sessionId, message } = params;
          const st = childTargetStates.get(sessionId);
          const parsed = JSON.parse(message);
          const reply = (payload) => {
            queueMicrotask(() => {
              this.emit('Target.receivedMessageFromTarget', {
                sessionId,
                message: JSON.stringify(payload),
              });
            });
          };
          if (!st) {
            reply({ id: parsed.id, error: { code: -32000, message: `unknown target session ${sessionId}` } });
            return {};
          }
          try {
            if (parsed.method === 'Fetch.enable') {
              maybeFail('child.Fetch.enable', { sessionId, targetInfo: st.targetInfo });
              st.fetchEnabled = true;
              reply({ id: parsed.id, result: {} });
            } else if (parsed.method === 'Fetch.disable') {
              st.fetchEnabled = false;
              reply({ id: parsed.id, result: {} });
            } else if (parsed.method === 'Fetch.continueRequest') {
              const p = st.pendingPaused.get(parsed.params?.requestId);
              if (p) {
                st.pendingPaused.delete(parsed.params.requestId);
                p.resolve({ decision: 'continue' });
              }
              reply({ id: parsed.id, result: {} });
            } else if (parsed.method === 'Fetch.failRequest') {
              const p = st.pendingPaused.get(parsed.params?.requestId);
              if (p) {
                st.pendingPaused.delete(parsed.params.requestId);
                p.resolve({ decision: 'fail', errorReason: parsed.params?.errorReason });
              }
              reply({ id: parsed.id, result: {} });
            } else if (parsed.method === 'Target.setAutoAttach') {
              maybeFail('child.Target.setAutoAttach', { sessionId, targetInfo: st.targetInfo });
              st.autoAttachParams = { ...parsed.params };
              reply({ id: parsed.id, result: {} });
            } else if (parsed.method === 'Runtime.runIfWaitingForDebugger') {
              maybeFail('child.Runtime.runIfWaitingForDebugger', { sessionId, targetInfo: st.targetInfo });
              if (!st.fetchEnabled) {
                st.resumedBeforeFetch = true;
              }
              st.resumed = true;
              reply({ id: parsed.id, result: {} });
            } else {
              reply({ id: parsed.id, result: {} });
            }
          } catch (err) {
            reply({ id: parsed.id, error: { code: -32000, message: err.message } });
          }
          return {};
        }
        case 'Fetch.continueRequest': {
          const pending = this._pendingPaused.get(params.requestId);
          if (pending) {
            this._pendingPaused.delete(params.requestId);
            pending.resolve({ decision: 'continue' });
          }
          return {};
        }
        case 'Fetch.failRequest': {
          const pending = this._pendingPaused.get(params.requestId);
          if (pending) {
            this._pendingPaused.delete(params.requestId);
            pending.resolve({ decision: 'fail', errorReason: params.errorReason });
          }
          return {};
        }
        case 'Browser.getVersion':
          return { product: `HeadlessChrome/${browserVersion}` };
        case 'Accessibility.enable':
          this.accessibilityEnabled = true;
          return {};
        case 'Accessibility.getFullAXTree':
          return {
            nodes: axNodes || [
              {
                nodeId: '1',
                ignored: false,
                role: { type: 'role', value: 'RootWebArea' },
                name: { type: 'computedString', value: this.page._title },
                backendDOMNodeId: 1,
              },
              {
                nodeId: '2',
                ignored: false,
                role: { type: 'role', value: 'textbox' },
                name: { type: 'computedString', value: 'Project Name' },
                value: { type: 'string', value: 'demo-project' },
                properties: [{ name: 'editable', value: { type: 'string', value: 'plaintext' } }],
                backendDOMNodeId: 101,
              },
              {
                nodeId: '3',
                ignored: false,
                role: { type: 'role', value: 'button' },
                name: { type: 'computedString', value: 'Delete Workspace' },
                properties: [{ name: 'focusable', value: { type: 'boolean', value: true } }],
                backendDOMNodeId: 102,
              },
              {
                nodeId: '4',
                ignored: false,
                role: { type: 'role', value: 'link' },
                name: { type: 'computedString', value: 'API Docs' },
                properties: [
                  { name: 'focusable', value: { type: 'boolean', value: true } },
                  { name: 'url', value: { type: 'string', value: 'https://docs.example.com/api' } },
                ],
                backendDOMNodeId: 103,
              },
              {
                nodeId: '5',
                ignored: false,
                role: { type: 'role', value: 'textbox' },
                name: { type: 'computedString', value: 'Secret Passphrase' },
                value: { type: 'string', value: 'super-secret-password-value' },
                properties: [{ name: 'editable', value: { type: 'string', value: 'plaintext' } }],
                backendDOMNodeId: 104,
              },
              {
                nodeId: '6',
                ignored: false,
                role: { type: 'role', value: 'StaticText' },
                name: { type: 'computedString', value: 'Welcome paragraph' },
                backendDOMNodeId: 105,
              },
              {
                nodeId: '7',
                ignored: true,
                role: { type: 'role', value: 'generic' },
                name: { type: 'computedString', value: 'Hidden' },
                backendDOMNodeId: 106,
              },
            ],
          };
        case 'DOM.describeNode': {
          const attrs = domAttributesByBackendNodeId[params.backendNodeId] ||
            (params.backendNodeId === 104 ? ['type', 'password'] : []);
          return { node: { backendNodeId: params.backendNodeId, attributes: attrs } };
        }
        case 'DOM.scrollIntoViewIfNeeded':
          return {};
        case 'DOM.focus':
          actionsPerformed.push({ op: 'focus', backendNodeId: params.backendNodeId });
          return {};
        case 'DOM.resolveNode':
          return { object: { objectId: `obj_${params.backendNodeId}` } };
        case 'DOM.setFileInputFiles':
          uploadedFiles.push({ backendNodeId: params.backendNodeId, files: [...params.files] });
          actionsPerformed.push({ op: 'upload', backendNodeId: params.backendNodeId, files: [...params.files] });
          return {};
        case 'Runtime.callFunctionOn': {
          const fn = String(params.functionDeclaration || '');
          if (fn.includes('getBoundingClientRect')) {
            return { result: { value: { x: 40, y: 50, width: 100, height: 30 } } };
          }
          if (fn.includes('requestSubmit')) {
            actionsPerformed.push({ op: 'submit', objectId: params.objectId });
            const formBehavior = pageBehaviors['__form_submit__'];
            if (formBehavior) {
              await this.page._dispatchNetworkSequence(formBehavior);
            }
            return { result: { value: true } };
          }
          if (fn.includes('checked')) {
            return { result: { value: false } };
          }
          return { result: { value: true } };
        }
        case 'Runtime.evaluate': {
          if (evalHandler) {
            return await evalHandler(params);
          }
          if (params.expression === 'throw new Error("boom")') {
            return {
              result: { type: 'object' },
              exceptionDetails: { text: 'Uncaught Error: boom' },
            };
          }
          if (params.expression === '1+1') {
            return { result: { type: 'number', value: 2 } };
          }
          if (params.expression === '"x".repeat(500)') {
            return { result: { type: 'string', value: 'x'.repeat(500) } };
          }
          return { result: { type: 'string', value: `eval:${params.expression}` } };
        }
        default:
          return {};
      }
    }

    async detach() {
      this.detached = true;
    }

    async simulateFetchPaused(reqSpec) {
      const requestId = reqSpec.requestId || `req_${Math.random().toString(36).slice(2, 10)}`;
      if (!this.fetchEnabled) {
        recordAtSink({
          url: reqSpec.url,
          method: reqSpec.method || 'GET',
          resourceType: reqSpec.resourceType || 'Document',
          redirectedRequestId: reqSpec.redirectedRequestId || null,
        });
        return { decision: 'continue', requestId };
      }

      const promise = new Promise((resolve) => {
        const timer = setTimeout(() => {
          if (this._pendingPaused.has(requestId)) {
            this._pendingPaused.delete(requestId);
            resolve({ decision: 'timeout' });
          }
        }, 150);
        this._pendingPaused.set(requestId, {
          resolve: (v) => {
            clearTimeout(timer);
            resolve(v);
          },
        });
      });

      this.emit('Fetch.requestPaused', {
        requestId,
        networkId: reqSpec.networkId || requestId,
        frameId: reqSpec.frameId || 'frame_main',
        resourceType: reqSpec.resourceType,
        redirectedRequestId: reqSpec.redirectedRequestId,
        request: {
          url: reqSpec.url,
          method: reqSpec.method || 'GET',
          headers: reqSpec.headers || {},
          postData: reqSpec.postData,
        },
      });

      const outcome = await promise;
      if (outcome.decision === 'continue') {
        recordAtSink({
          url: reqSpec.url,
          method: reqSpec.method || 'GET',
          resourceType: reqSpec.resourceType,
          redirectedRequestId: reqSpec.redirectedRequestId || null,
        });
      }
      return { ...outcome, requestId };
    }
  }

  class MockPage extends EventEmitter {
    constructor(context, viewport, { noDefaultViewport = false, isPreExisting = false } = {}) {
      super();
      this._context = context;
      this._viewport = noDefaultViewport ? null : (viewport ? { ...viewport } : { width: 1280, height: 720 });
      this._liveViewport = viewport ? { ...viewport } : { ...attachedInitialViewport };
      this._url = 'about:blank';
      this._title = '';
      this._history = ['about:blank'];
      this._historyIdx = 0;
      this._cdp = null;
      this._mainFrame = { id: 'frame_main' };
      this._childFrames = [];
      this.closed = false;
      this.isPreExisting = isPreExisting;
      this.setViewportCalls = [];
      this.mouse = {
        click: async (x, y) => {
          actionsPerformed.push({ op: 'click', x, y });
          const clickBehavior = pageBehaviors['__click__'];
          if (clickBehavior) {
            await this._dispatchNetworkSequence(clickBehavior);
          }
        },
        dblclick: async (x, y) => actionsPerformed.push({ op: 'dblclick', x, y }),
        move: async (x, y) => actionsPerformed.push({ op: 'move', x, y }),
        wheel: async (dx, dy) => actionsPerformed.push({ op: 'wheel', dx, dy }),
        down: async () => {},
        up: async () => {},
      };
      this.keyboard = {
        type: async (text) => actionsPerformed.push({ op: 'type', text }),
        press: async (key) => actionsPerformed.push({ op: 'press', key }),
      };
    }

    mainFrame() {
      return this._mainFrame;
    }

    frames() {
      return [this._mainFrame, ...this._childFrames];
    }

    url() {
      return this._url;
    }

    async title() {
      return this._title;
    }

    async evaluate(fn) {
      if (externalViewportOverride) {
        const ov =
          typeof externalViewportOverride === 'function'
            ? externalViewportOverride()
            : { ...externalViewportOverride };
        if (ov) return ov;
      }
      return { ...this._liveViewport };
    }

    viewportSize() {
      if (externalViewportOverride) {
        const ov =
          typeof externalViewportOverride === 'function'
            ? externalViewportOverride()
            : { ...externalViewportOverride };
        if (ov) return ov;
      }
      return this._viewport ? { ...this._viewport } : null;
    }

    async setViewportSize(vp) {
      this.setViewportCalls.push({ ...vp });
      this._viewport = { width: vp.width, height: vp.height };
      this._liveViewport = { width: vp.width, height: vp.height };
    }

    async _dispatchFetch(req) {
      const bCdp = this._context._browser?._browserCdp;
      const pCdp = this._cdp;
      const networkId = req.networkId || req.requestId || `net_${Math.random().toString(36).slice(2, 10)}`;
      if (bCdp && bCdp.fetchEnabled) {
        return bCdp.simulateFetchPaused({ ...req, networkId });
      }
      if (pCdp && pCdp.fetchEnabled) {
        return pCdp.simulateFetchPaused({ ...req, networkId });
      }
      recordAtSink({
        url: req.url,
        method: req.method || 'GET',
        resourceType: req.resourceType || 'Document',
        redirectedRequestId: req.redirectedRequestId || null,
      });
      return { decision: 'continue' };
    }

    async _dispatchNetworkSequence(behavior) {
      let lastStatus = behavior.status ?? 200;
      let finalUrl = behavior.finalUrl ?? this._url;

      for (const req of behavior.requests || []) {
        if (req.kind === 'websocket') {
          const connected = await this._context._dispatchWebSocket(req.url);
          if (connected && req.alsoEmitCdpWebSocket) {
            await this._dispatchFetch({
              requestId: req.requestId || `ws_cdp_${Math.random().toString(36).slice(2, 8)}`,
              url: req.url,
              method: 'GET',
              resourceType: 'WebSocket',
            });
          }
          continue;
        }
        if (req.kind === 'worker_websocket') {
          await this._context._dispatchWorkerWebSocket(req.url);
          continue;
        }
        if (req.kind === 'popup') {
          const popup = new MockPage(this._context, { width: 1280, height: 720 });
          popup._isPopup = true;
          this._context._pages.push(popup);
          this._context.emit('page', popup);
          // Dispatch popup's initial request immediately (before async page listener settles!)
          for (const popReq of req.requests || []) {
            if (popReq.kind === 'websocket') {
              await this._context._dispatchWebSocket(popReq.url);
            } else {
              await popup._dispatchFetch(popReq);
            }
          }
          await new Promise((r) => setTimeout(r, 15));
          continue;
        }
        if (req.kind === 'child_target') {
          const cdp = this._cdp;
          if (!cdp) {
            for (const cReq of req.requests || []) {
              recordAtSink(cReq);
            }
            continue;
          }
          const attached = cdp.simulateChildTargetAttach({
            sessionId: req.sessionId || `child_${Math.random().toString(36).slice(2, 8)}`,
            targetInfo: req.targetInfo || { targetId: 't_child', type: 'iframe', url: 'http://127.0.0.2:18082/' },
            waitingForDebugger: req.waitingForDebugger !== false,
          });
          await new Promise((r) => setTimeout(r, 20));
          // Only issue network requests if the target was resumed (or not paused)!
          if (attached.state.resumed || !attached.state.waitingForDebugger) {
            for (const cReq of req.requests || []) {
              if (cReq.kind === 'worker_websocket') {
                await this._context._dispatchWorkerWebSocket(cReq.url);
              } else if (cReq.kind === 'websocket') {
                await this._context._dispatchWebSocket(cReq.url);
              } else {
                await attached.simulateFetchPaused(cReq);
              }
            }
          }
          continue;
        }

        const res = await this._dispatchFetch(req);
        if (res.decision === 'fail' && req.fatal) {
          const err = new Error('net::ERR_BLOCKED_BY_CLIENT');
          throw err;
        }
      }

      if (behavior.download) {
        const dl = behavior.download;
        let cancelled = false;
        const downloadObj = {
          suggestedFilename: () => dl.filename,
          url: () => dl.url || this._url,
          cancel: async () => {
            cancelled = true;
          },
          saveAs: async (destPath) => {
            fs.mkdirSync(path.dirname(destPath), { recursive: true });
            fs.writeFileSync(destPath, Buffer.alloc(dl.bytes ?? 16, 0x41));
          },
          failure: async () => (cancelled ? 'canceled' : null),
          _wasCancelled: () => cancelled,
        };
        this.emit('download', downloadObj);
        // Let async listener complete
        await new Promise((r) => setTimeout(r, 15));
      }

      return { status: lastStatus, finalUrl };
    }

    async goto(url) {
      const behavior = pageBehaviors[url] || {
        status: 200,
        title: 'Mock Page',
        finalUrl: url,
        requests: [{ url, method: 'GET', resourceType: 'Document', fatal: true }],
      };
      const outcome = await this._dispatchNetworkSequence(behavior);
      this._url = outcome.finalUrl || url;
      this._title = behavior.title ?? 'Mock Page';
      this._history = this._history.slice(0, this._historyIdx + 1);
      this._history.push(this._url);
      this._historyIdx = this._history.length - 1;
      this.emit('framenavigated', this._mainFrame);
      return { status: () => outcome.status };
    }

    async goBack() {
      if (this._historyIdx > 0) this._historyIdx--;
      this._url = this._history[this._historyIdx];
      this.emit('framenavigated', this._mainFrame);
      return { status: () => 200 };
    }

    async goForward() {
      if (this._historyIdx + 1 < this._history.length) this._historyIdx++;
      this._url = this._history[this._historyIdx];
      this.emit('framenavigated', this._mainFrame);
      return { status: () => 200 };
    }

    async reload() {
      return this.goto(this._url);
    }

    async screenshot({ type = 'png' } = {}) {
      if (screenshotBytes) return screenshotBytes;
      return type === 'jpeg' ? MINIMAL_JPEG_1X1 : MINIMAL_PNG_1X1;
    }

    async close() {
      this.closed = true;
      const idx = this._context._pages.indexOf(this);
      if (idx !== -1) this._context._pages.splice(idx, 1);
    }
  }

  class MockBrowser {
    constructor({ attached = false, viewport = null } = {}) {
      this._attached = attached;
      this._browserCdp = null;
      this._contexts = [new MockContext(viewport, { browser: this, attached })];
    }

    version() {
      return browserVersion;
    }

    contexts() {
      return [...this._contexts];
    }

    async newBrowserCDPSession() {
      maybeFail('newBrowserCDPSession', { attached: this._attached });
      const cdp = new MockCdpSession(null, 'browser');
      this._browserCdp = cdp;
      return cdp;
    }

    async close() {
      browserDisconnected = true;
      if (!this._attached) {
        contextClosed = true;
      }
      // In attached mode (connectOverCDP), browser.close() ONLY disconnects the CDP WebSocket;
      // externalBrowserAlive remains true and browserCloseProtocolSent remains false!
    }
  }

  class MockContext extends EventEmitter {
    constructor(viewport, { browser, attached = false } = {}) {
      super();
      this._browser = browser;
      this._attached = attached;
      if (attached) {
        preExistingAttachedPage = new MockPage(this, attachedInitialViewport, {
          noDefaultViewport: true,
          isPreExisting: true,
        });
        preExistingAttachedPage._url = 'http://127.0.0.1:18080/existing-user-tab';
        this._pages = [preExistingAttachedPage];
      } else {
        this._pages = [new MockPage(this, viewport)];
      }
      this._wsRoutes = [];
      this._bindings = new Map();
      this._initScripts = [];
    }

    pages() {
      return [...this._pages];
    }

    async newPage() {
      const p = new MockPage(
        this,
        this._attached ? attachedInitialViewport : { width: 1280, height: 720 },
        { noDefaultViewport: this._attached }
      );
      this._pages.push(p);
      this.emit('page', p);
      return p;
    }

    browser() {
      return this._browser;
    }

    async newCDPSession(target) {
      maybeFail('newCDPSession', { target, isPopup: Boolean(target?._isPopup) });
      const cdp = new MockCdpSession(target, target === this._pages[0] || target?._mainFrame ? 'page' : 'frame');
      if (target) target._cdp = cdp;
      return cdp;
    }

    async routeWebSocket(pattern, handler) {
      maybeFail('routeWebSocket', { pattern });
      this._wsRoutes.push({ pattern, handler });
    }

    async exposeBinding(name, fn) {
      maybeFail('exposeBinding', { name });
      this._bindings.set(name, fn);
    }

    async addInitScript(script) {
      maybeFail('addInitScript', {});
      this._initScripts.push(script);
    }

    async _dispatchWorkerWebSocket(url) {
      const binding = this._bindings.get('__vbWorkerWsCheck');
      if (!binding) {
        // Without worker WS gate, WebSocket connects straight to sink!
        recordAtSink({ url, method: 'GET', resourceType: 'WebSocket', source: 'worker' });
        return false;
      }
      const res = await binding({ page: this._pages[0] }, { id: `wws_${Date.now()}`, url });
      if (res && res.allowed) {
        recordAtSink({ url, method: 'GET', resourceType: 'WebSocket', source: 'worker' });
        return true;
      }
      return false;
    }

    async _dispatchWebSocket(url) {
      if (this._wsRoutes.length === 0) {
        recordAtSink({ url, method: 'GET', resourceType: 'WebSocket' });
        return true;
      }
      let connected = false;
      let closed = false;
      const wsRoute = {
        url: () => url,
        connectToServer: () => {
          connected = true;
          recordAtSink({ url, method: 'GET', resourceType: 'WebSocket' });
          return {};
        },
        close: () => {
          closed = true;
        },
      };
      for (const route of this._wsRoutes) {
        await route.handler(wsRoute);
      }
      return connected && !closed;
    }

    async clearCookies() {
      cookiesCleared++;
    }

    async close() {
      contextClosed = true;
      if (this._attached) {
        // Closing default context on connectOverCDP closes the external browser!
        browserCloseProtocolSent = true;
        externalBrowserAlive = false;
      }
    }
  }

  return {
    allowedSink,
    deniedSink,
    launchCalls,
    connectOverCdpCalls,
    uploadedFiles,
    actionsPerformed,
    cdpCalls,
    childTargetStates,
    get contextClosed() {
      return contextClosed;
    },
    get browserDisconnected() {
      return browserDisconnected;
    },
    get externalBrowserAlive() {
      return externalBrowserAlive;
    },
    get browserCloseProtocolSent() {
      return browserCloseProtocolSent;
    },
    get preExistingAttachedPage() {
      return preExistingAttachedPage;
    },
    get lastContext() {
      return lastContext;
    },
    get lastBrowser() {
      return lastBrowser;
    },
    get cookiesCleared() {
      return cookiesCleared;
    },
    verifyInstalled() {
      return verifyResult;
    },
    async launchPersistentContext(userDataDir, launchOptions) {
      launchCalls.push({ userDataDir, launchOptions });
      const b = new MockBrowser({ attached: false, viewport: launchOptions?.viewport });
      lastBrowser = b;
      lastContext = b.contexts()[0];
      return lastContext;
    },
    async connectOverCDP(endpointURL, connectOptions) {
      connectOverCdpCalls.push({ endpointURL, connectOptions });
      maybeFail('connectOverCDP', { endpointURL });
      const b = new MockBrowser({ attached: true });
      lastBrowser = b;
      lastContext = b.contexts()[0];
      return b;
    },
  };
}
