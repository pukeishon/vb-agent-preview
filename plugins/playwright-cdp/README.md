# `playwright-cdp` — Optional W4 `web_browser` Adapter

Optional external `web_browser` subprocess adapter for VB-Agent Increment W4 using **Playwright-owned headless Chromium** and direct **Chrome DevTools Protocol (CDP)** where Playwright's high-level APIs are insufficient.

- **Optional & opt-in only:** Disabled by default (`web.browser.backend: null`). Never added to bundled auto-discovery (`BUNDLED_AUTO_DISCOVER_IDS`). Load explicitly via `--plugin-dir` / `VB_PLUGIN_DIR` / `VB_PLUGIN_PATH`.
- **Owned launch & loopback-only attached CDP:** Declares `supports_owned_launch: true` and `supports_attach_cdp: true`. Owned sessions launch headless Chromium with the host-provided `profile_dir` (never using the user's default Chrome/Edge profile). Attached sessions accept only loopback `http://` or `ws://` CDP endpoints (`127.0.0.1`, `[::1]`, `localhost`, no userinfo), open adapter-owned tabs without forcing a viewport resize unless requested, and require `detach_only: true` on close (closing only adapter-owned tabs, disabling `Fetch`, and disconnecting CDP without sending `Browser.close` or terminating the external browser).
- **No automatic installs or fallbacks:** Never downloads browsers at runtime and never falls back to system Chrome or Edge. Fails closed (`adapter_unavailable`) if the pinned local `playwright-core` package or pinned Chromium headless-shell binary/version (`1243` / `153.0.8010.12`) is absent or mismatched. Omits `browser_pid` on `init` rather than reporting the Node adapter PID.

## Pinned Runtime & Offline Install

| Component | Exact Pin |
|---|---|
| Node.js | `>=20` (controller baseline `v24.22.1`) |
| `playwright-core` | `1.63.0` (`package.json` + `package-lock.json`, zero transitive dependencies) |
| Chromium headless-shell revision | `1243` |
| Expected Chromium version | `153.0.8010.12` |

Install the local dependency offline with lifecycle scripts disabled (run from `plugins/playwright-cdp/`):

```bash
npm ci --offline --ignore-scripts
```

Provide the matching Playwright Chromium headless-shell revision `1243` (`chromium_headless_shell-1243`) in the standard `ms-playwright` cache (`%LOCALAPPDATA%\ms-playwright` on Windows) or via `PLAYWRIGHT_BROWSERS_PATH`.

## Verification

1. **Deterministic offline Node unit & mock-Playwright tests** (no browser launch, no network):
   ```bash
   node --test test/*.test.mjs
   ```
2. **Host offline probe** (after `npm ci --offline --ignore-scripts` and browser cache verification):
   ```bash
   vb-agent plugin check playwright-cdp --role web_browser --plugin-dir ./plugins --json
   ```
   In `probe_mode: true`, an empty `profile.profile_dir` uses a temporary probe-only directory (deleted on close) and denies all network traffic.
3. **Opt-in Windows live-adapter test** (`tests/web_w4_playwright_live.rs`): explicitly `#[ignore]`d and executed only by the controller under the qualified `scheduler-script.py consume` path.

## Security & Enforcement Boundaries

| Control | Classification | Mechanism |
|---|---|---|
| Manifest/code SHA-256 freezing, top-level URL & post-call `final_url` admission, T0–T3 tier gates, durable pre-dispatch side-effect journaling, `profile.lock`, stale-ref protection, Job Object settlement | **`HOST-ENFORCED`** | Enforced in VB-Agent Rust host (`src/web/browser/`). Job Object is lifecycle cleanup, not an OS sandbox. |
| Page, popup, OOPIF, and dedicated-worker request allowlisting (`document`, `redirect`, `subresource`, `xhr_fetch`, `form_post`, `websocket_handshake`), `serviceWorkers: "block"`, per-RPC & cumulative telemetry | **`PARTIAL`** | Transactional setup before navigation: browser-level CDP `Fetch.enable`, page/child `Target.setAutoAttach` (`waitForDebuggerOnStart: true`), `context.routeWebSocket`, and dedicated-worker `WebSocket` pre-network gating with single-count deduplication. Setup/target failures fail closed and tear down partial context. Real-browser coverage requires controller-executed Windows loopback tests (`tests/web_w4_playwright_live.rs`); does not claim host-kernel egress isolation (DNS rebinding, WebRTC/QUIC edge paths, and browser-process privileges remain outside host-kernel enforcement). |
| Accessibility snapshots (`@e1..@eN`) & password redaction | **`PARTIAL`** | Collected via direct CDP `Accessibility.getFullAXTree` + `DOM.describeNode`, normalized and re-redacted by host. |
| Download deny / quarantine | **`PARTIAL`** | Cancels downloads under `deny`; writes into host-provided `quarantine_dir` with filename sanitization, byte cap, and SHA-256 under `quarantine`. |
| Attached CDP (`connectOverCDP` + `Detached` teardown) | **`PARTIAL`** | `supports_attach_cdp: true`; accepts loopback `http://`/`ws://` endpoints only, refuses remote/userinfo URLs, closes only adapter-owned tabs, disables `Fetch`, and disconnects CDP without sending `Browser.close` or touching the external browser profile. |
| Qualification in-flight request cap (`VB_AGENT_W4_QUALIFICATION_MAX_REQUESTS_TOTAL`) | **`PARTIAL`** (qualification-scoped) | Optional process-scoped integer in `1..=15` (absent = normal behavior unchanged; malformed/out-of-range fails `init` closed). Aborts in-flight requests once budget is reached, records `qualification_request_cap_reached` in `blocked_samples`, and fails further qualification traffic. Not a host-wide or production rate limiter. |
