# Increment W1 Forward Constraints (W4 Browser Qualification Accounting)

**Origin:** Owner W1 implementation authorization constraint #2, recorded durably in the candidate tree in response to independent review R1 of commit `7873434`.

**Scope boundary:** Increment W1 (`Native Fetch`) implements host web core, native `web_fetch`, and `web_artifact_read` only. It does **not** implement W4 (`web_browser`), and the approved architectural proposal (`WEB-ARCHITECTURAL-PROPOSAL-REV1.md`) was intentionally not modified.

---

## W4 Browser Qualification Must Count All Subresource Requests

When Increment W4 implements the bounded real-world qualification gate for browser adapters (`plugin:playwright-cdp`, `plugin:camofox`, etc., per `WEB-ARCHITECTURAL-PROPOSAL-REV1.md` §7.2):

1. **Counted request scope (not top-level navigations only):**
   - Qualification accounting **must** count **all browser-initiated network requests**, including:
     - page-initiated subresources (`<img>`, `<script>`, stylesheets, fonts, `<iframe>` / frames),
     - `fetch` / XHR requests,
     - `<form>` submissions and redirects / redirect chains, and
     - WebSocket handshakes (`ws://` / `wss://`),
     rather than counting only top-level `browser_open`, `browser_navigate`, or `browser_act` RPC calls.
2. **Ceiling definition and enforcement:**
   - The W4 qualification request ceiling **must** be defined and enforced against that counted total of all browser-initiated requests.
   - Enforcement and accounting **must** be backed by adapter network-event telemetry / request interception or by egress-proxy request accounting so a single top-level navigation that fans out into dozens or hundreds of third-party subresources cannot silently bypass the bounded qualification cap.

---

## Architectural Cross-References

- **`WEB-ARCHITECTURAL-PROPOSAL-REV1.md:275` (§4, Security Boundary Table):** Documents that browser page-initiated subresources (`<img>`, `<script>`, fonts, `<iframe>`, `fetch`/`XHR`, `<form>` POSTs) and WebSockets (`ws://`/`wss://`) are **`DELEGATED (NOT HOST-ENFORCED)`**, with adapter-level request interception or an egress proxy serving as the required compensating control.
- **`WEB-ARCHITECTURAL-PROPOSAL-REV1.md:105` (§1.5, Typed NDJSON Subprocess Capability Contract):** Defines the **`supports_request_interception`** capability flag declared in `web_browser` plugin manifests/handshakes, indicating whether the browser adapter intercepts top-level, redirect, subresource, and WebSocket requests inside the browser network stack.
