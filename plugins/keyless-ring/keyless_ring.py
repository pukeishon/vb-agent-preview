#!/usr/bin/env python3
"""Zero-user-key Keyless Free-Tier Ring plugin (`plugin:keyless-ring`).

Implements VB-Agent plugin protocol v1 (`web_search` and `web_extract` roles)
over NDJSON stdio using Python 3 stdlib only.

Key invariants and honest boundaries:
- Zero user API keys required (sends no Authorization or x-api-key headers).
- Default automatic fallback behind native primaries (`builtin:ddg_html`,
  `builtin:http`) when no operator-authored chain is configured; strictly
  subordinate to host `WebPolicy`, endpoint admission, frozen manifest/code
  hashes, and verified first-party vendor usage conditions. Never injected into
  operator-authored chains.
- Terms-cleared anonymous Streamable HTTP MCP endpoints (per dated first-party
  terms & privacy audit; ambiguous or restricted vendors fail closed and are
  excluded from the bundled default automatic ring):
    1. exa       -> https://mcp.exa.ai/mcp            (web_search_exa / web_fetch_exa;
                    server-enforced unpublished free MCP rate limit, sequential concurrency 1;
                    anonymous tier lacks ZDR; no invented numeric quota)
  Excluded fail-closed from the bundled default automatic ring:
    - keenable   (https://api.keenable.ai/mcp-public): data-privacy docs state
                 keyless requests/results are logged with no fixed retention
                 period and no ZDR; ToS restricts API Output to internal
                 business purposes, prohibits competitive use, and prohibits
                 standalone third-party disclosure.
    - firecrawl  (https://mcp.firecrawl.dev/v2/mcp): ToS §5.d.1 prohibits
                 commercial use except as expressly authorized.
    - parallel   (https://mcp.parallel.ai/mcp): AUP and Customer Terms
                 applicability to default-bundled third-party fallback remains
                 unestablished.
- Security boundary (honest): a subprocess plugin is NOT an OS network sandbox.
  The host enforces `WebPolicy` on declared `plugin.json` `endpoints` before
  spawn and supplies `policy.allowed_endpoints` per call; this plugin restricts
  outbound calls to host-admitted endpoints.
- Endpoint override lockdown (F5): `VB_RING_ENDPOINTS_JSON` is stripped by the
  host and ignored by this plugin in ordinary runtime mode. It is honored ONLY
  when the host explicitly passes `allow_loopback_override: true` in `init`
  (test fixture mode), strictly for loopback URLs (`127.0.0.1`, `::1`,
  `localhost`), and audited in `degraded_reasons` / `provider_attempts`.
- Semantic fidelity (F3): reports actual response `content_kind` (never labels
  markdown as text), emits explicit degradation reasons (`format_not_supported`,
  `recency_not_supported`, `robots_delegated`, `max_bytes_truncated`), and
  never fabricates `final_url`, `redirects`, or `ua_retried`.
- Failure attribution (F4): preserves ordered `provider_attempts`,
  `degraded_reasons`, and retry/cooldown hints on BOTH success and error paths.
"""
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


# Terms-cleared anonymous MCP vendors only (`keenable`, `firecrawl`, and
# `parallel` are excluded fail-closed from the bundled default automatic ring;
# explicit operator-authored chains and custom plugins remain available).
# Published numeric caps are enforced per-plugin-process only when published
# and never invented.
DEFAULT_VENDORS = [
    {
        "name": "exa",
        "endpoint": "https://mcp.exa.ai/mcp",
        "search_tool": "web_search_exa",
        "extract_tool": "web_fetch_exa",
        "max_per_sec": None,
        "max_per_hour": None,
        "extra_headers": {},
    },
]

DEFAULT_COOLDOWN_SECS = 60.0
MAX_HTTP_BODY_BYTES = 4 * 1024 * 1024
USER_AGENT = "vb-agent-keyless-ring/0.1"
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


def send(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def is_loopback_http_url(raw_url):
    """Return True iff `raw_url` is an http(s) URL strictly targeting loopback."""
    try:
        parsed = urllib.parse.urlparse(raw_url)
    except Exception:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").strip().lower()
    return host in LOOPBACK_HOSTS


def load_vendors(allow_loopback_override=False):
    """Return (vendors, override_active, override_rejections).

    `VB_RING_ENDPOINTS_JSON` is completely ignored unless `allow_loopback_override`
    was explicitly enabled by the host in `init` params, and even then only
    loopback http(s) URLs (`127.0.0.1`, `::1`, `localhost`) are accepted (F5).
    """
    vendors = []
    for v in DEFAULT_VENDORS:
        item = dict(v)
        item["canonical_endpoint"] = v["endpoint"]
        item["overridden"] = False
        vendors.append(item)

    override_active = False
    override_rejections = []
    if not allow_loopback_override:
        return vendors, override_active, override_rejections

    raw_override = os.environ.get("VB_RING_ENDPOINTS_JSON", "").strip()
    if raw_override:
        try:
            mapping = json.loads(raw_override)
            if isinstance(mapping, dict):
                for v in vendors:
                    if v["name"] in mapping and isinstance(mapping[v["name"]], str):
                        cand = mapping[v["name"]].strip()
                        if is_loopback_http_url(cand):
                            v["endpoint"] = cand
                            v["overridden"] = True
                            override_active = True
                        else:
                            override_rejections.append(
                                f"{v['name']}:non_loopback_override_rejected"
                            )
        except Exception:
            override_rejections.append("invalid_override_json")
    return vendors, override_active, override_rejections


def parse_retry_after(header_val):
    if not header_val:
        return None
    try:
        secs = float(str(header_val).strip())
        if secs > 0:
            return min(secs, 3600.0)
    except ValueError:
        pass
    return None


def parse_mcp_response_body(content_type, raw_bytes):
    """Parse either application/json or text/event-stream MCP JSON-RPC payload."""
    text = raw_bytes.decode("utf-8", errors="replace")
    ct = (content_type or "").lower()
    if "text/event-stream" in ct or text.lstrip().startswith("event:") or text.lstrip().startswith("data:"):
        last_obj = None
        for line in text.splitlines():
            s = line.strip()
            if not s.startswith("data:"):
                continue
            payload = s[5:].strip()
            if not payload or payload == "[DONE]":
                continue
            try:
                parsed = json.loads(payload)
                if isinstance(parsed, dict):
                    last_obj = parsed
            except Exception:
                continue
        if last_obj is not None:
            return last_obj
    return json.loads(text)


def looks_like_rate_limit(msg):
    low = (msg or "").lower()
    return any(
        k in low
        for k in (
            "rate limit",
            "rate_limit",
            "too many requests",
            "429",
            "quota exceeded",
            "daily limit",
            "limit exceeded",
            "public_rate_limit",
        )
    )


def looks_like_challenge(msg):
    low = (msg or "").lower()
    return any(
        k in low
        for k in (
            "captcha",
            "cf-chl",
            "cloudflare",
            "verify you are human",
            "anomaly-modal",
            "bot challenge",
        )
    )


def mcp_http_post(endpoint, payload, timeout_secs, session_id=None, extra_headers=None, max_body_bytes=MAX_HTTP_BODY_BYTES):
    """Perform one Streamable HTTP MCP JSON-RPC POST with no credentials."""
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "User-Agent": USER_AGENT,
    }
    if extra_headers:
        for k, v in extra_headers.items():
            # Never emit auth headers from extra_headers.
            if k.lower() not in ("authorization", "x-api-key", "cookie"):
                headers[k] = v
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    req = urllib.request.Request(endpoint, data=data, headers=headers, method="POST")
    # Never inherit ambient proxy credentials implicitly; respect direct connect.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    cap = max(65536, min(int(max_body_bytes or MAX_HTTP_BODY_BYTES), MAX_HTTP_BODY_BYTES))
    with opener.open(req, timeout=max(0.2, timeout_secs)) as resp:
        status = getattr(resp, "status", 200)
        resp_headers = resp.headers
        chunks = []
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > cap:
                raise ValueError("response exceeded max byte cap")
            chunks.append(chunk)
        body = b"".join(chunks)
        return status, resp_headers, body


def mcp_call_tool(vendor, tool_name, arguments, timeout_secs, rpc_id, session_cache, max_body_bytes=MAX_HTTP_BODY_BYTES):
    """Call an MCP tool over Streamable HTTP, initializing a session if required."""
    endpoint = vendor["endpoint"]
    extra_headers = vendor.get("extra_headers") or {}
    session_id = session_cache.get(vendor["name"])

    def do_call(sid):
        payload = {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments,
            },
        }
        return mcp_http_post(
            endpoint,
            payload,
            timeout_secs,
            session_id=sid,
            extra_headers=extra_headers,
            max_body_bytes=max_body_bytes,
        )

    try:
        status, headers, body = do_call(session_id)
    except urllib.error.HTTPError as err:
        err_body = ""
        try:
            err_body = err.read(4096).decode("utf-8", errors="replace")
        except Exception:
            pass
        if err.code == 400 and session_id is None and (
            "session" in err_body.lower() or "initializ" in err_body.lower()
        ):
            init_payload = {
                "jsonrpc": "2.0",
                "id": 0,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "vb-agent-keyless-ring", "version": "0.1.0"},
                },
            }
            _, init_headers, _ = mcp_http_post(
                endpoint,
                init_payload,
                min(timeout_secs, 5.0),
                extra_headers=extra_headers,
                max_body_bytes=max_body_bytes,
            )
            new_sid = init_headers.get("Mcp-Session-Id") or init_headers.get("mcp-session-id")
            if new_sid:
                session_cache[vendor["name"]] = new_sid
                status, headers, body = do_call(new_sid)
            else:
                raise
        else:
            err._cached_body = err_body
            raise

    new_sid = headers.get("Mcp-Session-Id") or headers.get("mcp-session-id")
    if new_sid:
        session_cache[vendor["name"]] = new_sid
    parsed = parse_mcp_response_body(headers.get("Content-Type", ""), body)
    return status, headers, parsed


def extract_mcp_text_and_structured(rpc_resp):
    """Extract (structured_dict_or_list_or_none, concatenated_text, is_error)."""
    if not isinstance(rpc_resp, dict):
        raise ValueError("MCP response is not a JSON object")
    if "error" in rpc_resp and rpc_resp["error"] is not None:
        err = rpc_resp["error"]
        msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
        raise RuntimeError(f"MCP error: {msg}")
    result = rpc_resp.get("result")
    if not isinstance(result, dict):
        raise ValueError("MCP response missing result object")
    is_error = bool(result.get("isError", False))
    structured = result.get("structuredContent")
    texts = []
    for item in result.get("content") or []:
        if isinstance(item, dict) and item.get("type") == "text":
            t = item.get("text")
            if isinstance(t, str):
                texts.append(t)
    joined = "\n".join(texts).strip()
    if structured is None and joined:
        try:
            cand = json.loads(joined)
            if isinstance(cand, (dict, list)):
                structured = cand
        except Exception:
            pass
    return structured, joined, is_error


def normalize_search_hits(structured, text, limit):
    """Normalize diverse MCP search tool outputs into [{title, url, snippet, published_at?}]."""
    hits = []
    seen = set()

    def push_hit(title, url, snippet="", published_at=None):
        if len(hits) >= limit:
            return
        u = str(url or "").strip()
        if not (u.startswith("http://") or u.startswith("https://")):
            return
        if u in seen:
            return
        seen.add(u)
        t = str(title or "").strip() or u
        sn = re.sub(r"\s+", " ", str(snippet or "")).strip()[:500]
        entry = {"title": t, "url": u, "snippet": sn}
        if published_at:
            entry["published_at"] = str(published_at).strip()
        hits.append(entry)

    items = None
    if isinstance(structured, list):
        items = structured
    elif isinstance(structured, dict):
        for key in ("results", "data", "items", "web", "pages", "hits"):
            val = structured.get(key)
            if isinstance(val, list):
                items = val
                break
            if isinstance(val, dict) and isinstance(val.get("web"), list):
                items = val["web"]
                break

    if isinstance(items, list):
        for it in items:
            if not isinstance(it, dict):
                continue
            url = it.get("url") or it.get("link") or it.get("href")
            title = it.get("title") or it.get("name") or ""
            snippet = (
                it.get("snippet")
                or it.get("description")
                or it.get("content")
                or it.get("text")
                or ""
            )
            if not snippet and isinstance(it.get("excerpts"), list):
                snippet = " ".join(str(x) for x in it["excerpts"][:2])
            pub = it.get("published_at") or it.get("publishedDate") or it.get("publish_date")
            push_hit(title, url, snippet, pub)
        if hits:
            return hits

    if text:
        blocks = re.split(r"\n\s*\n", text)
        for blk in blocks:
            m_url = re.search(r"(?:^|\n)\s*URL:\s*(https?://\S+)", blk, re.IGNORECASE)
            if m_url:
                m_title = re.search(r"(?:^|\n)\s*Title:\s*(.+)", blk, re.IGNORECASE)
                m_text = re.search(r"(?:^|\n)\s*(?:Text|Snippet|Summary|Content):\s*(.+)", blk, re.IGNORECASE | re.DOTALL)
                push_hit(
                    m_title.group(1).strip() if m_title else m_url.group(1).strip(),
                    m_url.group(1).strip(),
                    (m_text.group(1).strip()[:500] if m_text else ""),
                )
        if not hits:
            for m in re.finditer(r"\[([^\]]{1,200})\]\((https?://[^)\s]+)\)", text):
                push_hit(m.group(1), m.group(2), "")
    return hits


def _detect_content_kind(explicit_kind, used_markdown_field, content):
    """Derive truthful content_kind from the actual response, never the request (F3)."""
    if isinstance(explicit_kind, str) and explicit_kind.strip():
        return explicit_kind.strip().lower()
    if used_markdown_field:
        return "markdown"
    s = (content or "").lstrip()
    if (
        s.startswith("#")
        or "\n# " in s
        or "\n## " in s
        or "```" in s
        or "](http" in s
    ):
        return "markdown"
    return "text" if s else "unknown"


def normalize_extract_result(structured, text, requested_url):
    """Normalize MCP fetch/scrape tool output with truthful content_kind & optional final_url."""
    if isinstance(structured, dict):
        obj = structured
        if isinstance(structured.get("results"), list) and structured["results"]:
            first = structured["results"][0]
            if isinstance(first, dict):
                obj = first
        elif isinstance(structured.get("data"), dict):
            obj = structured["data"]
        meta = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
        final_url = (
            obj.get("final_url")
            or obj.get("finalUrl")
            or obj.get("redirected_url")
            or meta.get("url")
            or meta.get("sourceURL")
            or obj.get("url")
        )
        title = obj.get("title") or meta.get("title")
        status_code = obj.get("status_code") or obj.get("statusCode") or meta.get("statusCode")
        is_origin_error = bool(obj.get("is_origin_error", False))
        used_md = bool(obj.get("markdown"))
        content = (
            obj.get("markdown")
            or obj.get("content")
            or obj.get("text")
            or obj.get("full_content")
            or ""
        )
        if not content and isinstance(obj.get("excerpts"), list):
            content = "\n\n".join(str(x) for x in obj["excerpts"])
        content_str = str(content).strip()
        content_kind = _detect_content_kind(obj.get("content_kind"), used_md, content_str)
        return {
            "final_url": str(final_url).strip() if final_url else None,
            "title": str(title).strip() if title else None,
            "content": content_str,
            "content_kind": content_kind,
            "status_code": int(status_code) if isinstance(status_code, (int, float)) else 200,
            "is_origin_error": is_origin_error,
        }
    content_str = (text or "").strip()
    return {
        "final_url": None,
        "title": None,
        "content": content_str,
        "content_kind": _detect_content_kind(None, False, content_str),
        "status_code": 200,
        "is_origin_error": False,
    }


def build_search_args(vendor_name, query, limit):
    if vendor_name == "exa":
        return {"query": query, "numResults": limit}
    return {"query": query, "limit": limit}


def build_extract_args(vendor_name, url):
    if vendor_name == "exa":
        return {"urls": [url]}
    return {"url": url}


class KeylessRingState:
    def __init__(
        self,
        probe_mode=False,
        allow_loopback_override=False,
        vendors=None,
        clock=None,
        tool_caller=None,
    ):
        self.probe_mode = probe_mode
        self.allow_loopback_override = allow_loopback_override
        if vendors is not None:
            self.vendors = []
            for v in vendors:
                item = dict(v)
                item.setdefault("canonical_endpoint", item["endpoint"])
                item.setdefault("overridden", False)
                self.vendors.append(item)
            self.override_active = False
            self.override_rejections = []
        else:
            self.vendors, self.override_active, self.override_rejections = load_vendors(
                allow_loopback_override=allow_loopback_override
            )
        self._clock = clock if clock is not None else time.monotonic
        self._tool_caller = tool_caller if tool_caller is not None else mcp_call_tool
        self.rr_cursor = 0
        self.cooldown_until = {}  # vendor_name -> monotonic timestamp
        self.call_timestamps = {}  # vendor_name -> [monotonic timestamps in last 3600s]
        self.sessions = {}  # vendor_name -> Mcp-Session-Id
        self.rpc_seq = 1

    def _admitted_vendors(self, policy):
        allowed = policy.get("allowed_endpoints")
        if allowed is None:
            return list(self.vendors)
        allowed_set = {str(u).rstrip("/") for u in allowed}
        if self.allow_loopback_override:
            return [
                v
                for v in self.vendors
                if v["endpoint"].rstrip("/") in allowed_set
                or v.get("canonical_endpoint", "").rstrip("/") in allowed_set
            ]
        # Ordinary runtime mode: strict canonical endpoint match only (F5).
        return [
            v
            for v in self.vendors
            if v["endpoint"].rstrip("/") in allowed_set
        ]

    def _ordered_candidates(self, admitted):
        if not admitted:
            return []
        start = self.rr_cursor % len(admitted)
        self.rr_cursor = (self.rr_cursor + 1) % len(admitted)
        return admitted[start:] + admitted[:start]

    def _next_rpc_id(self):
        rid = self.rpc_seq
        self.rpc_seq += 1
        return rid

    def _check_published_cap(self, vendor, now):
        """Apply optional per-plugin-process client-side rate caps when configured.

        Note: This limiter tracks timestamps inside the current plugin subprocess
        only; it cannot globally enforce a vendor's cross-process or per-IP cap.
        No numeric quota is invented for vendors without published numeric caps.
        """
        name = vendor["name"]
        max_sec = vendor.get("max_per_sec")
        max_hr = vendor.get("max_per_hour")
        if max_sec is None and max_hr is None:
            return None
        ts_list = [t for t in self.call_timestamps.get(name, []) if now - t < 3600.0]
        self.call_timestamps[name] = ts_list
        if max_sec is not None:
            recent_sec = [t for t in ts_list if now - t < 1.0]
            if len(recent_sec) >= max_sec:
                wait_ms = max(100, int((1.0 - (now - recent_sec[0])) * 1000))
                return (f"process-local per-second cap ({max_sec} req/s) reached", wait_ms)
        if max_hr is not None and len(ts_list) >= max_hr:
            wait_ms = max(1000, int((3600.0 - (now - ts_list[0])) * 1000))
            return (f"process-local hourly cap ({max_hr} req/hr) reached", wait_ms)
        return None

    def _record_dispatch(self, vendor, now):
        if vendor.get("max_per_sec") is not None or vendor.get("max_per_hour") is not None:
            ts_list = [t for t in self.call_timestamps.get(vendor["name"], []) if now - t < 3600.0]
            ts_list.append(now)
            self.call_timestamps[vendor["name"]] = ts_list

    def execute_ring(self, kind, params):
        policy = params.get("policy") or {}
        if self.probe_mode:
            if kind == "search":
                q = str(params.get("query", "probe"))
                return True, {
                    "provider": "probe",
                    "hits": [
                        {
                            "title": f"Keyless Ring Probe ({q})",
                            "url": "https://probe.keyless-ring.invalid/result",
                            "snippet": "Offline conformance probe response (no live egress).",
                        }
                    ],
                    "recency_applied": False,
                    "degraded_reasons": [],
                    "provider_attempts": [{"provider": "probe", "outcome": "ok", "latency_ms": 0}],
                }
            url = str(params.get("url", "https://probe.keyless-ring.invalid/doc"))
            return True, {
                "provider": "probe",
                "final_url": url,
                "status_code": 200,
                "title": "Keyless Ring Probe",
                "content": "# Keyless Ring Probe\n\nOffline conformance probe response (no live egress).",
                "content_kind": "markdown",
                "degraded_reasons": [],
                "provider_attempts": [{"provider": "probe", "outcome": "ok", "latency_ms": 0}],
            }

        degraded = []
        if self.override_active:
            degraded.append("test_loopback_override_active")
        for rej in self.override_rejections:
            degraded.append(rej)

        admitted = self._admitted_vendors(policy)
        if not admitted:
            return False, {
                "code": "policy_denied",
                "message": "WEB_POLICY_DENIED: no keyless-ring vendor endpoint admitted by WebPolicy",
                "provider_attempts": [],
                "degraded_reasons": degraded,
            }

        # F3: record honest per-field degradation up front when requested
        # semantics are not supported or are delegated by remote MCP vendors.
        if kind == "search" and params.get("recency"):
            degraded.append("recency_not_supported")
        if kind == "extract" and str(policy.get("robots_txt", "respect")).lower() == "respect":
            degraded.append("robots_delegated")

        req_format = str(params.get("format", "markdown")).strip().lower()
        max_bytes = int(params.get("max_bytes", MAX_HTTP_BODY_BYTES) or MAX_HTTP_BODY_BYTES)

        ordered = self._ordered_candidates(admitted)
        timeout_ms = int(params.get("timeout_ms", 15000) or 15000)
        call_deadline = self._clock() + max(0.5, timeout_ms / 1000.0)
        attempts = []
        any_rate_limited = False
        any_challenge = False
        last_retry_ms = None
        last_error_code = "provider_unavailable"
        last_error_msg = "all keyless-ring vendors failed"

        now = self._clock()
        active = []
        for v in ordered:
            cd_until = self.cooldown_until.get(v["name"], 0.0)
            if cd_until > now:
                rem = max(1, int(round(cd_until - now)))
                att = {
                    "provider": v["name"],
                    "outcome": "cooldown_skipped",
                    "latency_ms": 0,
                    "cooldown_secs": rem,
                    "retry_after_ms": rem * 1000,
                    "reason": "vendor in rate-limit cooldown",
                }
                if v.get("overridden"):
                    att["endpoint_override_active"] = True
                attempts.append(att)
                degraded.append(f"{v['name']}:cooldown_skipped")
                any_rate_limited = True
                last_retry_ms = max(last_retry_ms or 0, rem * 1000)
                continue
            cap_hit = self._check_published_cap(v, now)
            if cap_hit is not None:
                cap_reason, wait_ms = cap_hit
                att = {
                    "provider": v["name"],
                    "outcome": "published_cap_reached",
                    "latency_ms": 0,
                    "retry_after_ms": wait_ms,
                    "reason": cap_reason,
                }
                if v.get("overridden"):
                    att["endpoint_override_active"] = True
                attempts.append(att)
                degraded.append(f"{v['name']}:published_cap_reached")
                any_rate_limited = True
                last_retry_ms = max(last_retry_ms or 0, wait_ms)
                last_error_code = "rate_limited"
                last_error_msg = f"{v['name']}: {cap_reason}"
                continue
            active.append(v)

        if not active:
            return False, {
                "code": "rate_limited",
                "message": "all admitted keyless-ring providers are in rate-limit cooldown or at published cap",
                "challenge_detected": False,
                "retry_after_ms": last_retry_ms or int(DEFAULT_COOLDOWN_SECS * 1000),
                "provider_attempts": attempts,
                "degraded_reasons": degraded,
            }

        for idx, v in enumerate(active):
            remaining_s = call_deadline - self._clock()
            if remaining_s <= 0.05:
                attempts.append({
                    "provider": v["name"],
                    "outcome": "timeout",
                    "latency_ms": 0,
                    "reason": "call deadline exceeded",
                })
                degraded.append(f"{v['name']}:timeout")
                last_error_code = "timeout"
                last_error_msg = "keyless-ring call deadline exceeded"
                break
            rem_count = max(1, len(active) - idx)
            slice_s = max(0.25, remaining_s / rem_count)
            t0 = self._clock()
            self._record_dispatch(v, t0)
            try:
                if kind == "search":
                    tool = v["search_tool"]
                    args = build_search_args(v["name"], str(params["query"]), max(1, int(params.get("limit", 5) or 5)))
                else:
                    tool = v["extract_tool"]
                    args = build_extract_args(v["name"], str(params["url"]))

                _, _, rpc_resp = self._tool_caller(
                    v,
                    tool,
                    args,
                    slice_s,
                    self._next_rpc_id(),
                    self.sessions,
                    max_body_bytes=max_bytes if kind == "extract" else MAX_HTTP_BODY_BYTES,
                )
                structured, text, is_error = extract_mcp_text_and_structured(rpc_resp)
                lat_ms = int((self._clock() - t0) * 1000)

                if is_error:
                    if looks_like_rate_limit(text) or looks_like_challenge(text):
                        ch = looks_like_challenge(text)
                        self.cooldown_until[v["name"]] = self._clock() + DEFAULT_COOLDOWN_SECS
                        att = {
                            "provider": v["name"],
                            "outcome": "rate_limited",
                            "latency_ms": lat_ms,
                            "cooldown_secs": int(DEFAULT_COOLDOWN_SECS),
                            "retry_after_ms": int(DEFAULT_COOLDOWN_SECS * 1000),
                            "reason": text[:160],
                        }
                        if v.get("overridden"):
                            att["endpoint_override_active"] = True
                        attempts.append(att)
                        degraded.append(f"{v['name']}:rate_limited")
                        any_rate_limited = True
                        any_challenge = any_challenge or ch
                        last_retry_ms = max(last_retry_ms or 0, int(DEFAULT_COOLDOWN_SECS * 1000))
                        last_error_code = "rate_limited"
                        last_error_msg = f"{v['name']} rate limited: {text[:180]}"
                        continue
                    att = {
                        "provider": v["name"],
                        "outcome": "provider_unavailable",
                        "latency_ms": lat_ms,
                        "reason": text[:160],
                    }
                    if v.get("overridden"):
                        att["endpoint_override_active"] = True
                    attempts.append(att)
                    degraded.append(f"{v['name']}:provider_unavailable")
                    last_error_code = "provider_unavailable"
                    last_error_msg = f"{v['name']} tool error: {text[:180]}"
                    continue

                if kind == "search":
                    limit = max(1, int(params.get("limit", 5) or 5))
                    hits = normalize_search_hits(structured, text, limit)
                    att = {"provider": v["name"], "outcome": "ok", "latency_ms": lat_ms}
                    if v.get("overridden"):
                        att["endpoint_override_active"] = True
                    attempts.append(att)
                    return True, {
                        "provider": v["name"],
                        "hits": hits,
                        "recency_applied": False,
                        "degraded_reasons": degraded,
                        "provider_attempts": attempts,
                    }
                else:
                    ext = normalize_extract_result(structured, text, str(params["url"]))
                    if ext["is_origin_error"] or ext["status_code"] >= 400:
                        att = {
                            "provider": v["name"],
                            "outcome": "origin_http_error",
                            "status": ext["status_code"],
                            "latency_ms": lat_ms,
                            "reason": f"origin HTTP {ext['status_code']}",
                        }
                        if v.get("overridden"):
                            att["endpoint_override_active"] = True
                        attempts.append(att)
                        return False, {
                            "code": "origin_http_error",
                            "status": ext["status_code"],
                            "message": f"WEB_ORIGIN_HTTP_ERROR: {v['name']} reported origin HTTP {ext['status_code']}",
                            "provider_attempts": attempts,
                            "degraded_reasons": degraded,
                        }
                    content_out = ext["content"]
                    if not content_out and ext["status_code"] != 204:
                        att = {
                            "provider": v["name"],
                            "outcome": "empty_extraction",
                            "latency_ms": lat_ms,
                            "reason": "empty extracted content",
                        }
                        if v.get("overridden"):
                            att["endpoint_override_active"] = True
                        attempts.append(att)
                        degraded.append(f"{v['name']}:empty_extraction")
                        last_error_code = "empty_extraction"
                        last_error_msg = f"{v['name']} returned empty extracted content"
                        continue
                    # Honor caller max_bytes bound truthfully.
                    if max_bytes > 0 and len(content_out.encode("utf-8")) > max_bytes:
                        content_out = content_out.encode("utf-8")[:max_bytes].decode("utf-8", errors="ignore")
                        degraded.append("max_bytes_truncated")
                    actual_kind = ext["content_kind"]
                    if req_format == "text" and actual_kind != "text":
                        degraded.append("format_not_supported")
                    att = {"provider": v["name"], "outcome": "ok", "latency_ms": lat_ms}
                    if v.get("overridden"):
                        att["endpoint_override_active"] = True
                    attempts.append(att)
                    out = {
                        "provider": v["name"],
                        "status_code": ext["status_code"],
                        "title": ext["title"],
                        "content": content_out,
                        "content_kind": actual_kind,
                        "degraded_reasons": degraded,
                        "provider_attempts": attempts,
                    }
                    if ext["final_url"]:
                        out["final_url"] = ext["final_url"]
                    return True, out

            except urllib.error.HTTPError as err:
                lat_ms = int((self._clock() - t0) * 1000)
                body_preview = getattr(err, "_cached_body", "")
                if not body_preview:
                    try:
                        body_preview = err.read(512).decode("utf-8", errors="replace")
                    except Exception:
                        pass
                if err.code == 429 or looks_like_rate_limit(body_preview) or looks_like_challenge(body_preview):
                    cd = parse_retry_after(err.headers.get("Retry-After") if err.headers else None) or DEFAULT_COOLDOWN_SECS
                    self.cooldown_until[v["name"]] = self._clock() + cd
                    ch = looks_like_challenge(body_preview)
                    att = {
                        "provider": v["name"],
                        "outcome": "rate_limited",
                        "status": err.code,
                        "latency_ms": lat_ms,
                        "cooldown_secs": int(cd),
                        "retry_after_ms": int(cd * 1000),
                        "reason": f"HTTP {err.code}: {body_preview[:120]}",
                    }
                    if v.get("overridden"):
                        att["endpoint_override_active"] = True
                    attempts.append(att)
                    degraded.append(f"{v['name']}:rate_limited")
                    any_rate_limited = True
                    any_challenge = any_challenge or ch
                    last_retry_ms = int(cd * 1000)
                    last_error_code = "rate_limited"
                    last_error_msg = f"{v['name']} HTTP {err.code}: {body_preview[:160]}"
                elif err.code in (401, 402, 403):
                    self.cooldown_until[v["name"]] = self._clock() + DEFAULT_COOLDOWN_SECS
                    att = {
                        "provider": v["name"],
                        "outcome": "provider_auth",
                        "status": err.code,
                        "latency_ms": lat_ms,
                        "cooldown_secs": int(DEFAULT_COOLDOWN_SECS),
                        "reason": f"HTTP {err.code}: {body_preview[:120]}",
                    }
                    if v.get("overridden"):
                        att["endpoint_override_active"] = True
                    attempts.append(att)
                    degraded.append(f"{v['name']}:provider_auth")
                    last_error_code = "provider_auth"
                    last_error_msg = f"{v['name']} HTTP {err.code}: {body_preview[:160]}"
                else:
                    att = {
                        "provider": v["name"],
                        "outcome": "provider_unavailable",
                        "status": err.code,
                        "latency_ms": lat_ms,
                        "reason": f"HTTP {err.code}: {body_preview[:120]}",
                    }
                    if v.get("overridden"):
                        att["endpoint_override_active"] = True
                    attempts.append(att)
                    degraded.append(f"{v['name']}:provider_unavailable")
                    last_error_code = "provider_unavailable"
                    last_error_msg = f"{v['name']} HTTP {err.code}: {body_preview[:160]}"
            except (TimeoutError, socket.timeout) as err:
                lat_ms = int((self._clock() - t0) * 1000)
                att = {
                    "provider": v["name"],
                    "outcome": "timeout",
                    "latency_ms": lat_ms,
                    "reason": str(err)[:160],
                }
                if v.get("overridden"):
                    att["endpoint_override_active"] = True
                attempts.append(att)
                degraded.append(f"{v['name']}:timeout")
                last_error_code = "timeout"
                last_error_msg = f"{v['name']} timed out: {err}"
            except urllib.error.URLError as err:
                lat_ms = int((self._clock() - t0) * 1000)
                is_to = isinstance(getattr(err, "reason", None), (TimeoutError, socket.timeout))
                code = "timeout" if is_to else "transport_error"
                att = {
                    "provider": v["name"],
                    "outcome": code,
                    "latency_ms": lat_ms,
                    "reason": str(err)[:160],
                }
                if v.get("overridden"):
                    att["endpoint_override_active"] = True
                attempts.append(att)
                degraded.append(f"{v['name']}:{code}")
                last_error_code = code
                last_error_msg = f"{v['name']} transport error: {err}"
            except Exception as err:
                lat_ms = int((self._clock() - t0) * 1000)
                msg = str(err)
                if looks_like_rate_limit(msg):
                    self.cooldown_until[v["name"]] = self._clock() + DEFAULT_COOLDOWN_SECS
                    att = {
                        "provider": v["name"],
                        "outcome": "rate_limited",
                        "latency_ms": lat_ms,
                        "cooldown_secs": int(DEFAULT_COOLDOWN_SECS),
                        "reason": msg[:160],
                    }
                    if v.get("overridden"):
                        att["endpoint_override_active"] = True
                    attempts.append(att)
                    degraded.append(f"{v['name']}:rate_limited")
                    any_rate_limited = True
                    last_error_code = "rate_limited"
                    last_error_msg = f"{v['name']}: {msg[:160]}"
                else:
                    att = {
                        "provider": v["name"],
                        "outcome": "provider_unavailable",
                        "latency_ms": lat_ms,
                        "reason": msg[:160],
                    }
                    if v.get("overridden"):
                        att["endpoint_override_active"] = True
                    attempts.append(att)
                    degraded.append(f"{v['name']}:provider_unavailable")
                    last_error_code = "provider_unavailable"
                    last_error_msg = f"{v['name']}: {msg[:160]}"

        err_code = "rate_limited" if any_rate_limited else last_error_code
        err_payload = {
            "code": err_code,
            "message": last_error_msg,
            "provider_attempts": attempts,
            "degraded_reasons": degraded,
        }
        if err_code == "rate_limited":
            err_payload["challenge_detected"] = any_challenge
            if last_retry_ms is not None:
                err_payload["retry_after_ms"] = last_retry_ms
        return False, err_payload


def main():
    raw_init = sys.stdin.readline()
    if not raw_init:
        return 0
    try:
        init = json.loads(raw_init)
    except Exception as exc:
        send({"id": 0, "ok": False, "error": {"code": "protocol_error", "message": str(exc)}})
        return 1
    if init.get("method") != "init" or init.get("id") != 0:
        send({"id": init.get("id", 0), "ok": False, "error": {"code": "protocol_error", "message": "expected init"}})
        return 1
    init_params = init.get("params") or {}
    probe_mode = bool(init_params.get("probe_mode", False))
    allow_loopback_override = bool(init_params.get("allow_loopback_override", False))
    state = KeylessRingState(
        probe_mode=probe_mode,
        allow_loopback_override=allow_loopback_override,
    )
    send({
        "id": 0,
        "ok": True,
        "result": {
            "ready": True,
            "capabilities": ["web_search", "web_extract"],
        },
    })

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception as exc:
            send({"id": 0, "ok": False, "error": {"code": "protocol_error", "message": str(exc)}})
            return 1
        req_id = req.get("id")
        method = req.get("method")
        params = req.get("params") or {}
        if method == "web.search":
            ok, payload = state.execute_ring("search", params)
        elif method == "web.extract":
            ok, payload = state.execute_ring("extract", params)
        else:
            ok, payload = False, {"code": "unknown_method", "message": f"unsupported method {method!r}"}
        if ok:
            send({"id": req_id, "ok": True, "result": payload})
        else:
            send({"id": req_id, "ok": False, "error": payload})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
