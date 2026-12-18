#!/usr/bin/env python3
"""Deterministic offline conformance fixture plugin for W3 web_search & web_extract roles.

Speaks VB-Agent plugin protocol v1 over newline-delimited JSON on stdin/stdout.
Zero network access; Python stdlib only.
"""
import json
import os
import sys


def send(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def handle_search(params):
    query = str(params.get("query", "")).strip()
    limit = int(params.get("limit", 5) or 5)
    if not query:
        return False, {"code": "invalid_args", "message": "empty query"}
    if "trigger_rate_limit" in query:
        return False, {
            "code": "rate_limited",
            "message": "fixture simulated HTTP 429 rate limit",
            "challenge_detected": False,
            "retry_after_ms": 30000,
        }
    if "trigger_unavailable" in query:
        return False, {
            "code": "provider_unavailable",
            "message": "fixture simulated upstream unavailable",
        }
    hits = [
        {
            "title": f"Fixture Result 1 for {query}",
            "url": "https://fixture.public.test/docs/result-1",
            "snippet": f"Deterministic offline fixture snippet 1 matching {query}.",
            "published_at": "2026-11-01",
        },
        {
            "title": f"Fixture Result 2 for {query}",
            "url": "https://fixture.public.test/docs/result-2",
            "snippet": f"Deterministic offline fixture snippet 2 matching {query}.",
        },
        {
            "title": f"Fixture Result 3 for {query}",
            "url": "https://fixture.public.test/docs/result-3",
            "snippet": f"Deterministic offline fixture snippet 3 matching {query}.",
        },
    ]
    return True, {
        "provider": "fixture",
        "hits": hits[: max(1, limit)],
        "degraded_reasons": [],
        "provider_attempts": [
            {"provider": "fixture", "outcome": "ok", "latency_ms": 1}
        ],
    }


def handle_extract(params):
    url = str(params.get("url", "")).strip()
    fmt = str(params.get("format", "markdown")).strip().lower()
    if not url:
        return False, {"code": "invalid_args", "message": "empty url"}
    if "/origin-404" in url:
        return False, {
            "code": "origin_http_error",
            "status": 404,
            "message": "WEB_ORIGIN_HTTP_ERROR: origin returned HTTP 404",
        }
    if "/empty-extract" in url:
        return True, {
            "provider": "fixture",
            "final_url": url,
            "status_code": 200,
            "title": "Empty Page",
            "content": "   \n  ",
            "degraded_reasons": [],
            "provider_attempts": [
                {"provider": "fixture", "outcome": "ok", "latency_ms": 1}
            ],
        }
    if "/large-doc" in url:
        lines = [f"fixture-line-{i:04d}: deterministic spillover content for testing" for i in range(1, 260)]
        content = "\n".join(lines)
    else:
        api_key_present = bool(os.environ.get("VB_FIXTURE_WEB_API_KEY", "").strip())
        content = (
            f"# Fixture Extracted Document\n\n"
            f"Deterministic content extracted from {url} (format={fmt}, fixture_key_present={api_key_present})."
        )
    return True, {
        "provider": "fixture",
        "final_url": url,
        "status_code": 200,
        "title": "Fixture Extracted Document",
        "content": content,
        "degraded_reasons": [],
        "provider_attempts": [
            {"provider": "fixture", "outcome": "ok", "latency_ms": 1}
        ],
    }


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
            ok, payload = handle_search(params)
        elif method == "web.extract":
            ok, payload = handle_extract(params)
        else:
            ok, payload = False, {"code": "unknown_method", "message": f"unsupported method {method!r}"}
        if ok:
            send({"id": req_id, "ok": True, "result": payload})
        else:
            send({"id": req_id, "ok": False, "error": payload})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
