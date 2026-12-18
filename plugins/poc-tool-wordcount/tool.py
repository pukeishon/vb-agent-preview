#!/usr/bin/env python3
"""Example `tool`-role plugin: word_count. See docs/plugin-protocol.md.

Protocol:
  1. Host sends an `init` request; reply with a *response* (never expect an ack).
  2. Host sends `execute` requests; reply with the result.
  3. Host closes stdin at shutdown; exit.
stdout is the protocol channel — diagnostics go to stderr.
"""
import json
import sys


def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def main():
    first = sys.stdin.readline()
    if not first:
        return
    init = json.loads(first)
    if init.get("method") == "init":
        send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
    for line in sys.stdin:
        if not line.strip():
            continue
        req = json.loads(line)
        rid = req.get("id")
        params = req.get("params") or {}
        if req.get("method") != "execute":
            send({"id": rid, "ok": False,
                  "error": {"code": "unknown_method", "message": str(req.get("method"))}})
            continue
        name = params.get("name")
        args = params.get("args") or {}
        if name != "word_count":
            send({"id": rid, "ok": False,
                  "error": {"code": "unknown_tool", "message": f"no such tool: {name}"}})
            continue
        text = args.get("text", "")
        result = {
            "words": len(text.split()),
            "chars": len(text),
            "lines": text.count("\n") + (1 if text and not text.endswith("\n") else 0),
        }
        send({"id": rid, "ok": True,
              "result": {"output": json.dumps(result), "truncated": False}})


if __name__ == "__main__":
    main()
