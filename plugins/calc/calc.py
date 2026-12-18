#!/usr/bin/env python3
"""calc — capability `math.add` (tool `add`). Real subprocess plugin.

Protocol: host sends `init` (reply with a response, no ack), then `execute`
requests. `calc` makes no nested capability calls.
"""
import json
import sys
import time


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
        if name != "add":
            send({"id": rid, "ok": False,
                  "error": {"code": "unknown_tool", "message": name}})
            continue
        if args.get("sleep_ms"):
            time.sleep(float(args["sleep_ms"]) / 1000.0)
        result = {"sum": int(args.get("a", 0)) + int(args.get("b", 0))}
        send({"id": rid, "ok": True,
              "result": {"output": json.dumps(result), "truncated": False}})


if __name__ == "__main__":
    main()
