#!/usr/bin/env python3
"""report — capability `report.compose` (tool `compose`).

While handling `execute`, it emits a nested `host.call` request frame for
`math.add`, waits for the host's response, then answers the `execute`. This
exercises the candidate reentrancy seam (E1) end to end.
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
    next_id = 1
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
        if name != "compose":
            send({"id": rid, "ok": False,
                  "error": {"code": "unknown_tool", "message": name}})
            continue
        nested_args = {"a": 1, "b": 2}
        if args.get("sleep_ms"):
            nested_args["sleep_ms"] = args["sleep_ms"]
        nid = next_id
        next_id += 1
        send({"id": nid, "method": "host.call",
              "params": {"capability": "math.add", "args": nested_args,
                         "deadline_ms": 5000}})
        resp = json.loads(sys.stdin.readline())
        if not resp.get("ok"):
            nested = resp.get("error", {})
            send({"id": rid, "ok": False,
                  "error": {"code": nested.get("code", "nested_call_failed"),
                            "message": json.dumps(nested)}})
            continue
        total = resp.get("result", {}).get("sum")
        result = {"report": "sum={} text={}".format(total, args.get("text", ""))}
        send({"id": rid, "ok": True,
              "result": {"output": json.dumps(result), "truncated": False}})


if __name__ == "__main__":
    main()
