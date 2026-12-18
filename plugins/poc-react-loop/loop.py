#!/usr/bin/env python3
"""poc-react-loop: minimal ReAct-like external loop (subprocess JSON-RPC).

Control strategy: classic ReAct interleaving.
  complete -> execute tool calls -> repeat; when the model answers with no
  tool calls, ask the host to try to complete (host runs verification and
  the post-edit review gate). The host owns budgets, journal, verification,
  and the receipt; this file only sequences host service calls.

Item 1: the host owns lossless assistant-state handling. After each
`llm.complete`, the loop calls `session.messages.append_assistant` (no
message bytes supplied) instead of reconstructing the turn in Python.
Tool calls must be executed in batch order; the host rejects out-of-order
dispatch without executing it.
"""
import json
import sys

_next_id = [1]


def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def call(method, params=None):
    rid = _next_id[0]
    _next_id[0] += 1
    send({"id": rid, "method": method, "params": params or {}})
    line = sys.stdin.readline()
    if not line:
        raise SystemExit("host closed stdin")
    resp = json.loads(line)
    if not resp.get("ok"):
        err = resp.get("error", {})
        if err.get("code") in ("budget_exhausted", "provider_error"):
            return None  # host must stop; caller exits via loop.done
        raise SystemExit(f"host error {err}")
    return resp.get("result", {})


def main():
    init_line = sys.stdin.readline()
    init = json.loads(init_line)
    assert init.get("method") == "init", "first message must be init"
    params = init.get("params", {})
    messages = params.get("messages", [])
    send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})

    while True:
        status = call("budget.status") or {}
        if status.get("exhausted"):
            break
        if status.get("in_final_reserve"):
            call("finish.final_verify")
            break
        resp = call("llm.complete", {"messages": messages})
        if resp is None:
            break
        messages = resp.get("messages", messages)
        # Host-owned lossless append (tool and tool-free turns alike),
        # before any tool execution or finish attempt.
        appended = call("session.messages.append_assistant") or {}
        messages = appended.get("messages", messages)
        tool_calls = resp.get("tool_calls") or []
        if not tool_calls:
            out = call("finish.try_complete") or {}
            if out.get("complete") or out.get("hard_stop"):
                break
            # Host fed verifier/review feedback into messages; continue.
            msgs = call("session.messages.get") or {}
            messages = msgs.get("messages", messages)
            continue
        for tc in tool_calls:
            res = call("tools.execute", tc)
            if res is None:
                return
            messages = res.get("messages", messages)
            if (res or {}).get("complete"):
                call("loop.done")
                return
    call("loop.done")


if __name__ == "__main__":
    main()
