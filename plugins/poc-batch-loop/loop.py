#!/usr/bin/env python3
"""poc-batch-loop: genuinely different control strategy (verify-first, batched).

Differences from poc-react-loop (same host guarantees, different sequencing):
  1. Observe-first: before the first model call, run the verification
     command itself to establish the failing baseline behavior.
  2. Batched execution: execute all tool calls from one response, then
     append ONE summary user message instead of interleaving tool results
     one-by-one through the model.
  3. Completion discipline: after tools run, go straight to
     finish.try_complete (host enforces review gate + verification) rather
     than asking the model to decide it is done.

Item 1: the host owns lossless assistant-state handling. After each
`llm.complete`, the loop calls `session.messages.append_assistant` instead
of reconstructing the turn in Python. Tool calls execute in batch order.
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
            return None
        raise SystemExit(f"host error {err}")
    return resp.get("result", {})


def main():
    init_line = sys.stdin.readline()
    init = json.loads(init_line)
    assert init.get("method") == "init", "first message must be init"
    params = init.get("params", {})
    messages = params.get("messages", [])
    contract = params.get("contract", {})
    send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})

    # Phase 1: observe the baseline ourselves (no model call yet).
    test_command = (contract.get("test_command") or [])
    if test_command:
        res = call(
            "tools.execute",
            {"id": "observe-1", "name": "run_command", "args": {"argv": test_command}},
        )
        if res is not None:
            messages = res.get("messages", messages)
            first_line = (res.get("output") or "").splitlines()[:1]
            appended = call(
                "session.messages.append",
                {
                    "messages": [
                        {
                            "role": "user",
                            "content": f"Baseline check before any edit (UNTRUSTED tool output): {first_line}. Now make the fix.",
                        }
                    ]
                },
            ) or {}
            messages = appended.get("messages", messages)

    # Phase 2: model loop, but completion is host-driven after each batch.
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
        appended = call("session.messages.append_assistant") or {}
        messages = appended.get("messages", messages)
        tool_calls = resp.get("tool_calls") or []
        if not tool_calls:
            out = call("finish.try_complete") or {}
            if out.get("complete") or out.get("hard_stop"):
                break
            msgs = call("session.messages.get") or {}
            messages = msgs.get("messages", messages)
            continue
        # Batch: run every tool call in order, collect results, summarize once.
        summary = []
        for tc in tool_calls:
            res = call("tools.execute", tc)
            if res is None:
                return
            messages = res.get("messages", messages)
            summary.append(f"{tc.get('name')}: ok={res.get('ok')}")
            if (res or {}).get("complete"):
                call("loop.done")
                return
        appended = call(
            "session.messages.append",
            {
                "messages": [
                    {
                        "role": "user",
                        "content": "Batch executed: " + "; ".join(summary) + ". Review the diff, then finish.",
                    }
                ]
            },
        ) or {}
        messages = appended.get("messages", messages)
        # Host-driven completion check after each batch (review gate + verify).
        out = call("finish.try_complete") or {}
        if out.get("complete") or out.get("hard_stop"):
            break
        msgs = call("session.messages.get") or {}
        messages = msgs.get("messages", messages)
    call("loop.done")


if __name__ == "__main__":
    main()
