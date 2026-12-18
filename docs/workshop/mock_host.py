#!/usr/bin/env python3
"""Mock host for developing vb-agent loop plugins without Rust or cargo.

Usage:
    python3 mock_host.py <plugin_dir> [--steps N]

Spawns the plugin named by <plugin_dir>/plugin.json, speaks the experimental
protocol from docs/plugin-protocol.md, and serves scripted host responses:
  - llm.complete: first call returns a read_file tool call, later calls text
  - tools.execute: always ok
  - budget.status: exhausted after --steps llm calls
  - finish.try_complete / finish.final_verify: complete=true
  - session.messages.*: in-memory echo

Exits 0 and prints PASS when the plugin completes the handshake, makes at
least one model and one tool call, and ends with loop.done (or exits after
a complete finish). Prints FAIL + the transcript otherwise. This is a
development aid only; it does not emulate budgets/policy/verification, and
it does not assert strategy-specific ordering (e.g. "a read before the
first model call") — verify such properties in the real host's
journal.jsonl (MODEL/TOOL event order).
"""
import json
import os
import subprocess
import sys
import threading
import queue

TIMEOUT = 30


def main():
    if len(sys.argv) < 2:
        print("usage: mock_host.py <plugin_dir> [--steps N]", file=sys.stderr)
        return 2
    plugin_dir = sys.argv[1]
    steps_limit = 10
    if "--steps" in sys.argv:
        steps_limit = int(sys.argv[sys.argv.index("--steps") + 1])

    with open(os.path.join(plugin_dir, "plugin.json")) as f:
        manifest = json.load(f)
    cmd = manifest["entry"]["command"]

    proc = subprocess.Popen(
        cmd, cwd=plugin_dir,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, bufsize=1,
    )
    stderr_lines = []

    def drain_stderr():
        for line in proc.stderr:
            stderr_lines.append(line.rstrip())

    threading.Thread(target=drain_stderr, daemon=True).start()

    lines = queue.Queue()

    def read_loop():
        for line in proc.stdout:
            lines.put(line.rstrip("\n"))

    threading.Thread(target=read_loop, daemon=True).start()

    def send(obj):
        proc.stdin.write(json.dumps(obj) + "\n")
        proc.stdin.flush()

    def recv():
        try:
            return lines.get(timeout=TIMEOUT)
        except queue.Empty:
            raise TimeoutError("no plugin output within %ss" % TIMEOUT)

    transcript = []
    messages = [
        {"role": "system", "content": "mock system"},
        {"role": "user", "content": "mock goal"},
    ]
    steps = 0
    completes = 0
    tool_calls = 0
    last_resp = {"text": None, "tool_calls": [], "reasoning": None, "reasoning_key": None, "reasoning_details": None}
    saw_init_reply = False
    saw_done = False
    saw_finish_complete = False

    def respond(rid, result):
        send({"id": rid, "ok": True, "result": result})

    try:
        # Handshake: host sends init request; plugin replies (a response).
        send({
            "id": 0, "method": "init",
            "params": {
                "protocol_version": "1",
                "contract": {
                    "task_id": "mock-task", "goal": "mock goal",
                    "scope_paths": ["src"],
                    "test_command": ["cargo", "test"],
                    "verification": None,
                    "max_budget": {"max_steps": steps_limit,
                                   "max_wall_seconds": 300.0,
                                   "max_tool_seconds": 120.0,
                                   "max_output_tokens": 100000},
                    "base_ref": "HEAD",
                },
                "tool_schemas": [],
                "messages": messages,
                "plugin": {"id": manifest.get("id"), "version": manifest.get("version")},
            },
        })
        while True:
            line = recv()
            transcript.append(line)
            req = json.loads(line)
            rid = req.get("id")
            method = req.get("method", "")
            params = req.get("params") or {}
            if rid == 0:
                saw_init_reply = True
                continue  # init reply is a response; do not ack it
            if method == "budget.status":
                respond(rid, {"steps_used": steps, "max_steps": steps_limit,
                              "elapsed_seconds": 0.0, "max_wall_seconds": 300.0,
                              "in_final_reserve": False,
                              "exhausted": steps >= steps_limit})
            elif method == "cancel.status":
                respond(rid, {"cancelled": False})
            elif method == "llm.complete":
                if "messages" in params:
                    messages = params["messages"]
                steps += 1
                completes += 1
                if completes == 1:
                    last_resp = {"text": None,
                                  "tool_calls": [{"id": "1", "name": "read_file",
                                                  "args": {"path": "src/lib.rs"},
                                                  "args_raw": '{"path": "src/lib.rs"}'}],
                                  "reasoning": None, "reasoning_key": None, "reasoning_details": None}
                    respond(rid, {**last_resp,
                                  "usage": {"prompt_tokens": 0, "completion_tokens": 0,
                                            "estimated": True, "cost_usd": None},
                                  "messages": messages})
                else:
                    last_resp = {"text": "done", "tool_calls": [],
                                  "reasoning": None, "reasoning_key": None, "reasoning_details": None}
                    respond(rid, {**last_resp,
                                  "usage": {"prompt_tokens": 0, "completion_tokens": 0,
                                            "estimated": True, "cost_usd": None},
                                  "messages": messages})
            elif method == "tools.execute":
                tool_calls += 1
                messages = messages + [{"role": "tool", "tool_call_id": params.get("id", ""),
                                        "content": "[UNTRUSTED tool result] ok mock-output"}]
                respond(rid, {"ok": True, "output": "mock-output", "truncated": False,
                              "policy": "MOCK", "messages": messages})
            elif method == "tools.schemas":
                respond(rid, {"schemas": []})
            elif method in ("session.messages.get",):
                respond(rid, {"messages": messages})
            elif method == "session.messages.append_assistant":
                # Emulate the host-owned lossless append.
                tc = last_resp.get("tool_calls") or []
                msg = {"role": "assistant", "content": last_resp.get("text")}
                if tc:
                    msg["tool_calls"] = [
                        {"id": c.get("id"), "type": "function",
                         "function": {"name": c.get("name"),
                                      "arguments": c.get("args_raw") or json.dumps(c.get("args", {}))}}
                        for c in tc]
                if last_resp.get("reasoning") is not None:
                    msg[last_resp.get("reasoning_key") or "reasoning"] = last_resp.get("reasoning")
                if last_resp.get("reasoning_details") is not None:
                    msg["reasoning_details"] = last_resp.get("reasoning_details")
                messages = messages + [msg]
                respond(rid, {"messages": messages})
            elif method == "session.messages.append":
                messages = messages + (params.get("messages") or [])
                respond(rid, {"messages": messages})
            elif method == "session.messages.set":
                messages = params.get("messages") or []
                respond(rid, {"messages": messages})
            elif method in ("finish.try_complete", "finish.final_verify"):
                saw_finish_complete = True
                respond(rid, {"complete": True, "hard_stop": False,
                              "receipt": {"verdict": "COMPLETE"}})
            elif method == "loop.done":
                saw_done = True
                respond(rid, {"done": True})
                break
            else:
                send({"id": rid, "ok": False,
                      "error": {"code": "unknown_method", "message": f"mock host: {method}"}})
        proc.stdin.close()
        proc.wait(timeout=10)
    except (TimeoutError, json.JSONDecodeError, BrokenPipeError, subprocess.TimeoutExpired) as e:
        proc.kill()
        print(f"FAIL: {e}")
        print("transcript:")
        for l in transcript:
            print(" ", l[:200])
        if stderr_lines:
            print("plugin stderr (tail):", stderr_lines[-5:])
        return 1

    ok = saw_init_reply and completes >= 1 and tool_calls >= 1 and (saw_done or saw_finish_complete)
    print(f"init_reply={saw_init_reply} llm_calls={completes} tool_calls={tool_calls} "
          f"finish_complete={saw_finish_complete} loop_done={saw_done} exit={proc.returncode}")
    if ok:
        print("PASS")
        return 0
    print("FAIL: expected init reply, >=1 llm call, >=1 tool call, then loop.done/finish")
    return 1


if __name__ == "__main__":
    sys.exit(main())
