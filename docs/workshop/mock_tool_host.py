#!/usr/bin/env python3
"""Mock host for developing vb-agent `tool`-role plugins without Rust/cargo.

Usage:
    python3 mock_tool_host.py <plugin_dir>

Sends `init`, then one `execute` request per declared tool (with per-tool
sample args if the plugin is poc-tool-wordcount), asserts well-formed
replies, closes stdin, and expects a clean exit. Prints PASS/FAIL.
"""
import json
import os
import subprocess
import sys
import threading
import queue

TIMEOUT = 30

SAMPLES = {
    "word_count": {"text": "hello world from vb-agent"},
}


def main():
    if len(sys.argv) < 2:
        print("usage: mock_tool_host.py <plugin_dir>", file=sys.stderr)
        return 2
    plugin_dir = sys.argv[1]
    with open(os.path.join(plugin_dir, "plugin.json")) as f:
        manifest = json.load(f)
    cmd = manifest["entry"]["command"]
    tools = manifest.get("tools") or []
    if not tools:
        print("FAIL: manifest declares no tools")
        return 1

    proc = subprocess.Popen(
        cmd, cwd=plugin_dir,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, bufsize=1,
    )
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
            return json.loads(lines.get(timeout=TIMEOUT))
        except queue.Empty:
            raise TimeoutError("no plugin output within %ss" % TIMEOUT)

    try:
        send({"id": 0, "method": "init", "params": {
            "protocol_version": "1",
            "plugin": {"id": manifest.get("id"), "version": manifest.get("version")},
            "tools": [t["name"] for t in tools],
        }})
        init_reply = recv()
        if init_reply.get("id") != 0 or not init_reply.get("ok"):
            print(f"FAIL: bad init reply: {init_reply}")
            proc.kill()
            return 1
        for i, tool in enumerate(tools, start=1):
            name = tool["name"]
            args = SAMPLES.get(name, {})
            send({"id": i, "method": "execute", "params": {"name": name, "args": args}})
            resp = recv()
            if resp.get("id") != i or not resp.get("ok"):
                print(f"FAIL: bad execute reply for {name}: {resp}")
                proc.kill()
                return 1
            result = resp.get("result") or {}
            if "output" not in result:
                print(f"FAIL: execute result missing output: {resp}")
                proc.kill()
                return 1
            print(f"{name}: output={result['output'][:120]}")
        proc.stdin.close()
        proc.wait(timeout=10)
    except (TimeoutError, json.JSONDecodeError, BrokenPipeError, subprocess.TimeoutExpired) as e:
        proc.kill()
        print(f"FAIL: {e}")
        return 1
    if proc.returncode != 0:
        print(f"FAIL: plugin exited {proc.returncode}")
        return 1
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
