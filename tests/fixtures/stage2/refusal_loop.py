"""Offer a finish request after llm.complete, before the host can stop us."""
import json
import sys

assert json.loads(sys.stdin.readline())["method"] == "init"
frames = [
    {"id": 0, "ok": True},
    {"id": 1, "method": "llm.complete", "params": {}},
    {"id": 2, "method": "finish.try_complete", "params": {}},
]
sys.stdout.write("".join(json.dumps(frame) + "\n" for frame in frames))
sys.stdout.flush()
# Wait for the host to stop the loop rather than exiting before the pump does.
for _ in range(2):
    if not sys.stdin.readline():
        break
