"""Oldest beneficial whole unit first."""
import json
import sys

init = json.loads(sys.stdin.readline())
assert init == {"id": 0, "method": "init", "params": {
    "protocol_version": "1", "contract": "vbag-compactor-ndjson/1"}}
print('{"id":0,"ok":true}', flush=True)
request = json.loads(sys.stdin.readline())
assert sys.stdin.read() == "" and request["method"] == "compact.propose"
p = request["params"]
snapshot = p["input"]
remaining = sum(u["cost_tokens"] for u in snapshot["units"])
target = p["limits"]["target_tokens"]
edits = []
for unit in snapshot["units"]:
    if remaining <= target or target == 0:
        break
    cost, stub = unit["cost_tokens"], unit["replacement_tokens"]
    if stub is not None and stub < cost:
        edits.append(unit["source"])
        remaining -= cost - stub
out = {"kind": "replace", "edits": edits} if edits else {"kind": "keep"}
print(json.dumps({"id": request["id"], "ok": True, "result": {
    "descriptor": p["descriptor"], "revision": snapshot["revision"],
    "input_digest": snapshot["digest"], "proposal": out}}), flush=True)
