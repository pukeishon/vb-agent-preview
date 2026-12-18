"""Complete the finite exchange and explicitly refuse the proposal."""
import json
import sys

assert json.loads(sys.stdin.readline())["method"] == "init"
print('{"id":0,"ok":true}', flush=True)
request = json.loads(sys.stdin.readline())
assert request["method"] == "compact.propose" and sys.stdin.read() == ""
print(json.dumps({"id": request["id"], "ok": False}), flush=True)
