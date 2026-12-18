"""Existing loop role driver; supplies deterministic history, not compaction."""
import json
import sys


def send(frame):
    print(json.dumps(frame), flush=True)


def call(i, method, params=None):
    send(dict(id=i, method=method, params=params or {}))
    frame = json.loads(sys.stdin.readline())
    assert frame['id'] == i and frame['ok'], frame
    return frame['result']


assert json.loads(sys.stdin.readline())['method'] == 'init'
send(dict(id=0, ok=True))
call(1, 'session.messages.append', dict(messages=[
    dict(role='user', content='a' * 6000),
    dict(role='assistant', content='separator', reasoning_content='protected'),
    dict(role='user', content='b' * 7000),
    dict(role='user', content='tail'),
]))
call(2, 'llm.complete')  # Mock response withheld; no tool is dispatched.
assert call(3, 'finish.try_complete')['complete']
call(4, 'loop.done')
