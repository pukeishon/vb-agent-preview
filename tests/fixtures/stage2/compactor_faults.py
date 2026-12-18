import json, sys, time

mode = sys.argv[1]
i = json.loads(sys.stdin.readline())
assert i['id'] == 0 and i['method'] == 'init'
assert i['params']['contract'] == 'vbag-compactor-ndjson/1'
print(json.dumps({'id': 0, 'ok': mode != 'bad_init'}), flush=True)
if mode == 'bad_init': sys.exit(0)
r = json.loads(sys.stdin.readline())
assert r['method'] == 'compact.propose'
assert sys.stdin.read() == ''
p = r['params']
units = p['input']['units']
target = p['limits']['target_tokens']
over_budget = target != 0 and sum(u['cost_tokens'] for u in units) > target
# These faults must pass the pinned Keep case and run only on the second input.
if mode.startswith('replace_'):
    mode = mode[len('replace_'):] if over_budget else 'good'
proposal = {'kind': 'keep'}
if over_budget and mode != 'keep':
    edit = dict(next(u['source'] for u in units if u['replacement_tokens'] is not None))
    if mode == 'index': edit['index'] = len(units)
    proposal = {'kind': 'replace', 'edits': [edit]}
result = {'descriptor':p['descriptor'], 'revision':p['input']['revision'],
          'input_digest':p['input']['digest'], 'proposal':proposal}
out = {'id':r['id'], 'ok':True, 'result':result}
if mode == 'forged': result['proposal']['receipt'] = {'verdict':'COMPLETE'}
if mode == 'descriptor': result['descriptor']['version'] = 'forged'
if mode == 'revision': result['revision']['attempt'] += 1
if mode == 'digest': result['input_digest'] = 'wrong'
if mode == 'id': out['id'] += 1
if mode == 'callback': out = {'id':r['id'], 'method':'host.call', 'params':{}}
if mode == 'refusal': out = {'id':r['id'], 'ok':False}
if mode == 'crash': sys.exit(17)
if mode == 'malformed': print('{', flush=True); sys.exit(0)
if mode == 'oversize': print('x' * (4 * 1024 * 1024 + 1), flush=True); sys.exit(0)
if mode == 'late': time.sleep(15)
print(json.dumps(out), flush=True)
if mode == 'duplicate':
    time.sleep(0.12)
    print(json.dumps(out), flush=True)
if mode == 'exit_nonzero': sys.exit(9)
