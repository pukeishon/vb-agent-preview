"""Most token savings first, newest as tie breaker."""
from json import loads, dumps
from sys import stdin, stdout

hello = loads(stdin.readline())
assert (hello['id'], hello['method'], hello['params']['contract']) == (0, 'init', 'vbag-compactor-ndjson/1')
stdout.write(dumps(dict(id=0, ok=True)) + '\n')
stdout.flush()
job = loads(stdin.readline())
assert job['method'] == 'compact.propose' and stdin.read() == ''
args = job['params']
projection = args['input']
units = projection['units']
budget = args['limits']['target_tokens']
debt = sum(x['cost_tokens'] for x in units) - budget if budget else 0
ranked = sorted(((u['cost_tokens'] - u['replacement_tokens'], u['source']['index'], u['source'])
                 for u in units if u['replacement_tokens'] is not None), reverse=True)
chosen = []
for gain, _, source in ranked:
    if gain <= 0 or debt <= 0:
        break
    chosen.append(source)
    debt -= gain
selection = dict(kind='replace', edits=sorted(chosen, key=lambda x: x['index'])) if chosen else dict(kind='keep')
reply = dict(descriptor=args['descriptor'], revision=projection['revision'],
             input_digest=projection['digest'], proposal=selection)
stdout.write(dumps(dict(id=job['id'], ok=True, result=reply)) + '\n')
