import json, glob, re, os, collections

WS = os.environ.get("CONTEXTMAX_WS", ".")
ARM = {"sess-1797553077-807629200-p25492-0.jsonl": "arm1",
       "sess-1797558494-876838400-p18448-0.jsonl": "arm2"}

runs = {}
for lg in glob.glob(WS + "/logs/*.log"):
    txt = open(lg, encoding="utf-8", errors="ignore").read()
    for m in re.finditer(r'"journal_path":"([^"]+)".*?"session_path":"([^"]+)"', txt.replace("\\\\", "/")):
        runs[m.group(1).replace("\\\\", "/")] = m.group(2).replace("\\\\", "/")

pts = collections.defaultdict(list)  # arm -> [(t, prompt_tokens, committed)]
for jp, sp in runs.items():
    arm = ARM.get(sp.split("/")[-1])
    if not arm: continue
    p = jp if os.path.isabs(jp) else WS + "/" + jp
    if not os.path.exists(p): continue
    for l in open(p, encoding="utf-8"):
        r = json.loads(l)
        if r.get("kind") == "MODEL":
            ctx = (r.get("payload") or {}).get("context") or {}
            pts[arm].append((r["timestamp_ms"], r.get("prompt_tokens") or 0, bool(ctx.get("projection_committed"))))

for arm, s in pts.items():
    s.sort()
    json.dump([[t, p, c] for t, p, c in s], open(f"{WS}/{arm}-series.json", "w"))
    drops = [(i, s[i-1][1], s[i][1]) for i in range(1, len(s)) if s[i][1] < s[i-1][1] * 0.8]
    print(arm, "points:", len(s), "max:", max(p for _, p, _ in s), "big drops:", len(drops), "committed-flagged:", sum(1 for _,_,c in s if c))
