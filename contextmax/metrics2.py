import json, glob, re, os, collections

WS = os.environ.get("CONTEXTMAX_WS", ".")

runs = {}
for lg in glob.glob(WS + "/logs/*.log"):
    txt = open(lg, encoding="utf-8", errors="ignore").read()
    for m in re.finditer(r'"journal_path":"([^"]+)".*?"session_path":"([^"]+)"', txt.replace("\\\\", "/")):
        runs[m.group(1).replace("\\\\", "/")] = m.group(2).replace("\\\\", "/")

agg = collections.defaultdict(lambda: {"runs": 0, "rounds": 0, "prompt": 0, "compl": 0, "cache_read": 0,
                                       "max_prompt": 0, "max_est": 0, "wall": 0.0, "t0": None, "t1": None,
                                       "prompts": []})
for jp, sp in runs.items():
    p = jp if os.path.isabs(jp) else WS + "/" + jp
    if not os.path.exists(p): continue
    a = agg[sp]; a["runs"] += 1
    for l in open(p, encoding="utf-8"):
        r = json.loads(l); pl = r.get("payload") or {}
        ts = r.get("timestamp_ms")
        if ts is not None:
            a["t0"] = ts if a["t0"] is None else min(a["t0"], ts)
            a["t1"] = ts if a["t1"] is None else max(a["t1"], ts)
        if r.get("kind") == "MODEL":
            a["rounds"] += 1
            pt = r.get("prompt_tokens") or 0
            a["prompt"] += pt
            a["compl"] += r.get("completion_tokens") or 0
            a["cache_read"] += pl.get("cache_read_tokens") or 0
            a["max_prompt"] = max(a["max_prompt"], pt)
            a["max_est"] = max(a["max_est"], (pl.get("context") or {}).get("estimated_prompt_tokens") or 0)
            a["prompts"].append(pt)

for lg in glob.glob(WS + "/logs/*.log"):
    txt = open(lg, encoding="utf-8", errors="ignore").read()
    m = re.search(r'"session_path":"([^"]+)"', txt.replace("\\\\", "/"))
    if not m: continue
    w = re.search(r'"wall_seconds": ([0-9.]+)', txt)
    if w: agg[m.group(1).replace("\\\\", "/")]["wall"] += float(w.group(1))

for sp in list(agg):
    p = sp if os.path.isabs(sp) else WS + "/" + sp
    if os.path.exists(p):
        agg[sp]["compactions"] = sum(1 for l in open(p, encoding="utf-8") if '"kind": "compaction"' in l or '"kind":"compaction"' in l)

out = {}
for sp, a in sorted(agg.items()):
    span = (a["t1"] - a["t0"]) / 1000.0 if a["t0"] else 0
    rec = {"runs": a["runs"], "rounds": a["rounds"], "wall_receipt_s": round(a["wall"]), "span_s": round(span),
           "prompt_tokens": a["prompt"], "completion_tokens": a["compl"], "cache_read_tokens": a["cache_read"],
           "cache_frac": round(a["cache_read"] / a["prompt"], 3) if a["prompt"] else None,
           "max_prompt": a["max_prompt"], "max_est_prompt": a["max_est"], "compactions": a.get("compactions")}
    out[sp.split("/")[-1]] = rec
    print(sp.split("/")[-1])
    print("  " + json.dumps(rec))
json.dump(out, open(WS + "/metrics.json", "w", encoding="utf-8"), indent=1)
json.dump({k: v["prompts"] for k, v in agg.items()}, open(WS + "/prompt-series.json", "w", encoding="utf-8"))
