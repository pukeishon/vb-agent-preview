"""Extract compact, committable evidence from a contextmax run workspace.

The full Arm 2 session JSONL is ~45 MB (above the 25 MB commit limit), so this
script extracts only the committed progressive-summary compaction records and
the per-round model receipts from the run journals. Nothing here is model
output re-generated: every field is copied from the session/journal records.

Usage:
    python extract_evidence.py <workspace-root> <arm2-session-subdir>

`<workspace-root>` is the run workspace (holds `logs/`, `corpus.vb-agent/`,
and the session directories). `<arm2-session-subdir>` is a directory such as
`sessions-arm2`; the script writes into it:

    compactions.jsonl  one record per committed `vbag-summary-v2` compaction
    rounds.jsonl       one record per MODEL round across that session's runs
"""
import glob
import json
import os
import re
import sys


def main() -> int:
    ws = sys.argv[1].replace("\\", "/").rstrip("/")
    arm_dir = os.path.join(ws, sys.argv[2] if len(sys.argv) > 2 else "sessions-arm2")

    # Same log mapping used by metrics2.py: journal_path -> session_path.
    runs = {}
    for lg in glob.glob(ws + "/logs/*.log"):
        txt = open(lg, encoding="utf-8", errors="ignore").read().replace("\\\\", "/")
        for m in re.finditer(r'"journal_path":"([^"]+)".*?"session_path":"([^"]+)"', txt):
            runs[m.group(1)] = m.group(2)

    arm_name = os.path.basename(arm_dir.rstrip("/\\"))
    sessions = sorted({sp for sp in runs.values() if "/" + arm_name + "/" in "/" + sp.replace("\\", "/") + "/"})
    if not sessions:
        print("no session matched", arm_dir, file=sys.stderr)
        return 1
    sess = sessions[-1]
    sp_path = sess if os.path.isabs(sess) else ws + "/" + sess

    # 1) committed compaction records from the session JSONL
    comp_path = os.path.join(arm_dir, "compactions.jsonl")
    compactions = 0
    with open(sp_path, encoding="utf-8") as src, open(comp_path, "w", encoding="utf-8", newline="\n") as out:
        for line in src:
            d = json.loads(line)
            if d.get("kind") != "compaction":
                continue
            msgs = d.get("messages") or []
            summary = ""
            for m in msgs:
                c = m.get("content") if isinstance(m, dict) else None
                if isinstance(c, str) and c.startswith("[progressive-summary "):
                    summary = c
                    break
            rec = {
                "seq": d.get("seq"),
                "timestamp_ms": d.get("timestamp_ms"),
                "compactor": d.get("compactor"),
                "origins": d.get("origins"),
                "summary": summary,
            }
            out.write(json.dumps(rec, sort_keys=True) + "\n")
            compactions += 1

    # 2) per-round receipts from the journals of this session's runs
    rounds_path = os.path.join(arm_dir, "rounds.jsonl")
    rounds = 0
    with open(rounds_path, "w", encoding="utf-8", newline="\n") as out:
        for jp in sorted(runs):
            if runs[jp] != sess:
                continue
            p = jp if os.path.isabs(jp) else ws + "/" + jp
            if not os.path.exists(p):
                continue
            run = os.path.basename(os.path.dirname(p))
            for line in open(p, encoding="utf-8"):
                r = json.loads(line)
                if r.get("kind") != "MODEL":
                    continue
                pl = r.get("payload") or {}
                rec = {
                    "run": run,
                    "seq": r.get("seq"),
                    "timestamp_ms": r.get("timestamp_ms"),
                    "prompt_tokens": r.get("prompt_tokens"),
                    "completion_tokens": r.get("completion_tokens"),
                    "cache_read_tokens": pl.get("cache_read_tokens"),
                    "usage_estimated": r.get("usage_estimated"),
                }
                out.write(json.dumps(rec, sort_keys=True) + "\n")
                rounds += 1

    print(f"session: {os.path.basename(sp_path)}")
    print(f"compactions.jsonl: {compactions} records")
    print(f"rounds.jsonl: {rounds} records")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
