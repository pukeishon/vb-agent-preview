#!/usr/bin/env python3
# Harness v2 for vbag-bench-20tasks-20261106-a01.
# Fixes vs prior harnesses: parse_test_counts regex, receipt raw_decode,
# target noise via .gitignore + src-only snapshot, CodeWhale --json parsing,
# baseline/gold calibration, hidden isolation.
import hashlib, json, os, re, shutil, subprocess, sys, time
from pathlib import Path
from collections import Counter

ROOT = Path(os.environ.get("VB_BENCH_ROOT", "bench"))
ENVPATH = os.environ.get("VB_ENV_FILE", ".env")
FROZEN = ROOT / "frozen"
VB_BIN_LIVE = Path(os.environ.get("VB_BIN_LIVE", str(FROZEN / "vb-agent.exe")))
import os as _os
VB_BIN = Path(_os.environ.get("VB_BIN_OVERRIDE", str(FROZEN / "vb-agent.exe")))
VB_EXTRA = [x for x in _os.environ.get("VB_EXTRA_ARGS","").split() if x]
CW_BIN = FROZEN / "codewhale.exe"
MODEL = "deepseek/deepseek-v4-flash"
ENDPOINT = "https://openrouter.ai/api/v1"
BRIDGE_VAR = "OPENROUTER_API_KEY"
AGENT_TIMEOUT_S = 300
GIT = shutil.which("git") or "git"
TASKS_ROOT = ROOT / "tasks"
RUNS_ROOT = ROOT / "runs"

def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1024*1024), b""):
            h.update(chunk)
    return h.hexdigest()

def run_cmd(argv, cwd, env=None, timeout=AGENT_TIMEOUT_S):
    start = time.perf_counter()
    try:
        proc = subprocess.run([str(x) for x in argv], cwd=str(cwd), env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False)
        return {"argv":[str(x) for x in argv], "cwd":str(cwd), "exit_code":proc.returncode, "timeout":False,
                "wall_s":time.perf_counter()-start, "stdout":proc.stdout or "", "stderr":proc.stderr or ""}
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = e.stderr.decode() if isinstance(e.stderr, bytes) else (e.stderr or "")
        return {"argv":[str(x) for x in argv], "cwd":str(cwd), "exit_code":None, "timeout":True,
                "wall_s":time.perf_counter()-start, "stdout":out, "stderr":err}

def parse_test_counts(text):
    counts = {"passed":0,"failed":0,"ignored":0,"measured":0}
    failed_tests = []
    for line in text.splitlines():
        s=line.strip()
        if s.startswith("test ") and s.endswith("FAILED"):
            failed_tests.append(s[5:-7].strip().split(" - ")[-1])
        if "test result:" in line:
            for key in counts:
                m = re.search(r"(\d+)\s+" + key + r"\b", line)
                if m:
                    try: counts[key]+=int(m.group(1))
                    except: pass
    return counts, failed_tests

def parse_receipt(stdout):
    s = stdout.strip()
    if not s: return None
    try:
        obj,_ = json.JSONDecoder().raw_decode(s)
        return obj
    except Exception:
        return None

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_JOURNAL_VALID_KINDS = frozenset(("MODEL", "TOOL", "VERIFIER", "CHECKPOINT", "ENGINE"))
_RUN_IDENTITY_PREFIX = "vb-agent-run: "


def _norm_path(path_value):
    real = os.path.realpath(str(path_value))
    if real.startswith("\\\\?\\"):
        real = real[4:]
    return os.path.normcase(os.path.normpath(real))


def _is_non_bool_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _is_non_bool_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _parse_stderr_run_identity(stderr):
    if not isinstance(stderr, str) or not stderr:
        return None
    found = None
    for raw_line in stderr.splitlines():
        line = raw_line.strip()
        if not line.startswith(_RUN_IDENTITY_PREFIX):
            continue
        try:
            obj = json.loads(line[len(_RUN_IDENTITY_PREFIX):].strip())
        except Exception:
            continue
        if isinstance(obj, dict):
            found = obj
    return found


def _resolve_verified_run_identity(worktree, run_id=None, stderr=None, task_id=None):
    stderr_meta = _parse_stderr_run_identity(stderr)
    stderr_rid = stderr_meta.get("run_id") if isinstance(stderr_meta, dict) else None
    if run_id is not None and stderr_rid is not None and run_id != stderr_rid:
        return None, "run_identity_mismatch"
    effective_id = run_id if run_id is not None else stderr_rid
    if effective_id is None:
        return None, None
    if not isinstance(effective_id, str) or not _RUN_ID_RE.match(effective_id):
        return None, "run_identity_invalid"

    wt = Path(worktree)
    side_dir = wt.parent / f"{wt.name}.vb-agent"
    rdir = side_dir / "runs" / effective_id
    meta_path = rdir / "run-identity.json"
    cand_journal = rdir / "journal.jsonl"
    if not meta_path.is_file():
        return None, "run_identity_missing"
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except Exception:
        return None, "run_identity_invalid"
    if not isinstance(meta, dict):
        return None, "run_identity_invalid"
    if meta.get("run_id") != effective_id:
        return None, "run_identity_mismatch"
    meta_wt = meta.get("worktree_canonical") or meta.get("worktree")
    if not isinstance(meta_wt, str) or _norm_path(meta_wt) != _norm_path(wt):
        return None, "run_identity_mismatch"
    if task_id and meta.get("task_id") is not None and meta.get("task_id") != task_id:
        return None, "run_identity_mismatch"
    meta_jp = meta.get("journal_path")
    if not isinstance(meta_jp, str) or _norm_path(meta_jp) != _norm_path(cand_journal):
        return None, "run_identity_mismatch"
    if not cand_journal.is_file():
        return cand_journal, "run_identity_missing"
    return cand_journal, "verified_run_identity"


def resolve_journal_path(receipt, worktree, run_id=None, stderr=None, task_id=None):
    """Discover the effective journal fail-closed from receipt or verified run identity."""
    if isinstance(receipt, dict) and "journal_path" in receipt:
        raw = receipt.get("journal_path")
        if not isinstance(raw, str) or not raw.strip():
            return None, "receipt_invalid"
        path = Path(raw.strip())
        if not path.is_absolute():
            path = Path(worktree) / path
        if path.is_file():
            return path, "receipt"
        return path, "receipt_missing"

    if run_id is not None or _parse_stderr_run_identity(stderr) is not None:
        return _resolve_verified_run_identity(worktree, run_id=run_id, stderr=stderr, task_id=task_id)

    legacy = Path(worktree) / "journal.jsonl"
    if legacy.is_file():
        return legacy, "legacy"
    return legacy, "missing"


def write_json(p, obj):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")

def clone_worktree(src, dst):
    if dst.exists(): shutil.rmtree(dst)
    return run_cmd([GIT,"clone","--no-hardlinks",str(src),str(dst)], cwd=ROOT, timeout=60)

def snapshot_src(worktree):
    status = run_cmd([GIT,"-C",str(worktree),"status","--short"], cwd=ROOT, timeout=30)
    numstat = run_cmd([GIT,"-C",str(worktree),"diff","--numstat","--","src","Cargo.toml"], cwd=ROOT, timeout=30)
    stat = run_cmd([GIT,"-C",str(worktree),"diff","--stat","--","src","Cargo.toml"], cwd=ROOT, timeout=30)
    changed = [l[3:] for l in status["stdout"].splitlines() if l.strip()]
    ins=dels=0; num_lines=[]
    for l in numstat["stdout"].splitlines():
        parts=l.split()
        if len(parts)>=3 and parts[0].isdigit() and parts[1].isdigit():
            ins+=int(parts[0]); dels+=int(parts[1]); num_lines.append(l)
    allowed={"src","Cargo.toml"}
    forbidden=[]
    for p in changed:
        if p.strip()=="journal.jsonl": continue
        first=p.split("/")[0].split("\\")[0]
        if p not in allowed and first not in allowed:
            if p.startswith("target/"): continue
            forbidden.append(p)
    return {"status":status,"numstat":numstat,"stat":stat,"changed_paths":changed,"numstat_lines":num_lines,
            "insertions_src":ins,"deletions_src":dels,"forbidden_paths":forbidden}

def copy_eval(worktree, eval_root, hidden):
    if eval_root.exists(): shutil.rmtree(eval_root)
    eval_root.mkdir(parents=True)
    ignore={".git","target","journal.jsonl"}
    for src in worktree.iterdir():
        if src.name in ignore: continue
        dest=eval_root/src.name
        if src.is_dir(): shutil.copytree(src,dest, ignore=shutil.ignore_patterns("target"))
        else: shutil.copy2(src,dest)
    (eval_root/"tests").mkdir(exist_ok=True)
    shutil.copy2(hidden, eval_root/"tests"/"hidden_contract.rs")
    return eval_root

def evaluate(worktree, eval_root, hidden):
    t0=time.perf_counter()
    eval_dir=copy_eval(worktree, eval_root, hidden)
    lib=run_cmd(["cargo","test","--lib"], cwd=eval_dir, timeout=180)
    hid=run_cmd(["cargo","test","--test","hidden_contract"], cwd=eval_dir, timeout=180)
    v_counts, v_failed=parse_test_counts(lib["stdout"]+lib["stderr"])
    h_counts, h_failed=parse_test_counts(hid["stdout"]+hid["stderr"])
    def verdict(exit_code, counts, timeout):
        if timeout: return "TIMEOUT"
        if counts.get("passed",0)+counts.get("failed",0)==0: return "NO_TESTS"
        if counts.get("failed",0)>0: return "FAIL"
        if exit_code==0: return "PASS"
        return "FAIL"
    return {"eval_dir":str(eval_dir),
            "visible":{"exit_code":lib["exit_code"],"timeout":lib["timeout"],"wall_s":lib["wall_s"],"counts":v_counts,"failed_tests":v_failed,"verdict":verdict(lib["exit_code"],v_counts,lib["timeout"]),"stdout_tail":(lib["stdout"]+lib["stderr"])[-8000:]},
            "hidden":{"exit_code":hid["exit_code"],"timeout":hid["timeout"],"wall_s":hid["wall_s"],"counts":h_counts,"failed_tests":h_failed,"verdict":verdict(hid["exit_code"],h_counts,hid["timeout"]),"stdout_tail":(hid["stdout"]+hid["stderr"])[-8000:]},
            "verifier_wall_s":time.perf_counter()-t0}

def _validate_journal_entry_strict(obj, expected_seq):
    errs = []
    if not isinstance(obj, dict):
        return [f"line {expected_seq}: entry must be a JSON object"]
    seq = obj.get("seq")
    if not _is_non_bool_int(seq) or seq != expected_seq:
        errs.append(f"line {expected_seq}: expected seq {expected_seq}, got {seq!r}")
    kind = obj.get("kind")
    if not isinstance(kind, str) or kind not in _JOURNAL_VALID_KINDS:
        errs.append(f"line {expected_seq}: invalid kind {kind!r}")
    if not isinstance(obj.get("payload"), dict):
        errs.append(f"line {expected_seq}: payload must be a JSON object")
    for int_field in ("workspace_epoch", "timestamp_ms", "prompt_tokens", "completion_tokens"):
        v = obj.get(int_field)
        if not _is_non_bool_int(v) or v < 0:
            errs.append(f"line {expected_seq}: invalid {int_field} {v!r}")
    for str_field in ("model_id", "task_contract_hash", "policy_hash"):
        if not isinstance(obj.get(str_field), str):
            errs.append(f"line {expected_seq}: {str_field} must be a string")
    if not isinstance(obj.get("usage_estimated"), bool):
        errs.append(f"line {expected_seq}: usage_estimated must be a bool")
    if not _is_non_bool_num(obj.get("tool_wall_seconds")):
        errs.append(f"line {expected_seq}: tool_wall_seconds must be a number")
    if "estimated_cost_usd" not in obj or (
        obj.get("estimated_cost_usd") is not None and not _is_non_bool_num(obj.get("estimated_cost_usd"))
    ):
        errs.append(f"line {expected_seq}: estimated_cost_usd invalid")
    return errs


def parse_journal(journal_path):
    res={"exists":False,"valid":False,"entry_count":0,"corrupt_lines":[],"schema_errors":[],"durability_events":0,"read_error":None,"prompt_tokens":None,"completion_tokens":None,"model_calls":0,"tool_counts":{},"engine_events":[],"verifier_verdicts":[],"tool_failures":[],"provider_errors":[],"post_edit_review_required_count":0,"git_diff_calls":0}
    if journal_path is None:
        return res
    journal_path = Path(journal_path)
    if not journal_path.is_file():
        return res
    res["exists"]=True
    try:
        text = journal_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        res["read_error"] = str(e)
        return res
    prompt=comp=0; model_calls=0; entry_count=0; tc=Counter(); failures=[]; prov=[]
    corrupt_lines=[]; schema_errors=[]; durability_events=0
    for idx, raw_line in enumerate(text.splitlines()):
        line_no = idx + 1
        line = raw_line.strip()
        if not line:
            corrupt_lines.append((line_no, "empty journal line"))
            continue
        try: obj=json.loads(line)
        except Exception as e:
            corrupt_lines.append((line_no, str(e)))
            continue
        if not isinstance(obj, dict):
            corrupt_lines.append((line_no, "journal entry must be a JSON object"))
            continue
        entry_count += 1
        schema_errors.extend(_validate_journal_entry_strict(obj, entry_count))
        kind=obj.get("kind"); payload=obj.get("payload") if isinstance(obj.get("payload"), dict) else {}
        if kind=="MODEL":
            model_calls+=1
            if _is_non_bool_int(obj.get("prompt_tokens")): prompt+=obj["prompt_tokens"]
            if _is_non_bool_int(obj.get("completion_tokens")): comp+=obj["completion_tokens"]
        elif kind=="TOOL":
            name=payload.get("name")
            if name: tc[name]+=1
            if not payload.get("ok", True):
                failures.append({"name":name,"output":(payload.get("output") or "")[:500]})
            if name=="git_diff": res["git_diff_calls"]+=1
        elif kind=="ENGINE":
            ev=payload.get("event")
            if ev:
                res["engine_events"].append(ev)
                if ev=="post_edit_review_required": res["post_edit_review_required_count"]+=1
                if ev=="provider_error": prov.append(payload.get("reason"))
                if ev in ("journal_init_failed","journal_write_failed"): durability_events+=1
        elif kind=="VERIFIER":
            v=payload.get("verdict")
            if v: res["verifier_verdicts"].append(v)
    res["entry_count"]=entry_count; res["corrupt_lines"]=corrupt_lines
    res["schema_errors"]=schema_errors; res["durability_events"]=durability_events
    res["valid"]=(entry_count > 0 and not corrupt_lines and not schema_errors and durability_events == 0)
    res["prompt_tokens"]=prompt or None; res["completion_tokens"]=comp or None
    res["model_calls"]=model_calls; res["tool_counts"]=dict(tc); res["tool_failures"]=failures; res["provider_errors"]=prov
    return res

def run_vb(task_id, task_dir, run_root, base_env):
    src=task_dir/"source"; manifest=task_dir/"pack"/"manifest.json"; hidden=task_dir/"private-hidden"/"tests"/"hidden_contract.rs"
    wt=run_root/"worktree"
    t0=time.perf_counter()
    clone=clone_worktree(src, wt)
    env=base_env.copy(); bridge=os.environ.get(BRIDGE_VAR)
    env.update({"OPENAI_API_KEY":bridge,"OPENAI_BASE_URL":ENDPOINT,"OPENAI_MODEL":MODEL})
    safe_task=re.sub(r"[^A-Za-z0-9_-]+","_",str(task_id)).strip("_") or "task"
    launch_run_id=f"vb-{safe_task[:48]}-{os.getpid()}-{time.time_ns()}"
    run=run_cmd([str(VB_BIN),"--manifest",str(manifest),"--worktree",str(wt),"--provider","openai","--model",MODEL,"--run-id",launch_run_id]+VB_EXTRA, cwd=ROOT, env=env, timeout=AGENT_TIMEOUT_S)
    receipt=parse_receipt(run["stdout"])
    journal_path, journal_source = resolve_journal_path(receipt, wt, run_id=launch_run_id, stderr=run.get("stderr"), task_id=task_id)
    journal=parse_journal(journal_path)
    snap=snapshot_src(wt)
    ev=evaluate(wt, run_root/"evaluated", hidden)
    hidden_in_wt = (wt/"tests"/"hidden_contract.rs").exists()
    correctness = "PASS" if (ev["visible"]["verdict"]=="PASS" and ev["hidden"]["verdict"]=="PASS") else "FAIL"
    completion = (receipt or {}).get("verdict") or ("TIMEOUT" if run["timeout"] else ("COMPLETE" if run["exit_code"]==0 else "INCOMPLETE"))
    failure_cause = None
    if journal["provider_errors"]: failure_cause="provider_error: " + str(journal["provider_errors"][0])[:200]
    elif correctness!="PASS": failure_cause="hidden=" + ev["hidden"]["verdict"] + " " + str(ev["hidden"]["failed_tests"][:3]) + " visible=" + ev["visible"]["verdict"] + " " + str(ev["visible"]["failed_tests"][:3])
    result={"task_id":task_id,"agent":"vb-agent","model":MODEL,"worktree":str(wt),"launch_run_id":launch_run_id,"clone":clone,"agent_run":run,"receipt":receipt,
            "journal": journal,"journal_path": str(journal_path) if journal_path else None,
            "journal_source": journal_source,"snapshot":snap,"eval":ev,"hidden_in_worktree":hidden_in_wt,
            "correctness":correctness,"completion_status":completion,"failure_cause":failure_cause,
            "wall_s":time.perf_counter()-t0,
            "tokens":{"prompt_tokens":journal["prompt_tokens"],"completion_tokens":journal["completion_tokens"]},
            "tool_failures":journal["tool_failures"],"total_wall_s":time.perf_counter()-t0}
    write_json(run_root/"result.json", result)
    write_json(run_root/"raw"/"agent_stdout.json", {"stdout":run["stdout"],"stderr":run["stderr"]})
    return result

def run_codewhale(task_id, task_dir, run_root, base_env):
    src=task_dir/"source"; manifest=task_dir/"pack"/"manifest.json"; hidden=task_dir/"private-hidden"/"tests"/"hidden_contract.rs"
    manifest_obj=json.loads(manifest.read_text(encoding="utf-8"))
    prompt=manifest_obj["goal"]
    wt=run_root/"worktree"
    t0=time.perf_counter()
    clone=clone_worktree(src, wt)
    bridge=os.environ.get(BRIDGE_VAR)
    argv=[str(CW_BIN),"--skip-onboarding","--no-project-config","--provider","openrouter","--api-key",bridge or "","--model",MODEL,"--sandbox-mode","workspace-write","--approval-policy","never","--workspace",str(wt),"exec","--auto","--json",prompt]
    run=run_cmd(argv, cwd=wt, env=base_env.copy(), timeout=AGENT_TIMEOUT_S)
    stored_argv=["<redacted-api-key>" if (bridge and a==bridge) else a for a in run["argv"]]
    stdout=run["stdout"]
    cw_json=None
    try: cw_json=json.loads(stdout) if stdout.strip() else None
    except: cw_json=None
    tool_calls=(cw_json or {}).get("tool_calls") or []
    cw_failures=[{"name":t.get("name"),"output":(t.get("output") or "")[:500]} for t in tool_calls if not t.get("success", True)]
    cw_status=(cw_json or {}).get("status"); term=(cw_json or {}).get("termination_reason")
    tokens={"prompt_tokens":None,"completion_tokens":None,"source":"codewhale --json has no usage in prior runs; recorded as null (unknown, not 0)"}
    if isinstance(cw_json, dict):
        def find(obj, keys):
            found=[]
            if isinstance(obj, dict):
                for k in keys:
                    if k in obj and isinstance(obj[k], (int,float)): found.append(obj[k])
                for v in obj.values(): found.extend(find(v, keys))
            elif isinstance(obj, list):
                for v in obj: found.extend(find(v, keys))
            return found
        p=find(cw_json, ["input_tokens","prompt_tokens"]); c=find(cw_json, ["output_tokens","completion_tokens"])
        if p: tokens["prompt_tokens"]=max(p)
        if c: tokens["completion_tokens"]=max(c)
    snap=snapshot_src(wt)
    ev=evaluate(wt, run_root/"evaluated", hidden)
    hidden_in_wt=(wt/"tests"/"hidden_contract.rs").exists()
    correctness="PASS" if (ev["visible"]["verdict"]=="PASS" and ev["hidden"]["verdict"]=="PASS") else "FAIL"
    completion=cw_status or ("TIMEOUT" if run["timeout"] else ("COMPLETE" if run["exit_code"]==0 else "INCOMPLETE"))
    failure_cause=None
    if (cw_json or {}).get("error"): failure_cause=str((cw_json or {}).get("error"))[:300]
    elif correctness!="PASS": failure_cause="hidden=" + ev["hidden"]["verdict"] + " " + str(ev["hidden"]["failed_tests"][:3]) + " visible=" + ev["visible"]["verdict"] + " " + str(ev["visible"]["failed_tests"][:3])
    result={"task_id":task_id,"agent":"CodeWhale","model":MODEL,"clone":clone,"agent_run":{"exit_code":run["exit_code"],"timeout":run["timeout"],"wall_s":run["wall_s"],"argv":stored_argv},
            "receipt":cw_json,"cw_status":cw_status,"termination_reason":term,"tool_calls_count":len(tool_calls),"tool_failures":cw_failures,
            "snapshot":snap,"eval":ev,"hidden_in_worktree":hidden_in_wt,"correctness":correctness,"completion_status":completion,"failure_cause":failure_cause,
            "tokens":tokens,"total_wall_s":time.perf_counter()-t0}
    write_json(run_root/"result.json", result)
    write_json(run_root/"raw"/"agent_stdout.json", {"stdout":run["stdout"],"stderr":run["stderr"]})
    return result

def calibrate_task(task_id, task_dir):
    src=task_dir/"source"; hidden=task_dir/"private-hidden"/"tests"/"hidden_contract.rs"; gold=task_dir/"private-gold"/"src"
    cal_root=ROOT/"runs"/"calibration"/task_id
    if cal_root.exists(): shutil.rmtree(cal_root)
    cal_root.mkdir(parents=True)
    base_wt=cal_root/"baseline-worktree"; clone_worktree(src, base_wt); base_eval=evaluate(base_wt, cal_root/"baseline-evaluated", hidden)
    gold_wt=cal_root/"gold-worktree"; clone_worktree(src, gold_wt)
    if (gold_wt/"src").exists(): shutil.rmtree(gold_wt/"src")
    shutil.copytree(gold, gold_wt/"src")
    gold_eval=evaluate(gold_wt, cal_root/"gold-evaluated", hidden)
    return {"task_id":task_id,"baseline":base_eval,"gold":gold_eval}

def main():
    if len(sys.argv)<2 or sys.argv[1] not in ("calibrate","run"):
        print("usage: harness20.py calibrate | run [agent] [task ...]", file=sys.stderr); sys.exit(2)
    mode=sys.argv[1]
    live_sha=sha256(VB_BIN_LIVE); frozen_sha=sha256(VB_BIN)
    cw_sha=sha256(CW_BIN)
    print("frozen vb sha " + frozen_sha + " live sha " + live_sha + " cw sha " + cw_sha)
    if live_sha!=frozen_sha:
        print("WARNING: live vb-agent binary differs from frozen copy; proceeding with frozen copy only", file=sys.stderr)
    if not os.environ.get(BRIDGE_VAR):
        try:
            for _line in open(ENVPATH, encoding="utf-8", errors="ignore"):
                if _line.startswith(BRIDGE_VAR + "="):
                    os.environ[BRIDGE_VAR] = _line.strip().split("=", 1)[1].strip().strip(chr(34)).strip(chr(39))
                    break
        except Exception:
            pass
    if not os.environ.get(BRIDGE_VAR):
        print("missing " + BRIDGE_VAR, file=sys.stderr); sys.exit(1)
    base_env=os.environ.copy(); base_env.update({"PYTHONDONTWRITEBYTECODE":"1","CARGO_TERM_COLOR":"never"})
    task_ids=sorted([p.name for p in TASKS_ROOT.iterdir() if p.is_dir()]) if TASKS_ROOT.exists() else []
    if not task_ids:
        print("no tasks in " + str(TASKS_ROOT), file=sys.stderr); sys.exit(1)
    if mode=="calibrate":
        results={}
        for tid in task_ids:
            print("calibrate " + tid, flush=True)
            try: results[tid]=calibrate_task(tid, TASKS_ROOT/tid)
            except Exception as e: print("  CALIBRATE ERROR " + tid + ": " + str(e), flush=True); results[tid]={"error":str(e)}
            write_json(ROOT/"runs"/"calibration"/"calibration.json", results)
        print(json.dumps({k:{"base_hidden":v.get("baseline",{}).get("hidden",{}).get("counts"),"gold_hidden":v.get("gold",{}).get("hidden",{}).get("counts")} for k,v in results.items()}, indent=2))
        return
    agent=sys.argv[2] if len(sys.argv)>2 else "vb-agent"
    wanted=sys.argv[3:] or task_ids
    if agent not in ("vb-agent","CodeWhale"):
        print("agent must be vb-agent or CodeWhale", file=sys.stderr); sys.exit(2)
    run_id=(agent + "-" + _os.environ.get("RUN_ID_SUFFIX","") + "-" + time.strftime("%Y%m%d-%H%M%S")) if _os.environ.get("RUN_ID_SUFFIX") else (agent + "-" + time.strftime("%Y%m%d-%H%M%S"))
    out_root=Path(_os.environ.get("RUNS_ROOT_OVERRIDE", str(RUNS_ROOT)))/run_id; out_root.mkdir(parents=True, exist_ok=True)
    identity={"run_id":run_id,"mode":"run","agent":agent,"model":MODEL,"endpoint":ENDPOINT,"vb_frozen_sha256":frozen_sha,"vb_live_sha256":live_sha,"cw_sha256":cw_sha,"tasks":wanted,"budget":{"wall_seconds":AGENT_TIMEOUT_S,"max_steps":24,"max_tool_seconds":180,"max_output_tokens":100000},"created_utc":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime())}
    write_json(out_root/"identity.json", identity)
    results={"run_id":run_id,"identity":identity,"runs":{}}
    for tid in wanted:
        print("RUN " + agent + " " + tid, flush=True)
        run_root=out_root/tid
        if run_root.exists(): shutil.rmtree(run_root)
        run_root.mkdir(parents=True)
        try:
            if agent=="vb-agent": r=run_vb(tid, TASKS_ROOT/tid, run_root, base_env)
            else: r=run_codewhale(tid, TASKS_ROOT/tid, run_root, base_env)
        except Exception as e:
            import traceback; print("  RUN ERROR " + tid + ": " + str(e), flush=True); traceback.print_exc()
            r={"task_id":tid,"agent":agent,"error":str(e),"correctness":"NO_VERDICT","completion_status":"HARNESS_ERROR"}
            write_json(run_root/"result.json", r)
        results["runs"][tid]=r
        try:
            fc = str((r or {}).get("failure_cause") or "")
            mc = ((r or {}).get("journal") or {}).get("model_calls", 0)
            results["_consec_provider"] = (results.get("_consec_provider", 0) + 1) if (fc.startswith("provider_error") and mc == 0) else 0
        except Exception:
            results["_consec_provider"] = 0
        write_json(out_root/"results.json", results)
        print("  -> " + str(r.get("correctness")) + " " + str(r.get("completion_status")) + " wall=" + str(round(r.get("total_wall_s",0),1)) + "s tokens=" + str(r.get("tokens")) + " fail=" + str(r.get("failure_cause")), flush=True)
        if results.get("_consec_provider", 0) >= 2:
            print("FAILFAST: persistent provider_error, stopping run (infra failure, not task failure)", flush=True)
            break
    print(json.dumps({"run_id":run_id,"out_root":str(out_root),"summary":{k:{"correctness":v.get("correctness"),"status":v.get("completion_status"),"wall":round(v.get("total_wall_s",0),1)} for k,v in results["runs"].items()}}, indent=2))

if __name__=="__main__":
    main()
