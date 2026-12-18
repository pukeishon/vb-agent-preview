#!/usr/bin/env python3
"""Stdlib-only discriminating tests for harness_v1v2.py and Rust->Python cross-boundary J1 invariants."""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
TOOLS_DIR = REPO_ROOT / "tools"


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


hv = _load_module("harness_v1v2", REPO_ROOT / "harness_v1v2.py")
lc = _load_module("loop_contract", TOOLS_DIR / "loop_contract.py")
selftest = _load_module("loop_contract_selftest", TOOLS_DIR / "loop_contract_selftest.py")


def _vb_agent_bin() -> pathlib.Path:
    env_bin = os.environ.get("VB_AGENT_BIN")
    if env_bin:
        return pathlib.Path(env_bin)
    exe = "vb-agent.exe" if os.name == "nt" else "vb-agent"
    return REPO_ROOT / "target" / "debug" / exe


def _git(cwd: pathlib.Path, *args: str):
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {args!r} failed: {proc.stderr}")


def _make_git_fixture(root: pathlib.Path, slow_test: bool = False):
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "Cargo.toml").write_text(
        '[package]\nname = "j1-harness-fixture"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    if slow_test:
        lib_src = (
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"
            "#[cfg(test)]\nmod tests {\n"
            "    #[test]\n    fn slow_test() {\n"
            "        std::thread::sleep(std::time::Duration::from_secs(12));\n"
            "        assert_eq!(crate::add(1, 2), 3);\n"
            "    }\n}\n"
        )
    else:
        lib_src = (
            "pub fn add(a: i32, b: i32) -> i32 { 0 }\n"
            "#[cfg(test)]\nmod tests {\n"
            "    #[test]\n    fn add_works() { assert_eq!(crate::add(1, 2), 3); }\n"
            "}\n"
        )
    (root / "src" / "lib.rs").write_text(lib_src, encoding="utf-8")
    (root / ".gitignore").write_text("/target\n", encoding="utf-8")
    _git(root, "init", "-q")
    _git(root, "config", "core.autocrlf", "false")
    _git(root, "config", "user.email", "j1@example.com")
    _git(root, "config", "user.name", "j1")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "init")


def _write_manifest(path: pathlib.Path, task_id: str = "j1-harness-task"):
    path.write_text(
        json.dumps(
            {
                "task_id": task_id,
                "goal": "fix add",
                "scope_paths": ["src"],
                "test_command": ["cargo", "test", "--offline"],
                "verification": {
                    "steps": [
                        {
                            "id": "tests",
                            "command": ["cargo", "test", "--offline"],
                            "expect": "exit_0",
                            "discriminating": True,
                        }
                    ],
                    "baseline_capture": ["tests"],
                    "all_must_pass": True,
                    "at_least_one_discriminating_improves": True,
                },
                "max_budget": {
                    "max_steps": 4,
                    "max_wall_seconds": 60.0,
                    "max_tool_seconds": 60.0,
                    "max_output_tokens": 100000,
                },
                "base_ref": "HEAD",
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def _valid_entry(seq: int = 1, kind: str = "MODEL", prompt_tokens: int = 5):
    return {
        "seq": seq,
        "kind": kind,
        "payload": {},
        "workspace_epoch": 0,
        "timestamp_ms": 1700000000000 + seq,
        "model_id": "mock",
        "prompt_tokens": prompt_tokens,
        "completion_tokens": 2,
        "usage_estimated": False,
        "tool_wall_seconds": 0.0,
        "estimated_cost_usd": None,
        "task_contract_hash": "c",
        "policy_hash": "p",
    }


class HarnessJournalTests(unittest.TestCase):
    def test_d2_harness_declared_missing_never_falls_back_to_legacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            wt = pathlib.Path(tmp) / "wt"
            wt.mkdir()
            (wt / "journal.jsonl").write_text(
                json.dumps(_valid_entry()) + "\n", encoding="utf-8"
            )
            missing = pathlib.Path(tmp) / "declared-missing.jsonl"
            path, source = hv.resolve_journal_path({"journal_path": str(missing)}, wt)
        self.assertEqual(source, "receipt_missing")
        self.assertEqual(path, missing)

    def test_d2_harness_collision_empty_journal_path_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            wt = pathlib.Path(tmp) / "wt"
            wt.mkdir()
            (wt / "journal.jsonl").write_text(
                json.dumps(_valid_entry()) + "\n", encoding="utf-8"
            )
            path, source = hv.resolve_journal_path(
                {"journal_path": "", "journal_durable": False}, wt
            )
        self.assertIsNone(path)
        self.assertEqual(source, "receipt_invalid")

    def test_d4_harness_parse_journal_rejects_trailing_garbage_and_corrupt_utf8(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            p_garbage = root / "garbage.jsonl"
            p_garbage.write_text(
                json.dumps(_valid_entry()) + "\nnot-json\n", encoding="utf-8"
            )
            parsed = hv.parse_journal(p_garbage)
            self.assertTrue(parsed["exists"])
            self.assertFalse(parsed["valid"])
            self.assertTrue(parsed["corrupt_lines"])

            p_minimal = root / "minimal.jsonl"
            p_minimal.write_text(
                json.dumps({"kind": "MODEL", "prompt_tokens": 5, "completion_tokens": 2}) + "\n",
                encoding="utf-8",
            )
            parsed_min = hv.parse_journal(p_minimal)
            self.assertFalse(parsed_min["valid"])
            self.assertTrue(parsed_min["schema_errors"])

            p_bad_utf8 = root / "bad_utf8.jsonl"
            p_bad_utf8.write_bytes(b"\xff\xfe\xfd\n")
            parsed_utf8 = hv.parse_journal(p_bad_utf8)
            self.assertTrue(parsed_utf8["exists"])
            self.assertFalse(parsed_utf8["valid"])
            self.assertIsNotNone(parsed_utf8["read_error"])

    def test_d6_timeout_run_discovers_journal_via_verified_run_identity(self):
        vb_bin = _vb_agent_bin()
        self.assertTrue(vb_bin.is_file(), f"missing vb-agent binary at {vb_bin}")
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wt = root / "wt"
            _make_git_fixture(wt, slow_test=True)
            manifest = root / "manifest.json"
            _write_manifest(manifest, task_id="d6-timeout-task")

            # Place both a legacy decoy in wt and an unrelated run in side_dir/runs/other.
            (wt / "journal.jsonl").write_text(
                json.dumps(_valid_entry(prompt_tokens=999)) + "\n", encoding="utf-8"
            )
            other_dir = root / "wt.vb-agent" / "runs" / "other_run"
            other_dir.mkdir(parents=True)
            (other_dir / "journal.jsonl").write_text(
                json.dumps(_valid_entry(prompt_tokens=888)) + "\n", encoding="utf-8"
            )

            run_id = "run_d6_timeout_real"
            proc = hv.run_cmd(
                [
                    str(vb_bin),
                    "--manifest",
                    str(manifest),
                    "--worktree",
                    str(wt),
                    "--provider",
                    "mock",
                    "--run-id",
                    run_id,
                ],
                cwd=root,
                timeout=2.5,
            )
            self.assertTrue(proc["timeout"], f"expected timeout, got {proc}")
            self.assertIsNone(hv.parse_receipt(proc["stdout"]))

            jpath, source = hv.resolve_journal_path(
                None,
                wt,
                run_id=run_id,
                stderr=proc["stderr"],
                task_id="d6-timeout-task",
            )
            self.assertEqual(source, "verified_run_identity")
            self.assertEqual(
                jpath, root / "wt.vb-agent" / "runs" / run_id / "journal.jsonl"
            )
            parsed = hv.parse_journal(jpath)
            self.assertTrue(parsed["valid"], f"parsed={parsed}")
            self.assertGreaterEqual(parsed["entry_count"], 1)

    def test_d6_negative_never_attributes_other_runs_journal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wt = root / "wt"
            wt.mkdir()
            (wt / "journal.jsonl").write_text(
                json.dumps(_valid_entry(prompt_tokens=999)) + "\n", encoding="utf-8"
            )
            other_dir = root / "wt.vb-agent" / "runs" / "other_run"
            other_dir.mkdir(parents=True)
            other_journal = other_dir / "journal.jsonl"
            other_journal.write_text(
                json.dumps(_valid_entry(prompt_tokens=888)) + "\n", encoding="utf-8"
            )
            (other_dir / "run-identity.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1",
                        "run_id": "other_run",
                        "task_id": "task-1",
                        "worktree": str(wt),
                        "journal_path": str(other_journal),
                    }
                ),
                encoding="utf-8",
            )

            # Requesting a missing run_id never scans runs/ and never falls back to legacy.
            jpath, source = hv.resolve_journal_path(
                None, wt, run_id="missing_run", task_id="task-1"
            )
            self.assertIsNone(jpath)
            self.assertEqual(source, "run_identity_missing")

            # Task mismatch or worktree mismatch refuses attribution.
            jpath_t, src_t = hv.resolve_journal_path(
                None, wt, run_id="other_run", task_id="different-task"
            )
            self.assertIsNone(jpath_t)
            self.assertEqual(src_t, "run_identity_mismatch")

            (other_dir / "run-identity.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1",
                        "run_id": "other_run",
                        "task_id": "task-1",
                        "worktree": str(root / "wrong-wt"),
                        "journal_path": str(other_journal),
                    }
                ),
                encoding="utf-8",
            )
            jpath_w, src_w = hv.resolve_journal_path(
                None, wt, run_id="other_run", task_id="task-1"
            )
            self.assertIsNone(jpath_w)
            self.assertEqual(src_w, "run_identity_mismatch")

    def test_cross_boundary_rust_cli_to_harness_to_collector_to_compare(self):
        vb_bin = _vb_agent_bin()
        self.assertTrue(vb_bin.is_file(), f"missing vb-agent binary at {vb_bin}")
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            packet_a = selftest.make_full_control_packet(root)
            packet_a["arm"] = "arm_a"
            packet_a["task"]["task_id"] = "cross-boundary-task"
            packet_b = selftest.make_full_control_packet(root)
            packet_b["arm"] = "arm_b"
            packet_b["task"]["task_id"] = "cross-boundary-task"

            manifest = root / "manifest.json"
            _write_manifest(manifest, task_id="cross-boundary-task")

            arms = {}
            journals_by_arm = {}
            for arm, run_id in (("arm_a", "cross_a"), ("arm_b", "cross_b")):
                wt = root / arm / "worktree"
                _make_git_fixture(wt, slow_test=False)
                run = hv.run_cmd(
                    [
                        str(vb_bin),
                        "--manifest",
                        str(manifest),
                        "--worktree",
                        str(wt),
                        "--provider",
                        "mock",
                        "--run-id",
                        run_id,
                    ],
                    cwd=root,
                    timeout=60.0,
                )
                self.assertIn(run["exit_code"], (0, 1), run["stderr"])
                rec = hv.parse_receipt(run["stdout"])
                self.assertIsInstance(rec, dict)
                jpath, jsrc = hv.resolve_journal_path(
                    rec,
                    wt,
                    run_id=run_id,
                    stderr=run["stderr"],
                    task_id="cross-boundary-task",
                )
                self.assertEqual(jsrc, "receipt")
                parsed = hv.parse_journal(jpath)
                self.assertTrue(parsed["valid"], f"{arm}: {parsed}")
                journals_by_arm[arm] = jpath
                arms[arm] = {
                    "host_verdict": rec["verdict"],
                    "hidden_passed": True,
                    "worktree": str(wt),
                    "launch_run_id": run_id,
                    "receipt": rec,
                    "agent": {
                        "argv": run["argv"],
                        "stdout": run["stdout"],
                        "stderr": run["stderr"],
                        "wall_s": run["wall_s"],
                    },
                }

            result = {
                "arms": arms,
                "paid_inference_launched": True,
                "provider_requests": 1,
                "image_id": packet_a["identities"]["image_id"],
                "leakage_audit": {
                    "cargo_registry_refs": {"arm_a": 0, "arm_b": 0},
                    "bytes_1_12_1_refs": {"arm_a": 0, "arm_b": 0},
                    "permission_denied": {"arm_a": 0, "arm_b": 0},
                },
            }
            pa_path = root / "packet_a.json"
            pb_path = root / "packet_b.json"
            res_path = root / "result.json"
            pa_path.write_text(json.dumps(packet_a), encoding="utf-8")
            pb_path.write_text(json.dumps(packet_b), encoding="utf-8")
            res_path.write_text(json.dumps(result), encoding="utf-8")

            rec_a = lc.collect_receipt(
                SimpleNamespace(
                    packet=str(pa_path),
                    run_dir=str(root),
                    arm="arm_a",
                    result=str(res_path),
                    journal=None,
                )
            )
            rec_b = lc.collect_receipt(
                SimpleNamespace(
                    packet=str(pb_path),
                    run_dir=str(root),
                    arm="arm_b",
                    result=str(res_path),
                    journal=None,
                )
            )
            self.assertEqual(rec_a["integrity"]["controls"]["journal_evidence"], "PASS")
            self.assertEqual(rec_b["integrity"]["controls"]["journal_evidence"], "PASS")
            # This mock host/harness run captures real journals, not sandbox
            # observations or provider-side accounting. Do not certify those.
            for receipt in (rec_a, rec_b):
                self.assertEqual(receipt["evaluation_mode"], "local")
                self.assertEqual(receipt["integrity"]["controls"]["isolation"], "UNKNOWN")
                self.assertEqual(receipt["integrity"]["controls"]["spend_boundary"], "UNKNOWN")

            ra_file = root / "rec_a.json"
            rb_file = root / "rec_b.json"
            ra_file.write_text(json.dumps(rec_a), encoding="utf-8")
            rb_file.write_text(json.dumps(rec_b), encoding="utf-8")
            cmp_ok = lc.compare_receipts(
                SimpleNamespace(
                    receipts=[str(ra_file), str(rb_file)],
                    allow_local=True,
                    require_same_packet=False,
                )
            )
            self.assertEqual(cmp_ok["verdict"], "COMPARABLE")
            self.assertEqual(cmp_ok["mode"], "local")
            self.assertEqual(cmp_ok["evidence_status"], "DEGRADED")

            # Anti-no-op 1: corrupting arm_a's real journal flips collector + comparator to FAIL/NOT_COMPARABLE.
            orig_bytes = journals_by_arm["arm_a"].read_bytes()
            journals_by_arm["arm_a"].write_bytes(orig_bytes + b"{corrupt\n")
            rec_a_corrupt = lc.collect_receipt(
                SimpleNamespace(
                    packet=str(pa_path),
                    run_dir=str(root),
                    arm="arm_a",
                    result=str(res_path),
                    journal=None,
                )
            )
            self.assertEqual(rec_a_corrupt["integrity"]["controls"]["journal_evidence"], "FAIL")
            self.assertEqual(rec_a_corrupt["evaluation_mode"], "local")
            ra_file.write_text(json.dumps(rec_a_corrupt), encoding="utf-8")
            cmp_corrupt = lc.compare_receipts(
                SimpleNamespace(
                    receipts=[str(ra_file), str(rb_file)],
                    allow_local=True,
                    require_same_packet=False,
                )
            )
            self.assertEqual(cmp_corrupt["verdict"], "NOT_COMPARABLE")
            self.assertTrue(any("journal_evidence is 'FAIL'" in err for err in cmp_corrupt["errors"]))

            # Anti-no-op 2: restoring valid bytes but setting journal_durable=False still fails closed.
            journals_by_arm["arm_a"].write_bytes(orig_bytes)
            result["arms"]["arm_a"]["receipt"]["journal_durable"] = False
            result["arms"]["arm_a"]["receipt"]["journal_write_failures"] = 1
            res_path.write_text(json.dumps(result), encoding="utf-8")
            rec_a_nondurable = lc.collect_receipt(
                SimpleNamespace(
                    packet=str(pa_path),
                    run_dir=str(root),
                    arm="arm_a",
                    result=str(res_path),
                    journal=None,
                )
            )
            self.assertEqual(rec_a_nondurable["integrity"]["controls"]["journal_evidence"], "FAIL")
            self.assertEqual(rec_a_nondurable["evaluation_mode"], "local")


if __name__ == "__main__":
    unittest.main(verbosity=2)
