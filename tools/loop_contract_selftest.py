#!/usr/bin/env python3
"""Stdlib-only regression selftest for the Loop Development & Evaluation Contract.

Run with:  python -B tools/loop_contract_selftest.py
Requires no third-party packages and no network. Fixtures are synthetic.

The tests encode the adjudicated contract behavior: C1-C9 from the original
Hydrogen review (a02) and the C10+ corrections from the verification review
(a04). They are expected to fail (RED) against the C1-C9 implementation and pass
(GREEN) after C10+.

Hardening rules enforced here (a04 Finding 1 / 4, and the controller's brief):

* Every expected-failure assertion checks the *mechanism*, not only a non-zero
  exit: a crash, traceback, wrong exit code, or semantically wrong stdout must
  not satisfy an expected-failure assertion.
* Every subprocess invocation asserts the absence of a traceback, the expected
  exit code, and the parsed JSON report.
* Comparator rows (``conditions.*.comparable``, ``rows.*.comparable``) are
  asserted, not just ``verdict``/``mode``.
* Adversarial cases cover partial audits, UNKNOWN-then-FAIL ordering, subset
  controls, NO_TESTS, and inconsistent comparison fields.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace

TOOLS = pathlib.Path(__file__).resolve().parent
TOOL = TOOLS / "loop_contract.py"

_spec = importlib.util.spec_from_file_location("loop_contract", TOOL)
lc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lc)

CONTROL_KEYS = lc.CONTROL_KEYS
TRACEBACK_MARKERS = ("Traceback (most recent call last)", "NameError", "AttributeError",
                     "KeyError", "TypeError", "UnboundLocalError")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def all_pass():
    controls = {key: "PASS" for key in CONTROL_KEYS}
    controls["journal_evidence"] = "PASS"
    return controls


def require_clean_process(test, proc, expect_rc, expect_valid=None, label=""):
    """Assert a subprocess result is a real report, never a crash.

    A non-zero exit code alone is not evidence: a traceback, an unexpected exit
    code, or unparseable stdout must fail the test.
    """
    stderr = proc.stderr or ""
    stdout = proc.stdout or ""
    joined = stderr + "\n" + stdout
    for marker in TRACEBACK_MARKERS:
        test.assertFalse(
            marker in joined,
            f"{label}: process output contains {marker!r}\n"
            f"stdout={stdout[:800]!r}\nstderr={stderr[:800]!r}",
        )
    test.assertEqual(
        proc.returncode, expect_rc,
        f"{label}: expected exit {expect_rc}, got {proc.returncode}\n"
        f"stdout={stdout[:800]!r}\nstderr={stderr[:800]!r}",
    )
    report = None
    try:
        report = json.loads(stdout)
    except json.JSONDecodeError as exc:
        test.fail(f"{label}: stdout is not a JSON report: {exc}\n{stdout[:800]!r}")
    test.assertIsInstance(report, dict, f"{label}: report is not an object")
    if expect_valid is not None:
        test.assertIn("valid", report, f"{label}: report lacks 'valid'")
        test.assertEqual(
            report["valid"], expect_valid,
            f"{label}: expected valid={expect_valid}, got {report['valid']}; "
            f"errors={report.get('errors')!r}",
        )
    return report


def make_receipt(arm="react", mode="controlled", controls=None, required=None,
                 hidden_verdict="PASS", completion_verdict="COMPLETE",
                 model=None, task_sha="a" * 64, evaluator_sha="b" * 64,
                 host_binary="c" * 64, protocol="1", packet_sha="d" * 64,
                 evaluator_independent=True, image_id="sha256:" + "1" * 64,
                 isolation_image="iso", runner_sha256="e" * 64,
                 baseline_commit=None, baseline_tree=None,
                 base_commit=None, base_tree=None):
    controls = controls if controls is not None else all_pass()
    required = required if required is not None else list(CONTROL_KEYS)
    return {
        "receipt_version": "1",
        "packet_sha256": packet_sha,
        "evaluation_mode": mode,
        "arm": arm,
        "loop": {"id": arm, "version": "1", "manifest_sha256": None, "code_sha256": []},
        "host": {"baseline_commit": baseline_commit, "baseline_tree": baseline_tree,
                 "binary_sha256": host_binary, "protocol_version": protocol,
                 "image_id": image_id, "isolation_image": isolation_image,
                 "runner_sha256": runner_sha256},
        "task": {"task_id": "t", "base_commit": base_commit, "base_tree": base_tree,
                 "contract_sha256": task_sha},
        "model": model or {"provider": "openai", "model": "m", "wire_api": "responses",
                           "endpoint": "e", "policy": "shell", "context_budget": 1},
        "budget": {"max_steps": 1, "max_wall_seconds": 1.0,
                   "max_tool_seconds": 1.0, "max_output_tokens": 1},
        "evaluator": {"hidden_test_sha256": evaluator_sha,
                      "independent": evaluator_independent},
        "correctness": {"hidden_verdict": hidden_verdict, "visible_verdict": None,
                        "patch_sha256": None, "scope_preserved": None,
                        "api_preserved": None},
        "completion": {"verdict": completion_verdict, "cause": None},
        "cost": {"prompt_tokens": 1, "completion_tokens": 1,
                 "reasoning_tokens": None, "cached_tokens": None,
                 "cost_usd": None, "cost_origin": None},
        "runtime": {"wall_seconds": 1.0, "tool_seconds": None,
                    "verification_seconds": None, "setup_seconds": None},
        "lifecycle": {"plugin_spawned": None, "plugin_end_reason": None,
                      "exit_code": None, "protocol_errors": None,
                      "cleanup_verified": None},
        "integrity": {
            "required_controls": required,
            "controls": controls,
            "calibration_passed": controls.get("calibration") == "PASS",
            "isolation_verified": controls.get("isolation") == "PASS",
            "leakage_audit": controls.get("leakage_audit"),
            "freeze_readback": controls.get("freeze_readback"),
            "retries": 0,
        },
        "unknowns": [],
    }


def make_packet(arm="react", required_controls=None, model=None,
                binary="c" * 64, image="sha256:" + "1" * 64,
                contract_sha="a" * 64, hidden_sha="b" * 64, runner_sha="e" * 64,
                image_tag="iso", calibration=None, evaluator_independent=True,
                identities=None, integrity=None):
    return {
        "packet_version": "1",
        "packet_id": f"p:{arm}",
        "host": {"baseline_commit": None, "baseline_tree": None,
                 "binary_sha256": binary, "protocol_version": "1"},
        "loop": {"id": arm, "version": "built-in" if arm == "react" else "1", "roles": ["loop"],
                 "entry_command": [], "manifest_sha256": None, "code_sha256": []},
        "task": {"task_id": "t", "base_commit": None, "base_tree": None,
                 "contract": {}, "scope_paths": []},
        "model": model or {"provider": "openai", "model": "m", "wire_api": "responses",
                           "endpoint": "e", "policy": "shell", "context_budget": 1},
        "budget": {"max_steps": 1, "max_wall_seconds": 1.0,
                   "max_tool_seconds": 1.0, "max_output_tokens": 1},
        "evaluator": {"hidden_test_path": "h", "hidden_test_sha256": hidden_sha,
                      "score_command": ["cargo", "test"],
                      "independent": evaluator_independent},
        "identities": identities or {"contract_sha256": contract_sha,
                                     "runner_sha256": runner_sha,
                                     "image_id": image, "vendor_sha256": None,
                                     "paths": {}},
        "integrity": integrity or {
            "isolation_image": image_tag, "network_policy": "fail-closed",
            "mount_allowlist": [],
            "calibration": calibration if calibration is not None else {"verdict": "PASS"},
            "required_controls": required_controls or list(CONTROL_KEYS),
            "spend_authorization": None},
        "arm": arm,
    }


def write_json(path, obj):
    path = pathlib.Path(path)
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
    return path


def compare(a, b, allow_local=False, require_same_packet=False):
    with tempfile.TemporaryDirectory() as tmp:
        pa = write_json(pathlib.Path(tmp) / "a.json", a)
        pb = write_json(pathlib.Path(tmp) / "b.json", b)
        args = SimpleNamespace(receipts=[str(pa), str(pb)],
                               allow_local=allow_local,
                               require_same_packet=require_same_packet)
        return lc.compare_receipts(args)


def run_cli(args, cwd=None):
    return subprocess.run([sys.executable, str(TOOL)] + args,
                          capture_output=True, text=True, cwd=cwd)


# ---------------------------------------------------------------------------
# C10a - CLI --schema must be honored, never crash (a04 Finding 1)
# ---------------------------------------------------------------------------

class SchemaFlagTests(unittest.TestCase):
    """`validate-* --schema` must load the custom schema, print JSON, and never
    raise NameError. A crash must not satisfy an expected-failure assertion."""

    def _packet_doc(self, root):
        packet = make_packet()
        return write_json(root / "p.json", packet)

    def test_validate_packet_schema_flag_honored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            doc = self._packet_doc(root)
            wrong = write_json(root / "wrong.json",
                               {"type": "object", "required": ["__nope__"]})
            proc = run_cli(["validate-packet", str(doc), "--schema", str(wrong)])
            report = require_clean_process(self, proc, 1, expect_valid=False,
                                           label="validate-packet --schema")
            self.assertEqual(report["error_count"], 1)
            self.assertTrue(any("__nope__" in e for e in report["errors"]))

    def test_validate_packet_schema_flag_positive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            doc = self._packet_doc(root)
            custom = write_json(root / "custom.json",
                                {"type": "object", "required": ["arm", "model"]})
            proc = run_cli(["validate-packet", str(doc), "--schema", str(custom)])
            require_clean_process(self, proc, 0, expect_valid=True,
                                  label="validate-packet --schema positive")

    def test_validate_packet_wrong_schema_must_not_use_default(self):
        # The default schema accepts this packet; a schema that rejects the
        # document proves the flag actually selects the schema (M10).
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            doc = self._packet_doc(root)
            wrong = write_json(root / "wrong.json",
                               {"type": "object", "required": ["definitely_absent"]})
            proc = run_cli(["validate-packet", str(doc), "--schema", str(wrong)])
            require_clean_process(self, proc, 1, expect_valid=False,
                                  label="validate-packet schema selection")

    def test_validate_receipt_schema_flag_honored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            doc = write_json(root / "r.json", make_receipt())
            wrong = write_json(root / "wrong.json",
                               {"type": "object", "required": ["__absent__"]})
            proc = run_cli(["validate-receipt", str(doc), "--schema", str(wrong)])
            require_clean_process(self, proc, 1, expect_valid=False,
                                  label="validate-receipt --schema")
            good = write_json(root / "good.json",
                              {"type": "object", "required": ["arm", "host"]})
            proc = run_cli(["validate-receipt", str(doc), "--schema", str(good)])
            require_clean_process(self, proc, 0, expect_valid=True,
                                  label="validate-receipt --schema positive")

    def test_validate_conformance_schema_flag_honored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            doc = write_json(root / "c.json", {
                "conformance_version": "1",
                "loop": {"id": "p", "version": "1", "code_sha256": []},
                "host": {"protocol_version": "1"},
                "plugin_check": {"verdict": "PASS", "report_sha256": "a" * 64,
                                 "diagnostic_count": 0},
                "real_host_smoke": {"journal_sha256": "b" * 64,
                                    "expected_sequence": [], "protocol_errors": 0},
                "regressions": {"command": "cargo test", "passed": 1, "failed": 0},
                "verdict": "CONFORMANT",
                "task_quality_claimed": False,
            })
            wrong = write_json(root / "wrong.json",
                               {"type": "object", "required": ["__absent__"]})
            proc = run_cli(["validate-conformance", str(doc), "--schema", str(wrong)])
            require_clean_process(self, proc, 1, expect_valid=False,
                                  label="validate-conformance --schema")
            good = write_json(root / "good.json",
                              {"type": "object", "required": ["verdict"]})
            proc = run_cli(["validate-conformance", str(doc), "--schema", str(good)])
            require_clean_process(self, proc, 0, expect_valid=True,
                                  label="validate-conformance --schema positive")


# ---------------------------------------------------------------------------
# C10b - _leakage soundness (a04 Finding 2 / Priority 2)
# ---------------------------------------------------------------------------

class LeakageTests(unittest.TestCase):
    """Audit-section contract (C11).

    * Every section in ``LEAKAGE_AUDIT_SECTIONS`` is mandatory: it must be a
      non-empty dict of non-bool, non-negative integer counts, all zero, for
      the audit to be ``PASS``.
    * Additional dict sections are findings too: a positive count anywhere is
      ``FAIL``; an empty/invalid dict section is unverified (``UNKNOWN``).
    * Non-dict entries (for example a free-text ``note``) are metadata, not
      findings, and are ignored.
    """

    def _clean(self, **extra):
        audit = {"cargo_registry_refs": {"react": 0},
                 "bytes_1_12_1_refs": {"react": 0},
                 "permission_denied": {"react": 0}}
        audit.update(extra)
        return {"leakage_audit": audit}

    def test_partial_audit_is_not_pass(self):
        # One clean dict section while the mandatory sections are absent.
        result = {"leakage_audit": {"hidden_test_strings": {"hits": 0}}}
        self.assertEqual(lc._leakage(result, {}), "UNKNOWN")

    def test_mandatory_section_must_be_a_non_empty_count_dict(self):
        good = {"cargo_registry_refs": {"react": 0},
                "bytes_1_12_1_refs": {"react": 0},
                "permission_denied": {"react": 0}}
        for mutate in (
            lambda a: a.__setitem__("cargo_registry_refs", None),
            lambda a: a.__setitem__("bytes_1_12_1_refs", "clean"),
            lambda a: a.__setitem__("permission_denied", {}),
            lambda a: a.pop("permission_denied"),
        ):
            audit = json.loads(json.dumps(good))
            mutate(audit)
            self.assertEqual(
                lc._leakage({"leakage_audit": audit}, {}), "UNKNOWN",
                f"non-dict/empty/missing mandatory section must not pass: {audit!r}",
            )

    def test_non_int_count_is_not_pass(self):
        # The type guard must fire even when the mandatory sections are clean.
        for bad in ("0", 0.0, True, None, -1):
            result = self._clean(hidden_test_refs={"react": bad})
            self.assertEqual(
                lc._leakage(result, {}), "UNKNOWN",
                f"non-integer/negative count must not pass: {bad!r}",
            )
        # ... and when a mandatory section itself carries the bad value.
        result = self._clean(cargo_registry_refs={"react": "0"})
        self.assertEqual(lc._leakage(result, {}), "UNKNOWN")

    def test_non_section_metadata_does_not_break_pass(self):
        result = self._clean(note="no arm reached the registry")
        self.assertEqual(lc._leakage(result, {}), "PASS")

    def test_additional_dict_section_with_positive_count_fails(self):
        # A count-based finding outside the mandatory set must not be ignored.
        result = self._clean(hidden_test_refs={"react": 3})
        self.assertEqual(lc._leakage(result, {}), "FAIL")

    def test_additional_dict_section_empty_is_unknown(self):
        result = self._clean(extra_section={})
        self.assertEqual(lc._leakage(result, {}), "UNKNOWN")

    def test_additional_dict_section_clean_passes(self):
        result = self._clean(hidden_test_refs={"react": 0})
        self.assertEqual(lc._leakage(result, {}), "PASS")

    def test_unknown_does_not_mask_later_fail(self):
        # Key order must not downgrade a confirmed FAIL to UNKNOWN, including
        # when the FAIL lives in a non-mandatory dict section.
        audit = {"empty_section": {}, "contaminated_section": {"hits": 3}}
        self.assertEqual(lc._leakage({"leakage_audit": audit}, {}), "FAIL")
        audit2 = {"cargo_registry_refs": {"react": 3},
                  "bytes_1_12_1_refs": {},
                  "permission_denied": {"react": 0}}
        self.assertEqual(lc._leakage({"leakage_audit": audit2}, {}), "FAIL")
        audit3 = {"cargo_registry_refs": {"react": 0},
                  "bytes_1_12_1_refs": {"react": 0},
                  "permission_denied": {"react": 5}}
        self.assertEqual(lc._leakage({"leakage_audit": audit3}, {}), "FAIL")
        audit4 = {"permission_denied": {"react": 1},
                  "cargo_registry_refs": {},
                  "bytes_1_12_1_refs": {"react": 0}}
        self.assertEqual(lc._leakage({"leakage_audit": audit4}, {}), "FAIL")

    def test_contaminated_flag_dominates(self):
        self.assertEqual(
            lc._leakage({}, {"contaminated": True}), "FAIL",
            "arm_result.contaminated=True must always be FAIL",
        )
        audit = {"empty_section": {}, "contaminated_section": {"hits": 3}}
        self.assertEqual(
            lc._leakage({"leakage_audit": audit}, {"contaminated": True}), "FAIL",
            "contaminated=True must dominate regardless of audit contents",
        )

    def test_empty_and_absent_audit_unknown(self):
        self.assertEqual(lc._leakage({}, {}), "UNKNOWN")
        self.assertEqual(lc._leakage({"leakage_audit": {}}, {}), "UNKNOWN")
        self.assertEqual(lc._leakage({"leakage_audit": None}, {}), "UNKNOWN")
        self.assertEqual(lc._leakage({"leakage_audit": []}, {}), "UNKNOWN")

    def test_complete_clean_audit_passes(self):
        self.assertEqual(lc._leakage(self._clean(), {}), "PASS")


# ---------------------------------------------------------------------------
# C10c - isolation type guard (a04 Finding 4.1)
# ---------------------------------------------------------------------------

class IsolationTests(unittest.TestCase):
    def _packet(self, image_id="sha256:" + "1" * 64, image_tag="iso"):
        return make_packet(image=image_id, image_tag=image_tag)

    def test_string_image_does_not_crash(self):
        packet = self._packet()
        result = {"image": "vb-eval-sandbox:u2"}
        try:
            verdict = lc._isolation(packet, result)
        except AttributeError as exc:
            self.fail(f"_isolation raised AttributeError on a string image: {exc}")
        self.assertEqual(verdict, "UNKNOWN")

    def test_missing_result_image_is_unknown(self):
        packet = self._packet()
        self.assertEqual(lc._isolation(packet, {}), "UNKNOWN")
        self.assertEqual(lc._isolation(packet, {"image": None}), "UNKNOWN")

    def test_matching_image_alone_is_unknown(self):
        packet = self._packet()
        image_id = packet["identities"]["image_id"]
        self.assertEqual(lc._isolation(packet, {"image_id": image_id}), "UNKNOWN")
        self.assertEqual(lc._isolation(packet, {"image": {"image_id": image_id}}), "UNKNOWN")

    def test_differing_image_fails(self):
        packet = self._packet()
        self.assertEqual(lc._isolation(packet, {"image_id": "sha256:" + "2" * 64}),
                         "FAIL")

    def test_missing_packet_image_is_unknown(self):
        packet = self._packet(image_id="", image_tag="")
        self.assertEqual(lc._isolation(packet, {"image_id": "sha256:" + "1" * 64}),
                         "UNKNOWN")


# ---------------------------------------------------------------------------
# C10d - controlled classification (a04 Finding 3 / H2)
# ---------------------------------------------------------------------------

def make_full_control_packet(root):
    contract = pathlib.Path(root) / "contract.txt"
    contract.write_text("contract\n")
    runner = pathlib.Path(root) / "runner.bin"
    runner.write_text("runner\n")
    hidden = pathlib.Path(root) / "hidden.rs"
    hidden.write_text("hidden\n")
    packet = make_packet(
        integrity={
            "isolation_image": "iso", "network_policy": "fail-closed",
            "mount_allowlist": ["/work"],
            "calibration": {"verdict": "PASS", "baseline_fails": True,
                            "gold_passes": True, "no_leftover_test_file": True},
            "required_controls": list(CONTROL_KEYS),
            "spend_authorization": "test authorization",
        },
        identities={
            "contract_sha256": lc.sha256_file(contract),
            "runner_sha256": lc.sha256_file(runner),
            "image_id": "sha256:" + "1" * 64,
            "vendor_sha256": None,
            "paths": {"contract": str(contract), "runner": str(runner),
                      "hidden_test": str(hidden)},
        })
    packet["evaluator"]["hidden_test_sha256"] = lc.sha256_file(hidden)
    return packet


def full_control_result(packet, stdout_receipt=None):
    result = {"arms": {"react": {"host_verdict": "COMPLETE", "hidden_passed": True}},
              "paid_inference_launched": True, "provider_requests": 1,
              "image_id": packet["identities"]["image_id"],
              "leakage_audit": {
                  "cargo_registry_refs": {"react": 0},
                  "bytes_1_12_1_refs": {"react": 0},
                  "permission_denied": {"react": 0}}}
    if stdout_receipt is not None:
        result["arms"]["react"]["agent"] = {"stdout": json.dumps(stdout_receipt)}
    return result


def make_journal_entry(seq=1, kind="MODEL", payload=None, prompt_tokens=7, completion_tokens=3):
    return {
        "seq": seq,
        "kind": kind,
        "payload": payload if payload is not None else {},
        "workspace_epoch": 0,
        "timestamp_ms": 1700000000000 + seq,
        "model_id": "mock",
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "usage_estimated": False,
        "tool_wall_seconds": 0.0,
        "estimated_cost_usd": None,
        "task_contract_hash": "c",
        "policy_hash": "p",
    }


JOURNAL_LINE = json.dumps(make_journal_entry()) + "\n"


class ControlledClassificationTests(unittest.TestCase):
    def _collect(self, root, arm="react", packet=None, result=None, run_dir=None,
                 skip_packet_schema=False):
        packet = packet or make_packet(arm=arm)
        packet_path = write_json(pathlib.Path(root) / "p.json", packet)
        if result is None:
            result = {"arms": {arm: {"host_verdict": "COMPLETE",
                                     "hidden_passed": True,
                                     "journal": {"prompt_tokens": 1}}},
                      "paid_inference_launched": True, "provider_requests": 1}
        result_path = write_json(pathlib.Path(root) / "result.json", result)
        args = SimpleNamespace(packet=str(packet_path),
                               run_dir=str(run_dir or root),
                               arm=None, result=str(result_path), journal=None,
                               skip_packet_schema=skip_packet_schema)
        return lc.collect_receipt(args)

    def test_calibration_failure_dominates_and_missing_cleanup_is_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            packet = make_full_control_packet(root)
            calibration = packet["integrity"]["calibration"]
            for key, value, expected in (
                ("verdict", "FAIL", "FAIL"), ("baseline_fails", False, "FAIL"),
                ("gold_passes", False, "FAIL"), ("no_leftover_test_file", False, "FAIL"),
                ("no_leftover_test_file", None, "UNKNOWN"),
            ):
                with self.subTest(key=key, value=value):
                    packet["integrity"]["calibration"] = {**calibration, key: value}
                    receipt = self._collect(root, packet=packet, result=full_control_result(packet))
                    self.assertEqual(receipt["integrity"]["controls"]["calibration"], expected)
                    self.assertEqual(receipt["evaluation_mode"], "local")

    def test_declared_controls_do_not_prove_runtime_and_keep_measurements(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            packet = make_full_control_packet(root)
            result = full_control_result(packet)
            arm = result["arms"]["react"]
            arm["isolation"] = {"privileged": False, "mounts": ["/work"],
                                "network_policy": "fail-closed"}
            result["max_provider_requests"] = 1
            arm.update(agent_wall_s=2.5, journal={"cost_usd": 0.01})
            jpath = root / "react" / "worktree" / "journal.jsonl"
            jpath.parent.mkdir(parents=True)
            jpath.write_text(JOURNAL_LINE)
            patch = jpath.parent.parent / "patch.diff"
            patch.write_text("patch\n")
            receipt = self._collect(root, packet=packet, result=result)
            self.assertEqual(receipt["integrity"]["controls"],
                             all_pass() | {"isolation": "UNKNOWN", "spend_boundary": "UNKNOWN"})
            self.assertEqual(receipt["evaluation_mode"], "local")
            self.assertEqual(receipt["correctness"]["hidden_verdict"], "PASS")
            self.assertEqual(receipt["correctness"]["patch_sha256"], lc.sha256_file(patch))
            self.assertEqual(receipt["completion"]["verdict"], "COMPLETE")
            self.assertEqual(receipt["cost"]["prompt_tokens"], 7)
            self.assertEqual(receipt["cost"]["completion_tokens"], 3)
            self.assertEqual(receipt["cost"]["cost_usd"], 0.01)
            self.assertEqual(receipt["runtime"]["wall_seconds"], 2.5)

    def test_plugin_readback_binds_ordered_paths_and_requires_complete_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            packet = make_full_control_packet(root)
            manifest, loop, helper = root / "plugin.json", root / "loop.py", root / "helper.py"
            for path in (manifest, loop, helper):
                path.write_text(path.name + "\n")
            packet["loop"].update(version="1", entry_command=["python3", "loop.py"],
                                  manifest_sha256=lc.sha256_file(manifest),
                                  code_sha256=[lc.sha256_file(loop), lc.sha256_file(helper)])
            packet["identities"]["paths"].update(plugin_manifest=str(manifest),
                                                    plugin_code=[str(loop), str(helper)])
            for case, expected in (
                ("correct", "PASS"), ("swapped", "FAIL"), ("wrong second hash", "FAIL"),
                ("missing hash", "UNKNOWN"), ("no plugin inventory", "UNKNOWN"),
                ("missing code path", "UNKNOWN"), ("missing manifest path", "UNKNOWN"),
                ("missing runner path", "UNKNOWN"), ("missing contract path", "UNKNOWN"),
                ("missing hidden_test path", "UNKNOWN"), ("missing vendor path", "UNKNOWN"),
                ("duplicate path", "UNKNOWN"), ("mismatch with missing path", "FAIL"),
            ):
                with self.subTest(case=case):
                    trial = copy.deepcopy(packet)
                    hashes = trial["loop"]["code_sha256"]
                    paths = trial["identities"]["paths"]
                    if case in ("swapped", "mismatch with missing path"):
                        hashes.reverse()
                    if case == "wrong second hash":
                        hashes[1] = "0" * 64
                    if case == "missing hash":
                        hashes.pop()
                    if case == "missing code path":
                        paths["plugin_code"].pop()
                    if case == "no plugin inventory":
                        trial["loop"]["manifest_sha256"] = None
                        hashes.clear()
                        paths.pop("plugin_manifest")
                        paths.pop("plugin_code")
                    if case in ("missing manifest path", "missing runner path",
                                "missing contract path", "missing hidden_test path"):
                        key = case.split()[1]
                        paths.pop("plugin_manifest" if key == "manifest" else key)
                    if case == "missing vendor path":
                        trial["identities"]["vendor_sha256"] = lc.sha256_file(helper)
                    if case == "duplicate path":
                        paths["plugin_code"][1] = paths["plugin_code"][0]
                        hashes[1] = hashes[0]
                    if case == "mismatch with missing path":
                        pathlib.Path(paths["contract"]).unlink()
                    receipt = self._collect(root, packet=trial, result=full_control_result(trial))
                    self.assertEqual(receipt["integrity"]["controls"]["freeze_readback"], expected)

    # The packet schema forbids subsets, so the collector's own classification
    # path is exercised against a hand-written packet only when the schema gate
    # is explicitly bypassed; the schema gate itself is tested separately below.

    def test_subset_required_controls_cannot_claim_controlled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # leakage_audit is FAIL but the packet only requires calibration.
            result = {"arms": {"react": {"host_verdict": "COMPLETE",
                                         "hidden_passed": True,
                                         "journal": {"prompt_tokens": 1}}},
                      "paid_inference_launched": True, "provider_requests": 1,
                      "leakage_audit": {"cargo_registry_refs": {"react": 3}}}
            packet = make_packet()
            packet["integrity"]["required_controls"] = ["calibration"]
            receipt = self._collect(root, packet=packet, result=result,
                                    skip_packet_schema=True)
        self.assertEqual(receipt["evaluation_mode"], "local",
                         "a FAIL canonical control must prevent 'controlled'")
        self.assertEqual(receipt["integrity"]["controls"]["leakage_audit"], "FAIL")

    def test_unknown_canonical_control_cannot_claim_controlled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            packet = make_packet()
            packet["integrity"]["required_controls"] = ["calibration"]
            receipt = self._collect(root, packet=packet,
                                    skip_packet_schema=True)
        # a03-shaped: no leakage_audit recorded -> UNKNOWN.
        self.assertEqual(receipt["integrity"]["controls"]["leakage_audit"], "UNKNOWN")
        self.assertEqual(receipt["evaluation_mode"], "local")

    def test_packet_schema_rejects_subset_and_empty_required_controls(self):
        for bad in (["calibration"], []):
            packet = make_packet()
            packet["integrity"]["required_controls"] = bad
            errors = lc.validate_against(lc.PACKET_SCHEMA, packet)
            self.assertTrue(errors, f"subset/empty required_controls accepted: {bad!r}")

    def test_receipt_schema_rejects_subset_required_controls(self):
        receipt = make_receipt()
        receipt["integrity"]["required_controls"] = ["calibration"]
        errors = lc.validate_against(lc.RECEIPT_SCHEMA, receipt)
        self.assertTrue(errors, "subset required_controls accepted by receipt schema")

    def test_full_controls_claim_controlled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            packet = make_full_control_packet(root)
            packet["integrity"]["max_provider_requests"] = 1
            result = full_control_result(packet)
            # Synthetic controller observations, not a claim of live sandbox validation.
            isolation = {"image_id": packet["identities"]["image_id"], "privileged": False,
                         "effective_uid": 1000, "mounts": ["/work"],
                         "registry_hidden": True, "egress_fail_closed": True}
            result["arms"]["react"]["isolation_observed"] = isolation
            result["spend_observed"] = {"provider_requests": 1, "complete": True}
            jpath = root / "react" / "worktree" / "journal.jsonl"
            jpath.parent.mkdir(parents=True)
            jpath.write_text(JOURNAL_LINE)
            receipt = self._collect(root, packet=packet, result=result)
            self.assertEqual(receipt["evaluation_mode"], "controlled")
            self.assertEqual(receipt["integrity"]["controls"], all_pass())
            self.assertEqual(lc.validate_against(lc.RECEIPT_SCHEMA, receipt), [])

            for key, value, expected in (
                ("privileged", True, "FAIL"), ("effective_uid", 0, "FAIL"),
                ("mounts", ["/work", "/private"], "FAIL"),
                ("registry_hidden", False, "FAIL"), ("egress_fail_closed", False, "FAIL"),
                ("egress_fail_closed", None, "UNKNOWN"), ("verdict", "FAIL", "FAIL"),
            ):
                with self.subTest(isolation=key, value=value):
                    bad = copy.deepcopy(result)
                    bad["arms"]["react"]["isolation_observed"][key] = value
                    receipt = self._collect(root, packet=packet, result=bad)
                    self.assertEqual(receipt["integrity"]["controls"],
                                     all_pass() | {"isolation": expected})
                    self.assertEqual(receipt["evaluation_mode"], "local")

            for observation, limit, expected in (
                (None, 1, "UNKNOWN"),
                ({"provider_requests": 2, "complete": False}, 1, "FAIL"),
                ({"provider_requests": 1, "complete": False}, 1, "UNKNOWN"),
                ({"provider_requests": True, "complete": True}, 1, "UNKNOWN"),
                ({"provider_requests": 1, "complete": True}, None, "UNKNOWN"),
                ({"provider_requests": 1, "complete": True, "verdict": "FAIL"}, 1, "FAIL"),
            ):
                with self.subTest(spend=observation, limit=limit):
                    bad_packet = copy.deepcopy(packet)
                    if limit is None:
                        bad_packet["integrity"].pop("max_provider_requests")
                    receipt = self._collect(root, packet=bad_packet,
                                            result={**result, "spend_observed": observation})
                    self.assertEqual(receipt["integrity"]["controls"],
                                     all_pass() | {"spend_boundary": expected})
                    self.assertEqual(receipt["evaluation_mode"], "local")

            sibling_only = copy.deepcopy(result)
            sibling_only["arms"]["other"] = {"isolation_observed": isolation}
            del sibling_only["arms"]["react"]["isolation_observed"]
            receipt = self._collect(root, packet=packet, result=sibling_only)
            self.assertEqual(receipt["integrity"]["controls"], all_pass() | {"isolation": "UNKNOWN"})
            self.assertEqual(receipt["evaluation_mode"], "local")

    def test_journal_from_receipt_path_discovers_external_journal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            external = root / "runs" / "journal.jsonl"
            external.parent.mkdir(parents=True)
            external.write_text(JOURNAL_LINE)
            packet = make_full_control_packet(root)
            result = full_control_result(packet, stdout_receipt={
                "verdict": "COMPLETE", "journal_path": str(external),
                "journal_durable": True, "journal_write_failures": 0,
                "journal_warning": None, "used_budget": {}})
            receipt = self._collect(root, packet=packet, result=result)
        self.assertEqual(receipt["integrity"]["controls"]["journal_evidence"], "PASS")
        self.assertEqual(receipt["cost"]["prompt_tokens"], 7,
                         "journal bytes must come from the receipt-identified path")
        self.assertEqual(receipt["evaluation_mode"], "local")

    def test_missing_journal_evidence_is_not_controlled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            packet = make_full_control_packet(root)
            result = full_control_result(packet, stdout_receipt={
                "verdict": "COMPLETE", "journal_path": str(root / "absent.jsonl"),
                "used_budget": {}})
            receipt = self._collect(root, packet=packet, result=result)
        self.assertEqual(receipt["integrity"]["controls"]["journal_evidence"], "FAIL")
        self.assertEqual(receipt["evaluation_mode"], "local",
                         "missing journal evidence must not qualify as controlled")

    def test_legacy_journal_path_fallback_still_works(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            jpath = root / "react" / "worktree" / "journal.jsonl"
            jpath.parent.mkdir(parents=True)
            jpath.write_text(JOURNAL_LINE)
            packet = make_full_control_packet(root)
            result = full_control_result(packet)
            receipt = self._collect(root, packet=packet, result=result)
        self.assertEqual(receipt["integrity"]["controls"]["journal_evidence"], "PASS")

    def test_d2_declared_missing_journal_never_falls_back_to_legacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for legacy in (root / "journal.jsonl", root / "react" / "worktree" / "journal.jsonl"):
                legacy.parent.mkdir(parents=True, exist_ok=True)
                legacy.write_text(JOURNAL_LINE)
            packet = make_full_control_packet(root)
            result = full_control_result(packet, stdout_receipt={
                "verdict": "COMPLETE",
                "journal_path": str(root / "missing-declared.jsonl"),
                "journal_durable": True,
                "journal_write_failures": 0,
                "journal_warning": None,
                "used_budget": {},
            })
            receipt = self._collect(root, packet=packet, result=result)
        self.assertEqual(receipt["integrity"]["controls"]["journal_evidence"], "FAIL")
        self.assertEqual(receipt["evaluation_mode"], "local")
        self.assertIsNone(receipt["cost"]["prompt_tokens"],
                          "declared-missing journal must never read legacy tokens")

    def test_d2_declared_empty_journal_path_fails_closed_despite_legacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            legacy = root / "react" / "worktree" / "journal.jsonl"
            legacy.parent.mkdir(parents=True, exist_ok=True)
            legacy.write_text(JOURNAL_LINE)
            packet = make_full_control_packet(root)
            result = full_control_result(packet, stdout_receipt={
                "verdict": "INCOMPLETE",
                "journal_path": "",
                "journal_durable": False,
                "journal_write_failures": 1,
                "journal_warning": "refusing to overwrite existing journal",
                "used_budget": {},
            })
            receipt = self._collect(root, packet=packet, result=result)
        self.assertEqual(receipt["integrity"]["controls"]["journal_evidence"], "FAIL")
        self.assertEqual(receipt["evaluation_mode"], "local")

    def test_d3_multi_arm_reconciliation_isolates_arm_journals(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # Decoy root journal that must never be attributed to any named arm.
            (root / "journal.jsonl").write_text(
                json.dumps(make_journal_entry(prompt_tokens=999, completion_tokens=1)) + "\n"
            )
            ja = root / "arm_a" / "worktree" / "journal.jsonl"
            ja.parent.mkdir(parents=True)
            ja.write_text(
                json.dumps(make_journal_entry(prompt_tokens=11, completion_tokens=2)) + "\n"
            )
            jb = root / "arm_b" / "worktree" / "journal.jsonl"
            jb.parent.mkdir(parents=True)
            jb.write_text(
                json.dumps(make_journal_entry(prompt_tokens=29, completion_tokens=3)) + "\n"
            )
            packet_a = make_full_control_packet(root)
            packet_a["arm"] = "arm_a"
            packet_b = make_full_control_packet(root)
            packet_b["arm"] = "arm_b"
            packet_c = make_full_control_packet(root)
            packet_c["arm"] = "arm_c"
            result = {
                "arms": {
                    "arm_a": {"host_verdict": "COMPLETE", "hidden_passed": True},
                    "arm_b": {"host_verdict": "COMPLETE", "hidden_passed": True},
                    "arm_c": {"host_verdict": "COMPLETE", "hidden_passed": True},
                },
                "paid_inference_launched": True,
                "provider_requests": 1,
                "image_id": packet_a["identities"]["image_id"],
                "leakage_audit": {
                    "cargo_registry_refs": {"arm_a": 0, "arm_b": 0, "arm_c": 0},
                    "bytes_1_12_1_refs": {"arm_a": 0, "arm_b": 0, "arm_c": 0},
                    "permission_denied": {"arm_a": 0, "arm_b": 0, "arm_c": 0},
                },
            }
            rec_a = self._collect(root, arm="arm_a", packet=packet_a, result=result)
            rec_b = self._collect(root, arm="arm_b", packet=packet_b, result=result)
            rec_c = self._collect(root, arm="arm_c", packet=packet_c, result=result)
        self.assertEqual(rec_a["cost"]["prompt_tokens"], 11)
        self.assertEqual(rec_b["cost"]["prompt_tokens"], 29)
        self.assertEqual(rec_a["integrity"]["controls"]["journal_evidence"], "PASS")
        self.assertEqual(rec_b["integrity"]["controls"]["journal_evidence"], "PASS")
        self.assertIsNone(rec_c["cost"]["prompt_tokens"],
                          "arm without its own journal must not read root or sibling journal")
        self.assertEqual(rec_c["integrity"]["controls"]["journal_evidence"], "UNKNOWN")
        self.assertEqual(rec_c["evaluation_mode"], "local")

    def test_d4_corrupt_trailing_garbage_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            jpath = root / "runs" / "corrupt.jsonl"
            jpath.parent.mkdir(parents=True)
            jpath.write_text(JOURNAL_LINE + "{broken json\n")
            packet = make_full_control_packet(root)
            result = full_control_result(packet, stdout_receipt={
                "verdict": "COMPLETE", "journal_path": str(jpath),
                "journal_durable": True, "journal_write_failures": 0,
                "journal_warning": None, "used_budget": {},
            })
            receipt = self._collect(root, packet=packet, result=result)
        self.assertEqual(receipt["integrity"]["controls"]["journal_evidence"], "FAIL")
        self.assertEqual(receipt["evaluation_mode"], "local")

    def test_d4_blank_line_and_seq_gap_and_missing_fields_fail_closed(self):
        bad_cases = (
            ("blank_line", JOURNAL_LINE + "\n"),
            ("seq_gap", json.dumps(make_journal_entry(seq=1)) + "\n" + json.dumps(make_journal_entry(seq=3)) + "\n"),
            ("missing_fields", json.dumps({"kind": "MODEL", "prompt_tokens": 7, "completion_tokens": 3, "payload": {}}) + "\n"),
        )
        for label, content in bad_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                jpath = root / "runs" / f"{label}.jsonl"
                jpath.parent.mkdir(parents=True)
                jpath.write_text(content)
                packet = make_full_control_packet(root)
                result = full_control_result(packet, stdout_receipt={
                    "verdict": "COMPLETE", "journal_path": str(jpath),
                    "journal_durable": True, "journal_write_failures": 0,
                    "journal_warning": None, "used_budget": {},
                })
                receipt = self._collect(root, packet=packet, result=result)
                self.assertEqual(receipt["integrity"]["controls"]["journal_evidence"], "FAIL", label)
                self.assertEqual(receipt["evaluation_mode"], "local", label)

    def test_d4_non_durable_receipt_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            jpath = root / "runs" / "valid.jsonl"
            jpath.parent.mkdir(parents=True)
            jpath.write_text(JOURNAL_LINE)
            packet = make_full_control_packet(root)
            result = full_control_result(packet, stdout_receipt={
                "verdict": "INCOMPLETE",
                "journal_path": str(jpath),
                "journal_durable": False,
                "journal_write_failures": 1,
                "journal_warning": "disk write failed",
                "used_budget": {},
            })
            receipt = self._collect(root, packet=packet, result=result)
        self.assertEqual(receipt["integrity"]["controls"]["journal_evidence"], "FAIL")
        self.assertEqual(receipt["evaluation_mode"], "local")

    def test_d5_missing_journal_blocks_without_allow_local_and_degrades_with_allow_local(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            packet_a = make_full_control_packet(root)
            packet_a["arm"] = "arm_a"
            packet_b = make_full_control_packet(root)
            packet_b["arm"] = "arm_b"
            result = {
                "arms": {
                    "arm_a": {"host_verdict": "COMPLETE", "hidden_passed": True},
                    "arm_b": {"host_verdict": "COMPLETE", "hidden_passed": True},
                },
                "paid_inference_launched": True,
                "provider_requests": 1,
                "image_id": packet_a["identities"]["image_id"],
                "leakage_audit": {
                    "cargo_registry_refs": {"arm_a": 0, "arm_b": 0},
                    "bytes_1_12_1_refs": {"arm_a": 0, "arm_b": 0},
                    "permission_denied": {"arm_a": 0, "arm_b": 0},
                },
            }
            rec_a = self._collect(root, arm="arm_a", packet=packet_a, result=result)
            rec_b = self._collect(root, arm="arm_b", packet=packet_b, result=result)
        self.assertEqual(rec_a["integrity"]["controls"]["journal_evidence"], "UNKNOWN")
        self.assertEqual(rec_a["evaluation_mode"], "local")
        self.assertIn("integrity.controls.journal_evidence", rec_a["unknowns"])

        blocked = compare(rec_a, rec_b, allow_local=False)
        self.assertEqual(blocked["verdict"], "NOT_COMPARABLE")
        self.assertEqual(blocked["evidence_status"], "DEGRADED")

        degraded = compare(rec_a, rec_b, allow_local=True)
        self.assertEqual(degraded["verdict"], "COMPARABLE")
        self.assertEqual(degraded["mode"], "local")
        self.assertEqual(degraded["evidence_status"], "DEGRADED")
        self.assertEqual(degraded["integrity"]["evidence_status"], "DEGRADED")
        self.assertTrue(degraded["integrity"]["degraded_reasons"])
        self.assertTrue(
            any("journal_evidence" in r for r in degraded["integrity"]["degraded_reasons"])
        )
        self.assertTrue(any("journal_evidence" in u for u in degraded["unknowns"]))

    def test_d5_failed_journal_still_blocked_even_with_allow_local(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            packet = make_full_control_packet(root)
            result = full_control_result(packet, stdout_receipt={
                "verdict": "COMPLETE",
                "journal_path": str(root / "missing-declared.jsonl"),
                "used_budget": {},
            })
            rec_a = self._collect(root, packet=packet, result=result)
            rec_b = make_receipt(arm="b", mode="local")
        rep = compare(rec_a, rec_b, allow_local=True)
        self.assertEqual(rep["verdict"], "NOT_COMPARABLE")
        self.assertTrue(any("journal_evidence is 'FAIL'" in e for e in rep["errors"]))

    def test_d6_interrupted_run_discovers_verified_identity_and_rejects_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            wt = root / "compare-run-react" / "worktree"
            wt.mkdir(parents=True)
            # Decoy legacy file that must NEVER be read when run_id is present.
            (wt / "journal.jsonl").write_text(
                json.dumps(make_journal_entry(prompt_tokens=999, completion_tokens=1)) + "\n"
            )
            run_dir = wt.parent / "worktree.vb-agent" / "runs" / "run_d6_ok"
            run_dir.mkdir(parents=True)
            real_journal = run_dir / "journal.jsonl"
            real_journal.write_text(
                json.dumps(make_journal_entry(prompt_tokens=42, completion_tokens=5)) + "\n"
            )
            packet = make_full_control_packet(root)
            (run_dir / "run-identity.json").write_text(json.dumps({
                "schema_version": "1",
                "run_id": "run_d6_ok",
                "task_id": packet["task"]["task_id"],
                "worktree": str(wt),
                "worktree_canonical": str(wt.resolve()),
                "journal_path": str(real_journal),
            }))
            result_ok = {
                "results": {
                    "react": {
                        "hidden": {"passed": True},
                        "agent": {
                            "argv": ["vb-agent", "--run-id", "run_d6_ok"],
                            "stdout": "",
                            "stderr": "vb-agent-run: " + json.dumps({
                                "run_id": "run_d6_ok",
                                "task_id": packet["task"]["task_id"],
                            }) + "\n",
                            "wall_s": 5.0,
                        },
                    }
                },
                "paid_inference_launched": True,
                "provider_requests": 1,
                "image_id": packet["identities"]["image_id"],
                "leakage_audit": {
                    "cargo_registry_refs": {"react": 0},
                    "bytes_1_12_1_refs": {"react": 0},
                    "permission_denied": {"react": 0},
                },
            }
            rec_ok = self._collect(root, packet=packet, result=result_ok)
            self.assertEqual(rec_ok["integrity"]["controls"]["journal_evidence"], "PASS")
            self.assertEqual(rec_ok["cost"]["prompt_tokens"], 42)

            # Tamper run-identity worktree -> must fail closed, never attribute decoy or real journal.
            (run_dir / "run-identity.json").write_text(json.dumps({
                "schema_version": "1",
                "run_id": "run_d6_ok",
                "task_id": packet["task"]["task_id"],
                "worktree": str(root / "other-wt"),
                "journal_path": str(real_journal),
            }))
            rec_bad = self._collect(root, packet=packet, result=result_ok)
            self.assertEqual(rec_bad["integrity"]["controls"]["journal_evidence"], "FAIL")
            self.assertEqual(rec_bad["evaluation_mode"], "local")
            self.assertIsNone(rec_bad["cost"]["prompt_tokens"])

    def test_freeze_readback_fail_blocks_controlled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            contract = pathlib.Path(root) / "contract.txt"
            contract.write_text("contract\n")
            packet = make_packet(integrity={
                "isolation_image": "iso", "network_policy": "fail-closed",
                "mount_allowlist": [], "calibration": {"verdict": "PASS"},
                "required_controls": list(CONTROL_KEYS),
                "spend_authorization": "test authorization"})
            packet["identities"]["paths"] = {"contract": str(contract)}
            packet["identities"]["contract_sha256"] = "0" * 64  # mismatch
            result = {"arms": {"react": {"host_verdict": "COMPLETE",
                                         "hidden_passed": True,
                                         "journal": {"prompt_tokens": 1}}},
                      "paid_inference_launched": True, "provider_requests": 1,
                      "image_id": packet["identities"]["image_id"],
                      "leakage_audit": {
                          "cargo_registry_refs": {"react": 0},
                          "bytes_1_12_1_refs": {"react": 0},
                          "permission_denied": {"react": 0}}}
            receipt = self._collect(root, packet=packet, result=result)
        self.assertEqual(receipt["integrity"]["controls"]["freeze_readback"], "FAIL")
        self.assertEqual(receipt["evaluation_mode"], "local")

    def test_collect_receipt_arm_mismatch_precedes_result_lookup(self):
        # The arm check must fire even when no result JSON exists; otherwise the
        # assertion passes via an unrelated missing-result error.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            packet = write_json(root / "p.json", make_packet(arm="react"))
            args = SimpleNamespace(packet=str(packet), run_dir=tmp,
                                   arm="codex_loop", result=None, journal=None)
            with self.assertRaises(lc.ContractError) as ctx:
                lc.collect_receipt(args)
        self.assertIn("codex_loop", str(ctx.exception))
        self.assertNotIn("no result JSON", str(ctx.exception))


# ---------------------------------------------------------------------------
# C10e - arm/plugin identity (a04 Finding 4.2, 4.3)
# ---------------------------------------------------------------------------

class ArmIdentityTests(unittest.TestCase):
    def _plugin_dir(self, root, plugin_id):
        d = pathlib.Path(root) / plugin_id
        d.mkdir(parents=True, exist_ok=True)
        (d / "plugin.json").write_text(json.dumps({
            "id": plugin_id, "version": "1", "protocol_version": "1",
            "roles": ["loop"], "backend": "subprocess",
            "entry": {"command": ["python3", "loop.py"]},
        }))
        return d

    def test_build_and_collect_multifile_freeze_through_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            contract = write_json(root / "contract.json", {
                "task_id": "t", "test_command": ["test"],
                "max_budget": {"max_steps": 1, "max_wall_seconds": 1.0,
                               "max_tool_seconds": 1.0, "max_output_tokens": 1},
            })
            plugin_dir = self._plugin_dir(root, "test-loop")
            code = {}
            for name in ("loop.py", "helper.py"):
                path = plugin_dir / name
                path.write_text(name + "\n")
                code[name] = lc.sha256_file(path)
            fixture = make_full_control_packet(root)
            paths = fixture["identities"]["paths"]
            freeze_path = write_json(root / "freeze.json", {
                "image": {"vb_agent_binary_sha256": fixture["host"]["binary_sha256"],
                          "image_id": fixture["identities"]["image_id"], "tag": "iso"},
                "contract": {"path": str(contract), "sha256": lc.sha256_file(contract)},
                "runner": {"path": paths["runner"], "sha256": fixture["identities"]["runner_sha256"]},
                "hidden_tests": {"path": paths["hidden_test"],
                                 "sha256": fixture["evaluator"]["hidden_test_sha256"]},
                "plugin": {"path": str(plugin_dir), "code_files": code,
                           "plugin_json_sha256": lc.sha256_file(plugin_dir / "plugin.json")},
            })
            packet_path, receipt_path = root / "packet.json", root / "receipt.json"
            built = run_cli(["build-packet", "--freeze", str(freeze_path), "--contract", str(contract),
                             "--arm", "test-loop", "--output", str(packet_path),
                             "--spend-authorization", "fixture", "--max-provider-requests", "0",
                             "--required-controls", *CONTROL_KEYS])
            self.assertEqual(built.returncode, 0, built.stderr)
            packet = lc.load_json(packet_path)
            self.assertEqual(packet["integrity"]["max_provider_requests"], 0)
            self.assertEqual(packet["loop"]["code_sha256"], [code[name] for name in sorted(code)])
            write_json(root / "result.json", {"arms": {"test-loop": {"hidden_passed": True}}})
            collected = run_cli(["evaluation-receipt", "--packet", str(packet_path),
                                 "--run-dir", str(root), "--output", str(receipt_path)])
            self.assertEqual(collected.returncode, 0, collected.stderr)
            receipt = lc.load_json(receipt_path)
            self.assertEqual(receipt["integrity"]["controls"]["freeze_readback"], "PASS")
            self.assertEqual(receipt["evaluation_mode"], "local")

    def test_explicit_plugin_must_match_arm(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            d = self._plugin_dir(root, "codex-loop")
            freeze = {"plugins": {"codex-loop": {"path": str(d)}}}
            plugin, info = lc._resolve_plugin(freeze, "react", str(d / "plugin.json"))
        self.assertIsNone(plugin, "--plugin with a mismatched arm must not bind")
        self.assertIsNone(info)

    def test_unknown_arm_is_not_react_default(self):
        # The freeze declares a plugin set; an unmatched arm must still fail
        # closed rather than silently binding the built-in "react" loop.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            freeze = write_json(root / "freeze.json", {
                "image": {"vb_agent_binary_sha256": "c" * 64,
                          "image_id": "sha256:" + "1" * 64, "tag": "iso"},
                "contract": {"sha256": "a" * 64},
                "runner": {"sha256": "e" * 64},
                "hidden_tests": {"path": "h", "sha256": "b" * 64},
                "plugins": {"pev_fsm": {"path": "/nonexistent"}},
            })
            contract = write_json(root / "contract.json", {
                "task_id": "t", "scope_paths": [],
                "max_budget": {"max_steps": 1, "max_wall_seconds": 1.0,
                               "max_tool_seconds": 1.0, "max_output_tokens": 1},
            })
            args = SimpleNamespace(
                freeze=str(freeze), contract=str(contract), plugin=None,
                arm="codex_loop", output=str(root / "out.json"),
                baseline_commit=None, baseline_tree=None,
                task_base_commit=None, task_base_tree=None,
                provider=None, model=None, wire_api=None, endpoint=None,
                policy=None, context_budget=None, protocol_version="1",
                required_controls=list(CONTROL_KEYS), spend_authorization=None,
            )
            with self.assertRaises(lc.ContractError) as ctx:
                lc.build_packet(args)
        self.assertIn("codex_loop", str(ctx.exception))
        self.assertFalse(str(ctx.exception).startswith("freeze."),
                         f"expected an arm-binding error, got: {ctx.exception}")

    def test_unknown_arm_fails_closed_for_every_freeze_shape(self):
        # C11 F1: multi-plugin, singular-plugin, and plugin-less freezes must
        # all reject an unmatched non-react arm.
        shapes = (
            {"plugins": {"pev_fsm": {"path": "/nonexistent"},
                         "codex-loop": {"path": "/nonexistent"}}},
            {"plugin": {"path": "/nonexistent"}},
            {},
        )
        for extra in shapes:
            with self.subTest(freeze=extra), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                freeze_obj = {
                    "image": {"vb_agent_binary_sha256": "c" * 64,
                              "image_id": "sha256:" + "1" * 64, "tag": "iso"},
                    "contract": {"sha256": "a" * 64},
                    "runner": {"sha256": "e" * 64},
                    "hidden_tests": {"path": "h", "sha256": "b" * 64},
                }
                freeze_obj.update(extra)
                freeze = write_json(root / "freeze.json", freeze_obj)
                contract = write_json(root / "contract.json", {
                    "task_id": "t", "scope_paths": [],
                    "max_budget": {"max_steps": 1, "max_wall_seconds": 1.0,
                                   "max_tool_seconds": 1.0, "max_output_tokens": 1},
                })
                args = SimpleNamespace(
                    freeze=str(freeze), contract=str(contract), plugin=None,
                    arm="typo_loop", output=str(root / "out.json"),
                    baseline_commit=None, baseline_tree=None,
                    task_base_commit=None, task_base_tree=None,
                    provider=None, model=None, wire_api=None, endpoint=None,
                    policy=None, context_budget=None, protocol_version="1",
                    required_controls=list(CONTROL_KEYS), spend_authorization=None,
                )
                with self.assertRaises(lc.ContractError):
                    lc.build_packet(args)
                self.assertFalse((root / "out.json").exists(),
                                 "no packet may be written for an unknown arm")

    def test_mismatched_explicit_plugin_fails_closed(self):
        # C11 F1: --plugin with a mismatched id must not fall back to react.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            d = self._plugin_dir(root, "codex-loop")
            freeze = write_json(root / "freeze.json", {
                "image": {"vb_agent_binary_sha256": "c" * 64,
                          "image_id": "sha256:" + "1" * 64, "tag": "iso"},
                "contract": {"sha256": "a" * 64},
                "runner": {"sha256": "e" * 64},
                "hidden_tests": {"path": "h", "sha256": "b" * 64},
                "plugins": {"codex-loop": {"path": str(d)}},
            })
            contract = write_json(root / "contract.json", {
                "task_id": "t", "scope_paths": [],
                "max_budget": {"max_steps": 1, "max_wall_seconds": 1.0,
                               "max_tool_seconds": 1.0, "max_output_tokens": 1},
            })
            args = SimpleNamespace(
                freeze=str(freeze), contract=str(contract),
                plugin=str(d / "plugin.json"), arm="typo_loop",
                output=str(root / "out.json"),
                baseline_commit=None, baseline_tree=None,
                task_base_commit=None, task_base_tree=None,
                provider=None, model=None, wire_api=None, endpoint=None,
                policy=None, context_budget=None, protocol_version="1",
                required_controls=list(CONTROL_KEYS), spend_authorization=None,
            )
            with self.assertRaises(lc.ContractError):
                lc.build_packet(args)

    def test_react_arm_still_builds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            freeze = write_json(root / "freeze.json", {
                "image": {"vb_agent_binary_sha256": "c" * 64,
                          "image_id": "sha256:" + "1" * 64, "tag": "iso"},
                "contract": {"sha256": "a" * 64},
                "runner": {"sha256": "e" * 64},
                "hidden_tests": {"path": "h", "sha256": "b" * 64},
            })
            contract = write_json(root / "contract.json", {
                "task_id": "t", "scope_paths": [],
                "max_budget": {"max_steps": 1, "max_wall_seconds": 1.0,
                               "max_tool_seconds": 1.0, "max_output_tokens": 1},
            })
            args = SimpleNamespace(
                freeze=str(freeze), contract=str(contract), plugin=None,
                arm="react", output=str(root / "out.json"),
                baseline_commit=None, baseline_tree=None,
                task_base_commit=None, task_base_tree=None,
                provider=None, model=None, wire_api=None, endpoint=None,
                policy=None, context_budget=None, protocol_version="1",
                required_controls=list(CONTROL_KEYS), spend_authorization=None,
            )
            packet = lc.build_packet(args)
        self.assertEqual(packet["loop"]["id"], "react")

    def test_react_arm_with_mismatched_plugin_fails_closed(self):
        # C12 R3.4: --arm react with a mismatched --plugin must fail closed
        # rather than silently building built-in react.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            d = self._plugin_dir(root, "codex-loop")
            freeze = write_json(root / "freeze.json", {
                "image": {"vb_agent_binary_sha256": "c" * 64,
                          "image_id": "sha256:" + "1" * 64, "tag": "iso"},
                "contract": {"sha256": "a" * 64},
                "runner": {"sha256": "e" * 64},
                "hidden_tests": {"path": "h", "sha256": "b" * 64},
            })
            contract = write_json(root / "contract.json", {
                "task_id": "t", "scope_paths": [],
                "max_budget": {"max_steps": 1, "max_wall_seconds": 1.0,
                               "max_tool_seconds": 1.0, "max_output_tokens": 1},
            })
            args = SimpleNamespace(
                freeze=str(freeze), contract=str(contract),
                plugin=str(d / "plugin.json"), arm="react",
                output=str(root / "out.json"),
                baseline_commit=None, baseline_tree=None,
                task_base_commit=None, task_base_tree=None,
                provider=None, model=None, wire_api=None, endpoint=None,
                policy=None, context_budget=None, protocol_version="1",
                required_controls=list(CONTROL_KEYS), spend_authorization=None,
            )
            with self.assertRaises(lc.ContractError) as ctx:
                lc.build_packet(args)
            self.assertIn("react", str(ctx.exception))
            self.assertFalse((root / "out.json").exists(),
                             "no packet may be written for a mismatched --plugin")

    def test_react_arm_with_matched_plugin_binds(self):
        # C12 R3.4: --arm react with a matching --plugin binds that plugin.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            d = self._plugin_dir(root, "react")
            freeze = write_json(root / "freeze.json", {
                "image": {"vb_agent_binary_sha256": "c" * 64,
                          "image_id": "sha256:" + "1" * 64, "tag": "iso"},
                "contract": {"sha256": "a" * 64},
                "runner": {"sha256": "e" * 64},
                "hidden_tests": {"path": "h", "sha256": "b" * 64},
            })
            contract = write_json(root / "contract.json", {
                "task_id": "t", "scope_paths": [],
                "max_budget": {"max_steps": 1, "max_wall_seconds": 1.0,
                               "max_tool_seconds": 1.0, "max_output_tokens": 1},
            })
            args = SimpleNamespace(
                freeze=str(freeze), contract=str(contract),
                plugin=str(d / "plugin.json"), arm="react",
                output=str(root / "out.json"),
                baseline_commit=None, baseline_tree=None,
                task_base_commit=None, task_base_tree=None,
                provider=None, model=None, wire_api=None, endpoint=None,
                policy=None, context_budget=None, protocol_version="1",
                required_controls=list(CONTROL_KEYS), spend_authorization=None,
            )
            packet = lc.build_packet(args)
        self.assertEqual(packet["loop"]["id"], "react")
        self.assertEqual(packet["loop"]["entry_command"], ["python3", "loop.py"])
        self.assertIn("plugin_manifest", packet["identities"]["paths"])


# ---------------------------------------------------------------------------
# C10f - comparator consistency (a04 Finding 3 / M6)
# ---------------------------------------------------------------------------

class ComparatorConsistencyTests(unittest.TestCase):
    def test_host_condition_false_on_runner_diff(self):
        a = make_receipt(arm="a", runner_sha256="e" * 64)
        b = make_receipt(arm="b", runner_sha256="f" * 64)
        rep = compare(a, b)
        self.assertEqual(rep["verdict"], "NOT_COMPARABLE")
        self.assertFalse(rep["conditions"]["host"]["comparable"],
                         "differing runner_sha256 must make host not comparable")

    def test_host_condition_false_on_baseline_diff(self):
        a = make_receipt(arm="a", baseline_commit="b" * 40)
        b = make_receipt(arm="b", baseline_commit="c" * 40)
        rep = compare(a, b)
        self.assertEqual(rep["verdict"], "NOT_COMPARABLE")
        self.assertFalse(rep["conditions"]["host"]["comparable"])

    def test_task_condition_false_on_base_tree_diff(self):
        a = make_receipt(arm="a", base_tree="t" * 40)
        b = make_receipt(arm="b", base_tree="u" * 40)
        rep = compare(a, b)
        self.assertEqual(rep["verdict"], "NOT_COMPARABLE")
        self.assertFalse(rep["conditions"]["task"]["comparable"])

    def test_evaluator_condition_false_when_not_independent(self):
        # C11 F2: any non-independent evaluator makes the dimension
        # incomparable, including the dual-False case.
        for a_ind, b_ind in ((False, True), (True, False), (False, False)):
            with self.subTest(a=a_ind, b=b_ind):
                a = make_receipt(arm="a", evaluator_independent=a_ind)
                b = make_receipt(arm="b", evaluator_independent=b_ind)
                rep = compare(a, b)
                self.assertEqual(rep["verdict"], "NOT_COMPARABLE")
                self.assertFalse(
                    rep["conditions"]["evaluator"]["comparable"],
                    "non-independent evaluator must make evaluator not comparable",
                )

    def test_correctness_row_false_on_no_tests(self):
        a = make_receipt(arm="a", hidden_verdict="NO_TESTS")
        b = make_receipt(arm="b")
        rep = compare(a, b)
        self.assertEqual(rep["verdict"], "NOT_COMPARABLE")
        self.assertFalse(rep["rows"]["correctness"]["comparable"],
                         "NO_TESTS must make correctness not comparable")

    def test_condition_comparable_true_when_supporting_field_null(self):
        # Dual-null optional supporting evidence is symmetric: the dimension is
        # not a hard incompatibility and the gap is reported in unknowns.
        a = make_receipt(arm="a", image_id=None)
        b = make_receipt(arm="b", image_id=None)
        rep = compare(a, b)
        self.assertTrue(rep["conditions"]["host"]["comparable"])
        self.assertTrue(any("image_id is null in A and B" in u
                            for u in rep["unknowns"]))

    def test_condition_comparable_false_on_dual_null_essential(self):
        # C11 F2: dual-null essential evidence must not report comparable.
        for field in ("provider", "model", "wire_api", "endpoint", "policy",
                      "context_budget"):
            with self.subTest(field=field):
                model = {"provider": "openai", "model": "m", "wire_api": "responses",
                         "endpoint": "e", "policy": "shell", "context_budget": 1}
                model[field] = None
                a = make_receipt(arm="a", model=model)
                b = make_receipt(arm="b", model=model)
                rep = compare(a, b)
                self.assertEqual(rep["verdict"], "NOT_COMPARABLE")
                self.assertFalse(rep["conditions"]["model"]["comparable"],
                                 f"dual-null essential model.{field} reported comparable")

    def test_condition_comparable_false_on_dual_null_budget(self):
        # The receipt schema rejects a null budget, so the comparator's own
        # essential-evidence defense is exercised with validation off.
        a = make_receipt(arm="a")
        b = make_receipt(arm="b")
        a["budget"] = dict(a["budget"], max_steps=None)
        b["budget"] = dict(b["budget"], max_steps=None)
        with tempfile.TemporaryDirectory() as tmp:
            pa = write_json(pathlib.Path(tmp) / "a.json", a)
            pb = write_json(pathlib.Path(tmp) / "b.json", b)
            args = SimpleNamespace(receipts=[str(pa), str(pb)], allow_local=False,
                                   require_same_packet=False,
                                   skip_schema_validation=True)
            rep = lc.compare_receipts(args)
        self.assertEqual(rep["verdict"], "NOT_COMPARABLE")
        self.assertFalse(rep["conditions"]["budget"]["comparable"])

    def test_condition_comparable_false_when_asymmetric_null(self):
        # Present in A, unknown in B: asymmetric evidence is a hard
        # incompatibility rejected by both conditions.<dim>.comparable and errors.
        a = make_receipt(arm="a", runner_sha256="e" * 64)
        b = make_receipt(arm="b", runner_sha256=None)
        rep = compare(a, b)
        self.assertEqual(rep["verdict"], "NOT_COMPARABLE")
        self.assertFalse(rep["conditions"]["host"]["comparable"])
        self.assertTrue(any("host.runner_sha256" in e for e in rep["errors"]))
        self.assertTrue(any("host.runner_sha256 is null in B" in u
                            for u in rep["unknowns"]))

    def test_asymmetric_null_optional_supporting_fields_fail_both_gates(self):
        # C12 R1/R4: every optional supporting field must agree across
        # conditions.<dim>.comparable and errors in both directions.
        cases = (
            ("host", "baseline_commit", "b" * 40),
            ("host", "baseline_tree", "c" * 40),
            ("host", "image_id", "sha256:" + "1" * 64),
            ("host", "isolation_image", "iso"),
            ("host", "runner_sha256", "e" * 64),
            ("task", "base_commit", "d" * 40),
            ("task", "base_tree", "f" * 40),
        )
        for dim, field, value in cases:
            for side, a_val, b_val in (("A_null", None, value), ("B_null", value, None)):
                for allow_local in (False, True):
                    with self.subTest(dim=dim, field=field, side=side, allow_local=allow_local):
                        a = make_receipt(arm="a", **{field: a_val})
                        b = make_receipt(arm="b", **{field: b_val})
                        rep = compare(a, b, allow_local=allow_local)
                        self.assertEqual(rep["verdict"], "NOT_COMPARABLE")
                        self.assertFalse(rep["conditions"][dim]["comparable"])
                        self.assertTrue(
                            any(f"{dim}.{field}" in e for e in rep["errors"]),
                            f"missing error for {dim}.{field}: {rep['errors']!r}",
                        )
                        null_label = "A" if a_val is None else "B"
                        self.assertTrue(
                            any(f"{dim}.{field} is null in {null_label}" in u
                                for u in rep["unknowns"]),
                            f"missing unknown for {dim}.{field}: {rep['unknowns']!r}",
                        )

    def test_dual_null_all_optional_supporting_fields_comparable(self):
        # Symmetric dual-null across all 7 optional supporting fields stays
        # COMPARABLE with comparable=True and unknowns recorded.
        nulls = dict(baseline_commit=None, baseline_tree=None, image_id=None,
                     isolation_image=None, runner_sha256=None,
                     base_commit=None, base_tree=None)
        a = make_receipt(arm="a", **nulls)
        b = make_receipt(arm="b", **nulls)
        rep = compare(a, b)
        self.assertEqual(rep["verdict"], "COMPARABLE")
        self.assertTrue(all(row["comparable"] for row in rep["conditions"].values()))
        for field in nulls:
            self.assertTrue(any(f"{field} is null in A and B" in u
                                for u in rep["unknowns"]))

    def test_dual_null_essential_host_task_evaluator_incomparable(self):
        # Re-confirm a06 F1 for non-model/non-budget essential condition keys.
        for dim, field in (
            ("host", "binary_sha256"),
            ("host", "protocol_version"),
            ("task", "contract_sha256"),
            ("evaluator", "hidden_test_sha256"),
        ):
            with self.subTest(dim=dim, field=field):
                a = make_receipt(arm="a")
                b = make_receipt(arm="b")
                a[dim] = dict(a[dim], **{field: None})
                b[dim] = dict(b[dim], **{field: None})
                with tempfile.TemporaryDirectory() as tmp:
                    pa = write_json(pathlib.Path(tmp) / "a.json", a)
                    pb = write_json(pathlib.Path(tmp) / "b.json", b)
                    args = SimpleNamespace(receipts=[str(pa), str(pb)], allow_local=False,
                                           require_same_packet=False,
                                           skip_schema_validation=True)
                    rep = lc.compare_receipts(args)
                self.assertEqual(rep["verdict"], "NOT_COMPARABLE")
                self.assertFalse(rep["conditions"][dim]["comparable"])
                self.assertTrue(any(f"{dim}.{field}" in e for e in rep["errors"]))

    def test_evaluation_mode_errors_reported_in_deviations(self):
        # C12 R3.5: evaluation-mode errors must appear in integrity.deviations.
        a_local = make_receipt(arm="a", mode="local",
                               controls={**all_pass(), "leakage_audit": "UNKNOWN"})
        b_local = make_receipt(arm="b", mode="local",
                               controls={**all_pass(), "leakage_audit": "UNKNOWN"})
        b_ctrl = make_receipt(arm="b", mode="controlled")

        for allow_local in (False, True):
            rep_mixed = compare(a_local, b_ctrl, allow_local=allow_local)
            self.assertEqual(rep_mixed["verdict"], "NOT_COMPARABLE")
            self.assertTrue(
                any("evaluation modes differ" in d
                    for d in rep_mixed["integrity"]["deviations"]),
                f"mixed mode missing from deviations: {rep_mixed['integrity']['deviations']!r}",
            )

        rep_local = compare(a_local, b_local, allow_local=False)
        self.assertEqual(rep_local["verdict"], "NOT_COMPARABLE")
        self.assertTrue(
            any("local evaluation cannot claim" in d
                for d in rep_local["integrity"]["deviations"]),
            f"local mode error missing from deviations: {rep_local['integrity']['deviations']!r}",
        )

    def test_required_controls_subset_reported_in_deviations(self):
        # The receipt schema rejects subset required_controls at admission, so
        # the comparator's own required_controls check is exercised directly.
        a = make_receipt(arm="a")
        b = make_receipt(arm="b")
        req_a = (a.get("integrity") or {}).get("required_controls")
        req_b = (b.get("integrity") or {}).get("required_controls")
        a["integrity"]["required_controls"] = ["calibration"]
        try:
            with self.assertRaises(lc.ContractError):
                # Admission rejects the subset before the comparator runs.
                compare(a, b)
            # Exercise the comparator's own check with schema validation off.
            with tempfile.TemporaryDirectory() as tmp:
                pa = write_json(pathlib.Path(tmp) / "a.json", a)
                pb = write_json(pathlib.Path(tmp) / "b.json", b)
                args = SimpleNamespace(receipts=[str(pa), str(pb)],
                                       allow_local=False, require_same_packet=False,
                                       skip_schema_validation=True)
                rep = lc.compare_receipts(args)
        finally:
            a["integrity"]["required_controls"] = req_a
            b["integrity"]["required_controls"] = req_b
        self.assertEqual(rep["verdict"], "NOT_COMPARABLE")
        self.assertTrue(any("required_controls" in d
                            for d in rep["integrity"]["deviations"]),
                        f"deviations omit required_controls: "
                        f"{rep['integrity']['deviations']!r}")

    def test_no_tests_reported_in_deviations(self):
        a = make_receipt(arm="a", hidden_verdict="NO_TESTS")
        b = make_receipt(arm="b")
        rep = compare(a, b)
        self.assertTrue(any("NO_TESTS" in d for d in rep["integrity"]["deviations"]),
                        f"deviations omit NO_TESTS: "
                        f"{rep['integrity']['deviations']!r}")

    def test_extra_fail_control_blocks(self):
        # additionalProperties permits extra control names; a FAIL in one of
        # them must still block.
        a = make_receipt(arm="a")
        b = make_receipt(arm="b")
        a["integrity"]["controls"]["network_policy"] = "FAIL"
        rep = compare(a, b, allow_local=True)
        self.assertEqual(rep["verdict"], "NOT_COMPARABLE")
        self.assertTrue(any("network_policy" in e for e in rep["errors"]))

    def test_matching_comparable_receipts_report_true(self):
        a = make_receipt(arm="a", baseline_commit="b" * 40, baseline_tree="c" * 40,
                         base_commit="d" * 40, base_tree="e" * 40)
        b = make_receipt(arm="b", baseline_commit="b" * 40, baseline_tree="c" * 40,
                         base_commit="d" * 40, base_tree="e" * 40)
        rep = compare(a, b)
        self.assertEqual(rep["verdict"], "COMPARABLE")
        self.assertTrue(all(row["comparable"] for row in rep["conditions"].values()))


# ---------------------------------------------------------------------------
# Original C1-C9 regressions (kept; hardened where they were tautological)
# ---------------------------------------------------------------------------

class IntegrityGateTests(unittest.TestCase):
    def test_allow_local_blocks_fail_control(self):
        a = make_receipt(arm="a", mode="local",
                         controls={**all_pass(), "leakage_audit": "FAIL"})
        b = make_receipt(arm="b", mode="local")
        rep = compare(a, b, allow_local=True)
        self.assertEqual(rep["verdict"], "NOT_COMPARABLE")
        self.assertTrue(any("leakage_audit" in e for e in rep["errors"]))

    def test_allow_local_allows_unknown_control(self):
        a = make_receipt(arm="a", mode="local",
                         controls={**all_pass(), "leakage_audit": "UNKNOWN"})
        b = make_receipt(arm="b", mode="local",
                         controls={**all_pass(), "leakage_audit": "UNKNOWN"})
        rep = compare(a, b, allow_local=True)
        self.assertEqual(rep["verdict"], "COMPARABLE")
        self.assertEqual(rep["mode"], "local")

    def test_subset_required_controls_still_blocks_fail(self):
        # Admission rejects a subset receipt; the comparator's own defense is
        # exercised with schema validation off.
        a = make_receipt(arm="a", controls={**all_pass(), "leakage_audit": "FAIL"})
        b = make_receipt(arm="b")
        a["integrity"]["required_controls"] = ["calibration"]
        with self.assertRaises(lc.ContractError):
            compare(a, b)
        with tempfile.TemporaryDirectory() as tmp:
            pa = write_json(pathlib.Path(tmp) / "a.json", a)
            pb = write_json(pathlib.Path(tmp) / "b.json", b)
            args = SimpleNamespace(receipts=[str(pa), str(pb)], allow_local=False,
                                   require_same_packet=False,
                                   skip_schema_validation=True)
            rep = lc.compare_receipts(args)
        self.assertEqual(rep["verdict"], "NOT_COMPARABLE")
        self.assertTrue(any("leakage_audit" in e for e in rep["errors"]))

    def test_claimed_controlled_with_unknown_control_blocked(self):
        a = make_receipt(arm="a", controls={**all_pass(), "leakage_audit": "UNKNOWN"})
        b = make_receipt(arm="b")
        for allow_local in (False, True):
            rep = compare(a, b, allow_local=allow_local)
            self.assertEqual(rep["verdict"], "NOT_COMPARABLE")
            self.assertTrue(any("evaluation_mode" in e for e in rep["errors"]))

    def test_mixed_modes_blocked(self):
        a = make_receipt(arm="a", mode="local",
                         controls={**all_pass(), "leakage_audit": "UNKNOWN"})
        b = make_receipt(arm="b", mode="controlled")
        rep = compare(a, b, allow_local=True)
        self.assertEqual(rep["verdict"], "NOT_COMPARABLE")

    def test_no_fail_upgrade_to_controlled(self):
        a = make_receipt(arm="a", mode="local",
                         controls={**all_pass(), "leakage_audit": "UNKNOWN"})
        b = make_receipt(arm="b", mode="local",
                         controls={**all_pass(), "leakage_audit": "UNKNOWN"})
        rep = compare(a, b, allow_local=True)
        self.assertEqual(rep["mode"], "local")


class ArmIsolationTests(unittest.TestCase):
    def test_find_journal_no_cross_arm_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "compare-run-a" / "worktree").mkdir(parents=True)
            (root / "compare-run-a" / "worktree" / "journal.jsonl").write_text("{}\n")
            self.assertIsNone(lc._find_journal(root, "b"))
            self.assertIsNotNone(lc._find_journal(root, "a"))

    def test_find_patch_no_cross_arm_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "compare-run-a").mkdir(parents=True)
            (root / "compare-run-a" / "patch.diff").write_text("diff\n")
            self.assertIsNone(lc._find_patch(root, "b"))
            self.assertIsNotNone(lc._find_patch(root, "a"))

    def test_resolve_plugin_unknown_arm_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            plugin_dir = root / "codex-loop"
            plugin_dir.mkdir()
            (plugin_dir / "plugin.json").write_text(json.dumps({
                "id": "codex-loop", "version": "1", "protocol_version": "1",
                "roles": ["loop"], "backend": "subprocess",
                "entry": {"command": ["python3", "loop.py"]},
            }))
            freeze = {"plugins": {"codex-loop": {"path": str(plugin_dir)}}}
            plugin, info = lc._resolve_plugin(freeze, "react", None)
            self.assertIsNone(plugin)
            self.assertIsNone(info)


class TokenAccountingTests(unittest.TestCase):
    def test_payload_usage_tokens_summed_and_zero_preserved(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as handle:
            handle.write(json.dumps({"kind": "MODEL", "prompt_tokens": 100,
                                     "completion_tokens": 20,
                                     "payload": {"usage_reasoning_tokens": 5,
                                                 "usage_cached_tokens": 10}}) + "\n")
            handle.write(json.dumps({"kind": "MODEL", "prompt_tokens": 50,
                                     "completion_tokens": 10,
                                     "payload": {"usage_reasoning_tokens": 0,
                                                 "usage_cached_tokens": 0}}) + "\n")
            name = handle.name
        try:
            journal = lc._parse_journal(name)
        finally:
            pathlib.Path(name).unlink()
        self.assertEqual(journal["sums"]["reasoning_tokens"], 5)
        self.assertEqual(journal["sums"]["cached_tokens"], 10)

    def test_absent_usage_is_none(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as handle:
            handle.write(json.dumps({"kind": "MODEL", "prompt_tokens": 100,
                                     "completion_tokens": 20}) + "\n")
            name = handle.name
        try:
            journal = lc._parse_journal(name)
        finally:
            pathlib.Path(name).unlink()
        self.assertIsNone(journal["sums"]["reasoning_tokens"])
        self.assertIsNone(journal["sums"]["cached_tokens"])


class ProvenanceTests(unittest.TestCase):
    def test_reconciliation_branch_populates_patch_sha(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            packet = write_json(root / "p.json", make_packet(arm="pev_fsm"))
            result = write_json(root / "RECONCILIATION.json", {
                "arms": {"pev_fsm": {"host_verdict": "COMPLETE",
                                     "hidden_passed": True,
                                     "journal": {"prompt_tokens": 1}}},
                "paid_inference_launched": True, "provider_requests": 1,
            })
            (root / "compare-run-pev_fsm").mkdir()
            (root / "compare-run-pev_fsm" / "patch.diff").write_text("diff\n")
            args = SimpleNamespace(packet=str(packet), run_dir=str(root),
                                   arm=None, result=str(result), journal=None)
            receipt = lc.collect_receipt(args)
        self.assertIsNotNone(receipt["correctness"]["patch_sha256"])

    def test_build_packet_no_fabricated_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            freeze = write_json(root / "freeze.json", {
                "image": {"vb_agent_binary_sha256": "c" * 64,
                          "image_id": "sha256:" + "1" * 64, "tag": "iso"},
                "contract": {"sha256": "a" * 64},
                "runner": {"sha256": "e" * 64},
                "hidden_tests": {"path": "h", "sha256": "b" * 64},
                "model": "m",
            })
            contract = write_json(root / "contract.json", {
                "task_id": "t", "scope_paths": [],
                "max_budget": {"max_steps": 1, "max_wall_seconds": 1.0,
                               "max_tool_seconds": 1.0, "max_output_tokens": 1},
            })
            args = SimpleNamespace(
                freeze=str(freeze), contract=str(contract), plugin=None, arm="react",
                output=str(root / "out.json"), baseline_commit=None,
                baseline_tree=None, task_base_commit=None, task_base_tree=None,
                provider=None, model=None, wire_api=None, endpoint=None,
                policy=None, context_budget=None, protocol_version="1",
                required_controls=list(CONTROL_KEYS), spend_authorization=None,
            )
            packet = lc.build_packet(args)
        self.assertIsNone(packet["model"]["wire_api"])
        self.assertIsNone(packet["model"]["policy"])
        self.assertIsNone(packet["model"]["context_budget"])


class ComparisonSemanticsTests(unittest.TestCase):
    def test_conditions_comparable_false_on_difference(self):
        a = make_receipt(arm="a", task_sha="a" * 64)
        b = make_receipt(arm="b", task_sha="b" * 64)
        rep = compare(a, b)
        self.assertFalse(rep["conditions"]["task"]["comparable"])

    def test_dual_null_unknowns_report_both(self):
        a = make_receipt(arm="a")
        b = make_receipt(arm="b")
        rep = compare(a, b)
        self.assertTrue(any("baseline_commit" in u and "A and B" in u
                            for u in rep["unknowns"]))

    def test_no_tests_not_comparable(self):
        a = make_receipt(arm="a", hidden_verdict="NO_TESTS")
        b = make_receipt(arm="b")
        rep = compare(a, b)
        self.assertEqual(rep["verdict"], "NOT_COMPARABLE")

    def test_empty_model_string_rejected(self):
        model = {"provider": "openai", "model": "", "wire_api": "responses",
                 "endpoint": "e", "policy": "shell", "context_budget": 1}
        errors = lc.validate_against(lc.RECEIPT_SCHEMA, make_receipt(model=model))
        self.assertTrue(errors)
        errors = lc.validate_against(lc.PACKET_SCHEMA, make_packet(model=model))
        self.assertTrue(errors)


class ConformanceTests(unittest.TestCase):
    def test_collector_does_not_attribute_tool_shutdown_to_loop(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            packet = make_packet(arm="selected")
            packet["loop"]["roles"] = ["loop", "tool"]
            packet_path = write_json(root / "packet.json", packet)
            result = write_json(root / "result.json", {
                "arms": {"selected": {"host_verdict": "INCOMPLETE", "agent_wall_s": 1.25}},
            })
            journal_path = root / "journal.jsonl"
            args = SimpleNamespace(packet=str(packet_path), run_dir=str(root), arm=None,
                                   result=str(result), journal=str(journal_path))
            events = [
                {"event": "plugin_spawned", "plugin_id": "selected", "role": "tool"},
                {"event": "plugin_spawned", "plugin_id": "selected", "role": "loop"},
                {"event": "plugin_rpc_stats", "plugin_id": "selected", "role": "loop"},
                {"event": "plugin_end", "plugin_id": "selected", "role": "loop",
                 "reason": "plugin_exited", "exit_code": 0},
                {"event": "plugin_rpc_stats", "plugin_id": "selected", "role": "tool"},
                {"event": "plugin_end", "plugin_id": "selected", "role": "tool",
                 "reason": "host_shutdown", "exit_code": 1},
            ]
            for legacy in (False, True):
                with self.subTest(legacy=legacy):
                    if legacy:
                        for event in events:
                            if event.get("role") == "loop":
                                del event["role"]
                    entries = [make_journal_entry()]
                    entries.extend(make_journal_entry(seq, "ENGINE", event, 0, 0)
                                   for seq, event in enumerate(events, 2))
                    journal_path.write_text("\n".join(map(json.dumps, entries)) + "\n")
                    receipt = lc.collect_receipt(args)
                    self.assertEqual(receipt["completion"]["verdict"], "INCOMPLETE")
                    self.assertEqual(receipt["runtime"]["wall_seconds"], 1.25)
                    self.assertEqual(receipt["cost"]["prompt_tokens"], 7)
                    lifecycle = receipt["lifecycle"]
                    self.assertEqual(lifecycle["plugin_end_reason"],
                                     None if legacy else "plugin_exited")
                    self.assertEqual(lifecycle["exit_code"], None if legacy else 0)
                    self.assertEqual(lifecycle["plugin_spawned"], None if legacy else True)
                    self.assertEqual(lc._parse_journal(journal_path)["tool_shutdowns"], [events[-1]])

    def _receipt(self, journal_lines):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            check = write_json(root / "check.json", {
                "passed": True, "plugin_id": "p",
                "manifest": {"id": "p", "version": "1",
                             "manifest_sha256": "a" * 64, "code_sha256": [],
                             "diagnostics": []},
                "roles": [],
            })
            regressions = write_json(root / "regressions.json",
                                     {"command": "cargo test", "passed": 1, "failed": 0})
            journal = root / "journal.jsonl"
            entries = [make_journal_entry(seq, line["kind"], line["payload"], 0, 0)
                       for seq, line in enumerate(journal_lines, 1)]
            journal.write_text("\n".join(map(json.dumps, entries)) + "\n")
            self.assertTrue(lc._parse_journal(journal)["strict_valid"])
            args = SimpleNamespace(check_report=str(check), smoke_journal=str(journal),
                                   regressions=str(regressions), baseline_commit=None,
                                   protocol_version="1", output=str(root / "out.json"))
            return lc.build_conformance_receipt(args)

    def test_nonzero_exit_is_nonconformant(self):
        receipt = self._receipt([
            {"kind": "ENGINE", "payload": {"event": "plugin_spawned", "plugin_id": "p"}},
            {"kind": "ENGINE", "payload": {"event": "plugin_rpc_stats", "plugin_id": "p"}},
            {"kind": "ENGINE", "payload": {"event": "plugin_end", "plugin_id": "p",
                                           "exit_code": 1, "reason": "plugin_exited"}},
        ])
        self.assertEqual(receipt["verdict"], "NONCONFORMANT")

    def test_mismatched_plugin_id_is_nonconformant(self):
        receipt = self._receipt([
            {"kind": "ENGINE", "payload": {"event": "plugin_spawned", "plugin_id": "p"}},
            {"kind": "ENGINE", "payload": {"event": "plugin_rpc_stats", "plugin_id": "p"}},
            {"kind": "ENGINE", "payload": {"event": "plugin_end", "plugin_id": "other",
                                           "exit_code": 0, "reason": "plugin_exited"}},
        ])
        self.assertEqual(receipt["verdict"], "NONCONFORMANT")

    def test_wrong_exit_reason_is_nonconformant(self):
        receipt = self._receipt([
            {"kind": "ENGINE", "payload": {"event": "plugin_spawned", "plugin_id": "p"}},
            {"kind": "ENGINE", "payload": {"event": "plugin_rpc_stats", "plugin_id": "p"}},
            {"kind": "ENGINE", "payload": {"event": "plugin_end", "plugin_id": "p",
                                           "exit_code": 0, "reason": "timeout"}},
        ])
        self.assertEqual(receipt["verdict"], "NONCONFORMANT")

    def test_schema_flag_honored_regression(self):
        # Direct regression for a04 Finding 1: the crash produced exit 1 with a
        # traceback and no JSON report, which the old test accepted as pass.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            doc = write_json(root / "p.json", make_packet())
            wrong = write_json(root / "wrong.json",
                               {"type": "object", "required": ["__nope__"]})
            proc = run_cli(["validate-packet", str(doc), "--schema", str(wrong)])
            self.assertNotIn("Traceback (most recent call last)", proc.stderr)
            self.assertNotIn("NameError", proc.stderr)
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            self.assertFalse(report["valid"])
            self.assertTrue(report["errors"])

    def test_enum_zero_vs_false_rejected(self):
        conf = {
            "conformance_version": "1",
            "loop": {"id": "p", "version": "1", "code_sha256": []},
            "host": {"protocol_version": "1"},
            "plugin_check": {"verdict": "PASS", "report_sha256": "a" * 64,
                             "diagnostic_count": 0},
            "real_host_smoke": {"journal_sha256": "b" * 64,
                                "expected_sequence": [], "protocol_errors": 0},
            "regressions": {"command": "cargo test", "passed": 1, "failed": 0},
            "verdict": "CONFORMANT",
            "task_quality_claimed": 0,
        }
        errors = lc.validate_against(lc.CONFORMANCE_SCHEMA, conf)
        self.assertTrue(errors)


if __name__ == "__main__":
    unittest.main(verbosity=2)
