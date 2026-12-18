#!/usr/bin/env python3
"""vb-agent Loop Development & Evaluation Contract adapter (stdlib only).

Thin adapter over existing vb-agent artifacts. It does not run tasks, score
tasks, check plugins, or register loops. It builds versioned evaluation
packets, collects versioned receipts from existing run artifacts, builds
conformance receipts, and compares receipts with fail-closed rules.

Local evaluation and controlled comparison are distinct: every receipt carries
an ``evaluation_mode``. Only receipts whose required integrity controls are all
PASS are ``controlled``; the comparator refuses controlled comparability for
anything else. UNKNOWN is never treated as zero, and matching packet hashes
alone never establish equivalence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

# ``pathlib`` is kept as a module reference for CLI callsites that build a
# schema path from ``--schema``; ``Path`` remains the primary spelling.
import pathlib  # noqa: F401  (module-level alias used by validate-* callsites)

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schemas"
PACKET_SCHEMA = SCHEMA_DIR / "loop-evaluation-packet-v1.json"
RECEIPT_SCHEMA = SCHEMA_DIR / "loop-evaluation-receipt-v1.json"
CONFORMANCE_SCHEMA = SCHEMA_DIR / "loop-conformance-receipt-v1.json"

CONTROL_KEYS = [
    "calibration",
    "isolation",
    "independent_scoring",
    "freeze_readback",
    "leakage_audit",
    "spend_boundary",
]

# A leakage audit may only be upgraded to PASS when it covers every canonical
# audit section with a well-typed, non-negative count. A partial audit (a
# missing section, a non-dict entry, an empty section, or a non-integer value)
# is unverified evidence and stays UNKNOWN; a positive count anywhere is FAIL.
LEAKAGE_AUDIT_SECTIONS = [
    "cargo_registry_refs",
    "bytes_1_12_1_refs",
    "permission_denied",
]

RESULT_NAMES = [
    "COMPARE-RESULT.json",
    "RECONCILIATION-U2.json",
    "RECONCILIATION.json",
    "result.json",
]


class ContractError(Exception):
    """User-facing contract error (exit 2)."""


# ---------------------------------------------------------------------------
# JSON and schema helpers
# ---------------------------------------------------------------------------

def load_json(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        raise ContractError(f"file not found: {path}")
    except json.JSONDecodeError as exc:
        raise ContractError(f"invalid JSON in {path}: {exc}")


def dump_json(obj, path=None):
    text = json.dumps(obj, indent=2) + "\n"
    if path:
        Path(path).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_json(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode("utf-8")).hexdigest()


def _type_ok(value, type_name):
    if type_name == "object":
        return isinstance(value, dict)
    if type_name == "array":
        return isinstance(value, list)
    if type_name == "string":
        return isinstance(value, str)
    if type_name == "boolean":
        return isinstance(value, bool)
    if type_name == "null":
        return value is None
    if type_name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if type_name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return True


def validate_schema(value, schema, path="$"):
    """Validate a JSON Schema subset (draft-07): type, enum, required,
    properties, items, minimum, minLength, pattern, additionalProperties."""
    errors = []
    if not isinstance(schema, dict):
        return errors
    if "enum" in schema and not any(
        value == candidate and type(value) is type(candidate)
        for candidate in schema["enum"]
    ):
        errors.append(f"{path}: {value!r} not in enum {schema['enum']!r}")
        return errors
    declared = schema.get("type")
    if declared is not None:
        types = declared if isinstance(declared, list) else [declared]
        if not any(_type_ok(value, name) for name in types):
            errors.append(
                f"{path}: expected type {declared}, got {type(value).__name__}"
            )
            return errors
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: shorter than minLength {schema['minLength']}")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            errors.append(f"{path}: does not match pattern {schema['pattern']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: below minimum {schema['minimum']}")
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{path}: missing required property {key!r}")
        properties = schema.get("properties", {})
        for key, subschema in properties.items():
            if key in value:
                errors.extend(validate_schema(value[key], subschema, f"{path}.{key}"))
        additional = schema.get("additionalProperties", True)
        if additional is False:
            for key in value:
                if key not in properties:
                    errors.append(f"{path}: additional property {key!r} not allowed")
        elif isinstance(additional, dict):
            for key in value:
                if key not in properties:
                    errors.extend(
                        validate_schema(value[key], additional, f"{path}.{key}")
                    )
    if isinstance(value, list):
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for index, item in enumerate(value):
                errors.extend(validate_schema(item, item_schema, f"{path}[{index}]"))
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: fewer than minItems {schema['minItems']}")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{path}: more than maxItems {schema['maxItems']}")
        if schema.get("uniqueItems") is True:
            seen = []
            for item in value:
                if item in seen:
                    errors.append(f"{path}: duplicate item {item!r}")
                    break
                seen.append(item)
    return errors


def validate_against(schema_path, value):
    schema = load_json(schema_path)
    return validate_schema(value, schema)


def _validation_report(schema_path, value):
    errors = validate_against(schema_path, value)
    return {
        "valid": not errors,
        "schema": str(schema_path),
        "error_count": len(errors),
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Packet construction
# ---------------------------------------------------------------------------

def _normalize(name):
    return name.replace("_", "-").lower()


def _resolve_plugin(freeze, arm, plugin_arg):
    """Return (plugin.json object, freeze plugin info) or (None, None).

    Arm binding is strict: an unknown or mismatched arm never falls back to an
    unrelated plugin entry, including an explicitly supplied ``--plugin``.
    """
    if plugin_arg:
        path = Path(plugin_arg)
        plugin_json = load_json(path)
        if _normalize(plugin_json.get("id") or "") != _normalize(arm):
            return None, None
        return plugin_json, {"path": str(path.parent)}
    plugins = freeze.get("plugins")
    if isinstance(plugins, dict) and plugins:
        info = None
        if arm in plugins:
            info = plugins[arm]
        else:
            normalized = _normalize(arm)
            for key, value in plugins.items():
                if _normalize(key) == normalized:
                    info = value
                    break
        if info:
            path = Path(info["path"]) / "plugin.json"
            plugin_json = load_json(path)
            if _normalize(plugin_json.get("id") or "") == _normalize(arm):
                return plugin_json, info
        return None, None
    plugin = freeze.get("plugin")
    if plugin and arm != "react":
        path = Path(plugin["path"]) / "plugin.json"
        plugin_json = load_json(path)
        if _normalize(plugin_json.get("id") or "") == _normalize(arm):
            return plugin_json, plugin
    return None, None


def _hidden_step_command(contract):
    verification = contract.get("verification") or {}
    for step in verification.get("steps", []):
        if step.get("discriminating"):
            return step.get("command")
    return contract.get("test_command")


def _mount_allowlist():
    return [
        "/work",
        "/vendor",
        "/task/manifest.json",
        "/plugins",
        "/evaluator/hidden-tests",
        "/sandbox-out",
    ]


def build_packet(args):
    freeze = load_json(args.freeze)
    contract = load_json(args.contract)
    arm = args.arm
    for section, keys in (
        ("image", ["vb_agent_binary_sha256", "image_id", "tag"]),
        ("contract", ["sha256"]),
        ("runner", ["sha256"]),
        ("hidden_tests", ["path", "sha256"]),
    ):
        for key in keys:
            if key not in freeze.get(section, {}):
                raise ContractError(f"freeze.{section}.{key} missing")
    for key in ("max_steps", "max_wall_seconds", "max_tool_seconds", "max_output_tokens"):
        if key not in contract.get("max_budget", {}):
            raise ContractError(f"contract.max_budget.{key} missing")

    if args.required_controls is None:
        # The canonical set is the default, but it must be supplied explicitly:
        # an omitted flag must not silently produce a controlled packet.
        raise ContractError(
            "--required-controls must be supplied and must be exactly the "
            f"canonical control set: {CONTROL_KEYS!r}"
        )
    required_controls = list(args.required_controls)
    if sorted(required_controls) != sorted(CONTROL_KEYS):
        raise ContractError(
            "--required-controls must be exactly the canonical control set: "
            f"{CONTROL_KEYS!r}"
        )
    plugin_json, plugin_info = _resolve_plugin(freeze, arm, args.plugin)
    code_files = []
    if plugin_json:
        if "code_files" in plugin_info:
            frozen_code = plugin_info["code_files"]
            if not isinstance(frozen_code, dict) or any(
                not name or Path(name).anchor or ".." in Path(name).parts
                or not isinstance(digest, str)
                for name, digest in frozen_code.items()
            ):
                raise ContractError("plugin code_files must map relative paths to hashes")
            code_files = sorted(frozen_code.items())
        elif plugin_info.get("loop_py_sha256"):
            code_files = [("loop.py", plugin_info["loop_py_sha256"])]
        loop = {
            "id": plugin_json.get("id") or arm,
            "version": plugin_json.get("version") or "unknown",
            "roles": plugin_json.get("roles") or ["loop"],
            "entry_command": (plugin_json.get("entry") or {}).get("command") or [],
            "manifest_sha256": (plugin_info or {}).get("plugin_json_sha256"),
            "code_sha256": [digest for _, digest in code_files],
        }
    else:
        # ``plugin_json`` is falsy here, so the arm matched no declared plugin.
        # An explicitly supplied ``--plugin`` must never fall back silently, and
        # only the built-in "react" may fall back when no plugin was specified.
        if args.plugin:
            raise ContractError(
                f"--plugin {args.plugin!r} does not match --arm {arm!r}"
            )
        if arm != "react":
            raise ContractError(
                f"--arm {arm!r} is not 'react' and matches no plugin in the freeze"
            )
        loop = {
            "id": "react",
            "version": "built-in",
            "roles": ["loop"],
            "entry_command": [],
            "manifest_sha256": None,
            "code_sha256": [],
        }

    paths = {}
    if freeze.get("contract", {}).get("path"):
        paths["contract"] = freeze["contract"]["path"]
    if freeze.get("runner", {}).get("path"):
        paths["runner"] = freeze["runner"]["path"]
    if freeze.get("hidden_tests", {}).get("path"):
        paths["hidden_test"] = freeze["hidden_tests"]["path"]
    if plugin_info and plugin_info.get("path"):
        paths["plugin_manifest"] = str(Path(plugin_info["path"]) / "plugin.json")
        paths["plugin_code"] = [str(Path(plugin_info["path"]) / name) for name, _ in code_files]

    packet = {
        "packet_version": "1",
        "packet_id": (
            f"{freeze.get('attempt') or freeze.get('schema') or freeze.get('task_id')}"
            f":{arm}"
        ),
        "host": {
            "baseline_commit": args.baseline_commit,
            "baseline_tree": args.baseline_tree,
            "binary_sha256": freeze["image"]["vb_agent_binary_sha256"],
            "protocol_version": args.protocol_version,
        },
        "loop": loop,
        "task": {
            "task_id": contract.get("task_id") or freeze.get("task_id"),
            "base_commit": args.task_base_commit,
            "base_tree": args.task_base_tree,
            "contract": contract,
            "scope_paths": contract.get("scope_paths")
            or freeze.get("contract", {}).get("scope_paths")
            or [],
        },
        "model": {
            "provider": getattr(args, "provider", None) or freeze.get("provider"),
            "model": args.model or freeze.get("model"),
            "wire_api": args.wire_api or freeze.get("wire_api"),
            "endpoint": args.endpoint or freeze.get("endpoint"),
            "policy": args.policy or freeze.get("policy"),
            "context_budget": (
                args.context_budget
                if getattr(args, "context_budget", None) is not None
                else freeze.get("context_budget")
            ),
        },
        "budget": {
            "max_steps": contract["max_budget"]["max_steps"],
            "max_wall_seconds": contract["max_budget"]["max_wall_seconds"],
            "max_tool_seconds": contract["max_budget"]["max_tool_seconds"],
            "max_output_tokens": contract["max_budget"]["max_output_tokens"],
        },
        "evaluator": {
            "hidden_test_path": freeze["hidden_tests"]["path"],
            "hidden_test_sha256": freeze["hidden_tests"]["sha256"],
            "score_command": _hidden_step_command(contract),
            "independent": True,
        },
        "identities": {
            "contract_sha256": freeze["contract"]["sha256"],
            "runner_sha256": freeze["runner"]["sha256"],
            "image_id": freeze["image"]["image_id"],
            "vendor_sha256": None,
            "paths": paths,
        },
        "integrity": {
            "isolation_image": freeze["image"]["tag"],
            "network_policy": "fail-closed",
            "mount_allowlist": _mount_allowlist(),
            "calibration": freeze.get("offline_validation", {}).get(
                "discrimination", {}
            ),
            "required_controls": required_controls,
            "spend_authorization": args.spend_authorization,
        },
        "arm": arm,
    }
    max_requests = getattr(args, "max_provider_requests", None)
    if max_requests is not None:
        packet["integrity"]["max_provider_requests"] = max_requests
    return packet


# ---------------------------------------------------------------------------
# Run artifact collection
# ---------------------------------------------------------------------------

def _find_result(run_dir):
    for base in (run_dir, run_dir / "qualify"):
        for name in RESULT_NAMES:
            candidate = base / name
            if candidate.is_file():
                return candidate
    raise ContractError(f"no result JSON found in {run_dir}")


JOURNAL_VALID_KINDS = frozenset(("MODEL", "TOOL", "VERIFIER", "CHECKPOINT", "ENGINE"))
RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
RUN_IDENTITY_PREFIX = "vb-agent-run: "


def _norm_path(path_value):
    real = os.path.realpath(str(path_value))
    if real.startswith("\\\\?\\"):
        real = real[4:]
    return os.path.normcase(os.path.normpath(real))


def _is_non_bool_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_non_bool_num(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _validate_journal_entry(entry, expected_seq):
    errs = []
    if not isinstance(entry, dict):
        return [f"line {expected_seq}: journal entry must be a JSON object"]
    seq = entry.get("seq")
    if not _is_non_bool_int(seq) or seq != expected_seq:
        errs.append(f"line {expected_seq}: expected seq {expected_seq}, found {seq!r}")
    kind = entry.get("kind")
    if not isinstance(kind, str) or kind not in JOURNAL_VALID_KINDS:
        errs.append(f"line {expected_seq}: invalid kind {kind!r}")
    if not isinstance(entry.get("payload"), dict):
        errs.append(f"line {expected_seq}: payload must be a JSON object")
    for int_field in ("workspace_epoch", "timestamp_ms", "prompt_tokens", "completion_tokens"):
        val = entry.get(int_field)
        if not _is_non_bool_int(val) or val < 0:
            errs.append(f"line {expected_seq}: invalid {int_field} {val!r}")
    for str_field in ("model_id", "task_contract_hash", "policy_hash"):
        if not isinstance(entry.get(str_field), str):
            errs.append(f"line {expected_seq}: {str_field} must be a string")
    if not isinstance(entry.get("usage_estimated"), bool):
        errs.append(f"line {expected_seq}: usage_estimated must be a bool")
    if not _is_non_bool_num(entry.get("tool_wall_seconds")):
        errs.append(f"line {expected_seq}: tool_wall_seconds must be a number")
    if "estimated_cost_usd" not in entry or (
        entry.get("estimated_cost_usd") is not None
        and not _is_non_bool_num(entry.get("estimated_cost_usd"))
    ):
        errs.append(f"line {expected_seq}: estimated_cost_usd must be null or a number")
    return errs


def _parse_stderr_run_identity(stderr):
    if not isinstance(stderr, str) or not stderr:
        return None
    found = None
    for raw_line in stderr.splitlines():
        line = raw_line.strip()
        if not line.startswith(RUN_IDENTITY_PREFIX):
            continue
        raw_json = line[len(RUN_IDENTITY_PREFIX):].strip()
        try:
            obj = json.loads(raw_json)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            found = obj
    return found


def _extract_argv_run_id(argv):
    if not isinstance(argv, list):
        return None
    i = 0
    while i < len(argv):
        if argv[i] == "--run-id":
            if i + 1 < len(argv) and isinstance(argv[i + 1], str) and argv[i + 1].strip():
                return argv[i + 1].strip()
            return ""
        i += 1
    return None


def _extract_host_receipt(arm_result, shape):
    if isinstance(arm_result.get("receipt"), dict):
        return arm_result["receipt"]
    agent = arm_result.get("agent") or arm_result.get("agent_run") or {}
    return _stdout_json(agent.get("stdout"))


def _receipt_durability_ok(host_receipt):
    if not isinstance(host_receipt, dict):
        return True
    if "journal_durable" in host_receipt and host_receipt.get("journal_durable") is not True:
        return False
    if "journal_write_failures" in host_receipt:
        failures = host_receipt.get("journal_write_failures")
        if not _is_non_bool_int(failures) or failures != 0:
            return False
    if "journal_warning" in host_receipt and host_receipt.get("journal_warning") is not None:
        return False
    return True


def _find_journal(run_dir, arm=None):
    if arm:
        for candidate in (
            run_dir / f"compare-run-{arm}" / "worktree" / "journal.jsonl",
            run_dir / arm / "worktree" / "journal.jsonl",
        ):
            if candidate.is_file():
                return candidate
        return None
    for candidate in (
        run_dir / "journal.jsonl",
        run_dir / "worktree" / "journal.jsonl",
        run_dir / "qualify" / "journal.jsonl",
    ):
        if candidate.is_file():
            return candidate
    return None


def _resolve_verified_run_identity_for_arm(run_dir, result, arm_result, shape, arm, packet):
    agent_obj = arm_result.get("agent") or arm_result.get("agent_run") or {}
    explicit_rid = arm_result.get("launch_run_id")
    if explicit_rid is None:
        explicit_rid = _extract_argv_run_id(agent_obj.get("argv"))
    stderr_meta = _parse_stderr_run_identity(agent_obj.get("stderr"))
    stderr_rid = stderr_meta.get("run_id") if isinstance(stderr_meta, dict) else None
    if explicit_rid is not None and stderr_rid is not None and explicit_rid != stderr_rid:
        return "run_identity_mismatch", None
    run_id = explicit_rid if explicit_rid is not None else stderr_rid
    if run_id is None:
        return None, None
    if not isinstance(run_id, str) or not RUN_ID_RE.match(run_id):
        return "run_identity_invalid", None

    if isinstance(arm_result.get("worktree"), str) and arm_result["worktree"].strip():
        wt_candidates = [Path(arm_result["worktree"].strip())]
    elif arm:
        wt_candidates = [
            run_dir / f"compare-run-{arm}" / "worktree",
            run_dir / arm / "worktree",
        ]
        if shape == "reconciliation" and len(result.get("arms") or {}) == 1:
            wt_candidates.append(run_dir / "worktree")
    else:
        wt_candidates = [run_dir / "worktree"]

    expected_task_id = (packet.get("task") or {}).get("task_id")
    for wt in wt_candidates:
        side_dir = wt.parent / f"{wt.name}.vb-agent"
        rdir = side_dir / "runs" / run_id
        meta_path = rdir / "run-identity.json"
        cand_journal = rdir / "journal.jsonl"
        if not meta_path.is_file():
            continue
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return "run_identity_invalid", None
        if not isinstance(meta, dict):
            return "run_identity_invalid", None
        if meta.get("run_id") != run_id:
            return "run_identity_mismatch", None
        meta_wt = meta.get("worktree_canonical") or meta.get("worktree")
        if not isinstance(meta_wt, str) or _norm_path(meta_wt) != _norm_path(wt):
            return "run_identity_mismatch", None
        if expected_task_id and meta.get("task_id") is not None and meta.get("task_id") != expected_task_id:
            return "run_identity_mismatch", None
        meta_jp = meta.get("journal_path")
        if not isinstance(meta_jp, str) or _norm_path(meta_jp) != _norm_path(cand_journal):
            return "run_identity_mismatch", None
        if not cand_journal.is_file():
            return "run_identity_missing", None
        return "verified_run_identity", cand_journal
    return "run_identity_missing", None


def _resolve_journal_for_arm(args_journal, result, arm_result, shape, run_dir, arm, packet, host_receipt):
    """Resolve the effective journal for one arm with fail-closed D2/D3/D6 rules."""
    if args_journal:
        explicit = Path(args_journal)
        return ("explicit", explicit) if explicit.is_file() else ("explicit_missing", explicit)

    # D2: a receipt that declares `journal_path` (including empty/null/missing)
    # must never silently fall back to legacy discovery.
    if isinstance(host_receipt, dict) and "journal_path" in host_receipt:
        raw = host_receipt.get("journal_path")
        if not isinstance(raw, str) or not raw.strip():
            return "declared_invalid", None
        path = Path(raw.strip())
        if path.is_absolute():
            return ("receipt", path) if path.is_file() else ("declared_missing", path)
        bases = []
        if isinstance(arm_result.get("worktree"), str) and arm_result["worktree"].strip():
            wt = Path(arm_result["worktree"].strip())
            bases.extend([wt, wt.parent])
        if arm:
            bases.extend([
                run_dir / f"compare-run-{arm}" / "worktree",
                run_dir / f"compare-run-{arm}",
                run_dir / arm / "worktree",
                run_dir / arm,
            ])
            if shape == "reconciliation" and len(result.get("arms") or {}) == 1:
                bases.extend([run_dir / "worktree", run_dir])
        else:
            bases.extend([run_dir, run_dir / "worktree"])
        for base in bases:
            candidate = base / path
            if candidate.is_file():
                return "receipt", candidate
        return "declared_missing", path

    # D6: interrupted runs with verified run identity must resolve strictly by
    # verified identity metadata and never scan or fall back to legacy files.
    id_status, id_path = _resolve_verified_run_identity_for_arm(
        run_dir, result, arm_result, shape, arm, packet
    )
    if id_status is not None:
        return id_status, id_path

    # D3: legacy fallback always remains arm-isolated for both compare and
    # reconciliation shapes.
    legacy = _find_journal(run_dir, arm)
    if legacy is not None:
        return "legacy", legacy
    return "missing", None


def _find_patch(run_dir, arm=None):
    if arm:
        for base in (run_dir / f"compare-run-{arm}", run_dir / arm):
            candidate = base / "patch.diff"
            if candidate.is_file():
                return candidate
        return None
    for base in (run_dir, run_dir / "qualify"):
        candidate = base / "patch.diff"
        if candidate.is_file():
            return candidate
    return None


PLUGIN_LIFECYCLE = ("plugin_spawned", "plugin_rpc_stats", "plugin_end")


def _parse_journal(path):
    sums = {
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "reasoning_tokens": None,
        "cached_tokens": None,
    }
    present = {
        "prompt_tokens": False,
        "completion_tokens": False,
        "reasoning_tokens": False,
        "cached_tokens": False,
    }
    model_calls = 0
    entry_count = 0
    plugin_events = []
    protocol_errors = 0
    corrupt_lines = []
    schema_errors = []
    durability_events = 0
    read_error = None
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except (OSError, UnicodeDecodeError) as exc:
        read_error = str(exc)
        text = ""

    for idx, raw_line in enumerate(text.splitlines()):
        line_no = idx + 1
        line = raw_line.strip()
        if not line:
            corrupt_lines.append((line_no, "empty journal line"))
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            corrupt_lines.append((line_no, str(exc)))
            continue
        if not isinstance(entry, dict):
            corrupt_lines.append((line_no, "journal entry must be a JSON object"))
            continue
        entry_count += 1
        schema_errors.extend(_validate_journal_entry(entry, entry_count))
        payload = entry.get("payload")
        if entry.get("kind") == "MODEL":
            model_calls += 1
            payload_obj = payload if isinstance(payload, dict) else {}
            for key in ("prompt_tokens", "completion_tokens"):
                if entry.get(key) is not None and _is_non_bool_int(entry.get(key)):
                    present[key] = True
                    sums[key] += entry.get(key)
            for key in ("reasoning_tokens", "cached_tokens"):
                value = payload_obj.get(f"usage_{key}")
                if value is None:
                    value = entry.get(key)
                if value is not None and _is_non_bool_int(value):
                    present[key] = True
                    sums[key] = (sums[key] or 0) + value
        payload_obj = payload if isinstance(payload, dict) else {}
        event = payload_obj.get("event")
        if entry.get("kind") == "ENGINE" and event in PLUGIN_LIFECYCLE:
            plugin_events.append(payload_obj)
        if event == "plugin_protocol_error":
            protocol_errors += 1
        if event in ("journal_init_failed", "journal_write_failed"):
            durability_events += 1
    for key in ("prompt_tokens", "completion_tokens"):
        if not present[key]:
            sums[key] = None
    strict_valid = (
        read_error is None
        and entry_count > 0
        and not corrupt_lines
        and not schema_errors
        and durability_events == 0
    )
    return {
        "sums": sums,
        "entry_count": entry_count,
        "model_calls": model_calls,
        "plugin_events": plugin_events,
        "protocol_errors": protocol_errors,
        "tool_shutdowns": [event for event in plugin_events
                           if event["event"] == "plugin_end" and event.get("role") == "tool"
                           and event.get("reason") == "host_shutdown"],
        "corrupt_lines": corrupt_lines,
        "schema_errors": schema_errors,
        "durability_events": durability_events,
        "read_error": read_error,
        "strict_valid": strict_valid,
    }


def _loop_lifecycle(journal, plugin_id, declared_roles):
    """Classify attribution and order, independent of how the loop ended."""
    events = journal["plugin_events"]
    non_tool = [event for event in events if event.get("role") != "tool"]
    selected = [event for event in non_tool if event.get("plugin_id") == plugin_id]
    if not selected or any(not isinstance(event.get("plugin_id"), str) or not event["plugin_id"]
                           for event in non_tool):
        return "UNKNOWN", None

    # The host dispatches one loop per run. A unique spawn for (id, loop)
    # binds the stats and end; multiple spawns can't be disambiguated by role.
    legacy = not all(event.get("role") == "loop" for event in selected)
    if legacy:
        # Legacy hosts did not tag the loop. Only accept the single candidate
        # when neither the manifest nor journal provides a competing role.
        if (any("role" in event for event in selected) or "tool" in declared_roles
            or any(event.get("role") == "tool" and event.get("plugin_id") == plugin_id
                   for event in events)):
            return "UNKNOWN", None

    sequence = tuple(event["event"] for event in selected)
    if sequence.count("plugin_spawned") > 1:
        return "UNKNOWN", None
    if sequence != PLUGIN_LIFECYCLE:
        return "INCOMPLETE", None
    if legacy and len(non_tool) != len(selected):
        return "UNKNOWN", None
    return "COMPLETE", selected[-1]


def _stdout_json(stdout):
    if not stdout:
        return None
    try:
        return json.loads(stdout)
    except json.JSONDecodeError:
        pass
    try:
        obj, _ = json.JSONDecoder().raw_decode(stdout.lstrip())
        return obj
    except json.JSONDecodeError:
        return None


def _arm_result(result, arm):
    if isinstance(result.get("results"), dict) and arm in result["results"]:
        return result["results"][arm], "compare"
    if isinstance(result.get("arms"), dict) and arm in result["arms"]:
        return result["arms"][arm], "reconciliation"
    raise ContractError(f"arm {arm!r} not found in result JSON")


def _freeze_readback(packet):
    identities = packet["identities"]
    paths = identities.get("paths", {})
    loop = packet["loop"]
    checks = [
        (paths.get("contract"), identities["contract_sha256"]),
        (paths.get("runner"), identities["runner_sha256"]),
        (paths.get("hidden_test"), packet["evaluator"]["hidden_test_sha256"]),
    ]
    if identities.get("vendor_sha256") is not None or "vendor" in paths:
        checks.append((paths.get("vendor"), identities.get("vendor_sha256")))

    manifest_path = paths.get("plugin_manifest")
    manifest_hash = loop.get("manifest_sha256")
    code_paths = paths.get("plugin_code") or []
    code_hashes = loop["code_sha256"]
    built_in = (loop["id"] == "react" and loop["version"] == "built-in"
                and not loop["entry_command"])
    unknown = False
    if not built_in or manifest_path or manifest_hash or code_paths or code_hashes:
        checks.append((manifest_path, manifest_hash))
        # Packet v1 stores pairs as parallel, ordered arrays, not hash sets.
        unknown = not code_paths or len(code_paths) != len(code_hashes)
        seen = set()
        for path, digest in zip(code_paths, code_hashes):
            try:
                normalized = _norm_path(path)
            except (OSError, ValueError):
                unknown = True
                continue
            if normalized in seen:
                unknown = True
            seen.add(normalized)
            checks.append((path, digest))

    for path, expected in checks:
        if not path or not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
            unknown = True
            continue
        try:
            actual = sha256_file(path) if Path(path).is_file() else None
        except (OSError, ValueError):
            actual = None
        if actual is None:
            unknown = True
        elif actual != expected:
            return "FAIL"
    return "UNKNOWN" if unknown else "PASS"


def _leakage(result, arm_result):
    if arm_result.get("contaminated") is True:
        return "FAIL"
    audit = result.get("leakage_audit")
    if not isinstance(audit, dict) or not audit:
        return "UNKNOWN"
    # Audit-section contract:
    #   * every section in LEAKAGE_AUDIT_SECTIONS is mandatory and must be a
    #     non-empty dict of non-bool, non-negative integer counts, all zero;
    #   * any additional dict section is a finding too: a positive count is a
    #     FAIL, an empty/invalid dict section is unverified (UNKNOWN);
    #   * non-dict entries (e.g. a free-text "note") are metadata, not findings.
    # A confirmed contamination anywhere always dominates UNKNOWN.
    saw_fail = False
    saw_unknown = False
    for name in LEAKAGE_AUDIT_SECTIONS:
        section = audit.get(name)
        if not isinstance(section, dict) or not section:
            saw_unknown = True
            continue
        for inner in section.values():
            if not isinstance(inner, int) or isinstance(inner, bool) or inner < 0:
                saw_unknown = True
            elif inner > 0:
                saw_fail = True
    for key, value in audit.items():
        if key in LEAKAGE_AUDIT_SECTIONS or not isinstance(value, dict):
            continue
        if not value:
            saw_unknown = True
            continue
        for inner in value.values():
            if not isinstance(inner, int) or isinstance(inner, bool) or inner < 0:
                saw_unknown = True
            elif inner > 0:
                saw_fail = True
    if saw_fail:
        return "FAIL"
    if saw_unknown:
        return "UNKNOWN"
    return "PASS"


def _calibration(packet):
    calibration = packet.get("integrity", {}).get("calibration") or {}
    verdict = calibration.get("verdict")
    required = ("baseline_fails", "gold_passes", "no_leftover_test_file")
    if verdict == "FAIL" or any(calibration.get(key) is False for key in required):
        return "FAIL"
    if verdict in (None, "PASS") and all(calibration.get(key) is True for key in required):
        return "PASS"
    return "UNKNOWN"


def _isolation(packet, result, arm_result=None):
    integrity = packet["integrity"]
    packet_image = packet["identities"].get("image_id")
    result_image = result.get("image_id")
    if result_image is None:
        # ``result["image"]`` may be a bare image-reference string in historical
        # artifacts; only a dict can carry an ``image_id``.
        image_obj = result.get("image")
        if isinstance(image_obj, dict):
            result_image = image_obj.get("image_id")
    if (packet_image and isinstance(result_image, str) and result_image
        and result_image != packet_image):
        return "FAIL"

    # Only runtime observations from the selected arm can establish isolation.
    observed = (arm_result or {}).get("isolation_observed")
    if not isinstance(observed, dict):
        return "UNKNOWN"
    image_id = observed.get("image_id")
    uid = observed.get("effective_uid")
    mounts = observed.get("mounts")
    allowlist = integrity.get("mount_allowlist")
    probes = ("registry_hidden", "egress_fail_closed")
    has_mount_lists = isinstance(mounts, list) and isinstance(allowlist, list)
    unexpected_mount = has_mount_lists and any(
        isinstance(m, str) and m and m not in allowlist for m in mounts
    )
    if (observed.get("verdict") == "FAIL"
        or (packet_image and isinstance(image_id, str) and image_id and image_id != packet_image)
        or observed.get("privileged") is True
        or (_is_non_bool_int(uid) and uid == 0)
        or any(observed.get(key) is False for key in probes)
        or unexpected_mount):
        return "FAIL"
    if (observed.get("verdict") in (None, "PASS")
        and integrity.get("isolation_image") and packet_image and image_id == packet_image
        and integrity.get("network_policy") == "fail-closed"
        and observed.get("privileged") is False and _is_non_bool_int(uid) and uid > 0
        and has_mount_lists and all(isinstance(m, str) and m.startswith("/") for m in mounts)
        and all(observed.get(key) is True for key in probes)):
        return "PASS"
    return "UNKNOWN"


def _spend_boundary(packet, result):
    # Legacy request/launch fields can be declarations, and MODEL journal
    # entries are not an accounting of all outbound attempts (e.g. retries).
    observed = result.get("spend_observed")
    if not isinstance(observed, dict):
        return "UNKNOWN"
    integrity = packet["integrity"]
    limit = integrity.get("max_provider_requests")
    count = observed.get("provider_requests")
    valid_counts = (_is_non_bool_int(count) and count >= 0
                    and _is_non_bool_int(limit) and limit >= 0)
    if observed.get("verdict") == "FAIL" or (valid_counts and count > limit):
        return "FAIL"
    authorization = integrity.get("spend_authorization")
    if (observed.get("verdict") in (None, "PASS") and observed.get("complete") is True
        and valid_counts and isinstance(authorization, str) and authorization.strip()):
        return "PASS"
    return "UNKNOWN"


def collect_receipt(args):
    packet = load_json(args.packet)
    if not getattr(args, "skip_packet_schema", False):
        schema_errors = validate_against(PACKET_SCHEMA, packet)
        if schema_errors:
            raise ContractError(
                "packet does not satisfy schema v1: " + "; ".join(schema_errors[:5])
            )

    run_dir = Path(args.run_dir)
    arm = args.arm or packet["arm"]
    # Arm binding is checked before any run artifact is read, so a mismatched
    # --arm can never be satisfied by an unrelated missing-result error.
    if args.arm and args.arm != packet["arm"]:
        raise ContractError(
            f"--arm {args.arm!r} does not match packet arm {packet['arm']!r}"
        )
    result_path = Path(args.result) if args.result else _find_result(run_dir)
    result = load_json(result_path)
    arm_result, shape = _arm_result(result, arm)

    host_receipt = _extract_host_receipt(arm_result, shape)
    journal_status, journal_path = _resolve_journal_for_arm(
        args.journal, result, arm_result, shape, run_dir, arm, packet, host_receipt
    )
    journal = _parse_journal(journal_path) if journal_path and journal_path.is_file() else None

    hidden_verdict = None
    visible_verdict = None
    completion_verdict = None
    cause = None
    patch_sha256 = None
    scope_preserved = None
    api_preserved = None
    cost = {
        "prompt_tokens": None,
        "completion_tokens": None,
        "reasoning_tokens": None,
        "cached_tokens": None,
        "cost_usd": None,
        "cost_origin": None,
    }
    runtime = {
        "wall_seconds": None,
        "tool_seconds": None,
        "verification_seconds": None,
        "setup_seconds": None,
    }

    patch_path = _find_patch(run_dir, arm)
    if patch_path:
        patch_sha256 = sha256_file(patch_path)

    if shape == "compare":
        hidden = arm_result.get("hidden") or {}
        if hidden.get("passed") is True:
            hidden_verdict = "PASS"
        elif hidden.get("passed") is False:
            hidden_verdict = "FAIL"
        agent = arm_result.get("agent") or {}
        receipt = _stdout_json(agent.get("stdout"))
        if receipt:
            completion_verdict = receipt.get("verdict")
            used = receipt.get("used_budget") or {}
            runtime["wall_seconds"] = used.get("wall_seconds")
            runtime["tool_seconds"] = used.get("tool_seconds")
            runtime["verification_seconds"] = used.get("verification_seconds")
            runtime["setup_seconds"] = used.get("setup_seconds")
            cost["completion_tokens"] = used.get("output_tokens")
            cost["cost_usd"] = used.get("estimated_cost_usd")
            cost["cost_origin"] = "host_receipt"
        if runtime["wall_seconds"] is None:
            runtime["wall_seconds"] = agent.get("wall_s")
        snapshot = arm_result.get("snapshot") or {}
        violation = snapshot.get("scope_violation")
        if violation is not None:
            scope_preserved = not bool(violation)
    else:
        if arm_result.get("hidden_passed") is True:
            hidden_verdict = "PASS"
        elif arm_result.get("hidden_passed") is False:
            hidden_verdict = "FAIL"
        completion_verdict = arm_result.get("host_verdict")
        journal_summary = arm_result.get("journal") or {}
        cost["prompt_tokens"] = journal_summary.get("prompt_tokens")
        cost["completion_tokens"] = journal_summary.get("completion_tokens")
        cost["cost_usd"] = journal_summary.get("cost_usd")
        cost["cost_origin"] = "reconciliation"
        runtime["wall_seconds"] = arm_result.get("agent_wall_s")

    if journal:
        sums = journal["sums"]
        if cost["prompt_tokens"] is None:
            cost["prompt_tokens"] = sums["prompt_tokens"]
        if cost["completion_tokens"] is None:
            cost["completion_tokens"] = sums["completion_tokens"]
        cost["reasoning_tokens"] = sums["reasoning_tokens"]
        cost["cached_tokens"] = sums["cached_tokens"]
        if cost["cost_origin"] is None:
            cost["cost_origin"] = "journal"

    lifecycle = {
        "plugin_spawned": None,
        "plugin_end_reason": None,
        "exit_code": None,
        "protocol_errors": None,
        "cleanup_verified": None,
    }
    if journal:
        lifecycle["protocol_errors"] = journal["protocol_errors"]
        loop = packet["loop"]
        _, end = _loop_lifecycle(journal, loop["id"], loop.get("roles") or [])
        if journal["strict_valid"] and end is not None:
            lifecycle["plugin_spawned"] = True
            lifecycle["plugin_end_reason"] = end.get("reason")
            lifecycle["exit_code"] = end.get("exit_code")

    controls = {
        "calibration": _calibration(packet),
        "isolation": _isolation(packet, result, arm_result),
        "independent_scoring": (
            "PASS"
            if packet["evaluator"].get("independent")
            and hidden_verdict in ("PASS", "FAIL")
            else "FAIL"
            if not packet["evaluator"].get("independent")
            else "UNKNOWN"
        ),
        "freeze_readback": _freeze_readback(packet),
        "leakage_audit": _leakage(result, arm_result),
        "spend_boundary": _spend_boundary(packet, result),
    }
    # D2/D4/D5/D6: validate strict journal schema + receipt durability claims.
    # A declared-but-missing/invalid path, run-identity failure, corrupt/truncated
    # journal, or non-durable receipt always yields FAIL. Absent legacy/local
    # journal evidence with no error yields UNKNOWN (prevents `controlled`,
    # blocks comparison by default, and surfaces visibly degraded local evidence
    # only under explicit `--allow-local`).
    durability_ok = _receipt_durability_ok(host_receipt)
    if journal_status in (
        "explicit_missing",
        "declared_missing",
        "declared_invalid",
        "run_identity_missing",
        "run_identity_mismatch",
        "run_identity_invalid",
    ):
        controls["journal_evidence"] = "FAIL"
    elif journal_status == "missing":
        controls["journal_evidence"] = "FAIL" if not durability_ok else "UNKNOWN"
    else:
        controls["journal_evidence"] = (
            "PASS" if (journal and journal["strict_valid"] and durability_ok) else "FAIL"
        )
    # Controlled classification never trusts a packet-declared subset: it is
    # computed from the canonical control set, and the packet schema requires
    # that set exactly. A FAIL/UNKNOWN canonical control always yields local.
    required = packet["integrity"].get("required_controls") or list(CONTROL_KEYS)
    mode = (
        "controlled"
        if all(controls.get(key) == "PASS" for key in CONTROL_KEYS)
        and controls.get("journal_evidence") == "PASS"
        else "local"
    )

    unknowns = []
    for section_name, section in (("cost", cost), ("runtime", runtime), ("lifecycle", lifecycle)):
        for key, value in section.items():
            if value is None:
                unknowns.append(f"{section_name}.{key}")
    for key, value in controls.items():
        if value in ("UNKNOWN", "FAIL"):
            unknowns.append(f"integrity.controls.{key}")
    if hidden_verdict is None:
        unknowns.append("correctness.hidden_verdict")
    if completion_verdict is None:
        unknowns.append("completion.verdict")
    for key, value in (
        ("patch_sha256", patch_sha256),
        ("scope_preserved", scope_preserved),
        ("api_preserved", api_preserved),
    ):
        if value is None:
            unknowns.append(f"correctness.{key}")
    if result.get("retries") is None:
        unknowns.append("integrity.retries")

    receipt = {
        "receipt_version": "1",
        "packet_sha256": sha256_json(packet),
        "evaluation_mode": mode,
        "arm": arm,
        "loop": {
            "id": packet["loop"]["id"],
            "version": packet["loop"]["version"],
            "manifest_sha256": packet["loop"].get("manifest_sha256"),
            "code_sha256": packet["loop"].get("code_sha256") or [],
        },
        "host": {
            "baseline_commit": packet["host"].get("baseline_commit"),
            "baseline_tree": packet["host"].get("baseline_tree"),
            "binary_sha256": packet["host"]["binary_sha256"],
            "protocol_version": packet["host"]["protocol_version"],
            "image_id": packet.get("identities", {}).get("image_id"),
            "isolation_image": packet.get("integrity", {}).get("isolation_image"),
            "runner_sha256": packet.get("identities", {}).get("runner_sha256"),
        },
        "task": {
            "task_id": packet["task"]["task_id"],
            "base_commit": packet["task"]["base_commit"],
            "base_tree": packet["task"]["base_tree"],
            "contract_sha256": packet["identities"]["contract_sha256"],
        },
        "model": packet["model"],
        "budget": packet["budget"],
        "evaluator": {
            "hidden_test_sha256": packet["evaluator"]["hidden_test_sha256"],
            "independent": packet["evaluator"]["independent"],
        },
        "correctness": {
            "hidden_verdict": hidden_verdict,
            "visible_verdict": visible_verdict,
            "patch_sha256": patch_sha256,
            "scope_preserved": scope_preserved,
            "api_preserved": api_preserved,
        },
        "completion": {"verdict": completion_verdict, "cause": cause},
        "cost": cost,
        "runtime": runtime,
        "lifecycle": lifecycle,
        "integrity": {
            "required_controls": required,
            "controls": controls,
            "calibration_passed": controls["calibration"] == "PASS",
            "isolation_verified": controls["isolation"] == "PASS",
            "leakage_audit": controls["leakage_audit"],
            "freeze_readback": controls["freeze_readback"],
            "retries": result.get("retries"),
        },
        "unknowns": unknowns,
    }
    return receipt


# ---------------------------------------------------------------------------
# Conformance receipt
# ---------------------------------------------------------------------------

def build_conformance_receipt(args):
    check_report = load_json(args.check_report)
    if not args.smoke_journal or not Path(args.smoke_journal).is_file():
        raise ContractError("--smoke-journal must point to an existing journal")
    regressions = load_json(args.regressions)

    manifest = check_report.get("manifest") or {}
    loop = {
        "id": manifest.get("id") or check_report.get("plugin_id") or "unknown",
        "version": manifest.get("version") or "unknown",
        "manifest_sha256": manifest.get("manifest_sha256"),
        "code_sha256": [
            digest for _, digest in (manifest.get("code_sha256") or [])
        ],
    }
    diagnostic_count = len(manifest.get("diagnostics") or [])
    for role in check_report.get("roles") or []:
        diagnostic_count += len(role.get("diagnostics") or [])

    journal = _parse_journal(args.smoke_journal)
    protocol_errors = journal["protocol_errors"]
    state, end = _loop_lifecycle(journal, loop["id"], manifest.get("roles") or [])
    if (check_report.get("passed") is not True or protocol_errors != 0
        or regressions.get("failed") != 0 or not journal["strict_valid"]):
        verdict = "NONCONFORMANT"
    elif state == "UNKNOWN":
        verdict = "UNKNOWN"
    elif (end is not None and _is_non_bool_int(end.get("exit_code")) and end["exit_code"] == 0
          and end.get("reason") == "plugin_exited" and end.get("outcome", "Closed") == "Closed"):
        verdict = "CONFORMANT"
    else:
        verdict = "NONCONFORMANT"

    receipt = {
        "conformance_version": "1",
        "loop": loop,
        "host": {
            "baseline_commit": args.baseline_commit,
            "protocol_version": args.protocol_version,
        },
        "plugin_check": {
            "verdict": "PASS" if check_report.get("passed") else "FAIL",
            "report_sha256": sha256_file(args.check_report),
            "diagnostic_count": diagnostic_count,
        },
        "real_host_smoke": {
            "journal_sha256": sha256_file(args.smoke_journal),
            "expected_sequence": list(PLUGIN_LIFECYCLE),
            "protocol_errors": protocol_errors,
        },
        "regressions": {
            "command": regressions.get("command"),
            "passed": regressions.get("passed"),
            "failed": regressions.get("failed"),
        },
        "verdict": verdict,
        "task_quality_claimed": False,
    }
    return receipt


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------

def _conditions(receipt):
    return {
        "host": receipt.get("host") or {},
        "task": receipt.get("task") or {},
        "model": receipt.get("model") or {},
        "budget": receipt.get("budget") or {},
        "evaluator": receipt.get("evaluator") or {},
    }


def _row(name, a, b, comparable):
    return {"a": a, "b": b, "comparable": comparable}


def compare_receipts(args):
    first = load_json(args.receipts[0])
    second = load_json(args.receipts[1])
    if not getattr(args, "skip_schema_validation", False):
        for label, receipt in (("A", first), ("B", second)):
            errors = validate_against(RECEIPT_SCHEMA, receipt)
            if errors:
                raise ContractError(
                    f"receipt {label} does not satisfy schema v1: "
                    + "; ".join(errors[:5])
                )

    errors = []
    unknowns = []

    non_condition_essential = [
        ("packet_sha256", first.get("packet_sha256"), second.get("packet_sha256")),
        ("arm", first.get("arm"), second.get("arm")),
        ("loop.id", (first.get("loop") or {}).get("id"), (second.get("loop") or {}).get("id")),
        ("correctness.hidden_verdict", (first.get("correctness") or {}).get("hidden_verdict"), (second.get("correctness") or {}).get("hidden_verdict")),
        ("completion.verdict", (first.get("completion") or {}).get("verdict"), (second.get("completion") or {}).get("verdict")),
    ]
    for name, a_value, b_value in non_condition_essential:
        if a_value is None or b_value is None:
            errors.append(
                f"missing essential evidence: {name} is null in "
                f"{'A' if a_value is None else 'B'}"
            )

    # Comparability rule (R1): ``conditions.<dim>.comparable`` and the
    # ``errors`` gate are derived from one shared per-dimension evaluation so
    # they can never disagree.
    #
    # * ``essential_condition_keys`` are essential: both sides must carry a
    #   non-null, equal value.
    # * ``optional_condition_keys`` are supporting identity fields: dual-null
    #   is tolerated (recorded in ``unknowns``; ``comparable`` stays True),
    #   whereas differing non-null values or an asymmetric null (present in
    #   only one receipt) are a HARD INCOMPATIBILITY rejected by both
    #   ``errors`` and ``conditions.<dim>.comparable`` (and noted in
    #   ``unknowns``).
    # * ``evaluator`` additionally requires ``independent is True`` on both
    #   receipts.
    essential_condition_keys = {
        "host": ["binary_sha256", "protocol_version"],
        "task": ["contract_sha256"],
        "model": ["provider", "model", "wire_api", "endpoint", "policy", "context_budget"],
        "budget": ["max_steps", "max_wall_seconds", "max_tool_seconds", "max_output_tokens"],
        "evaluator": ["hidden_test_sha256"],
    }
    optional_condition_keys = {
        "host": ["baseline_commit", "baseline_tree", "image_id", "isolation_image",
                 "runner_sha256"],
        "task": ["base_commit", "base_tree"],
    }

    def evaluate_condition_dimension(dimension):
        """Evaluate one condition dimension once for errors, unknowns, and comparable."""
        a = first.get(dimension) or {}
        b = second.get(dimension) or {}
        dim_errors = []
        dim_unknowns = []

        for key in essential_condition_keys[dimension]:
            name = f"{dimension}.{key}"
            a_value = a.get(key)
            b_value = b.get(key)
            if a_value is None or b_value is None:
                dim_errors.append(
                    f"missing essential evidence: {name} is null in "
                    f"{'A' if a_value is None else 'B'}"
                )
            elif a_value != b_value:
                dim_errors.append(
                    f"incompatible conditions: {name} differs ({a_value!r} vs {b_value!r})"
                )

        for key in optional_condition_keys.get(dimension, ()):
            name = f"{dimension}.{key}"
            a_value = a.get(key)
            b_value = b.get(key)
            if a_value is not None and b_value is not None:
                if a_value != b_value:
                    dim_errors.append(
                        f"incompatible conditions: {name} differs ({a_value!r} vs {b_value!r})"
                    )
            elif a_value is None and b_value is None:
                dim_unknowns.append(f"{name} is null in A and B")
            else:
                dim_unknowns.append(f"{name} is null in {'A' if a_value is None else 'B'}")
                dim_errors.append(
                    f"incompatible conditions: {name} present in only one receipt "
                    f"({a_value!r} vs {b_value!r})"
                )

        if dimension == "evaluator":
            for label, side in (("A", a), ("B", b)):
                if side.get("independent") is not True:
                    dim_errors.append(f"receipt {label} evaluator.independent is not true")

        return dim_errors, dim_unknowns, not dim_errors

    condition_dimensions = ("host", "task", "model", "budget", "evaluator")
    condition_comparable = {}
    for dimension in condition_dimensions:
        dim_errors, dim_unknowns, is_comparable = evaluate_condition_dimension(dimension)
        errors.extend(dim_errors)
        unknowns.extend(dim_unknowns)
        condition_comparable[dimension] = is_comparable

    def verified_controlled(receipt):
        controls = (receipt.get("integrity") or {}).get("controls") or {}
        return (all(controls.get(key) == "PASS" for key in CONTROL_KEYS)
                and controls.get("journal_evidence") == "PASS")

    controlled_a = verified_controlled(first)
    controlled_b = verified_controlled(second)

    # Any FAIL control always blocks, including under --allow-local. Every
    # recorded control is checked, not only the canonical names, because the
    # receipt schema permits additional control entries.
    degraded_reasons = []
    for label, receipt in (("A", first), ("B", second)):
        controls = (receipt.get("integrity") or {}).get("controls") or {}
        for key, value in controls.items():
            if value == "FAIL":
                errors.append(f"receipt {label} integrity control {key} is 'FAIL'")
            elif value != "PASS":
                degraded_reasons.append(
                    f"receipt {label} integrity control {key} is {value!r} (degraded local evidence)"
                )
        if "journal_evidence" not in controls:
            degraded_reasons.append(
                f"receipt {label} integrity control 'journal_evidence' is missing (degraded local evidence)"
            )

    a_je = ((first.get("integrity") or {}).get("controls") or {}).get("journal_evidence")
    b_je = ((second.get("integrity") or {}).get("controls") or {}).get("journal_evidence")
    if a_je != "PASS" and b_je != "PASS":
        unknowns.append(f"integrity.controls.journal_evidence is {a_je or 'ABSENT'} in A and {b_je or 'ABSENT'} in B")
    elif a_je != "PASS":
        unknowns.append(f"integrity.controls.journal_evidence is {a_je or 'ABSENT'} in A")
    elif b_je != "PASS":
        unknowns.append(f"integrity.controls.journal_evidence is {b_je or 'ABSENT'} in B")

    # Claimed mode must match verified controls; never trust self-claim.
    for label, receipt, verified in (
        ("A", first, controlled_a),
        ("B", second, controlled_b),
    ):
        claimed = receipt.get("evaluation_mode")
        expected = "controlled" if verified else "local"
        if claimed != expected:
            errors.append(
                f"receipt {label} evaluation_mode is {claimed!r}, verified {expected!r}"
            )

    if controlled_a != controlled_b:
        errors.append(
            "evaluation modes differ: "
            f"A={'controlled' if controlled_a else 'local'}, "
            f"B={'controlled' if controlled_b else 'local'}"
        )
    elif not controlled_a and not args.allow_local:
        errors.append(
            "local evaluation cannot claim controlled comparability "
            "(use --allow-local to compare as local)"
        )

    # The canonical control set is required; subsetting is not allowed.
    req_a = (first.get("integrity") or {}).get("required_controls")
    req_b = (second.get("integrity") or {}).get("required_controls")
    if req_a != list(CONTROL_KEYS):
        errors.append(
            f"receipt A required_controls is {req_a!r}, expected {CONTROL_KEYS!r}"
        )
    if req_b != list(CONTROL_KEYS):
        errors.append(
            f"receipt B required_controls is {req_b!r}, expected {CONTROL_KEYS!r}"
        )

    # NO_TESTS is not independent scoring and never comparable.
    for label, receipt in (("A", first), ("B", second)):
        if (receipt.get("correctness") or {}).get("hidden_verdict") == "NO_TESTS":
            errors.append(f"receipt {label} hidden_verdict is NO_TESTS")

    if args.require_same_packet and first.get("packet_sha256") != second.get("packet_sha256"):
        errors.append("packet hashes differ")

    def dim_complete(receipt, dimension, keys):
        section = receipt.get(dimension) or {}
        return all(section.get(key) is not None for key in keys)

    row_keys = {
        "cost": ["prompt_tokens", "completion_tokens", "reasoning_tokens",
                 "cached_tokens", "cost_usd", "cost_origin"],
        "runtime": ["wall_seconds", "tool_seconds", "verification_seconds", "setup_seconds"],
        "lifecycle": ["plugin_spawned", "plugin_end_reason", "exit_code",
                      "protocol_errors", "cleanup_verified"],
    }
    rows = {
        "correctness": _row(
            "correctness",
            first.get("correctness"),
            second.get("correctness"),
            (first.get("correctness") or {}).get("hidden_verdict") is not None
            and (first.get("correctness") or {}).get("hidden_verdict") != "NO_TESTS"
            and (second.get("correctness") or {}).get("hidden_verdict") is not None
            and (second.get("correctness") or {}).get("hidden_verdict") != "NO_TESTS",
        ),
        "completion": _row(
            "completion",
            first.get("completion"),
            second.get("completion"),
            (first.get("completion") or {}).get("verdict") is not None
            and (second.get("completion") or {}).get("verdict") is not None,
        ),
    }
    for dimension, keys in row_keys.items():
        rows[dimension] = _row(
            dimension,
            first.get(dimension),
            second.get(dimension),
            dim_complete(first, dimension, keys) and dim_complete(second, dimension, keys),
        )
    for dimension in ("cost", "runtime", "lifecycle"):
        a_dim = first.get(dimension) or {}
        b_dim = second.get(dimension) or {}
        for key in set(a_dim) | set(b_dim):
            a_null = a_dim.get(key) is None
            b_null = b_dim.get(key) is None
            if a_null and b_null:
                unknowns.append(f"{dimension}.{key} is null in A and B")
            elif a_null:
                unknowns.append(f"{dimension}.{key} is null in A")
            elif b_null:
                unknowns.append(f"{dimension}.{key} is null in B")

    verdict = "COMPARABLE" if not errors else "NOT_COMPARABLE"
    mode = "controlled" if controlled_a and controlled_b else "local"
    evidence_status = (
        "DEGRADED"
        if (degraded_reasons or not (controlled_a and controlled_b))
        else "COMPLETE"
    )
    integrity_deviations = [
        error for error in errors
        if "integrity" in error
        or "evaluation_mode" in error
        or "evaluation modes" in error
        or "local evaluation" in error
        or "required_controls" in error
        or "NO_TESTS" in error
    ] + degraded_reasons
    report = {
        "comparison_version": "1",
        "verdict": verdict,
        "mode": mode,
        "evidence_status": evidence_status,
        "arms": {"a": first.get("arm"), "b": second.get("arm")},
        "packet_sha256": {
            "a": first.get("packet_sha256"),
            "b": second.get("packet_sha256"),
            "match": first.get("packet_sha256") == second.get("packet_sha256"),
        },
        "conditions": {
            dimension: _row(
                dimension,
                first.get(dimension),
                second.get(dimension),
                condition_comparable[dimension],
            )
            for dimension in condition_dimensions
        },
        "integrity": {
            "a_evaluation_mode": "controlled" if controlled_a else "local",
            "b_evaluation_mode": "controlled" if controlled_b else "local",
            "evidence_status": evidence_status,
            "degraded_reasons": degraded_reasons,
            "a_controls": (first.get("integrity") or {}).get("controls"),
            "b_controls": (second.get("integrity") or {}).get("controls"),
            "deviations": integrity_deviations,
        },
        "rows": rows,
        "unknowns": sorted(set(unknowns)),
        "errors": errors,
    }
    return report


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _add_schema_args(parser):
    parser.add_argument("document", help="JSON document to validate")
    parser.add_argument("--schema", required=False, help="explicit schema path")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="loop_contract.py",
        description="vb-agent loop evaluation contract adapter (stdlib only).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    build = sub.add_parser("build-packet", help="build a packet v1 from existing freeze/contract artifacts")
    build.add_argument("--freeze", required=True)
    build.add_argument("--contract", required=True)
    build.add_argument("--plugin", required=False)
    build.add_argument("--arm", required=True)
    build.add_argument("--output", required=True)
    build.add_argument("--baseline-commit", default=None)
    build.add_argument("--baseline-tree", default=None)
    build.add_argument("--task-base-commit", default=None)
    build.add_argument("--task-base-tree", default=None)
    build.add_argument("--provider", default=None)
    build.add_argument("--model", default=None)
    build.add_argument("--wire-api", default=None)
    build.add_argument("--endpoint", default=None)
    build.add_argument("--policy", default=None)
    build.add_argument("--context-budget", type=int, default=None)
    build.add_argument("--protocol-version", default="1")
    build.add_argument("--required-controls", nargs="*", default=None)
    build.add_argument("--spend-authorization", default=None)
    build.add_argument("--max-provider-requests", type=int, default=None,
                       help="freeze the authorized request cap for the result (including retries)")

    validate_packet = sub.add_parser("validate-packet", help="validate a packet v1")
    _add_schema_args(validate_packet)

    validate_receipt = sub.add_parser("validate-receipt", help="validate an evaluation receipt v1")
    _add_schema_args(validate_receipt)

    validate_conformance = sub.add_parser("validate-conformance", help="validate a conformance receipt v1")
    _add_schema_args(validate_conformance)

    conformance = sub.add_parser("conformance-receipt", help="build a conformance receipt v1")
    conformance.add_argument("--check-report", required=True)
    conformance.add_argument("--smoke-journal", required=True)
    conformance.add_argument("--regressions", required=True)
    conformance.add_argument("--baseline-commit", default=None)
    conformance.add_argument("--protocol-version", default="1")
    conformance.add_argument("--output", required=True)

    evaluation = sub.add_parser("evaluation-receipt", help="collect an evaluation receipt v1 from run artifacts")
    evaluation.add_argument("--packet", required=True)
    evaluation.add_argument("--run-dir", required=True)
    evaluation.add_argument("--arm", default=None)
    evaluation.add_argument("--result", default=None)
    evaluation.add_argument("--journal", default=None)
    evaluation.add_argument("--output", required=True)

    compare = sub.add_parser("compare", help="compare two receipts with fail-closed rules")
    compare.add_argument("--receipts", nargs=2, required=True)
    compare.add_argument("--allow-local", action="store_true", help="allow local-mode comparison (never controlled)")
    compare.add_argument("--require-same-packet", action="store_true")
    compare.add_argument("--output", default=None)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "build-packet":
            packet = build_packet(args)
            errors = validate_against(PACKET_SCHEMA, packet)
            if errors:
                raise ContractError(
                    "built packet does not satisfy schema v1: " + "; ".join(errors[:5])
                )
            dump_json(packet, args.output)
            print(
                json.dumps(
                    {
                        "packet": args.output,
                        "packet_sha256": sha256_json(packet),
                        "arm": packet["arm"],
                    }
                ),
                file=sys.stderr,
            )
            return 0
        if args.command == "validate-packet":
            schema = pathlib.Path(args.schema) if args.schema else PACKET_SCHEMA
            report = _validation_report(schema, load_json(args.document))
            dump_json(report)
            return 0 if report["valid"] else 1
        if args.command == "validate-receipt":
            schema = pathlib.Path(args.schema) if args.schema else RECEIPT_SCHEMA
            report = _validation_report(schema, load_json(args.document))
            dump_json(report)
            return 0 if report["valid"] else 1
        if args.command == "validate-conformance":
            schema = pathlib.Path(args.schema) if args.schema else CONFORMANCE_SCHEMA
            report = _validation_report(schema, load_json(args.document))
            dump_json(report)
            return 0 if report["valid"] else 1
        if args.command == "conformance-receipt":
            receipt = build_conformance_receipt(args)
            errors = validate_against(CONFORMANCE_SCHEMA, receipt)
            if errors:
                raise ContractError(
                    "built conformance receipt does not satisfy schema v1: "
                    + "; ".join(errors[:5])
                )
            dump_json(receipt, args.output)
            print(
                json.dumps(
                    {
                        "conformance_receipt": args.output,
                        "verdict": receipt["verdict"],
                        "task_quality_claimed": receipt["task_quality_claimed"],
                    }
                ),
                file=sys.stderr,
            )
            return 0
        if args.command == "evaluation-receipt":
            receipt = collect_receipt(args)
            errors = validate_against(RECEIPT_SCHEMA, receipt)
            if errors:
                raise ContractError(
                    "collected receipt does not satisfy schema v1: "
                    + "; ".join(errors[:5])
                )
            dump_json(receipt, args.output)
            print(
                json.dumps(
                    {
                        "evaluation_receipt": args.output,
                        "arm": receipt["arm"],
                        "evaluation_mode": receipt["evaluation_mode"],
                        "unknown_count": len(receipt["unknowns"]),
                    }
                ),
                file=sys.stderr,
            )
            return 0
        if args.command == "compare":
            report = compare_receipts(args)
            dump_json(report, args.output)
            return 0 if report["verdict"] == "COMPARABLE" else 1
    except ContractError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
