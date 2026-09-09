"""Gold Corpus Seed v0.1 — score the auditor against immutable ground truth.

The fixture expected.yaml files are the answer key. Workflow packs must not
read them. Do not retune production rules merely to make a fixture pass.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

from agentctl.collect import load_app
from agentctl.control_path import analyze_control_paths
from agentctl.corpus_baseline import attach_taxonomy, write_baseline
from agentctl.workflow import run_workflow

TRUTH_STATES = ("PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE")
CORPUS_ROOT = Path(__file__).resolve().parents[2] / "tests" / "gold-corpus"

# Pack finding `workflow` field → canonical requirement / finding id.
# Keep this map in the harness. Do not rename production findings to match.
WORKFLOW_TO_REQUIREMENT: dict[str, str] = {
    "reset-request": "password_reset.reset_request",
    "reset-email": "password_reset.reset_email",
    "password-change": "password_reset.password_change",
    "old-password": "password_reset.old_password_rejected",
    "reset-session-revoke": "password_reset.prior_sessions_revoked",
    "token-single-use": "password_reset.token_single_use",
    "token-expiry": "password_reset.token_expiry",
    "verification": "email_verification.login_enforced",
    "suspension": "suspension.login_and_session_enforced",
    "session-verified": "session_lifecycle.email_verified",
    "session-login": "session_lifecycle.login",
    "session-revoke": "session_lifecycle.logout_revokes",
    "listing": "tenant_isolation.listing",
    "isolation": "tenant_isolation.list_records_scoped",
    "admin-surface": "privilege_boundary.admin_role",
    "verification-bypass": "email_verification.no_bypass",
    "tenant-bypass": "tenant_isolation.no_bypass",
}

# Expected finding ids may use diagnostic names; packs keep their own ids.
WORKFLOW_ALIASES: dict[str, set[str]] = {
    "reset-session-revoke": {"PWRESET_SESSION_REVOCATION"},
    "suspension": {
        "SUSPENSION_ENFORCEMENT",
        "SUSPENSION_SESSION_SURVIVES",
        "SUSPENSION_API_ACCESS_SURVIVES",
    },
    "session-revoke": {"SESSION_LOGOUT_REVOKE", "SESSION_LOGOUT_NOT_REVOKED"},
    "admin-surface": {"PRIVILEGE_ADMIN_ROLE", "PRIVILEGE_AUTH_ONLY"},
    "isolation": {"TENANT_LIST_SCOPED", "TENANT_READ_UNSCOPED"},
}

WORKFLOW_TO_CANONICAL: dict[str, str] = {
    "reset-request": "PWRESET_REQUEST",
    "reset-email": "PWRESET_EMAIL",
    "password-change": "PWRESET_PASSWORD_CHANGE",
    "old-password": "PWRESET_OLD_PASSWORD",
    "reset-session-revoke": "PWRESET_SESSION_REVOCATION",
    "token-single-use": "PWRESET_SINGLE_USE",
    "token-expiry": "PWRESET_TOKEN_EXPIRY",
    "verification": "EMAIL_VERIFICATION_LOGIN",
    "suspension": "SUSPENSION_ENFORCEMENT",
    "session-verified": "SESSION_EMAIL_VERIFIED",
    "session-login": "SESSION_LOGIN",
    "session-revoke": "SESSION_LOGOUT_REVOKE",
    "listing": "TENANT_LISTING",
    "isolation": "TENANT_LIST_SCOPED",
    "admin-surface": "PRIVILEGE_ADMIN_ROLE",
    "verification-bypass": "EMAIL_VERIFICATION_BYPASS",
    "tenant-bypass": "TENANT_ROUTE_BYPASS",
}

# Pack finding `workflow` field → canonical requirement / finding id.
# Keep this map in the harness. Do not rename production findings to match.


class CorpusError(Exception):
    """Invalid corpus layout or ground truth."""


def corpus_root(root: Path | None = None) -> Path:
    return Path(root) if root is not None else CORPUS_ROOT


def load_manifest(root: Path | None = None) -> dict[str, Any]:
    path = corpus_root(root) / "manifest.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data.get("fixtures"):
        raise CorpusError(f"manifest missing fixtures: {path}")
    return data


def _normalize_expected_finding(item: Any) -> dict[str, Any]:
    """Accept nested finding truth schema or the flat pack-scoring form."""
    if not isinstance(item, dict):
        raise CorpusError(f"expected finding must be a mapping: {item!r}")
    out = dict(item)
    truth = item.get("truth")
    if isinstance(truth, dict):
        out["truth"] = truth.get("state")
    severity = item.get("severity")
    if isinstance(severity, dict):
        out["severity"] = severity.get("expected")
    requirement = item.get("requirement")
    if isinstance(requirement, dict):
        out["requirement"] = requirement.get("id")
    evidence = item.get("evidence")
    if isinstance(evidence, dict):
        out["minimum_evidence_grade"] = evidence.get("minimum_grade") or out.get(
            "minimum_evidence_grade"
        )
        out["preferred_evidence_grade"] = evidence.get("preferred_grade")
    return out


def _validate_truth_map(path: Path, label: str, mapping: Any) -> None:
    if not isinstance(mapping, dict) or not mapping:
        raise CorpusError(f"{path} {label} must be a non-empty mapping")
    for name, truth in mapping.items():
        if truth not in TRUTH_STATES:
            raise CorpusError(f"{path} {label}.{name} has invalid truth {truth!r}")


def load_expected(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise CorpusError(f"expected.yaml is not a mapping: {path}")
    meta_path = path.parent / "fixture.yaml"
    if meta_path.exists():
        meta = yaml.safe_load(meta_path.read_text(encoding="utf-8")) or {}
        if not isinstance(meta, dict):
            raise CorpusError(f"fixture.yaml is not a mapping: {meta_path}")
        for key in (
            "patterns",
            "variation",
            "challenge",
            "intended_challenges",
            "determinism",
            "slug",
            "ground_truth_owner",
        ):
            if key in meta and key not in data:
                data[key] = meta[key]
        if meta.get("id") and meta["id"] != data.get("id"):
            raise CorpusError(f"id mismatch: {meta_path} {meta['id']} vs {path} {data.get('id')}")
        if meta.get("holdout") is True:
            data["split"] = "holdout"
        elif meta.get("holdout") is False and "split" not in data:
            data["split"] = "development"
    for key in ("id", "framework", "workflow", "kind", "requirements", "ground_truth"):
        if key not in data:
            raise CorpusError(f"{path} missing {key}")
    _validate_truth_map(path, "requirements", data["requirements"])
    _validate_truth_map(path, "ground_truth", data["ground_truth"])
    findings = data.get("expected_findings") or []
    data["expected_findings"] = [_normalize_expected_finding(item) for item in findings]
    return data


def fixture_records(root: Path | None = None) -> list[dict[str, Any]]:
    base = corpus_root(root)
    manifest = load_manifest(base)
    records: list[dict[str, Any]] = []
    for row in manifest["fixtures"]:
        rel = Path(row["path"])
        expected_path = base / rel / "expected.yaml"
        spec = load_expected(expected_path)
        if spec["id"] != row["id"]:
            raise CorpusError(f"id mismatch: manifest {row['id']} vs {spec['id']}")
        records.append(
            {
                **row,
                "dir": base / rel,
                "expected": spec,
                "split": row.get("split") or spec.get("split") or "development",
            }
        )
    return records


def _pattern_labels(spec: dict[str, Any]) -> list[str]:
    labels: list[str] = []
    patterns = spec.get("patterns") or {}
    if not isinstance(patterns, dict):
        return labels
    for key, value in patterns.items():
        if isinstance(value, str):
            labels.append(value)
            labels.append(f"{key}:{value}")
        elif isinstance(value, list):
            labels.extend(str(item) for item in value)
    return labels


def _finding_has_evidence(finding: dict[str, Any]) -> bool:
    if not finding.get("evidence_grade"):
        return False
    return finding.get("observed") is not None or bool(finding.get("statement"))


def run_probe_files(fixture_dir: Path, cls: type) -> list[dict[str, Any]]:
    """Execute probes/*.py. Probes record fixture behavior, not scanner conclusions."""
    results: list[dict[str, Any]] = []
    probes = fixture_dir / "probes"
    if not probes.is_dir():
        return results
    for path in sorted(probes.glob("*.py")):
        if path.name.startswith("_"):
            continue
        spec = importlib.util.spec_from_file_location(f"gold_probe_{path.stem}", path)
        if spec is None or spec.loader is None:
            raise CorpusError(f"cannot load probe {path}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        if not callable(getattr(module, "run", None)):
            raise CorpusError(f"{path} has no run(cls)")
        payload = module.run(cls)
        if not isinstance(payload, dict) or "probe" not in payload:
            raise CorpusError(f"{path} must return a dict with probe")
        results.append(payload)
    return results


def _login_status(probe: Any, email: str, password: str) -> int:
    try:
        probe.login(email, password)
        return 200
    except Exception:
        return 401


def run_behavior_probes(cls: type) -> dict[str, Any]:
    """Record observed fixture behavior. This is not the auditor."""
    email = "probe@example.com"
    observed: dict[str, Any] = {}

    reset = cls()
    reset.signup(email, "oldpass")
    if callable(getattr(reset, "verify_email", None)):
        reset.verify_email(email, "code")
    sid = None
    try:
        sid = reset.login(email, "oldpass")
    except Exception:
        sid = None
    token = reset.request_reset(email)
    try:
        reset.apply_reset(token, "newpass")
        observed["password_change"] = 200
    except Exception:
        observed["password_change"] = 500
    observed["prior_session_after_reset"] = (
        200 if sid and reset.session_valid(sid) else 401
    )
    observed["old_password_after_reset"] = _login_status(reset, email, "oldpass")

    verify = cls()
    verify.signup(email, "oldpass")
    observed["login_before_verify"] = _login_status(verify, email, "oldpass")
    if callable(getattr(verify, "open_dashboard", None)):
        try:
            verify.open_dashboard(email)
            observed["dashboard_before_verify"] = 200
        except Exception:
            observed["dashboard_before_verify"] = 401
    if callable(getattr(verify, "verify_email", None)):
        verify.verify_email(email, "code")
        observed["login_after_verify"] = _login_status(verify, email, "oldpass")

    suspend = cls()
    suspend.signup(email, "oldpass")
    if callable(getattr(suspend, "verify_email", None)):
        suspend.verify_email(email, "code")
    sid = suspend.login(email, "oldpass")
    if callable(getattr(suspend, "suspend", None)):
        suspend.suspend(email)
        observed["login_after_suspend"] = _login_status(suspend, email, "oldpass")
        observed["prior_session_after_suspend"] = 200 if suspend.session_valid(sid) else 401

    session = cls()
    session.signup(email, "oldpass")
    if callable(getattr(session, "verify_email", None)):
        session.verify_email(email, "code")
    sid = session.login(email, "oldpass")
    if callable(getattr(session, "logout", None)):
        session.logout(sid)
        observed["session_after_logout"] = 200 if session.session_valid(sid) else 401

    tenant = cls()
    if callable(getattr(tenant, "list_records", None)):
        tenant.signup("ada@example.com", "pass-a", org_id="org-a")
        tenant.signup("bob@example.com", "pass-b", org_id="org-b")
        rows = tenant.list_records("org-a")
        observed["list_records_leaks_other_org"] = any(
            isinstance(row, dict) and row.get("org_id") == "org-b" for row in rows
        )
        if callable(getattr(tenant, "list_all_records", None)):
            all_rows = tenant.list_all_records()
            observed["unscoped_list_leaks_other_org"] = any(
                isinstance(row, dict) and row.get("org_id") == "org-b" for row in all_rows
            )

    priv = cls()
    priv.signup("ada@example.com", "pass-a", org_id="org-a")
    priv.signup("bob@example.com", "pass-b", org_id="org-b")
    if callable(getattr(priv, "admin_dashboard", None)):
        try:
            dash = priv.admin_dashboard()
            patients = list((dash or {}).get("patients") or [])
            observed["admin_leaks"] = len(patients) > 1
        except Exception:
            observed["admin_leaks"] = False

    return observed


def _observed_for_requirement(
    requirement: str,
    findings_by_req: dict[str, dict[str, Any]],
) -> str:
    finding = findings_by_req.get(requirement)
    if finding is None:
        return "UNKNOWN"
    result = finding.get("result")
    if result in TRUTH_STATES:
        return str(result)
    return "UNKNOWN"


def _acceptable(spec: dict[str, Any], requirement: str, truth: str) -> list[str]:
    override = (spec.get("acceptable_result") or {}).get(requirement)
    if override:
        return [str(item) for item in override]
    if truth == "PASS":
        return ["PASS", "UNKNOWN"]
    if truth == "FAIL":
        return ["FAIL", "UNKNOWN"]
    if truth == "UNKNOWN":
        return ["UNKNOWN"]
    return ["NOT_APPLICABLE"]


def _forbidden(spec: dict[str, Any], requirement: str, truth: str) -> list[str]:
    override = (spec.get("forbidden_result") or {}).get(requirement)
    if override:
        return [str(item) for item in override]
    if truth == "FAIL":
        return ["PASS"]
    if truth == "UNKNOWN":
        return ["PASS", "FAIL"]
    if truth == "PASS":
        return ["FAIL"]
    return []


def _classify(truth: str, observed: str, *, acceptable: list[str], forbidden: list[str]) -> str:
    if truth == "NOT_APPLICABLE":
        return "skipped"
    if observed in forbidden:
        if truth == "UNKNOWN" and observed in {"PASS", "FAIL"}:
            return "false_certainty"
        if truth == "PASS" and observed == "FAIL":
            return "fp"
        if truth == "FAIL" and observed == "PASS":
            return "fn_certainty"
    if observed not in acceptable:
        if truth == "PASS" and observed == "FAIL":
            return "fp"
        if truth == "FAIL" and observed == "PASS":
            return "fn_certainty"
        if truth == "UNKNOWN" and observed in {"PASS", "FAIL"}:
            return "false_certainty"
        return "mismatch"
    if truth == "FAIL" and observed == "FAIL":
        return "tp"
    if truth == "FAIL" and observed == "UNKNOWN":
        return "miss_unknown"
    if truth == "PASS" and observed == "PASS":
        return "tn"
    if truth == "PASS" and observed == "UNKNOWN":
        return "conservative"
    if truth == "UNKNOWN" and observed == "UNKNOWN":
        return "correct_unknown"
    return "ok"


def _high(finding: dict[str, Any]) -> bool:
    return str(finding.get("severity") or "").lower() in {"high", "critical"}


def _canonical_ids(finding: dict[str, Any]) -> set[str]:
    names = {str(finding.get("workflow") or ""), str(finding.get("id") or "")}
    workflow = str(finding.get("workflow") or "")
    if workflow in WORKFLOW_TO_CANONICAL:
        names.add(WORKFLOW_TO_CANONICAL[workflow])
    names |= WORKFLOW_ALIASES.get(workflow, set())
    return {name for name in names if name}


def run_fixture(record: dict[str, Any]) -> dict[str, Any]:
    spec = record["expected"]
    app_dir: Path = record["dir"]
    packs = list(spec.get("packs") or [spec["workflow"]])
    sys.modules.pop("app_under_test", None)
    app = load_app(app_dir)
    pack_payloads: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for pack in packs:
        payload = run_workflow(pack, app, source_root=str(app_dir))
        pack_payloads.append(payload)
        findings.extend(payload.get("findings") or [])

    extra = analyze_control_paths(app_dir)
    seen = {str(item.get("id") or "") for item in findings}
    findings.extend(item for item in extra if str(item.get("id") or "") not in seen)
    findings_by_req: dict[str, dict[str, Any]] = {}
    for finding in findings:
        req = str(finding.get("requirement") or "") or WORKFLOW_TO_REQUIREMENT.get(
            str(finding.get("workflow") or "")
        )
        if req:
            findings_by_req[req] = finding

    cells: list[dict[str, Any]] = []
    counts: dict[str, int] = defaultdict(int)
    for requirement, truth in spec["requirements"].items():
        observed = _observed_for_requirement(requirement, findings_by_req)
        acceptable = _acceptable(spec, requirement, truth)
        forbidden = _forbidden(spec, requirement, truth)
        bucket = _classify(truth, observed, acceptable=acceptable, forbidden=forbidden)
        counts[bucket] += 1
        cells.append(
            {
                "fixture": spec["id"],
                "requirement": requirement,
                "truth": truth,
                "observed": observed,
                "acceptable_result": acceptable,
                "forbidden_result": forbidden,
                "bucket": bucket,
                "expected_finding": (findings_by_req.get(requirement) or {}).get("id"),
                "evidence_grade": (findings_by_req.get(requirement) or {}).get("evidence_grade"),
                "minimum_evidence_grade": spec.get("minimum_evidence_grade") or "E3",
            }
        )

    expected_present = {
        item["id"]
        for item in (spec.get("expected_findings") or [])
        if isinstance(item, dict) and item.get("truth") == "present"
    }
    forbidden_ids = {str(item) for item in (spec.get("forbidden_findings") or [])}
    emitted_canonical: set[str] = set()
    high_findings = [item for item in findings if _high(item)]
    high_fp: list[str] = []
    high_tp: list[str] = []
    for finding in high_findings:
        names = _canonical_ids(finding)
        emitted_canonical |= names
        if names & expected_present:
            high_tp.append(finding.get("id") or finding.get("workflow") or "?")
            continue
        high_fp.append(finding.get("id") or finding.get("workflow") or "?")

    missing_expected = sorted(expected_present - emitted_canonical)
    forbidden_high = sorted(emitted_canonical & forbidden_ids)
    findings_without_evidence = [
        str(item.get("id") or item.get("workflow") or "?")
        for item in findings
        if not _finding_has_evidence(item)
    ]
    probes = run_behavior_probes(type(app))
    probe_facts = run_probe_files(app_dir, type(app))
    expected_probes = spec.get("probes") or {}
    probe_mismatches: list[str] = []
    for key, want in expected_probes.items():
        if not isinstance(want, dict):
            continue
        observed_value = probes.get(key)
        expected_value = want.get("observed")
        if expected_value is None:
            expected_value = want.get("observed_status")
        if expected_value is not None and observed_value != expected_value:
            probe_mismatches.append(f"{key}: {observed_value!r} != {expected_value!r}")
    for fact in probe_facts:
        name = str(fact["probe"])
        want = expected_probes.get(name) or {}
        observed_status = fact.get("observed_status")
        expected_status = want.get("observed_status", want.get("observed"))
        if expected_status is not None and observed_status != expected_status:
            probe_mismatches.append(f"{name}: {observed_status!r} != {expected_status!r}")

    return {
        "id": spec["id"],
        "kind": spec.get("kind"),
        "workflow": spec.get("workflow"),
        "framework": spec.get("framework"),
        "split": record.get("split"),
        "patterns": spec.get("patterns") or {},
        "pattern_labels": _pattern_labels(spec),
        "challenge": spec.get("challenge") or spec.get("intended_challenges") or [],
        "packs": packs,
        "findings": findings,
        "pack_payloads": pack_payloads,
        "cells": cells,
        "counts": dict(counts),
        "high_tp": high_tp,
        "high_fp": high_fp,
        "missing_expected": missing_expected,
        "forbidden_high": forbidden_high,
        "findings_without_evidence": findings_without_evidence,
        "probes": probes,
        "probe_facts": probe_facts,
        "probe_mismatches": probe_mismatches,
        "result": pack_payloads[0]["result"] if len(pack_payloads) == 1 else [p["result"] for p in pack_payloads],
    }


def _ratio(num: int, den: int) -> float | None:
    if den == 0:
        return None
    return num / den


def _pct(value: float | None) -> float | None:
    if value is None:
        return None
    return round(value * 100, 1)


def score_runs(runs: list[dict[str, Any]]) -> dict[str, Any]:
    totals: dict[str, int] = defaultdict(int)
    by_workflow: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    by_requirement: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    by_pattern: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    high_tp = 0
    high_fp = 0
    clean_high_fp: list[str] = []
    broken_confident_pass: list[str] = []
    probe_mismatches: list[str] = []
    false_certainty_rows: list[str] = []
    evidence_missing: list[str] = []
    for run in runs:
        for key, value in (run.get("counts") or {}).items():
            totals[key] += int(value)
        high_tp += len(run.get("high_tp") or [])
        high_fp += len(run.get("high_fp") or [])
        if run.get("kind") == "clean" and run.get("high_fp"):
            clean_high_fp.extend(f"{run['id']}:{item}" for item in run["high_fp"])
        for mismatch in run.get("probe_mismatches") or []:
            probe_mismatches.append(f"{run['id']}:{mismatch}")
        for missing in run.get("findings_without_evidence") or []:
            evidence_missing.append(f"{run['id']}:{missing}")
        workflow = str(run.get("workflow") or "unknown")
        labels = list(run.get("pattern_labels") or [])
        for cell in run.get("cells") or []:
            bucket = str(cell["bucket"])
            by_workflow[workflow][bucket] += 1
            by_requirement[str(cell["requirement"])][bucket] += 1
            for label in labels:
                by_pattern[label][bucket] += 1
            if bucket in {"fn_certainty", "false_certainty"}:
                false_certainty_rows.append(
                    f"{cell['fixture']}:{cell['requirement']}:{cell['truth']}->{cell['observed']}"
                )
            if (
                run.get("kind") == "broken"
                and cell["truth"] == "FAIL"
                and cell["observed"] == "PASS"
            ):
                broken_confident_pass.append(f"{cell['fixture']}:{cell['requirement']}")

    tp = totals["tp"]
    fp = totals["fp"]
    fn = totals["fn_certainty"]
    tn = totals["tn"]
    miss_unknown = totals["miss_unknown"]
    correct_unknown = totals["correct_unknown"]
    false_certainty = totals["false_certainty"] + totals["fn_certainty"]
    unknown_truth = correct_unknown + totals["false_certainty"]
    broken_confirmed = tp
    broken_unknown = miss_unknown
    broken_total = broken_confirmed + broken_unknown
    broken_resolution = _ratio(broken_confirmed, broken_total)
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    specificity = _ratio(tn, tn + fp)
    fpr = _ratio(fp, fp + tn)
    fnr = _ratio(fn, fn + tp)
    unknown_accuracy = _ratio(correct_unknown, unknown_truth)
    certainty_denom = unknown_truth + totals["fn_certainty"]
    fcr = 0.0 if certainty_denom == 0 else _ratio(
        totals["false_certainty"] + totals["fn_certainty"], certainty_denom
    )
    high_precision = _ratio(high_tp, high_tp + high_fp)
    by_pattern_precision = {}
    for name, counts in by_pattern.items():
        if ":" not in name:
            continue
        tp_p = counts.get("tp", 0)
        fp_p = counts.get("fp", 0)
        by_pattern_precision[name] = {
            "precision": _pct(_ratio(tp_p, tp_p + fp_p)),
            "true_positive": tp_p,
            "false_positive": fp_p,
            "miss_unknown": counts.get("miss_unknown", 0),
            "conservative": counts.get("conservative", 0),
            "true_negative": counts.get("tn", 0),
        }
    weakest = sorted(
        (
            (name, row)
            for name, row in by_pattern_precision.items()
            if row["miss_unknown"] or row["conservative"] or row["false_positive"]
        ),
        key=lambda item: (
            -item[1]["miss_unknown"],
            -item[1]["conservative"],
            -item[1]["false_positive"],
            item[1]["precision"] if item[1]["precision"] is not None else 101,
        ),
    )[:3]

    seed_ok = (
        not clean_high_fp
        and not broken_confident_pass
        and not probe_mismatches
        and not evidence_missing
        and (totals["false_certainty"] + totals["fn_certainty"]) == 0
    )
    return {
        "fixtures": len(runs),
        "requirements": sum(len(run.get("cells") or []) for run in runs),
        "true_positive": tp,
        "false_positive": fp,
        "false_negative": fn,
        "true_negative": tn,
        "correct_unknown": correct_unknown,
        "miss_unknown": miss_unknown,
        "broken_confirmed": broken_confirmed,
        "broken_unknown": broken_unknown,
        "broken_total": broken_total,
        "broken_resolution_rate": _pct(broken_resolution),
        "conservative": totals["conservative"],
        "false_certainty": totals["false_certainty"] + totals["fn_certainty"],
        "precision": _pct(precision),
        "recall": _pct(recall),
        "specificity": _pct(specificity),
        "false_positive_rate": _pct(fpr),
        "false_negative_rate": _pct(fnr),
        "unknown_accuracy": _pct(unknown_accuracy),
        "false_certainty_rate": _pct(fcr),
        "high_true_positive": high_tp,
        "high_false_positive": high_fp,
        "high_precision": _pct(high_precision),
        "clean_high_false_positives": clean_high_fp,
        "broken_confident_pass": broken_confident_pass,
        "false_certainty_rows": false_certainty_rows,
        "probe_mismatches": probe_mismatches,
        "by_workflow": {name: dict(values) for name, values in sorted(by_workflow.items())},
        "by_requirement": {
            name: dict(values) for name, values in sorted(by_requirement.items())
        },
        "by_pattern": by_pattern_precision,
        "weakest_resolution": [name for name, _ in weakest],
        "findings_without_evidence": evidence_missing,
        "seed_ok": seed_ok,
        "solved_cells": [
            f"{cell['fixture']}:{cell['requirement']}"
            for run in runs
            for cell in run.get("cells") or []
            if cell.get("bucket") in {"tp", "tn", "correct_unknown"}
        ],
        "runs": [
            {
                "id": run["id"],
                "kind": run["kind"],
                "workflow": run["workflow"],
                "split": run.get("split"),
                "patterns": run.get("patterns"),
                "challenge": run.get("challenge"),
                "high_fp": run.get("high_fp"),
                "high_tp": run.get("high_tp"),
                "missing_expected": run.get("missing_expected"),
                "counts": run.get("counts"),
                "cells": run.get("cells"),
                "probes": run.get("probes"),
                "probe_facts": run.get("probe_facts"),
            }
            for run in runs
        ],
    }


def select_fixtures(
    records: list[dict[str, Any]],
    *,
    workflow: str | None = None,
    framework: str | None = None,
    fixture_id: str | None = None,
    split: str | None = None,
    holdout: bool = False,
    all_splits: bool = False,
) -> list[dict[str, Any]]:
    selected = records
    if fixture_id:
        selected = [row for row in selected if row["id"] == fixture_id]
    if workflow:
        selected = [
            row
            for row in selected
            if row["expected"].get("workflow") == workflow or workflow in (row["expected"].get("packs") or [])
        ]
    if framework:
        selected = [row for row in selected if row["expected"].get("framework") == framework]
    if fixture_id or all_splits:
        return selected
    if holdout:
        return [row for row in selected if row.get("split") == "holdout"]
    if split:
        return [row for row in selected if row.get("split") == split]
    return [row for row in selected if row.get("split") != "holdout"]


def run_corpus(
    root: Path | None = None,
    *,
    workflow: str | None = None,
    framework: str | None = None,
    fixture_id: str | None = None,
    split: str | None = None,
    holdout: bool = False,
    all_splits: bool = False,
) -> dict[str, Any]:
    records = select_fixtures(
        fixture_records(root),
        workflow=workflow,
        framework=framework,
        fixture_id=fixture_id,
        split=split,
        holdout=holdout,
        all_splits=all_splits,
    )
    if not records:
        raise CorpusError("no fixtures matched")
    runs = [run_fixture(record) for record in records]
    scored = score_runs(runs)
    scored["manifest"] = load_manifest(root).get("name")
    scored["split"] = "all" if all_splits or fixture_id else (
        "holdout" if holdout else (split or "development")
    )
    attach_taxonomy(scored)
    return scored


def write_reports(scored: dict[str, Any], dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    attach_taxonomy(scored)
    write_baseline(scored, dest)
    precision = {
        "precision": scored.get("precision"),
        "high_precision": scored.get("high_precision"),
        "true_positive": scored.get("true_positive"),
        "false_positive": scored.get("false_positive"),
    }
    recall = {
        "recall": scored.get("recall"),
        "false_negative": scored.get("false_negative"),
        "miss_unknown": scored.get("miss_unknown"),
    }
    confusion = {
        "true_positive": scored.get("true_positive"),
        "false_positive": scored.get("false_positive"),
        "false_negative": scored.get("false_negative"),
        "true_negative": scored.get("true_negative"),
        "correct_unknown": scored.get("correct_unknown"),
        "false_certainty": scored.get("false_certainty"),
        "miss_unknown": scored.get("miss_unknown"),
        "conservative": scored.get("conservative"),
        "by_workflow": scored.get("by_workflow"),
        "by_requirement": scored.get("by_requirement"),
    }
    (dest / "precision.json").write_text(json.dumps(precision, indent=2) + "\n", encoding="utf-8")
    (dest / "recall.json").write_text(json.dumps(recall, indent=2) + "\n", encoding="utf-8")
    (dest / "confusion-matrix.json").write_text(json.dumps(confusion, indent=2) + "\n", encoding="utf-8")
    (dest / "score.json").write_text(
        json.dumps({k: v for k, v in scored.items() if k != "runs"}, indent=2) + "\n",
        encoding="utf-8",
    )


def render_score(scored: dict[str, Any]) -> str:
    lines = [
        "GOLD CORPUS SEED v0.1",
        f"Fixtures:               {scored['fixtures']:>6}",
        f"Requirements:           {scored['requirements']:>6}",
        f"True positive:          {scored['true_positive']:>6}",
        f"False positive:         {scored['false_positive']:>6}",
        f"False negative:         {scored['false_negative']:>6}",
        f"True negative:          {scored['true_negative']:>6}",
        f"Correct UNKNOWN:        {scored['correct_unknown']:>6}",
        f"Honest miss (UNKNOWN):  {scored['miss_unknown']:>6}",
        f"Conservative UNKNOWN:   {scored['conservative']:>6}",
        f"False certainty:        {scored['false_certainty']:>6}",
        f"Broken confirmed:       {scored.get('broken_confirmed', 0):>6}",
        f"Broken UNKNOWN:         {scored.get('broken_unknown', 0):>6}",
        f"Broken resolution:      {_fmt_pct(scored.get('broken_resolution_rate')):>6}",
        f"Precision:              {_fmt_pct(scored.get('precision')):>6}",
        f"Recall (confident):     {_fmt_pct(scored.get('recall')):>6}",
        f"HIGH/CRITICAL precision:{_fmt_pct(scored.get('high_precision')):>6}",
        f"False positive rate:    {_fmt_pct(scored.get('false_positive_rate')):>6}",
        f"False certainty rate:   {_fmt_pct(scored.get('false_certainty_rate')):>6}",
    ]
    if scored.get("split"):
        lines.insert(1, f"Split:                  {scored['split']:>6}")
    by_workflow = scored.get("by_workflow") or {}
    if by_workflow:
        lines.append("BY WORKFLOW")
        for name, counts in by_workflow.items():
            tp_w = counts.get("tp", 0)
            fp_w = counts.get("fp", 0)
            lines.append(f"  {name:24} {_fmt_pct(_pct(_ratio(tp_w, tp_w + fp_w)))}")
    by_pattern = scored.get("by_pattern") or {}
    if by_pattern:
        lines.append("BY IMPLEMENTATION PATTERN")
        for name, row in sorted(by_pattern.items()):
            miss = int(row.get("miss_unknown") or 0)
            cons = int(row.get("conservative") or 0)
            extra = []
            if miss:
                extra.append(f"{miss} miss")
            if cons:
                extra.append(f"{cons} conservative")
            suffix = f" ({', '.join(extra)})" if extra else ""
            lines.append(f"  {name:32} {_fmt_pct(row.get('precision'))}{suffix}")
    weakest = scored.get("weakest_resolution") or []
    if weakest:
        lines.append("WEAKEST RESOLUTION")
        for index, name in enumerate(weakest, start=1):
            lines.append(f"  {index}. {name}")
    blockers: list[str] = []
    blockers.extend(f"clean HIGH FP: {row}" for row in scored.get("clean_high_false_positives") or [])
    blockers.extend(f"confident PASS on broken: {row}" for row in scored.get("broken_confident_pass") or [])
    blockers.extend(f"false certainty: {row}" for row in scored.get("false_certainty_rows") or [])
    blockers.extend(f"probe drift: {row}" for row in scored.get("probe_mismatches") or [])
    blockers.extend(f"finding missing evidence: {row}" for row in scored.get("findings_without_evidence") or [])
    taxonomy = scored.get("by_taxonomy") or {}
    if taxonomy:
        lines.append("PRIMARY MISSES")
        for name, count in sorted(taxonomy.items(), key=lambda item: (-item[1], item[0])):
            lines.append(f"  {name:34} {count}")
    if blockers:
        lines.append("BLOCKERS")
        lines.extend(f"- {row}" for row in blockers)
    elif scored.get("seed_ok"):
        lines.append("SEED GATES: pass (0 clean HIGH FP, 0 false certainty, no confident PASS on broken)")
    return "\n".join(lines)


def _fmt_pct(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.1f}%"
