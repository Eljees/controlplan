"""Gold Corpus v0.1 baseline freeze. Do not retune workflow packs to chase this file."""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version as pkg_version
from pathlib import Path
from typing import Any

MISS_TAXONOMY = (
    "CALL_PATH_UNRESOLVED",
    "MIDDLEWARE_DOMINANCE",
    "SHARED_POLICY_UNRESOLVED",
    "REPOSITORY_SCOPE_UNRESOLVED",
    "DECORATOR_SEMANTICS",
    "DYNAMIC_DISPATCH",
    "SESSION_MODEL_UNRESOLVED",
    "EVENT_EDGE_UNRESOLVED",
    "FRAMEWORK_EXTRACTION",
    "EVIDENCE_OVERCLAIM",
    "EVIDENCE_UNDERCLAIM",
    "UNKNOWN_AS_FAIL",
    "UNKNOWN_AS_PASS",
    "OTHER",
)

CHALLENGE_TO_TAXONOMY = {
    "middleware_negative_path": "MIDDLEWARE_DOMINANCE",
    "one_bypass_without_condemning_whole_app": "REPOSITORY_SCOPE_UNRESOLVED",
    "security_behavior_outside_route": "CALL_PATH_UNRESOLVED",
    "decorator_name_is_not_admin_required": "DECORATOR_SEMANTICS",
    "looks_protected_auth_only": "SHARED_POLICY_UNRESOLVED",
    "no_explicit_tenant_filter_on_route": "REPOSITORY_SCOPE_UNRESOLVED",
    "logout_looks_implemented": "SESSION_MODEL_UNRESOLVED",
    "indirect_logout_call_path": "CALL_PATH_UNRESOLVED",
    "state_exists_but_not_globally_enforced": "SESSION_MODEL_UNRESOLVED",
    "route_does_not_check_suspended_at": "SESSION_MODEL_UNRESOLVED",
    "dependency_dominance": "SHARED_POLICY_UNRESOLVED",
    "looks_complete_locally": "CALL_PATH_UNRESOLVED",
}

BLOCKER_BUCKETS = {"fp", "fn_certainty", "false_certainty", "mismatch"}
MISS_BUCKETS = BLOCKER_BUCKETS | {"miss_unknown", "conservative"}

RULESET_FILES = (
    "src/agentctl/workflow.py",
    "src/agentctl/auth_state.py",
    "src/agentctl/routes.py",
    "src/agentctl/appgraph.py",
    "src/agentctl/appfacts.py",
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BASELINE_DIR = REPO_ROOT / "reports" / "gold-corpus"


def analyzer_digest(root: Path | None = None) -> str:
    base = Path(root) if root is not None else REPO_ROOT
    hasher = hashlib.sha256()
    for rel in RULESET_FILES:
        path = base / rel
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(path.read_bytes() if path.is_file() else b"missing")
        hasher.update(b"\n")
    return hasher.hexdigest()[:16]


def git_commit(root: Path | None = None) -> str:
    base = Path(root) if root is not None else REPO_ROOT
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=base,
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    if out.returncode != 0:
        return "unknown"
    return (out.stdout or "").strip() or "unknown"


def package_version() -> str:
    try:
        return pkg_version("agentctl")
    except PackageNotFoundError:
        return "0.1.0"


def reproducibility_header(*, tests_collected: int | None = None, root: Path | None = None) -> dict[str, Any]:
    return {
        "date": datetime.now(timezone.utc).date().isoformat(),
        "git_commit": git_commit(root),
        "agentcontrol": package_version(),
        "python": platform.python_version(),
        "tests_collected": tests_collected,
        "corpus_version": "gold-v0.1",
        "fixtures": 12,
        "framework": "fastapi",
        "analyzer_ruleset": analyzer_digest(root),
    }


def classify_cell(cell: dict[str, Any], run: dict[str, Any]) -> str | None:
    bucket = str(cell.get("bucket") or "")
    if bucket not in MISS_BUCKETS:
        return None
    truth = str(cell.get("truth") or "")
    observed = str(cell.get("observed") or "")
    if bucket == "false_certainty" or (truth == "UNKNOWN" and observed in {"PASS", "FAIL"}):
        return "UNKNOWN_AS_FAIL" if observed == "FAIL" else "UNKNOWN_AS_PASS"
    if bucket == "fn_certainty" or (truth == "FAIL" and observed == "PASS"):
        return "EVIDENCE_OVERCLAIM"
    if bucket == "fp" or (truth == "PASS" and observed == "FAIL"):
        return "EVIDENCE_OVERCLAIM"
    if bucket == "conservative":
        return "EVIDENCE_UNDERCLAIM"
    challenge = run.get("challenge") or {}
    primary = ""
    if isinstance(challenge, dict):
        primary = str(challenge.get("primary") or "")
    elif isinstance(challenge, list) and challenge:
        primary = str(challenge[0])
    mapped = CHALLENGE_TO_TAXONOMY.get(primary)
    if mapped:
        return mapped
    patterns = run.get("patterns") or {}
    enforcement = str(patterns.get("enforcement") or "")
    if "middleware" in enforcement:
        return "MIDDLEWARE_DOMINANCE"
    if "repository" in enforcement:
        return "REPOSITORY_SCOPE_UNRESOLVED"
    if "decorator" in enforcement:
        return "DECORATOR_SEMANTICS"
    if "session" in enforcement:
        return "SESSION_MODEL_UNRESOLVED"
    return "CALL_PATH_UNRESOLVED" if bucket == "miss_unknown" else "OTHER"


def attach_taxonomy(scored: dict[str, Any]) -> dict[str, Any]:
    failures: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    for run in scored.get("runs") or []:
        challenge = run.get("challenge") or {}
        for cell in run.get("cells") or []:
            classification = classify_cell(cell, run)
            cell["classification"] = classification
            if classification is None:
                continue
            bucket = str(cell.get("bucket") or "")
            row = {
                "fixture": cell.get("fixture") or run.get("id"),
                "requirement": cell.get("requirement"),
                "expected": cell.get("truth"),
                "actual": cell.get("observed"),
                "bucket": bucket,
                "classification": classification,
                "blocker": bucket in BLOCKER_BUCKETS,
                "evidence_grade": cell.get("evidence_grade"),
                "challenge": challenge.get("primary") if isinstance(challenge, dict) else challenge,
                "kind": run.get("kind"),
                "workflow": run.get("workflow"),
            }
            failures.append(row)
            counts[classification] += 1
    scored["failures"] = failures
    scored["by_taxonomy"] = dict(counts)
    return scored


def beta_gates(scored: dict[str, Any]) -> dict[str, Any]:
    high = scored.get("high_precision")
    fcr = scored.get("false_certainty_rate")
    clean_fp = list(scored.get("clean_high_false_positives") or [])
    unknown_as_fail = [
        row
        for row in scored.get("failures") or []
        if row.get("classification") == "UNKNOWN_AS_FAIL"
    ]
    checks = {
        "high_critical_precision_ge_90": high is None or float(high) >= 90.0,
        "clean_fixture_high_fp_eq_0": len(clean_fp) == 0,
        "false_certainty_le_5": fcr is None or float(fcr) <= 5.0,
        "unknown_never_coerced_to_fail": not unknown_as_fail,
        "seed_ok": bool(scored.get("seed_ok")),
    }
    return {
        "pass": all(checks.values()),
        "checks": checks,
        "clean_high_false_positives": clean_fp,
        "unknown_as_fail": unknown_as_fail,
    }


def write_baseline(
    scored: dict[str, Any],
    dest: Path,
    *,
    header: dict[str, Any] | None = None,
) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    attach_taxonomy(scored)
    payload = {
        "header": header or reproducibility_header(),
        "metrics": {key: value for key, value in scored.items() if key != "runs"},
        "gates": beta_gates(scored),
    }
    (dest / "baseline.json").write_text(json.dumps(payload, indent=2, default=str) + "\n", encoding="utf-8")
    (dest / "baseline.md").write_text(render_baseline_md(scored, payload["header"], payload["gates"]), encoding="utf-8")
    (dest / "failures.json").write_text(
        json.dumps(scored.get("failures") or [], indent=2, default=str) + "\n",
        encoding="utf-8",
    )
    (dest / "by-pattern.json").write_text(
        json.dumps(
            {
                "by_pattern": scored.get("by_pattern") or {},
                "by_workflow": scored.get("by_workflow") or {},
                "by_requirement": scored.get("by_requirement") or {},
                "by_taxonomy": scored.get("by_taxonomy") or {},
                "weakest_resolution": scored.get("weakest_resolution") or [],
            },
            indent=2,
            default=str,
        )
        + "\n",
        encoding="utf-8",
    )


def load_baseline(path: Path) -> dict[str, Any]:
    target = path if path.is_file() else path / "baseline.json"
    return json.loads(target.read_text(encoding="utf-8"))


def compare_baseline(current: dict[str, Any], accepted: dict[str, Any]) -> dict[str, Any]:
    metrics = accepted.get("metrics") or accepted
    regressions: list[str] = []
    cur_high = current.get("high_precision")
    base_high = metrics.get("high_precision")
    if cur_high is not None and base_high is not None and float(cur_high) + 0.05 < float(base_high):
        regressions.append(f"HIGH precision {base_high}% → {cur_high}%")
    cur_fcr = current.get("false_certainty_rate")
    base_fcr = metrics.get("false_certainty_rate")
    if cur_fcr is not None and base_fcr is not None and float(cur_fcr) > float(base_fcr) + 0.05:
        regressions.append(f"false certainty {base_fcr}% → {cur_fcr}%")
    new_fp = [
        row
        for row in current.get("clean_high_false_positives") or []
        if row not in (metrics.get("clean_high_false_positives") or [])
    ]
    if new_fp:
        regressions.append("new HIGH false positives: " + ", ".join(new_fp))
    base_ok = set(metrics.get("solved_cells") or [])
    current_blockers = {
        f"{row.get('fixture')}:{row.get('requirement')}"
        for row in current.get("failures") or []
        if row.get("blocker")
    }
    for key in sorted(base_ok & current_blockers):
        regressions.append(f"solved fixture regresses: {key}")
    return {
        "ok": not regressions,
        "regressions": regressions,
        "current_high_precision": cur_high,
        "baseline_high_precision": base_high,
    }


def render_compare(result: dict[str, Any]) -> str:
    lines = ["GOLD CORPUS REGRESSION"]
    if result.get("baseline_high_precision") is not None:
        lines.append(
            f"HIGH precision {result['baseline_high_precision']}% → {result['current_high_precision']}%"
        )
    if result.get("ok"):
        lines.append("NO REGRESSION")
        return "\n".join(lines)
    lines.append("MERGE BLOCKED")
    for row in result.get("regressions") or []:
        lines.append(f"- {row}")
    return "\n".join(lines)


def _fmt_pct(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.1f}%"


def render_baseline_md(scored: dict[str, Any], header: dict[str, Any], gates: dict[str, Any]) -> str:
    lines = [
        "# Gold Corpus v0.1 Baseline",
        "",
        "CONTROL PLAN GOLD CORPUS",
        f"Date:               {header.get('date')}",
        f"Git commit:         {header.get('git_commit')}",
        f"AgentControl:       {header.get('agentcontrol')}",
        f"Python:             {header.get('python')}",
        f"Tests collected:    {header.get('tests_collected') if header.get('tests_collected') is not None else 'see release-check'}",
        f"Corpus version:     {header.get('corpus_version')}",
        f"Fixtures:           {scored.get('fixtures')}",
        f"Framework:          {header.get('framework')}",
        f"Analyzer ruleset:   {header.get('analyzer_ruleset')}",
        "",
        f"Fixtures                         {scored.get('fixtures')}",
        f"Requirements                     {scored.get('requirements')}",
        f"True Positives                   {scored.get('true_positive')}",
        f"False Positives                  {scored.get('false_positive')}",
        f"False Negatives                  {scored.get('false_negative')}",
        f"True Negatives                   {scored.get('true_negative')}",
        f"Correct UNKNOWN                  {scored.get('correct_unknown')}",
        f"Honest miss (UNKNOWN)            {scored.get('miss_unknown')}",
        f"Conservative UNKNOWN             {scored.get('conservative')}",
        f"False Certainty                  {scored.get('false_certainty')}",
        f"Broken confirmed                 {scored.get('broken_confirmed')}",
        f"Broken UNKNOWN                   {scored.get('broken_unknown')}",
        f"Broken resolution                {_fmt_pct(scored.get('broken_resolution_rate'))}",
        f"High/Critical Precision          {_fmt_pct(scored.get('high_precision'))}",
        f"Recall (confident only)          {_fmt_pct(scored.get('recall'))}",
        f"Specificity                      {_fmt_pct(scored.get('specificity'))}",
        f"False Positive Rate              {_fmt_pct(scored.get('false_positive_rate'))}",
        f"False Negative Rate              {_fmt_pct(scored.get('false_negative_rate'))}",
        f"False Certainty Rate             {_fmt_pct(scored.get('false_certainty_rate'))}",
        f"Correct UNKNOWN rate             {_fmt_pct(scored.get('unknown_accuracy'))}",
        "",
        f"Beta gates: {'PASS' if gates.get('pass') else 'NOT YET'}",
        "",
        "Primary misses",
    ]
    taxonomy = scored.get("by_taxonomy") or {}
    if not taxonomy:
        lines.append("none")
    else:
        for index, (name, count) in enumerate(sorted(taxonomy.items(), key=lambda item: (-item[1], item[0])), start=1):
            lines.append(f"{index}. {name:<34} {count}")
    lines.append("")
    lines.append("Do not retune production workflow packs to chase this file.")
    lines.append("Evidence Model v1 is driven by this miss distribution.")
    lines.append("")
    return "\n".join(lines)
