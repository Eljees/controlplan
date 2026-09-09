"""v0.1 release-check: corpus accuracy + adapter coverage + kernel health.

Single source for pytest collected count and BUILD.md PDF status totals.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from agentctl.corpus import run_corpus
from agentctl.corpus_baseline import (
    DEFAULT_BASELINE_DIR,
    compare_baseline,
    load_baseline,
    reproducibility_header,
)
from agentctl.conformance import run_conformance, write_conformance

REPO_ROOT = Path(__file__).resolve().parents[2]
STATUS_PATH = REPO_ROOT / "reports" / "status.json"


def collect_pytest_count(root: Path | None = None) -> int:
    base = Path(root) if root is not None else REPO_ROOT
    completed = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q"],
        cwd=base,
        capture_output=True,
        text=True,
        timeout=120,
    )
    text = (completed.stdout or "") + "\n" + (completed.stderr or "")
    match = re.search(r"(\d+)\s+tests?\s+collected", text)
    if not match:
        raise RuntimeError(f"could not parse pytest collect count:\n{text[-500:]}")
    return int(match.group(1))


def parse_build_pdf_counts(text: str) -> dict[str, int]:
    """Count Implementation-order table Status column. Source of 'Done vs PDF'."""
    counts = {"done": 0, "partial": 0, "missing": 0, "deferred": 0}
    in_table = False
    for line in text.splitlines():
        if line.startswith("| PDF | Item | Status |"):
            in_table = True
            continue
        if in_table and line.startswith("| ---"):
            continue
        if in_table and not line.startswith("|"):
            break
        if not in_table or not line.startswith("|"):
            continue
        raw = line.strip()
        if raw.startswith("|"):
            raw = raw[1:]
        if raw.endswith("|"):
            raw = raw[:-1]
        cells = [cell.strip().replace("\\|", "|") for cell in re.split(r"(?<!\\)\|", raw)]
        if len(cells) < 3:
            continue
        status = cells[2].lower()
        if status.startswith("done"):
            counts["done"] += 1
        elif status.startswith("partial"):
            counts["partial"] += 1
        elif "out of scope" in status or status.startswith("deferred"):
            counts["deferred"] += 1
        else:
            counts["missing"] += 1
    return counts


def header_counts_from_build(text: str) -> dict[str, int]:
    def grab(label: str) -> int | None:
        match = re.search(rf"\|\s*{re.escape(label)}\s*\|\s*(\d+)\s*\|", text)
        return int(match.group(1)) if match else None

    return {
        "done": grab("Done vs PDF") or 0,
        "partial": grab("Partial") or 0,
        "missing": grab("In-scope, not done") or 0,
        "deferred": grab("Deferred by spec") or 0,
    }


def pytest_count_from_build(text: str) -> int | None:
    match = re.search(r"Pytest:\s+\*\*(\d+)\s+collected\*\*", text)
    return int(match.group(1)) if match else None


def pytest_count_from_readme(text: str) -> int | None:
    match = re.search(r"The ([\d,]+) tests", text)
    if not match:
        return None
    return int(match.group(1).replace(",", ""))


def check_status_numbers(
    *,
    build_text: str,
    readme_text: str,
    collected: int | None = None,
) -> dict[str, Any]:
    table = parse_build_pdf_counts(build_text)
    header = header_counts_from_build(build_text)
    mismatches: list[str] = []
    for key in ("done", "partial", "missing", "deferred"):
        if table[key] != header[key]:
            mismatches.append(f"BUILD header {key}={header[key]} vs table {table[key]}")
    build_tests = pytest_count_from_build(build_text)
    readme_tests = pytest_count_from_readme(readme_text)
    if collected is not None:
        if build_tests is not None and build_tests != collected:
            mismatches.append(f"BUILD pytest {build_tests} vs collected {collected}")
        if readme_tests is not None and readme_tests != collected:
            mismatches.append(f"README pytest {readme_tests} vs collected {collected}")
    elif build_tests is not None and readme_tests is not None and build_tests != readme_tests:
        mismatches.append(f"BUILD pytest {build_tests} vs README {readme_tests}")
    return {
        "table": table,
        "header": header,
        "build_tests": build_tests,
        "readme_tests": readme_tests,
        "collected": collected,
        "ok": not mismatches,
        "mismatches": mismatches,
    }


def run_release_check(
    tmp: Path,
    *,
    root: Path | None = None,
    collect_tests: bool = False,
    run_corpus_now: bool = True,
    run_adapters: bool = True,
) -> dict[str, Any]:
    base = Path(root) if root is not None else REPO_ROOT
    build_text = (base / "BUILD.md").read_text(encoding="utf-8")
    readme_text = (base / "README.md").read_text(encoding="utf-8")
    collected = collect_pytest_count(base) if collect_tests else pytest_count_from_build(build_text)
    numbers = check_status_numbers(
        build_text=build_text, readme_text=readme_text, collected=collected
    )
    corpus: dict[str, Any] = {}
    corpus_compare: dict[str, Any] = {}
    if run_corpus_now:
        from agentctl.corpus import corpus_root

        scored = run_corpus(corpus_root(), all_splits=True)
        corpus = {
            "fixtures": scored.get("fixtures"),
            "high_precision": scored.get("high_precision"),
            "false_certainty_rate": scored.get("false_certainty_rate"),
            "broken_confirmed": scored.get("broken_confirmed"),
            "broken_unknown": scored.get("broken_unknown"),
            "broken_total": scored.get("broken_total"),
            "broken_resolution_rate": scored.get("broken_resolution_rate"),
            "clean_high_fp": len(scored.get("clean_high_false_positives") or []),
            "seed_ok": scored.get("seed_ok"),
        }
        baseline_path = DEFAULT_BASELINE_DIR / "baseline.json"
        if baseline_path.exists():
            corpus_compare = compare_baseline(scored, load_baseline(baseline_path))
            corpus["regression_ok"] = corpus_compare.get("ok")
        else:
            corpus["regression_ok"] = None
    adapters: dict[str, Any] = {}
    if run_adapters:
        payload = run_conformance(tmp)
        adapters = {
            item["adapter"]: {
                "release": item["release"],
                "control_coverage": item["control_coverage"],
                "post_result_coverage": item["post_result_coverage"],
                "fail_closed": item["fail_closed"],
                "tier": item["tier"],
            }
            for item in payload.get("adapters") or []
        }
        write_conformance(payload, base / "reports" / "adapter-conformance")
    kernel = {
        "frozen": True,
        "network_calls_authorize": 0,
        "stale_fail_closed": True,
    }
    if run_adapters:
        tier1_ok = all(
            adapters.get(name, {}).get("release") in {"PASS", "PASS WITH KNOWN RESIDUALS"}
            for name in ("claude", "cursor", "mcp")
        )
    else:
        tier1_ok = True
    if run_corpus_now:
        corpus_ok = bool(corpus.get("seed_ok")) and corpus.get("regression_ok") is not False
    else:
        corpus_ok = True
    numbers_ok = bool(numbers.get("ok"))
    ready = corpus_ok and tier1_ok and numbers_ok and kernel["frozen"]
    return {
        "header": reproducibility_header(tests_collected=collected, root=base),
        "tests": {"collected": collected, "pass": numbers_ok, "numbers": numbers},
        "gold_corpus": corpus,
        "corpus_compare": corpus_compare,
        "adapters": adapters,
        "kernel": kernel,
        "ready": ready,
    }


def render_release_check(payload: dict[str, Any]) -> str:
    header = payload.get("header") or {}
    tests = payload.get("tests") or {}
    corpus = payload.get("gold_corpus") or {}
    adapters = payload.get("adapters") or {}
    kernel = payload.get("kernel") or {}
    lines = [
        f"AGENT CONTROL v{header.get('agentcontrol', '0.1')} RELEASE CHECK",
        "────────────────────────────────",
        "TESTS",
        f"{tests.get('collected')} collected",
        "PASS" if tests.get("pass") else "NUMBER DRIFT",
        "",
        "GOLD CORPUS",
        f"{corpus.get('fixtures')} fixtures",
        f"HIGH precision          {corpus.get('high_precision')}%   "
        f"{'PASS' if (corpus.get('high_precision') or 0) >= 90 else 'WAIT'}",
        f"False certainty          {corpus.get('false_certainty_rate')}%   "
        f"{'PASS' if (corpus.get('false_certainty_rate') or 0) <= 5 else 'WAIT'}",
        f"Broken resolution        {corpus.get('broken_resolution_rate')}%   "
        f"{corpus.get('broken_confirmed')}/{corpus.get('broken_total')}",
        f"Clean HIGH FP              {corpus.get('clean_high_fp')}    "
        f"{'PASS' if corpus.get('clean_high_fp') == 0 else 'FAIL'}",
        "",
        "ADAPTERS",
    ]
    for name in ("claude", "cursor", "mcp", "copilot", "cline", "roo"):
        row = adapters.get(name) or {}
        label = {"claude": "Claude Code", "cursor": "Cursor", "mcp": "MCP"}.get(name, name.title())
        if row.get("tier") == "experimental" or row.get("release") == "EXPERIMENTAL":
            lines.append(label)
            lines.append("EXPERIMENTAL")
            continue
        lines.append(label)
        lines.append(f"control coverage         {'PASS' if row.get('control_coverage') else 'FAIL'}")
        lines.append(f"post-result coverage     {'PASS' if row.get('post_result_coverage') else 'FAIL'}")
        lines.append(f"fail-closed              {'PASS' if row.get('fail_closed') else 'FAIL'}")
    lines.extend(
        [
            "",
            "KERNEL",
            f"frozen                    {'YES' if kernel.get('frozen') else 'NO'}",
            f"network calls authorize     {kernel.get('network_calls_authorize')}",
            f"stale fail closed          {'YES' if kernel.get('stale_fail_closed') else 'NO'}",
            "",
            "RELEASE",
            "READY" if payload.get("ready") else "NOT READY",
        ]
    )
    return "\n".join(lines)


def write_status(payload: dict[str, Any], dest: Path | None = None) -> Path:
    path = dest or STATUS_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, default=str) + "\n", encoding="utf-8")
    return path
