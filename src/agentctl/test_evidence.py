"""Evidence from the target application's own test suite.

The fixture probes in ``collect.py`` / ``http_probe.py`` need a ``VibeApp``-shaped
interface. Real applications do not have one, but they do have tests. This
collector runs pytest in the target repository and maps test outcomes onto
TaskContract requirements:

* explicit mapping — ``spec.tests: {"<requirement>": ["tests/test_x.py::test_y", ...]}``
  in the TaskContract; a requirement is ``True`` only if every mapped test passed,
  ``False`` if any failed or errored, ``None`` if none ran;
* name mapping (fallback) — a requirement such as ``token single-use`` matches a
  test named ``test_token_single_use``; substring on normalized names.

The agent's self-report is not an input. The test process is the target's own
pytest, run in a subprocess with a JUnit XML report; nothing is imported.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Iterable
import xml.etree.ElementTree as ET

from agentctl.audit import audit_tree
from agentctl.verify import load_task_contract, verify_task

DEFAULT_TIMEOUT = 600.0


def normalize_name(text: str) -> str:
    return re.sub(r"_+", "_", re.sub(r"[^a-z0-9]+", "_", text.lower())).strip("_")


def run_pytest(
    app_root: str | Path,
    *,
    node_ids: Iterable[str] = (),
    python: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    extra_args: Iterable[str] = (),
) -> dict[str, dict[str, Any]]:
    """Run pytest and return ``{nodeid: {"outcome": passed|failed|error|skipped, "message": ...}}``."""
    root = Path(app_root)
    interpreter = python or sys.executable
    tmp_dir = Path(tempfile.mkdtemp(prefix="agentctl-junit-"))
    report = tmp_dir / "junit.xml"
    cmd = [
        interpreter,
        "-m",
        "pytest",
        "-q",
        "-p",
        "no:cacheprovider",
        f"--junitxml={report}",
        "-o",
        "junit_family=xunit2",
        *extra_args,
        *node_ids,
    ]
    env = dict(os.environ)
    env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    try:
        subprocess.run(
            cmd,
            cwd=str(root),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if not report.exists():
            return {}
        return parse_junit(report)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def parse_junit(path: str | Path) -> dict[str, dict[str, Any]]:
    raw = Path(path).read_bytes()
    # The report is produced by our own pytest subprocess, but this function is
    # public: refuse DTDs/entities so a hostile file cannot trigger XXE or
    # entity-expansion blowups in the stdlib parser.
    head = raw[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in raw.lower():
        raise ValueError("junit report contains a DTD or entity declaration; refusing to parse")
    tree = ET.ElementTree(ET.fromstring(raw))
    results: dict[str, dict[str, Any]] = {}
    for case in tree.iter("testcase"):
        classname = case.get("classname") or ""
        name = case.get("name") or ""
        file_attr = case.get("file")
        module_path = file_attr or classname.replace(".", "/") + ".py"
        node_id = f"{module_path}::{name}"
        outcome = "passed"
        message = ""
        for child in case:
            if child.tag in {"failure", "error", "skipped"}:
                outcome = "failed" if child.tag == "failure" else child.tag
                message = child.get("message") or (child.text or "").strip()[:200]
                break
        results[node_id] = {
            "outcome": outcome,
            "message": message,
            "name": name,
            "classname": classname,
        }
    return results


def map_results_to_requirements(
    requirements: Iterable[str],
    results: dict[str, dict[str, Any]],
    *,
    explicit: dict[str, list[str]] | None = None,
) -> tuple[dict[str, bool | None], dict[str, list[str]]]:
    """Requirement → True/False/None plus the node ids that supported each verdict."""
    evidence: dict[str, bool | None] = {}
    support: dict[str, list[str]] = {}
    explicit = explicit or {}
    normalized_results = {normalize_name(node_id.split("::")[-1]): node_id for node_id in results}
    for requirement in requirements:
        matched: list[str] = []
        listed = explicit.get(requirement) or []
        if listed:
            for wanted in listed:
                for node_id in results:
                    if node_id == wanted or node_id.endswith(wanted) or wanted.endswith(node_id.split("::")[-1]):
                        matched.append(node_id)
        else:
            needle = normalize_name(requirement)
            for norm_name, node_id in normalized_results.items():
                if needle and needle in norm_name:
                    matched.append(node_id)
        support[requirement] = sorted(set(matched))
        if not matched:
            evidence[requirement] = None
            continue
        outcomes = {results[node_id]["outcome"] for node_id in matched}
        if outcomes & {"failed", "error"}:
            evidence[requirement] = False
        elif outcomes == {"skipped"}:
            evidence[requirement] = None
        else:
            evidence[requirement] = True
    return evidence, support


def collect_from_tests(
    app_root: str | Path,
    *,
    contract_path: str | Path,
    python: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    with_audit: bool = True,
) -> dict[str, Any]:
    contract = load_task_contract(contract_path)
    explicit: dict[str, list[str]] = {
        str(key): ([value] if isinstance(value, str) else [str(v) for v in value])
        for key, value in (contract.get("tests") or {}).items()
    }
    node_ids = sorted({node for nodes in explicit.values() for node in nodes})
    results = run_pytest(app_root, node_ids=node_ids, python=python, timeout=timeout)
    if node_ids and not results:
        # Explicit ids may not exist yet; fall back to the whole suite for name mapping.
        results = run_pytest(app_root, python=python, timeout=timeout)
    requirements = [*contract["required"], *contract["forbidden"]]
    evidence, support = map_results_to_requirements(requirements, results, explicit=explicit)
    outcome = verify_task(contract["required"], evidence, forbidden=contract["forbidden"])
    outcome["task"] = contract["id"]
    outcome["evidence"] = evidence
    outcome["evidence_support"] = support
    outcome["tests_run"] = len(results)
    outcome["findings"] = audit_tree(app_root) if with_audit else []
    outcome["collectors"] = ["pytest", "ast"] if with_audit else ["pytest"]
    outcome["collector_basis"] = (
        "explicit spec.tests mapping" if explicit else "normalized requirement name matched test name"
    )
    return outcome
