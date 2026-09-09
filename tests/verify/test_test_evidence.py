from __future__ import annotations

from pathlib import Path
import shutil
import sys

import pytest

from agentctl.cli import main
from agentctl.test_evidence import collect_from_tests, map_results_to_requirements, normalize_name, parse_junit

pytestmark = pytest.mark.skipif(shutil.which(sys.executable) is None, reason="needs an interpreter")

CONTRACT = """apiVersion: agentcontrol.io/v1
kind: TaskContract
metadata:
  id: task:reset-1
spec:
  required:
    - token single-use
    - existing sessions revoked
    - password can change
  forbidden:
    - expose reset tokens
  tests:
    "existing sessions revoked": tests/test_reset.py::test_sessions_are_revoked_after_reset
"""

SUITE = """
def test_token_single_use():
    assert True

def test_sessions_are_revoked_after_reset():
    assert False, "not implemented"

def test_unrelated():
    assert True
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "target"
    (repo / "tests").mkdir(parents=True)
    (repo / "tests" / "test_reset.py").write_text(SUITE, encoding="utf-8")
    (repo / "app.py").write_text("def apply_reset(token):\n    return token\n", encoding="utf-8")
    return repo


def test_normalize_name() -> None:
    assert normalize_name("token single-use") == "token_single_use"
    assert normalize_name("Existing sessions revoked!") == "existing_sessions_revoked"


def test_mapping_explicit_and_by_name() -> None:
    results = {
        "tests/test_reset.py::test_token_single_use": {"outcome": "passed"},
        "tests/test_reset.py::test_sessions_are_revoked_after_reset": {"outcome": "failed"},
        "tests/test_reset.py::test_skipped_thing": {"outcome": "skipped"},
    }
    evidence, support = map_results_to_requirements(
        ["token single-use", "existing sessions revoked", "password can change"],
        results,
        explicit={"existing sessions revoked": ["tests/test_reset.py::test_sessions_are_revoked_after_reset"]},
    )
    assert evidence["token single-use"] is True
    assert evidence["existing sessions revoked"] is False
    assert evidence["password can change"] is None
    assert support["token single-use"] == ["tests/test_reset.py::test_token_single_use"]


def test_parse_junit_refuses_dtd(tmp_path: Path) -> None:
    bad = tmp_path / "junit.xml"
    bad.write_text('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e "x">]><testsuites/>', encoding="utf-8")
    with pytest.raises(ValueError):
        parse_junit(bad)


def test_collect_from_tests_runs_the_target_suite(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    contract = tmp_path / "task.yaml"
    contract.write_text(CONTRACT, encoding="utf-8")
    outcome = collect_from_tests(repo, contract_path=contract, python=sys.executable)
    assert outcome["tests_run"] >= 1
    assert outcome["evidence"]["existing sessions revoked"] is False
    assert outcome["result"] == "FAIL"
    assert "existing sessions revoked" in outcome["failed"]
    assert "pytest" in outcome["collectors"]
    assert outcome["collector_basis"].startswith("explicit")


def test_verify_cli_with_tests(tmp_path: Path, capsys) -> None:
    repo = _repo(tmp_path)
    contract = tmp_path / "task.yaml"
    contract.write_text(CONTRACT, encoding="utf-8")
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "verify",
            "--contract",
            str(contract),
            "--tests",
            str(repo),
            "--python",
            sys.executable,
        ]
    )
    out = capsys.readouterr().out
    assert code == 1
    assert '"pytest"' in out
    assert "existing sessions revoked" in out


def test_starter_task_contract_passes_mapped_tests() -> None:
    repo = Path(__file__).resolve().parents[2]
    outcome = collect_from_tests(
        repo,
        contract_path=repo / "contracts" / "task.yaml",
        python=sys.executable,
        with_audit=False,
    )
    assert outcome["result"] == "PASS"
    assert outcome["tests_run"] >= 3
    assert outcome["failed"] == []
