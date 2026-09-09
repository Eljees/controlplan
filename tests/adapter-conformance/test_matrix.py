from __future__ import annotations

from pathlib import Path

from agentctl.cli import main
from agentctl.conformance import CAPABILITIES, TIER1, TIER2, run_conformance


def test_tier1_control_and_fail_closed(tmp_path: Path) -> None:
    payload = run_conformance(tmp_path)
    matrix = payload["matrix"]
    for name in TIER1:
        row = matrix[name]
        for cap in CAPABILITIES:
            assert cap in row, (name, cap)
            assert row[cap] in {"PASS", "FAIL", "PARTIAL", "UNSUPPORTED", "UNKNOWN"}
        assert row["read_pre"] == "PASS"
        assert row["write_pre"] == "PASS"
        assert row["deny_blocks"] == "PASS"
        assert row["agentd_down_fail_closed"] == "PASS"
        assert row["stale_blocks"] == "PASS"
    adapters = {item["adapter"]: item for item in payload["adapters"]}
    for name in TIER1:
        assert adapters[name]["release"] in {"PASS", "PASS WITH KNOWN RESIDUALS"}
        assert adapters[name]["fail_closed"] is True
        assert adapters[name]["control_coverage"] is True
    for name in TIER2:
        assert adapters[name]["release"] == "EXPERIMENTAL"
        assert matrix[name]["read_pre"] == "UNSUPPORTED"


def test_bypass_is_shell_boundary_not_sandbox(tmp_path: Path) -> None:
    payload = run_conformance(tmp_path)
    for name in TIER1:
        reasons = {
            row["capability"]: row
            for item in payload["adapters"]
            if item["adapter"] == name
            for row in item["results"]
        }
        bypass = reasons["bypass_nested_shell"]
        assert bypass["status"] == "PARTIAL"
        assert "NOT SANDBOXED" in bypass["reason"]
        assert bypass["coverage"] == "AUTHORIZED AT SHELL BOUNDARY"


def test_cli_conformance_writes_matrix(tmp_path: Path, capsys) -> None:
    out = tmp_path / "matrix"
    code = main(["conformance", "--out", str(out), "--format", "text"])
    captured = capsys.readouterr().out
    assert "ADAPTER CONFORMANCE" in captured
    assert (out / "matrix.json").is_file()
    assert (out / "matrix.md").is_file()
    assert code in {0, 1}


def test_frozen_adapter_matrix_exists() -> None:
    dest = Path(__file__).resolve().parents[2] / "reports" / "adapter-conformance"
    assert (dest / "matrix.json").is_file()
    assert (dest / "matrix.md").is_file()
    text = (dest / "matrix.md").read_text(encoding="utf-8")
    assert "NOT SANDBOXED" in text
    assert "EXPERIMENTAL" in text
