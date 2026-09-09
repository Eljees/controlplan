from __future__ import annotations

from pathlib import Path

from agentctl.adapter_scaffold import ScaffoldError, scaffold
from agentctl.cli import main
from agentctl.conformance import run_conformance


def test_scaffold_is_idempotent(tmp_path: Path) -> None:
    first = scaffold(tmp_path, "zed")
    assert first["action"] == "created"
    assert (tmp_path / "adapters" / "zed" / "hook.py").is_file()
    assert (tmp_path / "community" / "adapters" / "zed" / "README.md").is_file()
    second = scaffold(tmp_path, "zed")
    assert second["action"] == "unchanged"


def test_scaffold_rejects_reserved_and_kernel_names() -> None:
    for name in ("claude", "authorize", "kernel"):
        try:
            scaffold(Path("/tmp"), name)
        except ScaffoldError:
            continue
        raise AssertionError(name)


def test_cli_scaffold(tmp_path: Path, capsys) -> None:
    assert main(["adapter", "scaffold", "zed", "--repo", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "action=created" in out
    assert "conformance --adapter zed" in out
    assert main(["adapter", "scaffold", "zed", "--repo", str(tmp_path)]) == 0
    assert "action=unchanged" in capsys.readouterr().out


def test_conformance_unknown_adapter_is_unsupported(tmp_path: Path) -> None:
    payload = run_conformance(tmp_path, adapters=["zed"])
    row = payload["adapters"][0]
    assert row["adapter"] == "zed"
    assert row["release"] == "UNSUPPORTED"
    assert row["results"][0]["status"] == "UNSUPPORTED"
