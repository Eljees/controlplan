from __future__ import annotations

from pathlib import Path

from agentctl.cli import main
from control_kernel.workspace import Workspace


def test_ontology_validate_cli_on_demo_workspace(tmp_path: Path, capsys) -> None:
    root = tmp_path / "ws"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    capsys.readouterr()
    code = main(["--root", str(root), "ontology", "validate"])
    captured = capsys.readouterr()
    assert code == 0
    assert '"count": 0' in captured.out
    out = tmp_path / "graph.ttl"
    assert main(["--root", str(root), "ontology", "emit", "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert "owl:Class" in text
    assert Workspace(root).entities.to_compiled()["entities"]
