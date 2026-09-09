from __future__ import annotations

from pathlib import Path

from agentctl.cli import main
from agentctl.install import install_ide_panel


def test_install_ide_writes_pointer(tmp_path: Path) -> None:
    path = install_ide_panel(tmp_path / ".vscode", root=str(tmp_path / "ws"))
    text = path.read_text(encoding="utf-8")
    assert "agentctl" in text
    assert "explain" in text
    assert "hunk" in text
    assert "authorize" not in text.lower() or "Does not call authorize" in text


def test_install_ide_cli(tmp_path: Path) -> None:
    code = main(
        [
            "--root",
            str(tmp_path / "ws"),
            "install",
            "--ide",
            "--dir",
            str(tmp_path / ".vscode"),
        ]
    )
    assert code == 0
    pointer = tmp_path / ".vscode" / "control-plan.json"
    assert pointer.is_file()
    assert "watch" in pointer.read_text(encoding="utf-8")


def test_ide_extension_shells_out_not_sqlite() -> None:
    root = Path(__file__).resolve().parents[2]
    source = (root / "extensions" / "control-plan" / "extension.js").read_text(encoding="utf-8")
    assert "spawnSync" in source
    assert "agentctl" in source
    assert "explain" in source
    assert "hunk" in source
    assert "SELECT " not in source
