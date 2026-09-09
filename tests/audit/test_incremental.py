from __future__ import annotations

from pathlib import Path

from agentctl.audit import audit_tree
from agentctl.incremental import plan_incremental

APP = Path(__file__).resolve().parents[1] / "fixtures" / "vibe_app"


def test_changed_file_does_not_rescan_the_whole_tree() -> None:
    findings = audit_tree(APP, changed=["tenants.py"])
    categories = {item["category"] for item in findings}
    assert "tenant-scoping-absent" in categories
    assert "password-reset-incomplete" not in categories
    assert "unguarded-endpoint" not in categories


def test_call_graph_fans_out_to_imported_module(tmp_path: Path) -> None:
    (tmp_path / "sessions.py").write_text("def revoke_all():\n    return True\n", encoding="utf-8")
    (tmp_path / "reset.py").write_text(
        "from sessions import revoke_all\n\ndef apply_password_reset():\n    revoke_all()\n",
        encoding="utf-8",
    )
    plan = plan_incremental(["reset.py"], root=tmp_path)
    assert any("sessions.py" in item for item in plan["files"])
    assert plan["call_graph"]
