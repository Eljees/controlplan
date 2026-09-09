from pathlib import Path

from agentctl.auth_state import auth_state_findings, extract_auth_states
from agentctl.doctor import run_doctor
from control_kernel.ids import Kind
from control_kernel.workspace import Workspace


def test_storage_without_enforce_is_e2_not_high(tmp_path: Path) -> None:
    path = tmp_path / "app.py"
    path.write_text(
        "def suspend_user(user):\n    user['suspended_at'] = True\n\ndef other():\n    return 1\n",
        encoding="utf-8",
    )
    findings = {item["id"]: item for item in auth_state_findings(tmp_path)}
    row = findings["finding:auth.suspension.storage-without-enforce"]
    assert row["result"] == "FAIL"
    assert row["evidence_grade"] == "E2"
    assert row["severity"] == "medium"
    assert row["ladder"] == "CONNECTED"


def test_unresolved_auth_state_is_unknown_not_fail(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("def suspend():\n    return None\n", encoding="utf-8")
    findings = {item["id"]: item for item in auth_state_findings(tmp_path)}
    row = findings["finding:auth.suspension.missing-write"]
    assert row["result"] == "UNKNOWN"
    assert row["classification"] == "missing"


def test_enforced_suspension_is_not_emitted(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "def suspend_user(user):\n    user['suspended'] = True\n\n"
        "def login(user):\n    if user.get('suspended'):\n        raise RuntimeError('no')\n    return 's'\n",
        encoding="utf-8",
    )
    ids = {item["id"] for item in auth_state_findings(tmp_path)}
    assert "finding:auth.suspension.storage-without-enforce" not in ids
    states = extract_auth_states(tmp_path)["states"]["suspension"]
    assert states["write"]
    assert states["enforce"]


def test_doctor_journey_after_init(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("files", tools=["read_file"])
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    report = run_doctor(ws, probe_sidecar=False, measure_import=False, hook_dirs=[tmp_path / "no-hooks"])
    assert report.facts["journey"]["next"] == "agentctl install --claude"
    assert ws.entities.by_kind(Kind.AUTHORIZATION)
