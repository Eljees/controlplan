from __future__ import annotations

import io
import json
from contextlib import redirect_stdout
from pathlib import Path

from agentctl.cli import main
from control_kernel.catalog import describe_capability, list_capabilities, list_grants
from control_kernel.workspace import Workspace


def _stdout(argv: list[str]) -> str:
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = main(argv)
    assert code == 0
    return buf.getvalue()


def test_catalog_lists_tools_and_grant_status(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    files = ws.entities.register_capability("files", tools=["read_file", "write_file"])
    shell = ws.entities.register_capability("shell", tools=["bash"])
    ws.entities.grant(principal=coder, capability_id=files, grantor=owner)
    rows = list_capabilities(ws.entities, at=ws.clock.now())
    by_id = {row["id"]: row for row in rows}
    assert by_id[files]["tools"] == ["read_file", "write_file"]
    assert by_id[files]["grant_status"] == "active"
    assert by_id[shell]["tools"] == ["bash"]
    assert by_id[shell]["risk"] == "critical"
    assert by_id[shell]["prefer"] == "bash:<program>"
    assert by_id[files]["risk"] == "standard"
    assert by_id[shell]["grant_status"] == "none"
    described = describe_capability(ws.entities, files, at=ws.clock.now())
    assert described is not None
    assert described["input"]["properties"]["tool"]["enum"] == ["read_file", "write_file"]
    assert described["grants"][0]["principal"] == coder


def test_cli_get_capabilities_and_grants_are_readable(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    caps = _stdout(["--root", str(root), "get", "capabilities"])
    assert "capability:files" in caps
    assert "capability:customer.read" in caps
    assert "tools=read_file,write_file" in caps
    assert "tools=customer.read" in caps
    assert "grant_status=active" in caps
    grants = _stdout(["--root", str(root), "get", "grants"])
    assert "principal=agent:coder" in grants
    assert "capability=capability:files" in grants
    assert "grantor=user:owner" in grants
    assert "principal=agent:billing" in grants
    assert "capability=capability:customer.read" in grants
    payload = json.loads(_stdout(["--root", str(root), "describe", "capability:files"]))
    assert payload["id"] == "capability:files"
    assert payload["grant_status"] == "active"
    listed = json.loads(_stdout(["--root", str(root), "get", "capabilities", "--format", "json"]))
    by_id = {row["id"]: row for row in listed}
    assert by_id["capability:files"]["grant_status"] == "active"
    assert by_id["capability:customer.read"]["tools"] == ["customer.read"]
    assert by_id["capability:customer.read"]["grant_status"] == "active"


def test_init_demo_is_idempotent_and_creates_billing(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    assert main(["--root", str(root), "init", "--demo"]) == 0
    grants = json.loads(_stdout(["--root", str(root), "get", "grants", "--format", "json"]))
    caps = [row["capability"] for row in grants]
    principals = [row["principal"] for row in grants]
    assert caps.count("capability:files") == 1
    assert caps.count("capability:customer.read") == 1
    assert "agent:coder" in principals
    assert "agent:billing" in principals
    agents = _stdout(["--root", str(root), "get", "agents"])
    assert "agent:billing" in agents
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:billing",
                "--tool",
                "customer.read",
                "--occurrence",
                "session:first",
            ]
        )
        == 0
    )


def test_cli_request_approve_deny(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    assert (
        main(
            [
                "--root",
                str(root),
                "capability",
                "--name",
                "shell",
                "--tool",
                "bash",
                "--allow-unrestricted-shell",
            ]
        )
        == 0
    )
    out = _stdout(
        [
            "--root",
            str(root),
            "request",
            "--principal",
            "agent:coder",
            "--capability",
            "capability:shell",
        ]
    )
    auth_id = out.splitlines()[0].strip()
    assert auth_id.startswith("authorization:")
    grants = _stdout(["--root", str(root), "get", "grants"])
    assert "grant_status=pending" in grants
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:coder",
                "--tool",
                "bash",
                "--occurrence",
                "session:occ-1",
            ]
        )
        == 1
    )
    assert main(["--root", str(root), "approve", auth_id, "--by", "user:owner"]) == 0
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:coder",
                "--tool",
                "bash",
                "--occurrence",
                "session:occ-1",
            ]
        )
        == 0
    )
    other = _stdout(
        [
            "--root",
            str(root),
            "request",
            "--principal",
            "agent:coder",
            "--capability",
            "capability:shell",
            "--session",
            "session:other",
        ]
    ).splitlines()[0]
    assert main(["--root", str(root), "deny", other, "--by", "user:owner"]) == 0
    assert main(["--root", str(root), "approve", other, "--by", "user:owner"]) == 1


def test_cli_argument_constraints(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    assert (
        main(
            [
                "--root",
                str(root),
                "capability",
                "--name",
                "payments",
                "--tool",
                "transfer_funds",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--root",
                str(root),
                "grant",
                "--principal",
                "agent:coder",
                "--capability",
                "capability:payments",
                "--grantor",
                "user:owner",
                "--constraint",
                "amount.maximum=1000",
                "--constraint",
                "to.const=acc_456",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:coder",
                "--tool",
                "transfer_funds",
                "--occurrence",
                "session:pay",
                "--arg",
                "amount=250",
                "--arg",
                "to=acc_456",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:coder",
                "--tool",
                "transfer_funds",
                "--occurrence",
                "session:pay-over",
                "--arg",
                "amount=5001",
                "--arg",
                "to=acc_456",
            ]
        )
        == 1
    )
    grants = _stdout(["--root", str(root), "get", "grants"])
    assert "amount.maximum=1000" in grants
    assert "to.const=acc_456" in grants
    assert (
        main(
            [
                "--root",
                str(root),
                "grant",
                "--principal",
                "agent:coder",
                "--capability",
                "capability:payments",
                "--grantor",
                "user:owner",
                "--constraint",
                "amount.regex=x",
            ]
        )
        == 1
    )


def test_cli_request_approve_tightens_constraints(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    assert main(["--root", str(root), "capability", "--name", "payments", "--tool", "transfer_funds"]) == 0
    out = _stdout(
        [
            "--root",
            str(root),
            "request",
            "--principal",
            "agent:coder",
            "--capability",
            "capability:payments",
            "--constraint",
            "amount.maximum=1000",
        ]
    )
    auth_id = out.splitlines()[0].strip()
    assert (
        main(
            [
                "--root",
                str(root),
                "approve",
                auth_id,
                "--by",
                "user:owner",
                "--constraint",
                "amount.maximum=100",
            ]
        )
        == 0
    )
    described = json.loads(_stdout(["--root", str(root), "describe", auth_id]))
    assert described["constraints"]["amount"]["maximum"] == 100
    assert described["requested_constraints"]["amount"]["maximum"] == 1000


def test_cli_session_and_valid_until(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    assert (
        main(
            [
                "--root",
                str(root),
                "capability",
                "--name",
                "shell",
                "--tool",
                "bash",
                "--allow-unrestricted-shell",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--root",
                str(root),
                "grant",
                "--principal",
                "agent:coder",
                "--capability",
                "capability:shell",
                "--grantor",
                "user:owner",
                "--session",
                "session:chat-1",
                "--allow-unrestricted-shell",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:coder",
                "--tool",
                "bash",
                "--occurrence",
                "session:chat-1",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:coder",
                "--tool",
                "bash",
                "--occurrence",
                "session:other",
            ]
        )
        == 1
    )
    grants = _stdout(["--root", str(root), "get", "grants"])
    assert "lifetime=session" in grants
    assert "session=session:chat-1" in grants
    assert main(["--root", str(root), "end-session", "session:chat-1", "--by", "user:owner"]) == 0
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:coder",
                "--tool",
                "bash",
                "--occurrence",
                "session:chat-1",
            ]
        )
        == 1
    )
    assert main(["--root", str(root), "capability", "create", "--name", "ttl", "--tool", "ping"]) == 0
    assert (
        main(
            [
                "--root",
                str(root),
                "grant",
                "--principal",
                "agent:coder",
                "--capability",
                "capability:ttl",
                "--grantor",
                "user:owner",
                "--valid-until",
                "2020-01-01T00:00:00Z",
            ]
        )
        == 0
    )


def test_cli_capability_create_rejects_duplicate(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    assert (
        main(
            [
                "--root",
                str(root),
                "capability",
                "create",
                "--name",
                "shell",
                "--tool",
                "bash",
                "--allow-unrestricted-shell",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--root",
                str(root),
                "capability",
                "create",
                "--name",
                "shell",
                "--tool",
                "bash",
                "--allow-unrestricted-shell",
            ]
        )
        == 1
    )


def test_cli_grant_idempotent_and_capability_expansion(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    first = _stdout(
        [
            "--root",
            str(root),
            "grant",
            "--principal",
            "agent:coder",
            "--capability",
            "capability:files",
            "--grantor",
            "user:owner",
        ]
    ).splitlines()[0]
    second = _stdout(
        [
            "--root",
            str(root),
            "grant",
            "--principal",
            "agent:coder",
            "--capability",
            "capability:files",
            "--grantor",
            "user:owner",
        ]
    ).splitlines()[0]
    assert first == second
    grants = json.loads(_stdout(["--root", str(root), "get", "grants", "--format", "json"]))
    files_live = [
        row
        for row in grants
        if row["capability"] == "capability:files" and row["grant_status"] == "active"
    ]
    assert len(files_live) == 1
    assert files_live[0]["version"] == 1
    diff = _stdout(
        [
            "--root",
            str(root),
            "capability",
            "diff",
            "--name",
            "files",
            "--tool",
            "read_file",
            "--tool",
            "write_file",
            "--tool",
            "delete_file",
        ]
    )
    assert "added=delete_file" in diff
    assert "AUTHORITY EXPANSION" in diff
    assert (
        main(
            [
                "--root",
                str(root),
                "capability",
                "update",
                "--name",
                "files",
                "--tool",
                "read_file",
                "--tool",
                "write_file",
                "--tool",
                "delete_file",
            ]
        )
        == 1
    )
    assert (
        main(
            [
                "--root",
                str(root),
                "capability",
                "update",
                "--name",
                "files",
                "--tool",
                "read_file",
                "--tool",
                "write_file",
                "--tool",
                "delete_file",
                "--allow-expansion",
            ]
        )
        == 0
    )
    described = json.loads(_stdout(["--root", str(root), "describe", "capability:files"]))
    assert "delete_file" in described["tools"]
    assert described["tools_version"] == 2


def test_cli_reregister_prints_impact_and_refuses_expansion(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    same = _stdout(
        [
            "--root",
            str(root),
            "capability",
            "--name",
            "files",
            "--tool",
            "read_file",
            "--tool",
            "write_file",
        ]
    )
    assert "action=unchanged" in same
    assert "added=-" in same
    assert "risk=standard" in same
    refused = main(
        [
            "--root",
            str(root),
            "capability",
            "--name",
            "files",
            "--tool",
            "read_file",
            "--tool",
            "write_file",
            "--tool",
            "delete_file",
        ]
    )
    assert refused == 1
    out = _stdout(
        [
            "--root",
            str(root),
            "capability",
            "--name",
            "files",
            "--tool",
            "read_file",
            "--tool",
            "write_file",
            "--tool",
            "delete_file",
            "--allow-expansion",
        ]
    )
    assert "action=updated" in out
    assert "added=delete_file" in out
    assert "AUTHORITY EXPANSION" in out
    described = json.loads(_stdout(["--root", str(root), "describe", "capability:files"]))
    assert "delete_file" in described["tools"]


def test_revoked_grant_status(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("files", tools=["read_file"])
    auth = ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    ws.entities.revoke(auth, revoked_by=owner)
    row = describe_capability(ws.entities, cap, at=ws.clock.now())
    assert row is not None
    assert row["grant_status"] == "revoked"
    assert list_grants(ws.entities, at=ws.clock.now())[0]["grant_status"] == "revoked"


def test_cli_unrestricted_bash_is_critical_prefer_bash_git(tmp_path: Path) -> None:
    root = tmp_path / "control"
    assert main(["--root", str(root), "init", "--demo"]) == 0
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = main(
            ["--root", str(root), "capability", "create", "--name", "shell", "--tool", "bash"]
        )
    refused = buf.getvalue()
    assert code == 1
    assert "risk=critical" in refused
    assert "prefer=bash:<program>" in refused
    assert "RISK CRITICAL" in refused
    assert "--allow-unrestricted-shell" in refused
    assert (
        main(
            [
                "--root",
                str(root),
                "capability",
                "create",
                "--name",
                "git",
                "--tool",
                "bash:git",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--root",
                str(root),
                "grant",
                "--principal",
                "agent:coder",
                "--capability",
                "capability:git",
                "--grantor",
                "user:owner",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:coder",
                "--tool",
                "bash:git",
                "--occurrence",
                "session:first",
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--root",
                str(root),
                "check",
                "--actor",
                "agent:coder",
                "--tool",
                "bash",
                "--occurrence",
                "session:first",
            ]
        )
        == 1
    )
    caps = _stdout(["--root", str(root), "get", "capabilities"])
    assert "capability:git" in caps
    assert "tools=bash:git" in caps
    assert "risk=standard" in caps
    assert (
        main(
            [
                "--root",
                str(root),
                "capability",
                "create",
                "--name",
                "shell",
                "--tool",
                "bash",
                "--allow-unrestricted-shell",
            ]
        )
        == 0
    )
    buf = io.StringIO()
    with redirect_stdout(buf):
        grant_code = main(
            [
                "--root",
                str(root),
                "grant",
                "--principal",
                "agent:coder",
                "--capability",
                "capability:shell",
                "--grantor",
                "user:owner",
            ]
        )
    grant_out = buf.getvalue()
    assert grant_code == 1
    assert "risk=critical" in grant_out
    assert "prefer=bash:<program>" in grant_out
    created = _stdout(
        [
            "--root",
            str(root),
            "capability",
            "diff",
            "--name",
            "shell",
            "--tool",
            "bash",
        ]
    )
    assert "risk=critical" in created
    described = json.loads(_stdout(["--root", str(root), "describe", "capability:shell"]))
    assert described["risk"] == "critical"
    assert described["prefer"] == "bash:<program>"
