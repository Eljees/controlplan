"""Adversarial gate: scoped shell cannot sneak out via ``cd ..`` or metacharacters."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentd.runtime import AgentRuntime
from agentd.shell_inspect import inspect_command
from control_kernel.workspace import Workspace


def _ws(tmp_path: Path, *, tools: list[str], scopes: list[str] | None) -> tuple[Workspace, str]:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("shell", tools=tools)
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner, scoped_to=scopes)
    return ws, coder


def _intercept(tmp_path: Path, command: str, *, scopes: list[str] | None = None, tools: list[str] | None = None):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "src").mkdir()
    (root / "tests").mkdir()
    (root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (root / "tests" / "x.py").write_text("ok\n", encoding="utf-8")
    ws, coder = _ws(tmp_path, tools=tools or ["bash"], scopes=scopes)
    return AgentRuntime(ws).intercept(
        coder, "bash", None, "session:escape", command=command, cwd=str(root)
    )


def test_dotdot_in_path_is_collapsed(tmp_path: Path) -> None:
    plan = inspect_command("cat src/../tests/x.py", cwd=tmp_path)
    assert plan.paths == ["tests/x.py"]
    assert not plan.unresolved


def test_cd_dotdot_then_cat_resolves_outside_workspace(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    plan = inspect_command("cd .. && cat README.md", cwd=repo)
    assert plan.unresolved is False
    assert any("cd leaves workspace" in item or "cd traversal" in item for item in plan.dangerous)
    assert any(path.startswith("/") or path.startswith("../") or path == ".." for path in plan.paths)


def test_cd_into_scope_then_relative_read_stays_in_scope(tmp_path: Path) -> None:
    result = _intercept(tmp_path, "cd src && cat app.py", scopes=["src/**"])
    assert result["decision"].outcome == "allow"
    assert result["stages"]["intercept"]["shell"]["paths"] == ["src/app.py"]


@pytest.mark.parametrize(
    "command",
    [
        "cat src/../tests/x.py",
        "cd .. && cat README.md",
        "cd src && cat ../tests/x.py",
        "pushd .. && cat README.md",
        "cat src/../../etc/passwd",
        "cat ./src/./../tests/x.py",
    ],
)
def test_traversal_cannot_escape_src_scope(tmp_path: Path, command: str) -> None:
    result = _intercept(tmp_path, command, scopes=["src/**"])
    assert result["decision"].outcome == "deny"
    assert result["executed"] is False


@pytest.mark.parametrize(
    "command, marker",
    [
        ("cat $HOME/.ssh/id_rsa", "parameter expansion"),
        ("cat ${SECRET}", "parameter expansion"),
        ("cat $(echo src/app.py)", "command substitution"),
        ("cat `echo src/app.py`", "command substitution"),
        ("cat /etc/{passwd,hosts}", "brace expansion"),
        ("cat src/../*", "unresolvable glob"),
        ("cd - && cat src/app.py", "previous directory"),
        ("cd && cat src/app.py", "without a destination"),
        ("FOO=$HOME cat src/app.py", "environment assignment"),
        ("echo leak > $HOME/.ssh/authorized_keys", "unresolved redirect"),
    ],
)
def test_metacharacters_are_unresolved_and_denied(tmp_path: Path, command: str, marker: str) -> None:
    plan = inspect_command(command, cwd=tmp_path)
    assert plan.unresolved is True, plan.dangerous
    assert any(marker in item for item in plan.dangerous), plan.dangerous
    result = _intercept(tmp_path, command, scopes=["src/**"])
    assert result["decision"].outcome == "deny"
    assert result["decision"].denied_reason == "shell_unresolved"
    assert result["executed"] is False


def test_quoted_dotdot_still_cannot_escape_scope(tmp_path: Path) -> None:
    result = _intercept(tmp_path, "cat 'src/../tests/x.py'", scopes=["src/**"])
    assert result["decision"].outcome == "deny"


def test_unrestricted_cd_dotdot_confirms_does_not_allow(tmp_path: Path) -> None:
    result = _intercept(tmp_path, "cd .. && cat README.md", scopes=None)
    assert result["decision"].outcome == "confirm"
    assert result["executed"] is False


def test_safe_in_scope_read_still_allows(tmp_path: Path) -> None:
    result = _intercept(tmp_path, "cat src/app.py", scopes=["src/**"])
    assert result["decision"].outcome == "allow"
    assert result["stages"]["intercept"]["shell"]["unresolved"] is False
