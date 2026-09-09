from __future__ import annotations

from pathlib import Path

import pytest

from control_kernel.authorize import authorize
from control_kernel.entities import EntityStore
from control_kernel.scope import normalize_target, scope_pattern_matches, scope_set_matches


@pytest.mark.parametrize(
    "pattern, target, expected",
    [
        ("artifact:repo-a", "artifact:repo-a", True),
        ("artifact:repo-a", "artifact:repo-b", False),
        ("src/", "src/a.py", True),
        ("src/", "srcx/a.py", False),
        ("src/**", "src/a/b/c.py", True),
        ("src/**", "tests/a.py", False),
        ("src/*", "src/a.py", True),
        ("src/*", "src/a/b.py", False),
        ("*.py", "a.py", True),
        ("*.py", "src/a.py", False),
        ("**/*.py", "src/a.py", True),
        ("**/*.py", "a.py", True),
        ("src/**/*.test.js", "src/x/y.test.js", True),
        ("src/**/*.test.js", "src/x/y.js", False),
        ("docs/?.md", "docs/a.md", True),
        ("docs/?.md", "docs/ab.md", False),
        ("", "anything", False),
    ],
)
def test_single_pattern(pattern: str, target: str, expected: bool) -> None:
    assert scope_pattern_matches(pattern, target) is expected


def test_scope_set_semantics() -> None:
    assert scope_set_matches([], None) is True
    assert scope_set_matches(["src/**"], None) is False
    assert scope_set_matches(["!.env*"], None) is True
    assert scope_set_matches(["src/**", "!**/.env*"], "src/.env.local") is False
    assert scope_set_matches(["src/**", "!**/.env*"], "src/app.py") is True
    assert scope_set_matches(["!**/secrets/**"], "src/secrets/k.pem") is False
    assert scope_set_matches(["!**/secrets/**"], "src/app.py") is True


def test_normalize_target(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    inside = tmp_path / "src" / "a.py"
    assert normalize_target(str(inside), repo_root=tmp_path) == "src/a.py"
    assert normalize_target("./src/a.py", repo_root=tmp_path) == "src/a.py"
    assert normalize_target("artifact:repo-a", repo_root=tmp_path) == "artifact:repo-a"
    assert normalize_target("/etc/hosts", repo_root=tmp_path) == "/etc/hosts"
    assert normalize_target(str(tmp_path), repo_root=tmp_path) == "."
    assert normalize_target(None, repo_root=tmp_path) is None
    assert normalize_target("  ", repo_root=tmp_path) is None
    assert normalize_target("src/../.env", repo_root=tmp_path) == ".env"
    assert normalize_target("src/../src/a.py", repo_root=tmp_path) == "src/a.py"
    escaped = normalize_target("src/../../etc/passwd", repo_root=tmp_path)
    assert escaped is not None and escaped.startswith("/")
    assert "etc/passwd" in escaped
    assert normalize_target("src/../.env", repo_root=None) == ".env"


def test_authorize_with_glob_and_negation_scope(tmp_path: Path) -> None:
    store = EntityStore(tmp_path / "entities.sqlite")
    owner = store.register_user("owner")
    coder = store.register_agent("coder", serves=owner)
    cap = store.register_capability("write", tools=["write_file"])
    store.grant(principal=coder, capability_id=cap, grantor=owner, scoped_to=["src/**", "!**/.env*"])
    assert authorize(store, coder, "write_file", "src/x/y.py", "session:1").allowed is True
    assert authorize(store, coder, "write_file", "src/.env", "session:1").allowed is False
    assert authorize(store, coder, "write_file", "tests/x.py", "session:1").allowed is False
    assert authorize(store, coder, "write_file", None, "session:1").allowed is False
    allowed = authorize(store, coder, "write_file", "src/a.py", "session:1")
    assert allowed.why is not None and "src/**" in allowed.why.scope


def test_exact_scope_still_exact(tmp_path: Path) -> None:
    store = EntityStore(tmp_path / "entities.sqlite")
    owner = store.register_user("owner")
    coder = store.register_agent("coder", serves=owner)
    cap = store.register_capability("read", tools=["read_file"])
    store.grant(principal=coder, capability_id=cap, grantor=owner, scoped_to="artifact:repo-a")
    assert authorize(store, coder, "read_file", "artifact:repo-a", "s").allowed is True
    assert authorize(store, coder, "read_file", "artifact:repo-ab", "s").allowed is False
    assert authorize(store, coder, "read_file", "artifact:repo", "s").allowed is False


def test_set_property_invalidates_policy_cache(tmp_path: Path) -> None:
    store = EntityStore(tmp_path / "entities.sqlite")
    owner = store.register_user("owner")
    coder = store.register_agent("coder", serves=owner)
    cap = store.register_capability("read", tools=["read_file"])
    auth_id = store.grant(principal=coder, capability_id=cap, grantor=owner)
    assert authorize(store, coder, "read_file", None, "s").outcome == "allow"
    store.set_property(auth_id, "must_confirm", "true")
    assert authorize(store, coder, "read_file", None, "s").outcome == "confirm"
    store.register_capability("read", tools=["list_files"])  # rewrite tool list
    assert authorize(store, coder, "read_file", None, "s").outcome == "deny"
