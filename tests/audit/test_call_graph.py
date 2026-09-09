from __future__ import annotations

from pathlib import Path

from agentctl.incremental import expand_call_graph, plan_incremental


def _write(root: Path, rel: str, body: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")


def test_package_absolute_import_resolves(tmp_path: Path) -> None:
    _write(tmp_path, "app/__init__.py", "")
    _write(tmp_path, "app/auth/__init__.py", "")
    _write(tmp_path, "app/auth/sessions.py", "def revoke_all(email):\n    return True\n")
    _write(
        tmp_path,
        "app/auth/reset.py",
        "from app.auth.sessions import revoke_all\n\ndef apply_reset(email):\n    revoke_all(email)\n",
    )
    files = expand_call_graph(["app/auth/reset.py"], tmp_path)
    assert any(item.endswith("app/auth/sessions.py") for item in files)


def test_relative_import_resolves(tmp_path: Path) -> None:
    _write(tmp_path, "pkg/__init__.py", "")
    _write(tmp_path, "pkg/mail.py", "def send(to):\n    return True\n")
    _write(tmp_path, "pkg/sub/__init__.py", "")
    _write(tmp_path, "pkg/sub/reset.py", "from ..mail import send\n\ndef go():\n    send('x')\n")
    files = expand_call_graph(["pkg/sub/reset.py"], tmp_path)
    assert any(item.endswith("pkg/mail.py") for item in files)


def test_import_module_as_alias_resolves(tmp_path: Path) -> None:
    _write(tmp_path, "svc/__init__.py", "")
    _write(tmp_path, "svc/tokens.py", "TTL = 30\ndef mint():\n    return 'x'\n")
    _write(tmp_path, "svc/reset.py", "import svc.tokens as tokens\n\ndef go():\n    return tokens.mint(), tokens.TTL\n")
    files = expand_call_graph(["svc/reset.py"], tmp_path)
    assert any(item.endswith("svc/tokens.py") for item in files)


def test_fixpoint_follows_chain_and_respects_depth(tmp_path: Path) -> None:
    _write(tmp_path, "a.py", "from b import fb\n\ndef fa():\n    fb()\n")
    _write(tmp_path, "b.py", "from c import fc\n\ndef fb():\n    fc()\n")
    _write(tmp_path, "c.py", "from d import fd\n\ndef fc():\n    fd()\n")
    _write(tmp_path, "d.py", "def fd():\n    return 1\n")
    all_files = expand_call_graph(["a.py"], tmp_path)
    assert [Path(p).name for p in all_files] == ["a.py", "b.py", "c.py", "d.py"]
    shallow = expand_call_graph(["a.py"], tmp_path, depth=1)
    assert [Path(p).name for p in shallow] == ["a.py", "b.py"]
    capped = expand_call_graph(["a.py"], tmp_path, max_files=2)
    assert len(capped) == 2


def test_unused_import_does_not_fan_out(tmp_path: Path) -> None:
    _write(tmp_path, "util.py", "def helper():\n    return 1\n")
    _write(tmp_path, "main.py", "import util\n\ndef run():\n    return 2\n")
    files = expand_call_graph(["main.py"], tmp_path)
    assert [Path(p).name for p in files] == ["main.py"]


def test_cycles_terminate(tmp_path: Path) -> None:
    _write(tmp_path, "x.py", "from y import fy\n\ndef fx():\n    fy()\n")
    _write(tmp_path, "y.py", "from x import fx\n\ndef fy():\n    fx()\n")
    files = expand_call_graph(["x.py"], tmp_path)
    assert sorted(Path(p).name for p in files) == ["x.py", "y.py"]
    plan = plan_incremental(["x.py"], root=tmp_path)
    assert plan["call_graph"]
