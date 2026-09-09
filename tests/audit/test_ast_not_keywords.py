from __future__ import annotations

from pathlib import Path

from agentctl.audit import audit_tree
from agentctl.py_ast import audit_python

APP = Path(__file__).resolve().parents[1] / "fixtures" / "vibe_app"


def test_comments_and_docstrings_are_not_code(tmp_path: Path) -> None:
    path = tmp_path / "docs_only.py"
    path.write_text(
        '''
# @app.get("/admin/dashboard")
def add(a, b):
    """admin dashboard for patients with a secret."""
    return a + b
''',
        encoding="utf-8",
    )
    findings = audit_python(path, path.read_text(encoding="utf-8"))
    assert findings == []


def test_protected_route_without_depends_is_unguarded() -> None:
    findings = audit_tree(APP)
    categories = {item["category"] for item in findings}
    assert "unguarded-endpoint" in categories
    assert "authentication-absent" in categories
    assert all(item.get("parser") == "ast" for item in findings if item["category"] != "missing-workflow-tests")


def test_complete_reset_body_is_not_flagged(tmp_path: Path) -> None:
    path = tmp_path / "reset_ok.py"
    path.write_text(
        """
def apply_password_reset(token, store, now):
    rec = store.tokens[token]
    if rec.expires_at < now or rec.used:
        raise ValueError("dead")
    rec.used = True
    store.revoke_sessions(rec.email)
""",
        encoding="utf-8",
    )
    findings = audit_python(path, path.read_text(encoding="utf-8"))
    assert all(item["category"] != "password-reset-incomplete" for item in findings)


def test_js_comments_are_not_code(tmp_path: Path) -> None:
    path = tmp_path / "docs_only.ts"
    path.write_text(
        "// app.get('/admin/dashboard', handler)\nfunction add(a, b) { return a + b }\n",
        encoding="utf-8",
    )
    findings = audit_tree(tmp_path)
    assert findings == []


def test_js_unguarded_admin_route_is_flagged(tmp_path: Path) -> None:
    path = tmp_path / "routes.ts"
    path.write_text(
        "app.get('/admin/dashboard', (req, res) => { res.send('ok') })\n",
        encoding="utf-8",
    )
    findings = audit_tree(tmp_path)
    categories = {item["category"] for item in findings}
    assert "unguarded-endpoint" in categories
    assert all(item["parser"] == "js-scan" for item in findings)
