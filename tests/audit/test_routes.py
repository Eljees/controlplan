from __future__ import annotations

from pathlib import Path

from agentctl.audit import audit_tree
from agentctl.routes import audit_routes, extract_routes

APP = Path(__file__).resolve().parents[1] / "fixtures" / "vibe_app"


def _write(root: Path, rel: str, body: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")


def test_fixture_admin_route_is_resolved_and_open() -> None:
    routes = extract_routes(APP)
    admin = next(r for r in routes if r.path == "/admin/dashboard")
    assert admin.framework == "fastapi"
    assert admin.authenticated is False
    assert admin.confidence == "resolved"
    assert admin.protected is True
    findings = audit_tree(APP)
    resolved = [f for f in findings if f.get("resolver") == "routes"]
    assert {f["category"] for f in resolved} == {"unguarded-endpoint", "authentication-absent"}
    assert all(f["confidence"] == "resolved" for f in resolved)
    assert all(f["evidence_grade"] == "E2" for f in resolved)
    assert all(f["ladder"] == "CONNECTED" for f in resolved)
    # the heuristic duplicate for the same handler is replaced, not doubled
    assert len([f for f in findings if f["id"] == "GAP-route-admin.py-admin_dashboard"]) == 1


def test_fastapi_router_level_depends_resolves_to_auth_guard(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "app/deps.py",
        "from fastapi import Header, HTTPException\n"
        "def get_current_user(authorization: str = Header(None)):\n"
        "    if not authorization:\n"
        "        raise HTTPException(status_code=401)\n"
        "    return authorization\n",
    )
    _write(
        tmp_path,
        "app/admin.py",
        "from fastapi import APIRouter, Depends\n"
        "from .deps import get_current_user\n"
        "router = APIRouter(prefix='/admin', dependencies=[Depends(get_current_user)])\n"
        "@router.get('/dashboard')\n"
        "def dashboard():\n"
        "    return {}\n"
        "@router.delete('/users/{uid}')\n"
        "def delete_user(uid: str):\n"
        "    return {}\n",
    )
    _write(
        tmp_path,
        "app/public.py",
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "@router.get('/health')\n"
        "def health():\n"
        "    return {'ok': True}\n"
        "@router.post('/orders')\n"
        "def create_order():\n"
        "    return {}\n",
    )
    _write(tmp_path, "app/__init__.py", "")
    routes = {r.path: r for r in extract_routes(tmp_path)}
    assert routes["/admin/dashboard"].authenticated is True
    assert routes["/admin/dashboard"].confidence == "resolved"
    assert "resolved to an auth guard" in routes["/admin/dashboard"].auth_basis
    assert routes["/admin/users/{uid}"].authenticated is True
    assert routes["/health"].authenticated is False and routes["/health"].protected is False
    assert routes["/orders"].authenticated is False and routes["/orders"].protected is True
    findings = audit_routes(tmp_path)
    ids = {f["id"] for f in findings}
    assert "GAP-route-public.py-create_order" in ids
    assert "GAP-route-admin.py-dashboard" not in ids
    order = next(f for f in findings if f["id"] == "GAP-route-public.py-create_order")
    assert order["severity"] == "high"  # mutating without auth, path not in protected list
    # heuristic py_ast finding for /admin/dashboard is suppressed by the resolver
    merged = audit_tree(tmp_path)
    assert not any(f["id"] == "GAP-route-admin.py-dashboard" for f in merged)


def test_fastapi_param_depends_and_annotated(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "main.py",
        "from typing import Annotated\n"
        "from fastapi import FastAPI, Depends, HTTPException\n"
        "app = FastAPI()\n"
        "def require_user(token: str = ''):\n"
        "    if not token:\n"
        "        raise HTTPException(403)\n"
        "@app.get('/admin/a')\n"
        "def a(user=Depends(require_user)):\n"
        "    return {}\n"
        "@app.get('/admin/b')\n"
        "def b(user: Annotated[str, Depends(require_user)]):\n"
        "    return {}\n"
        "@app.get('/admin/c')\n"
        "def c():\n"
        "    return {}\n",
    )
    routes = {r.path: r for r in extract_routes(tmp_path)}
    assert routes["/admin/a"].authenticated and routes["/admin/b"].authenticated
    assert routes["/admin/c"].authenticated is False
    assert [f["id"] for f in audit_routes(tmp_path) if f["category"] == "unguarded-endpoint"] == ["GAP-route-main.py-c"]


def test_flask_blueprint_prefix_decorator_and_before_request(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "views.py",
        "from flask import Blueprint, Flask, abort, session\n"
        "from flask_login import login_required\n"
        "app = Flask(__name__)\n"
        "bp = Blueprint('admin', __name__, url_prefix='/admin')\n"
        "@bp.route('/dashboard')\n"
        "@login_required\n"
        "def dashboard():\n"
        "    return 'ok'\n"
        "@bp.route('/users', methods=['POST'])\n"
        "def create_user():\n"
        "    return 'ok'\n"
        "@app.route('/billing/invoices')\n"
        "def invoices():\n"
        "    if 'uid' not in session:\n"
        "        abort(401)\n"
        "    return 'ok'\n"
        "@app.get('/login')\n"
        "def login():\n"
        "    return 'form'\n",
    )
    routes = {r.path: r for r in extract_routes(tmp_path)}
    assert routes["/admin/dashboard"].authenticated is True
    assert "@login_required" in routes["/admin/dashboard"].auth_basis
    assert routes["/admin/users"].authenticated is False and routes["/admin/users"].protected is True
    assert routes["/billing/invoices"].authenticated is True
    assert routes["/login"].protected is False
    _write(
        tmp_path,
        "guarded.py",
        "from flask import Blueprint, abort, session\n"
        "api = Blueprint('api', __name__)\n"
        "@api.before_request\n"
        "def guard():\n"
        "    if 'uid' not in session:\n"
        "        abort(401)\n"
        "@api.get('/admin/report')\n"
        "def report():\n"
        "    return 'ok'\n",
    )
    routes = {r.path: r for r in extract_routes(tmp_path)}
    assert routes["/admin/report"].authenticated is True
    assert "before_request" in routes["/admin/report"].auth_basis


def test_django_urls_views_mixins_and_middleware(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "site/views.py",
        "from django.contrib.auth.decorators import login_required\n"
        "from django.contrib.auth.mixins import LoginRequiredMixin\n"
        "from django.views import View\n"
        "@login_required\n"
        "def dashboard(request):\n"
        "    return None\n"
        "class Reports(LoginRequiredMixin, View):\n"
        "    pass\n"
        "class Open(View):\n"
        "    pass\n"
        "def export(request):\n"
        "    return None\n",
    )
    _write(
        tmp_path,
        "site/urls.py",
        "from django.urls import path\n"
        "from .views import dashboard, Reports, Open, export\n"
        "urlpatterns = [\n"
        "    path('admin/dashboard/', dashboard),\n"
        "    path('admin/reports/', Reports.as_view()),\n"
        "    path('admin/open/', Open.as_view()),\n"
        "    path('billing/export/', export),\n"
        "]\n",
    )
    _write(tmp_path, "site/__init__.py", "")
    routes = {r.path: r for r in extract_routes(tmp_path)}
    assert routes["/admin/dashboard/"].authenticated is True
    assert routes["/admin/reports/"].authenticated is True
    assert routes["/admin/open/"].authenticated is False
    assert routes["/billing/export/"].authenticated is False
    assert all(r.framework == "django" for r in routes.values())
    _write(tmp_path, "site/settings.py", "MIDDLEWARE = ['django.contrib.auth.middleware.LoginRequiredMiddleware']\n")
    routes = {r.path: r for r in extract_routes(tmp_path)}
    assert routes["/admin/open/"].authenticated is True
    assert "LoginRequiredMiddleware" in routes["/admin/open/"].auth_basis


def test_routes_cli(tmp_path: Path, capsys) -> None:
    from agentctl.cli import main

    code = main(["--root", str(tmp_path / "ws"), "routes", str(APP), "--format", "json"])
    out = capsys.readouterr().out
    assert code == 1  # protected + open route present
    assert '"/admin/dashboard"' in out
