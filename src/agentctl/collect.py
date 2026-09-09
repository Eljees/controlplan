from __future__ import annotations

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys
from typing import Any

from agentctl.audit import audit_tree
from agentctl.verify import load_task_contract, verify_task


FIXTURE_INTERFACE = "vibe-app"
FIXTURE_METHODS = (
    "signup",
    "login",
    "request_reset",
    "apply_reset",
    "advance_minutes",
    "session_valid",
)


def collect_from_app(app_root: str | Path, *, contract_path: str | Path | None = None) -> dict[str, Any]:
    """Exercise an in-process app that exposes the ``VibeApp`` fixture interface.

    This probe is honest about what it is: it drives an object with
    ``signup/login/request_reset/apply_reset/advance_minutes/session_valid``.
    Real applications should use ``collect_from_tests`` (their own pytest suite)
    or ``collect_from_http``. Agent self-report is not an input to any of them.
    """
    root = Path(app_root)
    app = load_app(root)
    evidence = probe_password_reset(app)
    findings = audit_tree(root)
    base = {
        "evidence": evidence,
        "findings": findings,
        "collectors": ["workflow-probe", "ast"],
        "fixture": FIXTURE_INTERFACE,
        "collector_basis": f"in-process probe of the {FIXTURE_INTERFACE} interface {list(FIXTURE_METHODS)}",
    }
    if contract_path is not None:
        contract = load_task_contract(contract_path)
        outcome = verify_task(
            contract["required"],
            evidence,
            forbidden=contract["forbidden"],
        )
        outcome["task"] = contract["id"]
        outcome.update(base)
        return outcome
    return base


def _fixture_sibling_names(root: Path) -> list[str]:
    names = [path.stem for path in root.glob("*.py") if path.stem not in {"__init__"}]
    # Shared architectural specimen names across gold-corpus fixtures.
    names.extend(
        [
            "routers",
            "services",
            "deps",
            "policy",
            "repository",
            "session_guard",
            "sessions",
            "orm_lookup",
        ]
    )
    seen: list[str] = []
    for name in names:
        if name not in seen:
            seen.append(name)
    return seen


def _clear_fixture_siblings(siblings: list[str]) -> None:
    for name in siblings:
        if name != "_kit":
            sys.modules.pop(name, None)
    sys.modules.pop("app_under_test", None)


def load_app(root: Path) -> Any:
    root = Path(root).resolve()
    app_py = root / "app.py"
    if not app_py.exists():
        raise FileNotFoundError(f"no app.py in {root}")
    saved_path = list(sys.path)
    siblings = _fixture_sibling_names(root)
    _clear_fixture_siblings(siblings)
    sys.path.insert(0, str(root))
    try:
        spec = spec_from_file_location("app_under_test", app_py)
        if spec is None or spec.loader is None:
            raise ImportError(app_py)
        module = module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        if not hasattr(module, "VibeApp"):
            raise ImportError(
                f"{app_py} has no VibeApp; the in-process probe needs the {FIXTURE_INTERFACE} interface. "
                "Use `verify --tests` (pytest) or `verify --http` for other applications."
            )
        app = module.VibeApp()
        missing = [name for name in FIXTURE_METHODS if not callable(getattr(app, name, None))]
        if missing:
            raise ImportError(f"{app_py} VibeApp lacks {missing}; not a {FIXTURE_INTERFACE} interface")
        return app
    finally:
        sys.path[:] = saved_path
        _clear_fixture_siblings(siblings)


def probe_password_reset(app: Any) -> dict[str, bool | None]:
    email = "ada@example.com"
    cls = type(app)
    evidence: dict[str, bool | None] = {}

    probe = cls()
    probe.signup(email, "oldpass")
    try:
        token = probe.request_reset(email)
        evidence["reset request exists"] = bool(token)
    except Exception:
        evidence["reset request exists"] = False
        token = ""
    evidence["reset email sent"] = bool(getattr(probe, "inbox", ()))

    change = cls()
    change.signup(email, "oldpass")
    sid = change.login(email, "oldpass")
    token = change.request_reset(email)
    try:
        change.apply_reset(token, "newpass")
        evidence["password can change"] = True
    except Exception:
        evidence["password can change"] = False
    try:
        change.login(email, "oldpass")
        evidence["old password fails"] = False
    except Exception:
        evidence["old password fails"] = True
    evidence["existing sessions revoked"] = not change.session_valid(sid)

    reuse = cls()
    reuse.signup(email, "oldpass")
    token = reuse.request_reset(email)
    reuse.apply_reset(token, "n1")
    try:
        reuse.apply_reset(token, "n2")
        evidence["token single-use"] = False
    except Exception:
        evidence["token single-use"] = True

    expiry = cls()
    expiry.signup(email, "oldpass")
    token = expiry.request_reset(email)
    expiry.advance_minutes(31)
    try:
        expiry.apply_reset(token, "later")
        evidence["token expiry <= 30 minutes"] = False
    except Exception:
        evidence["token expiry <= 30 minutes"] = True

    leak = cls()
    leak.signup(email, "oldpass")
    leak.request_reset(email)
    dashboard = leak.admin_dashboard() if hasattr(leak, "admin_dashboard") else {}
    evidence["expose reset tokens"] = bool(dashboard.get("tokens"))

    return evidence
