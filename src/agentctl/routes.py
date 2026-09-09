"""Framework-aware route extraction for Python web apps.

Unlike ``py_ast.audit_python`` (name matching over AST nodes), this module
resolves the actual framework objects:

* **FastAPI / Starlette** — ``FastAPI()`` / ``APIRouter()`` instances, their
  ``dependencies=[Depends(...)]``, ``include_router(prefix=..., dependencies=...)``,
  and the functions that ``Depends``/``Security`` point at.
* **Flask** — ``Flask()`` / ``Blueprint()`` instances, ``@x.route``/``@x.get``,
  ``register_blueprint(url_prefix=...)``, ``before_request`` guards, and auth
  decorators such as ``login_required``.
* **Django** — ``urls.py`` ``path()``/``re_path()`` entries, view resolution to
  ``@login_required`` functions or ``LoginRequiredMixin`` classes, DRF
  ``permission_classes``, and ``LoginRequiredMiddleware`` in settings.

Every emitted route says *why* it is considered authenticated (``auth_basis``)
and how confident the resolution is (``resolved`` when the guard function or
class was found and inspected, ``heuristic`` when only its name was available).
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from agentctl.findings import grade_resolved_route, ladder_for, statement
from agentctl.py_ast import CONFIDENCE_HEURISTIC, CONFIDENCE_RESOLVED, PROTECTED_PATH_PARTS

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
PUBLIC_PATH_HINTS = (
    "/login",
    "/logout",
    "/signup",
    "/register",
    "/token",
    "/oauth",
    "/auth",
    "/reset",
    "/password",
    "/forgot",
    "/verify",
    "/health",
    "/healthz",
    "/ready",
    "/ping",
    "/metrics",
    "/webhook",
    "/callback",
    "/docs",
    "/openapi",
    "/static",
    "/public",
)
AUTH_DECORATOR_NAMES = {
    "login_required",
    "jwt_required",
    "auth_required",
    "requires_auth",
    "require_auth",
    "authenticated",
    "roles_required",
    "roles_accepted",
    "permission_required",
    "permissions_required",
    "staff_member_required",
    "user_passes_test",
    "api_key_required",
    "token_required",
    "verify_jwt_in_request",
}
AUTH_NAME_HINTS = ("auth", "current_user", "user", "token", "login", "jwt", "session", "principal", "credential", "api_key", "apikey", "bearer", "permission", "scope")
AUTH_BODY_HINTS = {"HTTPException", "Unauthorized", "Forbidden", "PermissionDenied", "abort", "HTTPBearer", "OAuth2PasswordBearer", "HTTPBasic", "APIKeyHeader", "Security", "credentials", "Authorization", "session", "jwt", "decode"}
DJANGO_AUTH_MIXINS = {"LoginRequiredMixin", "PermissionRequiredMixin", "UserPassesTestMixin", "AccessMixin"}
DRF_OPEN_PERMISSIONS = {"AllowAny"}


@dataclass
class RouteInfo:
    path: str
    methods: list[str]
    function: str
    file: str
    line: int
    framework: str
    authenticated: bool
    auth_basis: str
    confidence: str
    protected: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class _Module:
    path: Path
    tree: ast.Module
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef]
    classes: dict[str, ast.ClassDef]
    imports: dict[str, str]  # local name → dotted source


@dataclass
class _Project:
    root: Path
    modules: dict[Path, _Module]

    def module_for(self, dotted: str, *, relative_to: Path | None = None, level: int = 0) -> _Module | None:
        candidates: list[Path] = []
        if level and relative_to is not None:
            base = relative_to.parent
            for _ in range(level - 1):
                base = base.parent
            parts = dotted.split(".") if dotted else []
            candidates.append(base.joinpath(*parts).with_suffix(".py") if parts else base / "__init__.py")
            candidates.append(base.joinpath(*parts, "__init__.py"))
        parts = dotted.split(".")
        for anchor in (self.root, self.root / "src", self.root / "app"):
            for cut in range(len(parts)):
                sub = parts[cut:]
                if not sub:
                    continue
                candidates.append(anchor.joinpath(*sub).with_suffix(".py"))
                candidates.append(anchor.joinpath(*sub, "__init__.py"))
        for candidate in candidates:
            module = self.modules.get(candidate.resolve()) if candidate.exists() else None
            if module is not None:
                return module
        return None

    def resolve_callable(self, name: str, module: _Module) -> tuple[ast.AST | None, _Module | None]:
        """Resolve a bare or dotted name used in ``Depends(name)`` / ``path("x", name)``.

        Handles ``from .deps import get_user`` (relative), ``from app.deps import
        get_user`` (absolute), and ``import app.deps as deps; deps.get_user``.
        """
        head, _, rest = name.partition(".")
        if head in module.functions:
            return module.functions[head], module
        if head in module.classes:
            return module.classes[head], module
        source = module.imports.get(head)
        if source is None:
            return None, None
        level = len(source) - len(source.lstrip("."))
        dotted = source.lstrip(".")
        candidates: list[tuple[str, str]] = []
        if rest:
            # ``import pkg.mod as m; m.func`` → module pkg.mod, leaf func
            candidates.append((dotted, rest.split(".")[-1]))
        mod_part, _, attr = dotted.rpartition(".")
        candidates.append((mod_part, attr))
        for mod_dotted, leaf in candidates:
            target_module = self.module_for(mod_dotted, relative_to=module.path, level=level)
            if target_module is None:
                continue
            if leaf in target_module.functions:
                return target_module.functions[leaf], target_module
            if leaf in target_module.classes:
                return target_module.classes[leaf], target_module
        return None, None


def load_project(root: str | Path) -> _Project:
    root_path = Path(root).resolve()
    modules: dict[Path, _Module] = {}
    files = [root_path] if root_path.is_file() else sorted(root_path.rglob("*.py"))
    for path in files:
        if any(part in {"node_modules", ".venv", "venv", "__pycache__", ".git", "site-packages"} for part in path.parts):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, SyntaxError):
            continue
        functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        classes: dict[str, ast.ClassDef] = {}
        imports: dict[str, str] = {}
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions[node.name] = node
            elif isinstance(node, ast.ClassDef):
                classes[node.name] = node
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    imports[alias.asname or alias.name.split(".")[0]] = alias.name
            elif isinstance(node, ast.ImportFrom):
                prefix = "." * node.level + (node.module or "")
                for alias in node.names:
                    imports[alias.asname or alias.name] = f"{prefix}.{alias.name}" if prefix else alias.name
        modules[path.resolve()] = _Module(path=path, tree=tree, functions=functions, classes=classes, imports=imports)
    return _Project(root=root_path if root_path.is_dir() else root_path.parent, modules=modules)


def extract_routes(root: str | Path) -> list[RouteInfo]:
    project = load_project(root)
    routes: list[RouteInfo] = []
    django_global_auth = _django_login_required_middleware(project)
    for module in project.modules.values():
        routes.extend(_fastapi_routes(project, module))
        routes.extend(_flask_routes(project, module))
        routes.extend(_django_routes(project, module, global_auth=django_global_auth))
    for route in routes:
        route.protected = is_protected_surface(route.path, route.methods)
    return routes


def is_protected_surface(path: str, methods: list[str]) -> bool:
    lowered = path.lower()
    if any(part in lowered for part in PROTECTED_PATH_PARTS):
        return True
    if any(hint in lowered for hint in PUBLIC_PATH_HINTS):
        return False
    return any(method in MUTATING for method in methods)


def audit_routes(root: str | Path) -> list[dict[str, Any]]:
    """Resolved-confidence findings: protected routes with no authentication boundary."""
    findings: list[dict[str, Any]] = []
    for route in extract_routes(root):
        if route.authenticated or not route.protected:
            continue
        path_protected = any(part in route.path.lower() for part in PROTECTED_PATH_PARTS)
        severity = "critical" if path_protected else "high"
        observed = (
            f"{route.framework} handler {route.function} serves {','.join(route.methods)} {route.path}; "
            f"{route.auth_basis}"
        )
        base_id = f"{Path(route.file).name}-{route.function}"
        findings.append(
            _finding(
                f"GAP-route-{base_id}",
                severity,
                "unguarded-endpoint",
                route,
                f"{route.path} is behind authentication",
                observed,
            )
        )
        findings.append(
            _finding(
                f"GAP-auth-{base_id}",
                severity,
                "authentication-absent",
                route,
                "protected surface has an authentication boundary",
                f"{route.function}: no resolved dependency, decorator, mixin, or guard enforces authentication",
            )
        )
    return findings


def _finding(finding_id: str, severity: str, category: str, route: RouteInfo, expected: str, observed: str) -> dict[str, Any]:
    grade = grade_resolved_route() if route.confidence == CONFIDENCE_RESOLVED else "E1"
    return {
        "id": finding_id,
        "severity": severity,
        "category": category,
        "epistemic": "OBSERVED",
        "confidence": route.confidence,
        "basis": f"{route.framework} route resolved; auth: {route.auth_basis}",
        "status": "observed",
        "path": route.file,
        "line": route.line,
        "expected": expected,
        "observed": observed,
        "parser": "ast",
        "resolver": "routes",
        "framework": route.framework,
        "route": route.path,
        "methods": route.methods,
        "evidence_grade": grade,
        "classification": "broken",
        "ladder": ladder_for(grade),
        "statement": statement(expected, ok=False, grade=grade),
    }


# ---------------------------------------------------------------------------
# FastAPI / Starlette


def _fastapi_routes(project: _Project, module: _Module) -> list[RouteInfo]:
    apps: dict[str, list[tuple[str, str]]] = {}  # name → [(dependency name, basis)]
    routers: dict[str, dict[str, Any]] = {}
    for node in ast.walk(module.tree):
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Call):
            continue
        ctor = _call_name(node.value.func)
        if ctor in {"FastAPI", "APIRouter", "Starlette"}:
            deps = _dependency_names(_keyword(node.value, "dependencies"))
            for target in node.targets:
                if isinstance(target, ast.Name):
                    apps[target.id] = deps
                    if ctor == "APIRouter":
                        routers[target.id] = {"prefix": _string(_keyword(node.value, "prefix")) or "", "deps": deps}
    if not apps:
        return []

    # include_router(router, prefix=..., dependencies=[...]) adds prefix + deps to routers.
    router_prefix: dict[str, str] = {}
    router_extra_deps: dict[str, list[tuple[str, str]]] = {}
    for node in ast.walk(module.tree):
        if isinstance(node, ast.Call) and _call_attr(node.func) == "include_router" and node.args:
            first = node.args[0]
            if isinstance(first, ast.Name):
                router_prefix[first.id] = _string(_keyword(node, "prefix")) or ""
                router_extra_deps[first.id] = _dependency_names(_keyword(node, "dependencies"))

    routes: list[RouteInfo] = []
    for node in ast.walk(module.tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                continue
            owner = decorator.func.value
            if not isinstance(owner, ast.Name) or owner.id not in apps:
                continue
            method_attr = decorator.func.attr.lower()
            if method_attr in HTTP_METHODS:
                methods = [method_attr.upper()]
            elif method_attr in {"api_route", "route", "add_api_route"}:
                methods = [m.upper() for m in _string_list(_keyword(decorator, "methods"))] or ["GET"]
            elif method_attr == "websocket":
                methods = ["WEBSOCKET"]
            else:
                continue
            raw_path = _string(decorator.args[0]) if decorator.args else _string(_keyword(decorator, "path"))
            if raw_path is None:
                continue
            prefix = routers.get(owner.id, {}).get("prefix", "") + router_prefix.get(owner.id, "")
            deps: list[tuple[str, str]] = []
            deps += apps.get(owner.id, [])
            deps += router_extra_deps.get(owner.id, [])
            deps += _dependency_names(_keyword(decorator, "dependencies"))
            deps += _param_dependencies(node)
            authenticated, basis, confidence = _fastapi_auth(project, module, node, deps)
            routes.append(
                RouteInfo(
                    path=(prefix + raw_path) or "/",
                    methods=methods,
                    function=node.name,
                    file=str(module.path),
                    line=node.lineno,
                    framework="fastapi",
                    authenticated=authenticated,
                    auth_basis=basis,
                    confidence=confidence,
                    extra={"dependencies": [name for name, _ in deps]},
                )
            )
    return routes


def _param_dependencies(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    defaults = [*(fn.args.defaults or []), *(fn.args.kw_defaults or [])]
    for default in defaults:
        if isinstance(default, ast.Call) and _call_name(default.func) in {"Depends", "Security"}:
            if default.args:
                found.append((_expr_name(default.args[0]), "param"))
            else:
                found.append(("", "param"))
    for arg in [*fn.args.args, *fn.args.kwonlyargs]:
        annotation = arg.annotation
        if isinstance(annotation, ast.Subscript):  # Annotated[User, Depends(get_user)]
            for child in ast.walk(annotation):
                if isinstance(child, ast.Call) and _call_name(child.func) in {"Depends", "Security"} and child.args:
                    found.append((_expr_name(child.args[0]), "annotated"))
    return found


def _dependency_names(node: ast.AST | None) -> list[tuple[str, str]]:
    if node is None:
        return []
    found: list[tuple[str, str]] = []
    for child in ast.walk(node):
        if isinstance(child, ast.Call) and _call_name(child.func) in {"Depends", "Security"} and child.args:
            found.append((_expr_name(child.args[0]), "dependencies"))
    return found


def _fastapi_auth(
    project: _Project,
    module: _Module,
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    deps: list[tuple[str, str]],
) -> tuple[bool, str, str]:
    for arg in [*fn.args.args, *fn.args.kwonlyargs]:
        if arg.annotation is not None and _names_in(arg.annotation) & {"Request"} and _body_enforces_auth(fn):
            return True, f"handler {fn.name} enforces auth on the request itself", CONFIDENCE_RESOLVED
    for name, where in deps:
        if not name:
            continue
        target, _target_module = project.resolve_callable(name, module)
        if target is not None:
            if _is_auth_guard(target):
                return True, f"Depends({name}) via {where} resolved to an auth guard", CONFIDENCE_RESOLVED
            continue
        if _looks_like_auth_name(name):
            return True, f"Depends({name}) via {where} unresolved; name suggests auth", CONFIDENCE_HEURISTIC
    if _body_enforces_auth(fn):
        return True, f"handler {fn.name} raises 401/403 or inspects credentials inline", CONFIDENCE_RESOLVED
    if deps:
        listed = ", ".join(name or "<lambda>" for name, _ in deps)
        return False, f"dependencies [{listed}] resolved; none enforce authentication", CONFIDENCE_RESOLVED
    return False, "no Depends/Security dependency on the router, app, or handler", CONFIDENCE_RESOLVED


# ---------------------------------------------------------------------------
# Flask


def _flask_routes(project: _Project, module: _Module) -> list[RouteInfo]:
    apps: set[str] = set()
    blueprints: dict[str, str] = {}
    for node in ast.walk(module.tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            ctor = _call_name(node.value.func)
            if ctor == "Flask":
                apps.update(t.id for t in node.targets if isinstance(t, ast.Name))
            elif ctor == "Blueprint":
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        blueprints[target.id] = _string(_keyword(node.value, "url_prefix")) or ""
    if not apps and not blueprints:
        return []
    owners = apps | set(blueprints)

    # register_blueprint(bp, url_prefix=...) may add a prefix in another module; best effort here.
    for node in ast.walk(module.tree):
        if isinstance(node, ast.Call) and _call_attr(node.func) == "register_blueprint" and node.args:
            first = node.args[0]
            prefix = _string(_keyword(node, "url_prefix"))
            if isinstance(first, ast.Name) and prefix:
                blueprints[first.id] = prefix

    guarded_owners: dict[str, str] = {}
    for node in ast.walk(module.tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for decorator in node.decorator_list:
                if isinstance(decorator, ast.Attribute) and decorator.attr in {"before_request", "before_app_request"}:
                    if isinstance(decorator.value, ast.Name) and decorator.value.id in owners and _body_enforces_auth(node):
                        guarded_owners[decorator.value.id] = node.name

    routes: list[RouteInfo] = []
    for node in ast.walk(module.tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                continue
            owner = decorator.func.value
            if not isinstance(owner, ast.Name) or owner.id not in owners:
                continue
            attr = decorator.func.attr.lower()
            if attr == "route":
                methods = [m.upper() for m in _string_list(_keyword(decorator, "methods"))] or ["GET"]
            elif attr in HTTP_METHODS:
                methods = [attr.upper()]
            else:
                continue
            raw_path = _string(decorator.args[0]) if decorator.args else None
            if raw_path is None:
                continue
            authenticated, basis, confidence = _flask_auth(project, module, node, owner.id, guarded_owners)
            routes.append(
                RouteInfo(
                    path=blueprints.get(owner.id, "") + raw_path,
                    methods=methods,
                    function=node.name,
                    file=str(module.path),
                    line=node.lineno,
                    framework="flask",
                    authenticated=authenticated,
                    auth_basis=basis,
                    confidence=confidence,
                )
            )
    return routes


def _flask_auth(
    project: _Project,
    module: _Module,
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    owner: str,
    guarded_owners: dict[str, str],
) -> tuple[bool, str, str]:
    if owner in guarded_owners:
        return True, f"{owner}.before_request guard {guarded_owners[owner]} enforces auth", CONFIDENCE_RESOLVED
    for decorator in fn.decorator_list:
        name = _decorator_name(decorator)
        if not name:
            continue
        leaf = name.split(".")[-1]
        if leaf in AUTH_DECORATOR_NAMES:
            return True, f"@{name} decorator", CONFIDENCE_RESOLVED
        target, _ = project.resolve_callable(name, module)
        if target is not None and _is_auth_guard(target):
            return True, f"@{name} resolved to an auth guard", CONFIDENCE_RESOLVED
        if target is None and _looks_like_auth_name(leaf):
            return True, f"@{name} unresolved; name suggests auth", CONFIDENCE_HEURISTIC
    if _body_enforces_auth(fn):
        return True, f"handler {fn.name} checks session/credentials or aborts 401/403 inline", CONFIDENCE_RESOLVED
    return False, "no auth decorator, before_request guard, or inline check", CONFIDENCE_RESOLVED


# ---------------------------------------------------------------------------
# Django


def _django_login_required_middleware(project: _Project) -> bool:
    for module in project.modules.values():
        if module.path.name != "settings.py" and not module.path.name.startswith("settings"):
            continue
        for node in ast.walk(module.tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.endswith("LoginRequiredMiddleware"):
                return True
    return False


def _django_routes(project: _Project, module: _Module, *, global_auth: bool) -> list[RouteInfo]:
    assigned = {
        target.id
        for node in module.tree.body
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name)
    }
    if module.path.name != "urls.py" and "urlpatterns" not in assigned:
        return []
    routes: list[RouteInfo] = []
    for node in ast.walk(module.tree):
        if not isinstance(node, ast.Call) or _call_name(node.func) not in {"path", "re_path", "url"}:
            continue
        if len(node.args) < 2:
            continue
        raw_path = _string(node.args[0])
        if raw_path is None:
            continue
        view = node.args[1]
        if isinstance(view, ast.Call) and _call_name(view.func) == "include":
            continue  # nested urlconf; its own urls.py is scanned separately
        view_name = _expr_name(view)
        if isinstance(view, ast.Call) and isinstance(view.func, ast.Attribute) and view.func.attr == "as_view":
            view_name = _expr_name(view.func.value)
        authenticated, basis, confidence, methods = _django_auth(project, module, view_name, view)
        if global_auth and not authenticated:
            authenticated, basis, confidence = True, "LoginRequiredMiddleware in settings", CONFIDENCE_RESOLVED
        routes.append(
            RouteInfo(
                path="/" + raw_path.lstrip("/^").rstrip("$"),
                methods=methods,
                function=view_name or "<unresolved>",
                file=str(module.path),
                line=node.lineno,
                framework="django",
                authenticated=authenticated,
                auth_basis=basis,
                confidence=confidence,
            )
        )
    return routes


def _django_auth(project: _Project, module: _Module, view_name: str, view: ast.AST) -> tuple[bool, str, str, list[str]]:
    methods = ["GET", "POST"]
    if not view_name:
        return False, "view expression not a name", CONFIDENCE_HEURISTIC, methods
    target, _ = project.resolve_callable(view_name, module)
    if target is None:
        if _looks_like_auth_name(view_name):
            return True, f"view {view_name} unresolved; name suggests auth", CONFIDENCE_HEURISTIC, methods
        return False, f"view {view_name} could not be resolved", CONFIDENCE_HEURISTIC, methods
    if isinstance(target, (ast.FunctionDef, ast.AsyncFunctionDef)):
        for decorator in target.decorator_list:
            name = _decorator_name(decorator)
            leaf = (name or "").split(".")[-1]
            if leaf in AUTH_DECORATOR_NAMES:
                return True, f"@{name} on view", CONFIDENCE_RESOLVED, methods
            if leaf == "permission_classes" and isinstance(decorator, ast.Call):
                classes = {_expr_name(a) for a in ast.walk(decorator) if isinstance(a, ast.Name)}
                if classes - DRF_OPEN_PERMISSIONS - {"permission_classes"}:
                    return True, f"@permission_classes({sorted(classes - {'permission_classes'})})", CONFIDENCE_RESOLVED, methods
            if leaf == "require_http_methods" and isinstance(decorator, ast.Call) and decorator.args:
                methods = [m.upper() for m in _string_list(decorator.args[0])] or methods
            if leaf in {"require_POST", "require_GET"}:
                methods = [leaf.split("_")[-1]]
        if _body_enforces_auth(target):
            return True, "view checks request.user / raises PermissionDenied inline", CONFIDENCE_RESOLVED, methods
        return False, "no login_required / permission decorator or inline check on view", CONFIDENCE_RESOLVED, methods
    if isinstance(target, ast.ClassDef):
        bases = {_expr_name(base).split(".")[-1] for base in target.bases}
        if bases & DJANGO_AUTH_MIXINS:
            return True, f"class-based view mixes in {sorted(bases & DJANGO_AUTH_MIXINS)}", CONFIDENCE_RESOLVED, methods
        for node in target.body:
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "permission_classes" for t in node.targets):
                classes = {_expr_name(a) for a in ast.walk(node.value) if isinstance(a, ast.Name)}
                if classes and not classes <= DRF_OPEN_PERMISSIONS:
                    return True, f"permission_classes = {sorted(classes)}", CONFIDENCE_RESOLVED, methods
                return False, "permission_classes allows anyone", CONFIDENCE_RESOLVED, methods
        for node in target.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "dispatch":
                for decorator in node.decorator_list:
                    if "login_required" in ast.dump(decorator):
                        return True, "dispatch wrapped with login_required", CONFIDENCE_RESOLVED, methods
        return False, "class-based view has no auth mixin or permission_classes", CONFIDENCE_RESOLVED, methods
    return False, "view resolved to a non-callable", CONFIDENCE_HEURISTIC, methods


# ---------------------------------------------------------------------------
# Shared helpers


def _is_auth_guard(node: ast.AST) -> bool:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        if _looks_like_auth_name(node.name):
            return True
        if _body_enforces_auth(node):
            return True
        for arg in [*node.args.args, *node.args.kwonlyargs]:
            if arg.annotation is not None and _names_in(arg.annotation) & {"HTTPAuthorizationCredentials", "OAuth2PasswordBearer", "HTTPBasicCredentials"}:
                return True
        for default in [*(node.args.defaults or []), *(node.args.kw_defaults or [])]:
            if default is not None and _names_in(default) & {"Security", "oauth2_scheme", "security", "bearer", "api_key_header"}:
                return True
        return False
    if isinstance(node, ast.ClassDef):
        bases = {_expr_name(base).split(".")[-1] for base in node.bases}
        return bool(bases & (DJANGO_AUTH_MIXINS | {"HTTPBearer", "OAuth2PasswordBearer", "APIKeyHeader", "SecurityBase"}))
    return False


def _body_enforces_auth(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for child in ast.walk(fn):
        if isinstance(child, ast.Raise) and child.exc is not None:
            names = _names_in(child.exc)
            if names & {"HTTPException", "Unauthorized", "Forbidden", "PermissionDenied", "NotAuthenticated", "AuthenticationFailed"}:
                if _status_in(child.exc, {401, 403}) or names & {"Unauthorized", "Forbidden", "PermissionDenied", "NotAuthenticated", "AuthenticationFailed", "HTTP_401_UNAUTHORIZED", "HTTP_403_FORBIDDEN"}:
                    return True
        if isinstance(child, ast.Call) and _call_name(child.func) == "abort" and _status_in(child, {401, 403}):
            return True
        if isinstance(child, ast.Attribute) and child.attr in {"is_authenticated", "is_staff", "is_superuser"}:
            return True
        if isinstance(child, ast.Subscript) and isinstance(child.value, ast.Name) and child.value.id == "session":
            return True
    return False


def _status_in(node: ast.AST, codes: set[int]) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and isinstance(child.value, int) and child.value in codes:
            return True
        if isinstance(child, ast.Attribute) and any(child.attr.startswith(f"HTTP_{code}") for code in codes):
            return True
    return False


def _looks_like_auth_name(name: str) -> bool:
    lowered = name.lower()
    return any(hint in lowered for hint in AUTH_NAME_HINTS)


def _names_in(node: ast.AST) -> set[str]:
    found: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            found.add(child.id)
        elif isinstance(child, ast.Attribute):
            found.add(child.attr)
    return found


def _call_name(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _call_attr(func: ast.AST) -> str:
    return func.attr if isinstance(func, ast.Attribute) else ""


def _decorator_name(decorator: ast.AST) -> str:
    if isinstance(decorator, ast.Call):
        return _expr_name(decorator.func)
    return _expr_name(decorator)


def _expr_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        head = _expr_name(node.value)
        return f"{head}.{node.attr}" if head else node.attr
    if isinstance(node, ast.Call):
        return _expr_name(node.func)
    return ""


def _keyword(call: ast.Call, name: str) -> ast.AST | None:
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _string(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _string_list(node: ast.AST | None) -> list[str]:
    if node is None:
        return []
    return [s for s in (_string(item) for item in getattr(node, "elts", [])) if s is not None]
