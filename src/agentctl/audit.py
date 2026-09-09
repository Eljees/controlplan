from __future__ import annotations

from pathlib import Path
import ast
import json

from agentctl.js_scan import audit_javascript
from agentctl.py_ast import audit_python, has_reset_test
from agentctl.routes import extract_routes, audit_routes

CODE_SUFFIXES = {".py", ".ts", ".js", ".tsx"}


def audit_tree(
    root: str | Path,
    changed: list[str] | None = None,
) -> list[dict]:
    """Deterministic auditor. Python is parsed as AST; JS/TS is a comment-aware scan (PDF: LLM is not the parser).

    Route findings come from two sources: the name-matching pass in ``py_ast``
    (``confidence: heuristic``) and the framework resolver in ``routes``
    (``confidence: resolved``). When both describe the same handler the resolved
    finding wins; when the resolver proves a handler is authenticated (router-level
    ``Depends``, ``before_request`` guard, mixin) the heuristic finding is dropped.
    """
    root_path = Path(root)
    findings = _merge_route_findings(root_path, _audit_tree_heuristic(root_path, changed), changed)
    return findings


def _audit_tree_heuristic(root_path: Path, changed: list[str] | None) -> list[dict]:
    findings: list[dict] = []
    saw_password_reset = False
    saw_reset_test = False
    if changed:
        paths = []
        for item in changed:
            candidate = Path(item)
            path = candidate if candidate.is_absolute() else root_path / item
            if path.exists() and path.suffix in CODE_SUFFIXES:
                paths.append(path)
    else:
        paths = [
            path
            for path in sorted(root_path.rglob("*"))
            if path.suffix in CODE_SUFFIXES and "node_modules" not in path.parts
        ]
    for path in paths:
        text = path.read_text(encoding="utf-8", errors="replace")
        if path.suffix in {".ts", ".js", ".tsx"}:
            js_findings = audit_javascript(path, text)
            findings.extend(js_findings)
            if any(item["category"] == "password-reset-incomplete" for item in js_findings):
                saw_password_reset = True
            continue
        if path.suffix != ".py":
            continue
        file_findings = audit_python(path, text)
        findings.extend(file_findings)
        if any(item["category"] == "password-reset-incomplete" for item in file_findings):
            saw_password_reset = True
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        if has_reset_test(tree):
            saw_reset_test = True
    if saw_password_reset and not saw_reset_test:
        findings.append(
            {
                "id": "GAP-workflow-test-reset",
                "severity": "medium",
                "category": "missing-workflow-tests",
                "epistemic": "OBSERVED",
                "confidence": "heuristic",
                "basis": "no test_ function whose name contains 'reset'",
                "status": "observed",
                "path": str(root_path),
                "expected": "password-reset workflow has a test",
                "observed": "reset implementation found without a test_ function that names reset",
                "parser": "ast",
            }
        )
    return findings


def _merge_route_findings(root_path: Path, findings: list[dict], changed: list[str] | None) -> list[dict]:
    scan_root = root_path if root_path.is_dir() else root_path.parent
    try:
        routes = extract_routes(scan_root)
    except (OSError, RecursionError):
        return findings
    if not routes:
        return findings
    def _key(path: str) -> str:
        return str(Path(path).resolve())

    if changed:
        wanted = {_key(str(scan_root / item)) if not Path(item).is_absolute() else _key(item) for item in changed}
        routes = [route for route in routes if _key(route.file) in wanted]
    route_files = {_key(route.file) for route in routes}
    authenticated = {(_key(route.file), route.function) for route in routes if route.authenticated}
    resolved = [item for item in audit_routes(scan_root) if _key(item["path"]) in route_files]
    resolved_ids = {item["id"] for item in resolved}
    kept: list[dict] = []
    for item in findings:
        if item.get("category") in {"unguarded-endpoint", "authentication-absent"} and not item.get("resolver"):
            if item["id"] in resolved_ids:
                continue  # replaced by the resolved finding below
            function = item["id"].rsplit("-", 1)[-1]
            if (_key(item["path"]), function) in authenticated:
                continue  # resolver proved this handler is authenticated
        kept.append(item)
    kept.extend(resolved)
    return kept


def render_findings(findings: list[dict], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(findings, indent=2)
    if fmt == "sarif":
        return json.dumps(to_sarif(findings), indent=2)
    if fmt == "html":
        return to_html(findings)
    return to_terminal(findings)


def to_terminal(findings: list[dict]) -> str:
    if not findings:
        return "audit: no findings\n"
    lines = [f"audit: {len(findings)} finding(s)", ""]
    for item in findings:
        confidence = item.get("confidence") or "heuristic"
        lines.append(
            f"[{item['severity']}] {item['id']}  {item['category']}  ({confidence})\n"
            f"  path: {item['path']}\n"
            f"  expected: {item['expected']}\n"
            f"  observed: {item['observed']}"
        )
    return "\n".join(lines) + "\n"


def to_html(findings: list[dict]) -> str:
    rows = "\n".join(
        (
            "<tr>"
            f"<td>{item['severity']}</td>"
            f"<td>{item['id']}</td>"
            f"<td>{item['category']}</td>"
            f"<td>{item['path']}</td>"
            "</tr>"
        )
        for item in findings
    )
    return (
        "<html><body><h1>agentctl audit</h1>"
        "<table border='1'><tr><th>severity</th><th>id</th>"
        "<th>category</th><th>path</th></tr>"
        f"{rows}</table></body></html>\n"
    )


def to_sarif(findings: list[dict]) -> dict:
    results = [
        {
            "ruleId": item["id"],
            "level": _sarif_level(item["severity"]),
            "message": {"text": f"{item['expected']} / {item['observed']}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": item["path"]},
                    }
                }
            ],
            "properties": {
                "category": item["category"],
                "parser": item.get("parser"),
                "confidence": item.get("confidence") or "heuristic",
                "basis": item.get("basis"),
            },
        }
        for item in findings
    ]
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agentctl-audit",
                        "informationUri": "https://github.com/arcvek/Open-Control-Plan-for-Agentic-Software",
                    }
                },
                "results": results,
            }
        ],
    }


def _sarif_level(severity: str) -> str:
    if severity in {"critical", "high"}:
        return "error"
    if severity == "medium":
        return "warning"
    return "note"
