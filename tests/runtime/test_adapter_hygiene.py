"""The hook adapters must stay stdlib-only.

Every Claude Code / MCP tool call spawns a fresh interpreter that imports the
adapter. If the adapter drags in pydantic, cryptography, or the entity store the
hook costs seconds per call. These tests pin the import graph and give the
latency a budget relative to bare interpreter start-up on the same machine.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time

import pytest

from agentctl.doctor import _heavy_imports

REPO = Path(__file__).resolve().parents[2]
HEAVY = {"pydantic", "cryptography", "control_kernel", "yaml", "rdflib", "owlrl", "pyshacl"}
HEAVY_MODULES = {"agentd.runtime", "agentd.server", "agentd.shell_inspect"}

_PROBE = """
import json, sys, time
t0 = time.perf_counter()
import {module}
elapsed = time.perf_counter() - t0
heavy = sorted(m for m in sys.modules if m.split('.')[0] in {heavy!r} or m in {heavy_modules!r})
print(json.dumps({{"elapsed": elapsed, "heavy": heavy, "modules": len(sys.modules)}}))
"""


def _env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join([str(REPO / "src"), str(REPO), env.get("PYTHONPATH", "")])
    return env


def _probe(module: str) -> dict:
    code = _PROBE.format(module=module, heavy=HEAVY, heavy_modules=HEAVY_MODULES)
    completed = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env=_env(),
        check=True,
        timeout=120,
    )
    return json.loads(completed.stdout.strip().splitlines()[-1])


@pytest.mark.parametrize(
    "module",
    [
        "agentd.client",
        "adapters.claude_code.pre_tool_use",
        "adapters.claude_code.post_tool_use",
        "adapters.mcp.stdio",
        "adapters.cursor.hook",
        "adapters.cursor.report",
        "adapters.gate",
    ],
)
def test_adapter_import_does_not_load_the_kernel(module: str) -> None:
    result = _probe(module)
    assert result["heavy"] == [], f"{module} pulled in {result['heavy']}"


def test_lazy_package_attributes_still_resolve() -> None:
    import agentd
    import adapters.claude_code
    import adapters.cursor
    import adapters.mcp

    assert callable(agentd.intercept_remote)
    assert callable(agentd.AgentRuntime)  # resolves lazily via __getattr__
    assert callable(adapters.claude_code.handle_claude_code_pre_tool_use)
    assert callable(adapters.cursor.handle_cursor_hook)
    assert callable(adapters.mcp.handle_mcp_tool_call)
    with pytest.raises(AttributeError):
        getattr(agentd, "definitely_not_here")


@pytest.mark.bench
def test_adapter_import_is_within_budget_of_bare_interpreter() -> None:
    """Adapter import must cost at most ~1.5s above a bare `python -c pass` on this machine."""

    def bare() -> float:
        started = time.perf_counter()
        subprocess.run([sys.executable, "-c", "pass"], check=True, env=_env(), capture_output=True)
        return time.perf_counter() - started

    baseline = min(bare() for _ in range(2))
    started = time.perf_counter()
    result = _probe("adapters.claude_code.pre_tool_use")
    process = time.perf_counter() - started
    assert result["elapsed"] < 1.5, f"in-process import took {result['elapsed']:.2f}s"
    assert process - baseline < 3.0, f"adapter process {process:.2f}s vs bare {baseline:.2f}s"


def test_doctor_does_not_treat_agentd_client_as_heavy() -> None:
    assert _heavy_imports(["agentd", "agentd.client", "json"]) == []
    assert _heavy_imports(["agentd.runtime", "agentd.client"]) == ["agentd.runtime"]
    assert _heavy_imports(["control_kernel.ids", "yaml"]) == ["control_kernel.ids", "yaml"]
