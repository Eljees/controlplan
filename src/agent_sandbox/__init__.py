"""Execution containment beside agentd.

agentd decides whether an invocation may begin. This package determines what
an allowed process can physically do. It never calls authorize() and never
executes on behalf of agentd.
"""

from __future__ import annotations

from agent_sandbox.backend import (
    LEVELS,
    SandboxBackend,
    SandboxError,
    SandboxUnavailable,
    select_backend,
)
from agent_sandbox.contract import CompiledSandbox, SandboxContractError, compile_contract, load_contract
from agent_sandbox.coverage import ADAPTER_COVERAGE, render_coverage

__all__ = [
    "ADAPTER_COVERAGE",
    "LEVELS",
    "CompiledSandbox",
    "SandboxBackend",
    "SandboxContractError",
    "SandboxError",
    "SandboxUnavailable",
    "compile_contract",
    "load_contract",
    "render_coverage",
    "select_backend",
]
