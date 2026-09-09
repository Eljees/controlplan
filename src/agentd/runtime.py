from __future__ import annotations

import json
from pathlib import Path
import subprocess
from typing import Any, Callable
from uuid import uuid4

from agentd.shell_inspect import ShellPlan, inspect_command, is_shell_tool
from adapters.cursor.hook import cursor_intercept_fields, decision_to_cursor
from control_kernel.authorize import Decision
from control_kernel.credential import (
    credential_allows_arguments,
    credential_allows_target,
    credential_allows_tool,
)
from control_kernel.runtime_identity import RuntimePrincipal
from control_kernel.scope import normalize_target
from control_kernel.trust import TrustIntegrityError
from control_kernel.workspace import Workspace

_OUTCOME_RANK = {"allow": 0, "confirm": 1, "deny": 2}
_PATH_KEYS = ("file_path", "path", "file")


def adapter_bind_path(payload: dict[str, Any]) -> str | None:
    """Path-like join key from any adapter payload. URLs are targets, not files."""
    found = _scalar_path(payload.get("file"))
    if found:
        return found
    for blob in (payload.get("arguments"), payload.get("tool_input"), payload):
        found = _path_from_mapping(blob)
        if found:
            return found
    return _scalar_path(payload.get("target"))


def _path_from_mapping(data: Any) -> str | None:
    if not isinstance(data, dict):
        return None
    for key in _PATH_KEYS:
        found = _scalar_path(data.get(key))
        if found:
            return found
    return None


def _scalar_path(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or text.startswith(("http://", "https://")):
        return None
    return text


def bind_join_keys(
    *,
    file: str | None,
    commit: str | None,
    target: str | None,
    tool: str,
    cwd: Path,
) -> tuple[str | None, str | None]:
    """Bind file/commit at intercept time when the adapter omitted them.

    No path means no file. Do not invent a filename from a command, URL, or
    scope id. Commit still binds from git HEAD so lineage has a join key.
    """
    del tool
    bound_file = file if _looks_like_path(file) else None
    if not bound_file and _looks_like_path(target):
        bound_file = str(target).strip()
    bound_commit = commit or git_head(cwd)
    return bound_file, bound_commit


def _looks_like_path(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    text = value.strip()
    lowered = text.lower()
    if "://" in text or lowered.startswith(("http:", "https:")):
        return False
    if "/" in text or text.startswith("."):
        return True
    return any(
        lowered.endswith(ext)
        for ext in (".py", ".ts", ".tsx", ".js", ".jsx", ".md", ".json", ".yml", ".yaml", ".toml", ".txt", ".env")
    )


def git_head(cwd: Path) -> str | None:
    starts = [cwd, Path.cwd()]
    seen: set[Path] = set()
    for start in starts:
        here = start.resolve()
        for _ in range(8):
            if here in seen:
                break
            seen.add(here)
            if (here / ".git").exists():
                try:
                    result = subprocess.run(
                        ["git", "rev-parse", "HEAD"],
                        cwd=str(here),
                        capture_output=True,
                        text=True,
                        timeout=2,
                        check=False,
                    )
                except (OSError, subprocess.TimeoutExpired):
                    return None
                if result.returncode == 0:
                    sha = result.stdout.strip()
                    return sha or None
                return None
            if here.parent == here:
                break
            here = here.parent
    return None


class AgentRuntime:
    """Local intercept: Ground is caller-supplied; this owns Filter/Intercept/Bind."""

    def __init__(self, workspace: Workspace) -> None:
        self.workspace = workspace

    def repo_root(self, cwd: str | None = None) -> Path:
        """Repository root used to normalize file targets for scope matching."""
        if cwd:
            return Path(cwd)
        root = self.workspace.root
        if root.name == ".agentcontrol":
            return root.parent
        return Path.cwd()

    def intercept(
        self,
        actor: str,
        tool: str,
        target: str | None,
        occurrence: str | None,
        *,
        execute: Callable[[], Any] | None = None,
        task_id: str | None = None,
        file: str | None = None,
        commit: str | None = None,
        requirement: str | None = None,
        finding: str | None = None,
        command: str | None = None,
        cwd: str | None = None,
        arguments: dict[str, Any] | None = None,
        identity_assurance: int = 1,
        credential_claims: dict[str, Any] | None = None,
        principal: RuntimePrincipal | None = None,
    ) -> dict[str, Any]:
        bound = principal or RuntimePrincipal.local_trusted(actor)
        actor = bound.agent_id
        occ = occurrence or bound.occurrence_id or f"session:{uuid4().hex[:12]}"
        repo_root = self.repo_root(cwd)
        normalized_target = normalize_target(target, repo_root=repo_root)
        call_arguments = _coerce_arguments(arguments, command=command)
        bound_file, bound_commit = bind_join_keys(
            file=file,
            commit=commit,
            target=normalized_target,
            tool=tool,
            cwd=self.workspace.root,
        )
        claims = credential_claims if credential_claims is not None else bound.claims
        stages_ground = bound.as_ground()
        stages_ground.update(
            {
                "tool": tool,
                "target": target,
                "normalized_target": normalized_target,
                "occurrence": occ,
                "arguments": call_arguments,
            }
        )
        if identity_assurance != 1 and principal is None:
            stages_ground["identity_assurance"] = identity_assurance
            stages_ground["source"] = "credential" if identity_assurance >= 2 else "caller"
        if claims and "credential" not in stages_ground:
            stages_ground["credential"] = {
                "jti": claims.get("jti"),
                "expires_at": claims.get("expires_at"),
                "capabilities": claims.get("capabilities"),
                "scope": claims.get("scope") or [],
            }
        shell_plan: ShellPlan | None = None
        try:
            token_denied = _credential_denies(
                self.workspace.entities,
                claims,
                tool,
                normalized_target,
                arguments=call_arguments,
            )
            if token_denied is not None:
                decision = Decision(
                    allowed=False,
                    actor=actor,
                    tool=tool,
                    target=normalized_target,
                    occurrence=occ,
                    denied_reason=token_denied,
                    why=None,
                    outcome="deny",
                )
            elif command and is_shell_tool(tool):
                shell_plan = inspect_command(command, cwd=repo_root)
                decision = self._authorize_shell(
                    actor,
                    tool,
                    shell_plan,
                    occ,
                    fallback_target=normalized_target,
                    arguments=call_arguments,
                    credential_claims=claims,
                )
            else:
                decision = self.workspace.authorize(
                    actor, tool, normalized_target, occ, arguments=call_arguments
                )
        except TrustIntegrityError:
            decision = Decision(
                allowed=False,
                actor=actor,
                tool=tool,
                target=normalized_target,
                occurrence=occ,
                denied_reason="trust_integrity",
                why=None,
                outcome="deny",
            )
        self.workspace.records.record_intercept(
            occ,
            actor=actor,
            tool=tool,
            task=task_id,
            file=bound_file,
            commit=bound_commit,
            requirement=requirement,
            finding=finding,
        )
        executed = False
        ran_locally = False
        result: Any = None
        if decision.outcome == "allow":
            if callable(execute):
                result = execute()
                ran_locally = True
            else:
                result = {"ok": True}
            executed = True
        self._record_timeline(
            decision=decision,
            actor=actor,
            tool=tool,
            target=normalized_target,
            occurrence=occ,
            task=task_id,
            file=bound_file,
            executed=ran_locally,
            result=result,
            assurance=bound.assurance.value,
        )
        self._record_provenance(
            agent=actor,
            occurrence=occ,
            tool=tool,
            target=normalized_target,
            task=task_id,
            file=bound_file,
            commit=bound_commit,
            requirement=requirement,
            finding=finding,
        )
        intercept_stage: dict[str, Any] = {"outcome": decision.outcome, "allowed": decision.allowed}
        if shell_plan is not None:
            intercept_stage["shell"] = shell_plan.as_dict()
        stages = {
            "ground": stages_ground,
            "filter": {"engine": "authorize", "clock": "policy"},
            "intercept": intercept_stage,
            "bind": {
                "executed": executed,
                "file": bound_file,
                "commit": bound_commit,
            },
        }
        return {
            "decision": decision,
            "executed": executed,
            "result": result,
            "occurrence": occ,
            "stages": stages,
        }

    def _authorize_shell(
        self,
        actor: str,
        tool: str,
        plan: ShellPlan,
        occ: str,
        *,
        fallback_target: str | None,
        arguments: dict[str, Any] | None = None,
        credential_claims: dict[str, Any] | None = None,
    ) -> Decision:
        """Authorize every program and every path a shell command touches.

        A program passes when either ``bash:<program>`` or the bare shell tool is
        granted for that path. The combined outcome is the worst per-program
        outcome. A known-dangerous pattern downgrades ``allow`` to ``confirm``;
        an unparseable or unresolved command (``$``, backticks, brace
        expansion, ``cd -``) is denied outright.
        """
        first_target = plan.paths[0] if plan.paths else fallback_target
        if plan.parse_error:
            return Decision(
                allowed=False,
                actor=actor,
                tool=tool,
                target=first_target,
                occurrence=occ,
                denied_reason="shell_unparseable",
                why=None,
                outcome="deny",
            )
        if plan.unresolved:
            return Decision(
                allowed=False,
                actor=actor,
                tool=tool,
                target=first_target,
                occurrence=occ,
                denied_reason="shell_unresolved",
                why=None,
                outcome="deny",
            )
        targets: list[str | None] = list(plan.paths) or [fallback_target]
        program_tools = plan.tools or [tool]
        decisions: list[Decision] = []
        for program_tool in program_tools:
            for path in targets:
                token_denied = _credential_denies(
                    self.workspace.entities,
                    credential_claims,
                    program_tool,
                    path,
                    arguments=arguments,
                )
                if token_denied is not None:
                    decisions.append(
                        Decision(
                            allowed=False,
                            actor=actor,
                            tool=program_tool,
                            target=path,
                            occurrence=occ,
                            denied_reason=token_denied,
                            why=None,
                            outcome="deny",
                        )
                    )
                    continue
                decision = self.workspace.authorize(
                    actor, program_tool, path, occ, arguments=arguments
                )
                if decision.outcome != "allow" and program_tool != tool:
                    bare = self.workspace.authorize(
                        actor, tool, path, occ, arguments=arguments
                    )
                    if _OUTCOME_RANK[bare.outcome] < _OUTCOME_RANK[decision.outcome]:
                        decision = bare
                decisions.append(decision)
        worst = max(decisions, key=lambda item: _OUTCOME_RANK[item.outcome])
        if worst.outcome == "allow" and plan.dangerous:
            return Decision(
                allowed=False,
                actor=actor,
                tool=tool,
                target=first_target,
                occurrence=occ,
                denied_reason=None,
                why=worst.why,
                outcome="confirm",
            )
        return Decision(
            allowed=worst.allowed,
            actor=actor,
            tool=tool,
            target=first_target,
            occurrence=occ,
            denied_reason=worst.denied_reason,
            why=worst.why,
            outcome=worst.outcome,
        )

    def _record_timeline(
        self,
        *,
        decision: Decision,
        actor: str,
        tool: str,
        target: str | None,
        occurrence: str,
        task: str | None,
        file: str | None,
        executed: bool,
        result: Any,
        assurance: str | None = None,
    ) -> None:
        """Observer of the decision. Failure here must not change the outcome."""
        try:
            from control_kernel.events import emit_intercept_timeline

            intent = None
            if file:
                try:
                    from agentctl.intent import intent_for_path

                    intent = intent_for_path(
                        file, records=self.workspace.records, root=str(self.workspace.root)
                    )
                except Exception:
                    intent = None
            emit_intercept_timeline(
                self.workspace.records,
                decision=decision,
                actor=actor,
                tool=tool,
                target=target,
                occurrence=occurrence,
                task=task,
                file=file,
                executed=executed,
                result=result,
                at=self.workspace.clock.now(),
                assurance=assurance,
                intent=intent,
            )
        except Exception:
            return

    def _record_provenance(self, **fields: Any) -> None:
        path = self.workspace.provenance_path
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(fields, sort_keys=True) + "\n")


def handle_mcp_tool_call(
    runtime: AgentRuntime,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Framework-neutral MCP adapter: JSON in, decision+result out."""
    tool_input = payload.get("tool_input") or {}
    arguments = payload.get("arguments") if isinstance(payload.get("arguments"), dict) else tool_input
    command = (
        (arguments or {}).get("command")
        or tool_input.get("command")
        or payload.get("command")
    )
    bound_path = adapter_bind_path(payload)
    intercepted = runtime.intercept(
        actor=str(payload["actor"]),
        tool=str(payload["tool"]),
        target=payload.get("target") or bound_path,
        occurrence=payload.get("occurrence"),
        execute=payload.get("execute"),
        task_id=payload.get("task_id"),
        file=payload.get("file") or bound_path,
        commit=payload.get("commit"),
        requirement=payload.get("requirement"),
        finding=payload.get("finding"),
        command=str(command) if isinstance(command, str) and command else None,
        cwd=payload.get("cwd"),
        arguments=arguments if isinstance(arguments, dict) else None,
        identity_assurance=int(payload.get("_identity_assurance") or 1),
        credential_claims=payload.get("_credential_claims")
        if isinstance(payload.get("_credential_claims"), dict)
        else None,
        principal=payload.get("_principal") if isinstance(payload.get("_principal"), RuntimePrincipal) else None,
    )
    decision = intercepted["decision"]
    return {
        "outcome": decision.outcome,
        "allowed": decision.allowed,
        "denied_reason": decision.denied_reason,
        "why": decision.why.model_dump() if decision.why else None,
        "executed": intercepted["executed"],
        "result": intercepted["result"],
        "occurrence": intercepted["occurrence"],
        "stages": intercepted["stages"],
    }


def handle_claude_code_pre_tool_use(
    runtime: AgentRuntime,
    hook: dict[str, Any],
) -> dict[str, Any]:
    """Claude Code PreToolUse hook: deny permission unless kernel allows."""
    tool_input = hook.get("tool_input") or {}
    command = tool_input.get("command")
    bound_path = adapter_bind_path(hook if isinstance(hook, dict) else {})
    intercepted = runtime.intercept(
        actor=str(hook.get("actor") or "agent:claude-code"),
        tool=str(hook["tool_name"]),
        target=str(tool_input.get("file_path") or tool_input.get("path") or hook.get("target") or bound_path or "") or None,
        occurrence=hook.get("occurrence") or (f"session:{hook['session_id']}" if hook.get("session_id") else None),
        file=bound_path,
        task_id=hook.get("task_id"),
        commit=hook.get("commit"),
        command=str(command) if isinstance(command, str) and command else None,
        cwd=hook.get("cwd"),
        arguments=tool_input if isinstance(tool_input, dict) else None,
        identity_assurance=int(hook.get("_identity_assurance") or 1),
        credential_claims=hook.get("_credential_claims")
        if isinstance(hook.get("_credential_claims"), dict)
        else None,
        principal=hook.get("_principal") if isinstance(hook.get("_principal"), RuntimePrincipal) else None,
    )
    decision = intercepted["decision"]
    if decision.outcome == "allow":
        return {
            "permissionDecision": "allow",
            "occurrence": intercepted["occurrence"],
            "stages": intercepted["stages"],
        }
    if decision.outcome == "confirm":
        return {
            "permissionDecision": "ask",
            "occurrence": intercepted["occurrence"],
            "reason": "kernel confirm",
            "stages": intercepted["stages"],
        }
    return {
        "permissionDecision": "deny",
        "occurrence": intercepted["occurrence"],
        "reason": decision.denied_reason or "denied",
        "stages": intercepted["stages"],
    }


def handle_cursor_hook(
    runtime: AgentRuntime,
    hook: dict[str, Any],
) -> dict[str, Any]:
    """Cursor preToolUse / beforeShellExecution / beforeMCPExecution."""
    fields = cursor_intercept_fields(hook)
    intercepted = runtime.intercept(
        actor=fields["actor"],
        tool=fields["tool"],
        target=fields["target"],
        occurrence=fields["occurrence"],
        file=fields["file"],
        task_id=fields.get("task_id"),
        commit=fields.get("commit"),
        command=fields["command"],
        cwd=fields["cwd"],
        arguments=fields.get("arguments"),
        identity_assurance=int(hook.get("_identity_assurance") or 1),
        credential_claims=hook.get("_credential_claims")
        if isinstance(hook.get("_credential_claims"), dict)
        else None,
        principal=hook.get("_principal") if isinstance(hook.get("_principal"), RuntimePrincipal) else None,
    )
    decision = intercepted["decision"]
    if decision.outcome == "allow":
        mapped = {"permissionDecision": "allow", "outcome": "allow", "allowed": True}
    elif decision.outcome == "confirm":
        mapped = {
            "permissionDecision": "ask",
            "outcome": "confirm",
            "allowed": False,
            "reason": "kernel confirm",
        }
    else:
        mapped = {
            "permissionDecision": "deny",
            "outcome": "deny",
            "allowed": False,
            "reason": decision.denied_reason or "denied",
        }
    mapped["occurrence"] = intercepted["occurrence"]
    mapped["stages"] = intercepted["stages"]
    cursor = decision_to_cursor(mapped)
    cursor["permissionDecision"] = cursor["permission"]
    return cursor


def _credential_denies(
    store: Any,
    claims: dict[str, Any] | None,
    tool: str,
    target: str | None,
    arguments: dict[str, Any] | None = None,
) -> str | None:
    if not claims:
        return None
    if not credential_allows_tool(store, claims, tool):
        return "token_capability_denied"
    if not credential_allows_target(claims, target):
        return "token_scope_denied"
    constraint_denied = credential_allows_arguments(claims, arguments)
    if constraint_denied:
        return f"token_{constraint_denied}"
    return None


def _coerce_arguments(
    arguments: dict[str, Any] | None,
    *,
    command: str | None,
) -> dict[str, Any] | None:
    payload = dict(arguments) if isinstance(arguments, dict) and arguments else None
    if command and (payload is None or "command" not in payload):
        payload = {**(payload or {}), "command": command}
    return payload
