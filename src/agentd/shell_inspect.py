"""Deterministic inspection of shell commands passed through ``Bash``-style tools.

The kernel authorizes ``(actor, tool, target)``. A bare ``bash`` grant would make
``rm -rf /`` indistinguishable from ``ls``. This module turns a command string
into the programs it runs and the paths it touches so the runtime can authorize
``bash:<program>`` per program, check every path against the grant's scope, and
downgrade an ``allow`` to ``confirm`` when a known-dangerous pattern appears.

``cd`` / ``pushd`` update the inspection cwd so ``cd .. && cat file`` is
resolved against the new directory, not the original workspace. ``..`` in path
arguments is collapsed. Metacharacters that hide the real target (``$``,
backticks, brace expansion, ``cd -``) set ``unresolved`` so the runtime denies.

Stdlib only. No execution. Unparseable commands are reported as dangerous.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import os
import re
import shlex

from control_kernel.scope import is_outside_root, normalize_target
from control_kernel.tool_risk import UNRESTRICTED_SHELL_TOOLS as SHELL_TOOLS

_CWD_COMMANDS = frozenset({"cd", "pushd"})
_BRACE_EXPANSION = re.compile(r"\{[^{}]*(,|\.\.)[^{}]*\}")
_OPERATORS = frozenset({"&&", "||", ";", "|", "&", "(", ")", ";;", "|&"})
_REDIRECTS = frozenset({">", ">>", "<", "<<", "<<<", "2>", "2>>", "&>", "&>>", ">&", "1>", "1>>"})
_WRAPPERS = frozenset({"env", "time", "nohup", "nice", "exec", "command", "builtin", "xargs", "timeout"})
_PRIVILEGE = frozenset({"sudo", "doas", "su", "pkexec"})
_NESTED_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "fish"})
_REMOTE_FETCHERS = frozenset({"curl", "wget", "fetch"})
_INTERPRETERS = frozenset({"sh", "bash", "zsh", "python", "python3", "node", "ruby", "perl", "php"})
_DESTRUCTIVE_PROGRAMS = frozenset({"mkfs", "dd", "shutdown", "reboot", "halt", "poweroff", "fdisk", "diskutil"})
_SECRET_MARKERS = (".env", ".ssh", ".aws", ".gnupg", "id_rsa", "id_ed25519", ".netrc", ".npmrc", ".pypirc", "credentials")
_PATH_SUFFIXES = (".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".yaml", ".yml", ".toml", ".md", ".txt", ".sh", ".rb", ".go", ".rs", ".sql", ".env", ".cfg", ".ini", ".lock")


@dataclass
class ShellPlan:
    command: str
    programs: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    dangerous: list[str] = field(default_factory=list)
    parse_error: bool = False
    unresolved: bool = False

    @property
    def tools(self) -> list[str]:
        return [f"bash:{program}" for program in self.programs]

    def as_dict(self) -> dict[str, object]:
        data = asdict(self)
        data["tools"] = self.tools
        return data


def is_shell_tool(tool: str) -> bool:
    name = tool.strip().lower()
    if name.startswith("hermes:"):
        name = name.split(":", 1)[1]
    return name in SHELL_TOOLS


def inspect_command(command: str, *, cwd: str | os.PathLike[str] | None = None) -> ShellPlan:
    plan = ShellPlan(command=command)
    tokens = _tokenize(command)
    if tokens is None:
        plan.parse_error = True
        plan.dangerous.append("unparseable command")
        return plan

    workspace = os.fspath(cwd) if cwd is not None else None
    proc_cwd = workspace
    if "$(" in command or "`" in command:
        plan.unresolved = True
        plan.dangerous.append("unresolved command substitution")
    segments = _split_segments(tokens)
    for index, segment in enumerate(segments):
        words = _strip_redirects(segment, plan, workspace, proc_cwd)
        if not words:
            continue
        words = _strip_env_assignments(words, plan)
        if not words:
            continue
        program, args = _resolve_program(words, plan)
        if program is None:
            continue
        if program not in plan.programs:
            plan.programs.append(program)
        _flag_unresolved(program, args, plan)
        if program in _CWD_COMMANDS:
            proc_cwd = _advance_cwd(args, plan, workspace, proc_cwd)
            continue
        _collect_paths(args, plan, workspace, proc_cwd)
        _flag_dangerous(program, args, plan)
        if program in _REMOTE_FETCHERS and _piped_into_interpreter(segments, index):
            plan.dangerous.append(f"{program} output piped into an interpreter")
    return plan


def _tokenize(command: str) -> list[str] | None:
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|()<>")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        return list(lexer)
    except ValueError:
        return None


def _split_segments(tokens: list[str]) -> list[list[str]]:
    segments: list[list[str]] = [[]]
    for token in tokens:
        if token in _OPERATORS or token == "\n":
            if segments[-1]:
                segments.append([])
            continue
        segments[-1].append(token)
    return [segment for segment in segments if segment]


def _strip_redirects(
    segment: list[str],
    plan: ShellPlan,
    workspace: str | None,
    proc_cwd: str | None,
) -> list[str]:
    words: list[str] = []
    skip_next = False
    for token in segment:
        if skip_next:
            skip_next = False
            reason = _unresolved_token(token)
            if reason:
                plan.unresolved = True
                plan.dangerous.append(f"unresolved redirect: {reason}")
            normalized = _resolve_path(token, workspace, proc_cwd)
            if normalized and normalized not in plan.paths:
                plan.paths.append(normalized)
            if is_outside_root(normalized, repo_root=workspace):
                plan.dangerous.append(f"redirect writes outside workspace: {token}")
            if _touches_secret(token):
                plan.dangerous.append(f"redirect targets a secrets path: {token}")
            continue
        if token in _REDIRECTS:
            skip_next = token not in {"<<", "<<<"}
            continue
        words.append(token)
    return words


def _strip_env_assignments(words: list[str], plan: ShellPlan | None = None) -> list[str]:
    index = 0
    while index < len(words) and "=" in words[index] and not words[index].startswith("-"):
        key, _, value = words[index].partition("=")
        if not key.isidentifier():
            break
        if plan is not None:
            reason = _unresolved_token(value) or (
                "shell parameter expansion" if value.startswith("$") else None
            )
            if reason:
                plan.unresolved = True
                plan.dangerous.append(f"unresolved environment assignment: {key}")
        index += 1
    return words[index:]


def _resolve_program(words: list[str], plan: ShellPlan) -> tuple[str | None, list[str]]:
    index = 0
    while index < len(words):
        name = os.path.basename(words[index]).lower()
        if name in _PRIVILEGE:
            plan.dangerous.append(f"privilege escalation via {name}")
            index += 1
            # skip sudo flags like -u root
            while index < len(words) and words[index].startswith("-"):
                index += 2 if words[index] in {"-u", "-g"} else 1
            continue
        if name in _WRAPPERS:
            index += 1
            while index < len(words) and (words[index].startswith("-") or "=" in words[index]):
                index += 1
            continue
        if name in _NESTED_SHELLS and index + 1 < len(words) and words[index + 1] in {"-c", "-lc", "-ec"}:
            plan.dangerous.append(f"nested shell {name} -c")
            return name, words[index + 1 :]
        return name, words[index + 1 :]
    return None, []


def _collect_paths(
    args: list[str],
    plan: ShellPlan,
    workspace: str | None,
    proc_cwd: str | None,
) -> None:
    for arg in args:
        if arg.startswith("-") or not _looks_like_path(arg):
            continue
        normalized = _resolve_path(arg, workspace, proc_cwd)
        if normalized and normalized not in plan.paths:
            plan.paths.append(normalized)
        if is_outside_root(normalized, repo_root=workspace):
            plan.dangerous.append(f"path outside workspace: {arg}")
        if _touches_secret(arg):
            plan.dangerous.append(f"secrets path: {arg}")


def _resolve_path(arg: str, workspace: str | None, proc_cwd: str | None) -> str | None:
    expanded = os.path.expanduser(arg) if arg.startswith("~") else arg
    if proc_cwd and not os.path.isabs(expanded):
        expanded = os.path.join(proc_cwd, expanded)
    return normalize_target(expanded, repo_root=workspace)


def _unresolved_token(token: str) -> str | None:
    if "`" in token or "$(" in token or "${" in token:
        return "command substitution or parameter expansion"
    if token.startswith("$"):
        return "shell parameter expansion"
    if _looks_like_path(token) and "$" in token:
        return "shell parameter expansion"
    if _BRACE_EXPANSION.search(token):
        return "brace expansion"
    if any(ch in token for ch in "*?[") and (
        ".." in token or token.startswith(("/", "~", "./../"))
    ):
        return "unresolvable glob"
    return None


def _flag_unresolved(program: str, args: list[str], plan: ShellPlan) -> None:
    for token in [program, *args]:
        reason = _unresolved_token(token)
        if reason:
            plan.unresolved = True
            plan.dangerous.append(f"unresolved {reason}")


def _advance_cwd(
    args: list[str],
    plan: ShellPlan,
    workspace: str | None,
    proc_cwd: str | None,
) -> str | None:
    dests: list[str] = []
    for arg in args:
        if arg == "-":
            dests.append(arg)
            continue
        if arg.startswith("-"):
            continue
        dests.append(arg)
    if not dests:
        plan.unresolved = True
        plan.dangerous.append("cd without a destination")
        return proc_cwd
    dest = dests[0]
    if dest == "-":
        plan.unresolved = True
        plan.dangerous.append("cd to previous directory")
        return proc_cwd
    reason = _unresolved_token(dest)
    if reason:
        plan.unresolved = True
        plan.dangerous.append(f"unresolved cd: {reason}")
        return proc_cwd
    normalized = _resolve_path(dest, workspace, proc_cwd)
    if is_outside_root(normalized, repo_root=workspace):
        if normalized and normalized not in plan.paths:
            plan.paths.append(normalized)
        plan.dangerous.append(f"cd leaves workspace: {dest}")
    if dest in {".."} or dest.startswith("../"):
        plan.dangerous.append(f"cd traversal: {dest}")
    if proc_cwd is None and workspace is None:
        return None
    expanded = os.path.expanduser(dest) if dest.startswith("~") else dest
    base = proc_cwd or workspace
    abs_dest = expanded if os.path.isabs(expanded) else os.path.join(base or "", expanded)
    try:
        return os.path.realpath(abs_dest)
    except OSError:
        return os.path.normpath(os.path.abspath(abs_dest))


def _looks_like_path(arg: str) -> bool:
    if arg in {".", "..", "/", "~"}:
        return True
    if "/" in arg or arg.startswith(("~", "./", "../")):
        return True
    return arg.lower().endswith(_PATH_SUFFIXES)


def _touches_secret(arg: str) -> bool:
    lowered = arg.lower()
    return any(marker in lowered for marker in _SECRET_MARKERS)


def _flag_dangerous(program: str, args: list[str], plan: ShellPlan) -> None:
    lowered = [arg.lower() for arg in args]
    flags = {arg for arg in lowered if arg.startswith("-")}
    if program == "rm":
        recursive = any(flag in {"-r", "-rf", "-fr", "-rfv", "--recursive"} or ("r" in flag[1:] and not flag.startswith("--")) for flag in flags)
        targets = [arg for arg in args if not arg.startswith("-")]
        if recursive:
            plan.dangerous.append("recursive delete")
        if any(target in {"/", "~", "*", ".", "..", "/*", "~/"} or target.startswith("/") for target in targets):
            plan.dangerous.append("delete targets root, home, or an absolute path")
    if program == "git":
        sub = next((arg for arg in lowered if not arg.startswith("-")), "")
        if sub == "push" and ({"--force", "-f", "--force-with-lease"} & flags):
            plan.dangerous.append("git force push")
        if sub == "reset" and "--hard" in flags:
            plan.dangerous.append("git reset --hard")
        if sub == "clean" and any(flag.startswith("-") and "f" in flag for flag in flags):
            plan.dangerous.append("git clean -f")
        if sub == "checkout" and "." in lowered and "--" in lowered:
            plan.dangerous.append("git checkout -- . discards working tree")
    if program == "chmod" and any(arg in {"777", "-r", "-rf"} or arg.startswith("-r") for arg in lowered):
        plan.dangerous.append("chmod world-writable or recursive")
    if program == "chown" and any(arg.startswith("-r") for arg in lowered):
        plan.dangerous.append("chown recursive")
    if program in _DESTRUCTIVE_PROGRAMS:
        plan.dangerous.append(f"destructive program {program}")
    if program == "kill" and ("-9" in lowered and "-1" in lowered):
        plan.dangerous.append("kill all processes")
    if program == "eval":
        plan.dangerous.append("eval")
    if program in {"npm", "pnpm", "yarn"} and "-g" in lowered and any(arg in {"install", "i", "add"} for arg in lowered):
        plan.dangerous.append("global package install")
    if program in {"pip", "pip3"} and "--break-system-packages" in lowered:
        plan.dangerous.append("pip --break-system-packages")


def _piped_into_interpreter(segments: list[list[str]], index: int) -> bool:
    for later in segments[index + 1 :]:
        words = _strip_env_assignments([w for w in later if w not in _REDIRECTS])
        if not words:
            continue
        head = os.path.basename(words[0]).lower()
        if head in _PRIVILEGE or head in _WRAPPERS:
            words = words[1:]
            head = os.path.basename(words[0]).lower() if words else ""
        return head in _INTERPRETERS
    return False
