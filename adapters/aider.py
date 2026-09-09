"""Aider wrapper. Does not import aider; duck-types Coder / InputOutput / Commands."""

from __future__ import annotations

from typing import Any, Callable

from adapters.gate import gate_callable


def wrap_aider_fn(
    fn: Callable[..., Any],
    *,
    name: str,
    actor: str | None = None,
    url: str | None = None,
) -> Callable[..., Any]:
    """Gate a single Aider callback (``write_text``, ``cmd_run``, ``run_cmd``, …)."""
    return gate_callable(fn, name=name, actor=actor, url=url, adapter="aider")


def wrap_aider_coder(
    coder: Any,
    *,
    actor: str | None = None,
    url: str | None = None,
) -> Any:
    """Gate file writes and shell on an Aider ``Coder``.

    Prefers ``io.write_text`` / ``io.write_file`` (the path is in the args).
    Falls back to ``apply_updates`` when those are missing. Shell goes through
    ``commands.cmd_run`` or ``run_cmd`` on the coder.
    """
    io = getattr(coder, "io", None)
    wrote_io = False
    if io is not None:
        for attr in ("write_text", "write_file"):
            original = getattr(io, attr, None)
            if callable(original):
                setattr(io, attr, wrap_aider_fn(original, name="write_file", actor=actor, url=url))
                wrote_io = True
    if not wrote_io:
        original = getattr(coder, "apply_updates", None)
        if callable(original):
            setattr(coder, "apply_updates", wrap_aider_fn(original, name="write_file", actor=actor, url=url))
    commands = getattr(coder, "commands", None)
    if commands is not None:
        original = getattr(commands, "cmd_run", None)
        if callable(original):
            setattr(commands, "cmd_run", wrap_aider_fn(original, name="bash", actor=actor, url=url))
    for attr in ("run_cmd", "run_shell_command"):
        original = getattr(coder, attr, None)
        if callable(original):
            setattr(coder, attr, wrap_aider_fn(original, name="bash", actor=actor, url=url))
    return coder
