"""AutoGen / AG2 wrapper. Does not import autogen; duck-types register_function and executors."""

from __future__ import annotations

from typing import Any, Callable

from adapters.gate import _tool_name, gate_callable


def wrap_autogen_function(
    fn: Callable[..., Any],
    *,
    name: str | None = None,
    actor: str | None = None,
    url: str | None = None,
) -> Callable[..., Any]:
    """Gate a tool before ``register_function`` / ``register_for_execution``."""
    return gate_callable(fn, name=name or _tool_name(fn), actor=actor, url=url, adapter="autogen")


def wrap_autogen_executor(
    agent: Any,
    *,
    actor: str | None = None,
    url: str | None = None,
) -> Any:
    """Gate every function already on ``function_map`` / ``_function_map``."""
    for attr in ("_function_map", "function_map"):
        fmap = getattr(agent, attr, None)
        if isinstance(fmap, dict):
            for name, fn in list(fmap.items()):
                if callable(fn):
                    fmap[name] = wrap_autogen_function(fn, name=name, actor=actor, url=url)
    return agent


def register_gated_function(
    register_function: Callable[..., Any],
    f: Callable[..., Any],
    *,
    actor: str | None = None,
    url: str | None = None,
    **kwargs: Any,
) -> Callable[..., Any]:
    """Call AG2 ``register_function`` with a gated copy of ``f``.

    ``caller`` / ``executor`` / ``name`` / ``description`` pass through unchanged.
    """
    name = kwargs.get("name") or _tool_name(f)
    gated = wrap_autogen_function(f, name=name, actor=actor, url=url)
    register_function(gated, **kwargs)
    return gated
