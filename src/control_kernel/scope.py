"""Scope patterns for ``scoped_to`` edges.

A scope is one of:

* an exact identifier (``artifact:repo-a``, ``src/app.py``) — matches by equality;
* a directory prefix ending in ``/`` (``src/``) — matches any target beneath it;
* a glob (``src/**``, ``*.py``, ``tests/**/*.py``) — ``**`` crosses ``/``, ``*`` and
  ``?`` do not;
* a negation (``!.env*``, ``!**/secrets/**``) — any negation that matches wins and
  the scope set rejects the target.

Semantics of a scope *set* (``scope_set_matches``):

* no scopes → unrestricted (matches anything, including no target);
* a positive scope exists and the target is missing → no match;
* any negation matches → no match;
* only negations and nothing matched → match;
* otherwise → match iff some positive scope matches.

This module mirrors ``sdk/typescript/src/scope.js``; keep them in step.
"""

from __future__ import annotations

from pathlib import PurePosixPath
import os
import re
from typing import Iterable

_GLOB_CHARS = ("*", "?", "[")


def is_glob(pattern: str) -> bool:
    return any(ch in pattern for ch in _GLOB_CHARS)


def _glob_to_regex(pattern: str) -> str:
    out: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if pattern.startswith("**", i):
                i += 2
                if i < n and pattern[i] == "/":
                    # ``**/`` → zero or more directories
                    out.append("(?:.*/)?")
                    i += 1
                else:
                    out.append(".*")
                continue
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch == "[":
            close = pattern.find("]", i + 1)
            if close == -1:
                out.append(re.escape(ch))
            else:
                body = pattern[i + 1 : close]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = close
        else:
            out.append(re.escape(ch))
        i += 1
    return "^" + "".join(out) + "$"


def scope_pattern_matches(pattern: str, target: str) -> bool:
    """Single positive pattern against a normalized target."""
    if pattern == target:
        return True
    if not pattern:
        return False
    if pattern.endswith("/") and not is_glob(pattern):
        return target.startswith(pattern)
    if is_glob(pattern):
        return re.match(_glob_to_regex(pattern), target) is not None
    return False


def scope_set_matches(scopes: Iterable[str], target: str | None) -> bool:
    listed = [s for s in scopes if s]
    if not listed:
        return True
    positives = [s for s in listed if not s.startswith("!")]
    negatives = [s[1:] for s in listed if s.startswith("!")]
    if target is None or target == "":
        return not positives
    if any(scope_pattern_matches(n, target) for n in negatives):
        return False
    if not positives:
        return True
    return any(scope_pattern_matches(p, target) for p in positives)


def normalize_target(target: str | None, *, repo_root: str | os.PathLike[str] | None) -> str | None:
    """Make filesystem targets repo-relative POSIX paths.

    Entity identifiers (``artifact:repo-a``) pass through unchanged. ``..`` and
    ``.`` are collapsed. Absolute or relative paths under ``repo_root`` become
    relative; paths that resolve outside it stay absolute so a scope can never
    cover them by accident.
    """
    if target is None:
        return None
    text = str(target).strip()
    if not text:
        return None
    if _looks_like_identifier(text):
        return text
    expanded = os.path.expanduser(text) if text.startswith("~") else text
    if repo_root is not None:
        try:
            root = os.path.realpath(os.fspath(repo_root))
        except OSError:
            root = os.path.abspath(os.fspath(repo_root))
        candidate = expanded if os.path.isabs(expanded) else os.path.join(root, expanded)
        try:
            real = os.path.realpath(candidate)
        except OSError:
            real = os.path.normpath(os.path.abspath(candidate))
        if real == root:
            return "."
        if real.startswith(root + os.sep):
            return PurePosixPath(*os.path.relpath(real, root).split(os.sep)).as_posix()
        if os.path.isabs(expanded):
            return os.path.normpath(expanded).replace(os.sep, "/")
        return os.path.normpath(real).replace(os.sep, "/")
    collapsed = os.path.normpath(expanded).replace(os.sep, "/")
    if collapsed in {".", ""}:
        return "."
    return collapsed


def is_outside_root(target: str | None, *, repo_root: str | os.PathLike[str] | None) -> bool:
    """True when a normalized target is outside the workspace (absolute or ``..``)."""
    if target is None:
        return False
    if _looks_like_identifier(target):
        return False
    if target == ".." or target.startswith("../"):
        return True
    if repo_root is None:
        return False
    return os.path.isabs(target)


def _looks_like_identifier(text: str) -> bool:
    if "/" in text or text.startswith((".", "~")):
        return False
    head, sep, _tail = text.partition(":")
    return bool(sep) and head.isidentifier()
