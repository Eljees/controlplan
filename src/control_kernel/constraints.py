"""Argument constraints on grants (Agent Auth Protocol style).

Scope stays path/glob/id. These operators constrain tool *inputs* for
non-file tools (web, MCP, money, …). Unknown operators are never ignored.

Operators (aliases in parentheses):

* ``const`` (``exact``) — value must equal
* ``maximum`` (``max``) — numeric ≤
* ``minimum`` (``min``) — numeric ≥
* ``in`` — value is a member of the list
* ``not_in`` — value is not a member of the list

When an agent proposes constraints and the server imposes others, the
effective set is the **tightest** of the two (intersection). A merge that
cannot be satisfied is a conflict, not a silent widen.
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
import json
from typing import Any

ALIASES = {"max": "maximum", "min": "minimum", "exact": "const"}
KNOWN_OPERATORS = frozenset({"const", "maximum", "minimum", "in", "not_in"})
LIST_OPERATORS = frozenset({"in", "not_in"})
RANGE_OPERATORS = frozenset({"maximum", "minimum"})


class ConstraintError(ValueError):
    """Unknown operator, unparseable constraint, or agent/server conflict."""


def canonical_operator(name: str) -> str:
    return ALIASES.get(name, name)


def normalize_constraints(raw: Any) -> dict[str, dict[str, Any]]:
    """Validate and canonicalize a constraints object. Unknown operators raise."""
    if raw is None or raw == {}:
        return {}
    if not isinstance(raw, dict):
        raise ConstraintError("constraints must be an object of field → operators")
    out: dict[str, dict[str, Any]] = {}
    for field, ops in raw.items():
        name = str(field).strip()
        if not name:
            raise ConstraintError("constraint field name is required")
        if not isinstance(ops, dict) or not ops:
            raise ConstraintError(f"constraint {name!r} must be an object of operators")
        normalized: dict[str, Any] = {}
        for op, value in ops.items():
            canon = canonical_operator(str(op))
            if canon not in KNOWN_OPERATORS:
                raise ConstraintError(f"unknown constraint operator: {op}")
            normalized[canon] = _normalize_operand(canon, value)
        out[name] = _collapse_field(name, normalized)
    return out


def dump_constraints(raw: Any) -> str:
    return json.dumps(normalize_constraints(raw), sort_keys=True, separators=(",", ":"))


def load_constraints(text: str | None) -> dict[str, dict[str, Any]]:
    if not text:
        return {}
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ConstraintError(f"invalid constraints json: {exc}") from exc
    return normalize_constraints(parsed)


def load_constraints_for_authorize(text: str | None) -> dict[str, dict[str, Any]] | str:
    """Authorize-time load. Corrupt or unknown operators fail closed."""
    if not text:
        return {}
    try:
        return load_constraints(text)
    except ConstraintError:
        return "unknown_constraint_operator"


def constraints_is_subset(
    child: dict[str, dict[str, Any]] | None,
    parent: dict[str, dict[str, Any]] | None,
) -> bool:
    """True when child is at least as tight as parent. Empty parent = unrestricted."""
    parent_n = normalize_constraints(parent or {})
    child_n = normalize_constraints(child or {})
    if not parent_n:
        return True
    if not child_n:
        return False
    try:
        return merge_tightest(parent_n, child_n) == child_n
    except ConstraintError:
        return False


def merge_tightest(
    agent: dict[str, dict[str, Any]] | None,
    server: dict[str, dict[str, Any]] | None,
) -> dict[str, dict[str, Any]]:
    """Intersection: the tighter bound wins. Conflict if the result is empty."""
    left = normalize_constraints(agent or {})
    right = normalize_constraints(server or {})
    if not left:
        return right
    if not right:
        return left
    fields = set(left) | set(right)
    merged: dict[str, dict[str, Any]] = {}
    for field in sorted(fields):
        if field not in left:
            merged[field] = dict(right[field])
            continue
        if field not in right:
            merged[field] = dict(left[field])
            continue
        merged[field] = _merge_field(field, left[field], right[field])
    return merged


def merge_constraint_flags(flags: list[str] | None) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for flag in flags or []:
        out = merge_tightest(out, parse_constraint_flag(flag))
    return out


def parse_constraint_flag(text: str) -> dict[str, dict[str, Any]]:
    """``amount.maximum=1000`` or a JSON object."""
    stripped = text.strip()
    if not stripped:
        raise ConstraintError("empty constraint")
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ConstraintError(f"invalid constraint json: {exc}") from exc
        return normalize_constraints(parsed)
    if "=" not in stripped:
        raise ConstraintError(f"expected field.operator=value, got {text!r}")
    left, _, right = stripped.partition("=")
    parts = [part for part in left.strip().split(".") if part]
    if len(parts) < 2:
        raise ConstraintError(f"expected field.operator=value, got {text!r}")
    op = parts[-1]
    field = ".".join(parts[:-1])
    return normalize_constraints({field: {op: _parse_flag_value(op, right)}})


def parse_arg_flags(flags: list[str] | None) -> dict[str, Any] | None:
    if not flags:
        return None
    out: dict[str, Any] = {}
    for flag in flags:
        if "=" not in flag:
            raise ConstraintError(f"expected name=value, got {flag!r}")
        key, _, raw = flag.partition("=")
        name = key.strip()
        if not name:
            raise ConstraintError(f"expected name=value, got {flag!r}")
        out[name] = _parse_scalar(raw)
    return out


def constraints_satisfy(
    constraints: dict[str, dict[str, Any]] | str,
    arguments: dict[str, Any] | None,
) -> str | None:
    """``None`` if the call is in bounds; otherwise a ``denied_reason``."""
    if constraints == "unknown_constraint_operator":
        return "unknown_constraint_operator"
    if not constraints:
        return None
    if not isinstance(constraints, dict):
        return "unknown_constraint_operator"
    if not arguments:
        return "missing_arguments"
    for field, ops in constraints.items():
        if not isinstance(ops, dict):
            return "unknown_constraint_operator"
        found, actual = _lookup(arguments, field)
        if not found:
            return "missing_arguments"
        for op, expected in ops.items():
            canon = canonical_operator(str(op))
            if canon not in KNOWN_OPERATORS:
                return "unknown_constraint_operator"
            if not _operator_holds(canon, expected, actual):
                return "constraint_violation"
    return None


def format_constraints(constraints: dict[str, dict[str, Any]] | None) -> str:
    if not constraints:
        return ""
    parts: list[str] = []
    for field, ops in constraints.items():
        for op, value in ops.items():
            parts.append(f"{field}.{op}={_format_value(value)}")
    return ",".join(parts)


def _normalize_operand(op: str, value: Any) -> Any:
    if op in LIST_OPERATORS:
        if isinstance(value, str):
            value = [item.strip() for item in value.split(",") if item.strip()]
        if not isinstance(value, list) or not value:
            raise ConstraintError(f"{op} requires a non-empty list")
        return list(value)
    if op in RANGE_OPERATORS:
        number = _as_number(value)
        if number is None:
            raise ConstraintError(f"{op} requires a number")
        return _json_number(number)
    return value


def _collapse_field(field: str, ops: dict[str, Any]) -> dict[str, Any]:
    """One field may carry several operators; drop bounds implied by const."""
    if "in" in ops and "not_in" in ops:
        remaining = [item for item in ops["in"] if not _in_list(item, ops["not_in"])]
        if not remaining:
            raise ConstraintError(f"constraint {field!r}: in ∩ ¬not_in is empty")
        ops = {key: val for key, val in ops.items() if key != "not_in"}
        ops["in"] = remaining
    if "minimum" in ops and "maximum" in ops:
        if _as_number(ops["minimum"]) > _as_number(ops["maximum"]):  # type: ignore[operator]
            raise ConstraintError(f"constraint {field!r}: minimum > maximum")
    if "const" in ops:
        const = ops["const"]
        if "in" in ops and not _in_list(const, ops["in"]):
            raise ConstraintError(f"constraint {field!r}: const not in list")
        if "not_in" in ops and _in_list(const, ops["not_in"]):
            raise ConstraintError(f"constraint {field!r}: const is excluded")
        if "maximum" in ops and not _operator_holds("maximum", ops["maximum"], const):
            raise ConstraintError(f"constraint {field!r}: const exceeds maximum")
        if "minimum" in ops and not _operator_holds("minimum", ops["minimum"], const):
            raise ConstraintError(f"constraint {field!r}: const below minimum")
        return {"const": const}
    return ops


def _merge_field(field: str, left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    combined: dict[str, Any] = {}
    keys = set(left) | set(right)
    if "const" in left and "const" in right and not _values_equal(left["const"], right["const"]):
        raise ConstraintError(f"constraint {field!r}: conflicting const")
    if "const" in left or "const" in right:
        const = left.get("const", right.get("const"))
        others = {**{k: v for k, v in left.items() if k != "const"}, **{k: v for k, v in right.items() if k != "const"}}
        return _collapse_field(field, {"const": const, **others})
    if "maximum" in keys:
        maxima = [_as_number(item[op]) for item in (left, right) for op in ("maximum",) if op in item]
        combined["maximum"] = _json_number(min(maxima))  # type: ignore[arg-type]
    if "minimum" in keys:
        minima = [_as_number(item[op]) for item in (left, right) for op in ("minimum",) if op in item]
        combined["minimum"] = _json_number(max(minima))  # type: ignore[arg-type]
    if "in" in keys:
        lists = [item["in"] for item in (left, right) if "in" in item]
        members = lists[0]
        for extra in lists[1:]:
            members = [item for item in members if _in_list(item, extra)]
        if not members:
            raise ConstraintError(f"constraint {field!r}: in intersection is empty")
        combined["in"] = members
    if "not_in" in keys:
        excluded: list[Any] = []
        for item in (left, right):
            if "not_in" in item:
                for value in item["not_in"]:
                    if not _in_list(value, excluded):
                        excluded.append(value)
        combined["not_in"] = excluded
    return _collapse_field(field, combined)


def _operator_holds(op: str, expected: Any, actual: Any) -> bool:
    if op == "const":
        return _values_equal(expected, actual)
    if op == "in":
        return _in_list(actual, expected)
    if op == "not_in":
        return not _in_list(actual, expected)
    number = _as_number(actual)
    bound = _as_number(expected)
    if number is None or bound is None:
        return False
    if op == "maximum":
        return number <= bound
    if op == "minimum":
        return number >= bound
    return False


def _lookup(arguments: dict[str, Any], field: str) -> tuple[bool, Any]:
    if field in arguments:
        return True, arguments[field]
    current: Any = arguments
    for part in field.split("."):
        if not isinstance(current, dict) or part not in current:
            return False, None
        current = current[part]
    return True, current


def _values_equal(left: Any, right: Any) -> bool:
    ln, rn = _as_number(left), _as_number(right)
    if ln is not None and rn is not None:
        return ln == rn
    return left == right


def _in_list(value: Any, listed: Any) -> bool:
    if not isinstance(listed, list):
        return False
    return any(_values_equal(value, item) for item in listed)


def _as_number(value: Any) -> Decimal | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, Decimal):
        return value
    if isinstance(value, (int, float)):
        return Decimal(str(value))
    if isinstance(value, str):
        try:
            return Decimal(value)
        except InvalidOperation:
            return None
    return None


def _json_number(value: Decimal) -> int | float:
    if value == value.to_integral_value():
        return int(value)
    return float(value)


def _parse_flag_value(op: str, raw: str) -> Any:
    canon = canonical_operator(op)
    text = raw.strip()
    if canon in LIST_OPERATORS:
        if text.startswith("["):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ConstraintError(f"invalid {op} list: {exc}") from exc
            if not isinstance(parsed, list):
                raise ConstraintError(f"{op} requires a list")
            return parsed
        return [_parse_scalar(item.strip()) for item in text.split(",") if item.strip()]
    return _parse_scalar(text)


def _parse_scalar(text: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return text


def _format_value(value: Any) -> str:
    if isinstance(value, list):
        return "[" + ",".join(_format_value(item) for item in value) + "]"
    if isinstance(value, str):
        return value
    return json.dumps(value)
