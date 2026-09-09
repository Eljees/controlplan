from __future__ import annotations

import pytest

from control_kernel.authorize import Why, finalize_decision, normalize_tool
from control_kernel.ids import Kind, make_id, parse_id
from control_kernel.time import PolicyClock

# Volume tests: parametrized sweeps over ids/tools/clock. They are real checks
# but each parameter is one assertion, so they are counted separately from the
# behavioral suite (``pytest -m "not volume"``) in BUILD.md.
pytestmark = pytest.mark.volume

KINDS = list(Kind)
NAMES = tuple(f"n{i}" for i in range(60))
TOOL_RAW = tuple(
    f"{prefix}{name}"
    for prefix in ("", "hermes:", "HERMES:", " Hermes:")
    for name in ("read_file", "write_file", "bash", "customer.read")
)


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("name", NAMES)
def test_make_id_stable_across_kind_and_name(kind: Kind, name: str) -> None:
    first = make_id(kind, name)
    second = make_id(kind, name)
    assert first == second
    parsed_kind, slug = parse_id(first)
    assert parsed_kind is kind
    assert slug
    assert first.startswith(f"{kind.value}:")


@pytest.mark.parametrize("raw", TOOL_RAW)
def test_normalize_tool_strips_runtime_prefix(raw: str) -> None:
    normalized = normalize_tool(raw)
    assert not normalized.lower().startswith("hermes:")
    assert normalized == normalized.lower().strip()


@pytest.mark.parametrize("step", range(20))
def test_policy_clock_watermark_does_not_roll_back(tmp_path, step: int) -> None:
    clock = PolicyClock(tmp_path / "clock")
    later = f"2026-08-{28:02d}T{step:02d}:00:00+00:00"
    assert clock.now(later) == later
    rolled = clock.now("2020-01-01T00:00:00+00:00")
    assert rolled == later


@pytest.mark.parametrize("missing", ("authorization", "grantor", "capability", "chain"))
def test_finalize_decision_rejects_incomplete_why(missing: str) -> None:
    why_kwargs = {
        "authorization": "authorization:x",
        "grantor": "user:owner",
        "capability": "capability:pack",
        "chain": ["agent:coder", "user:owner"],
        "mode": "direct",
    }
    if missing == "chain":
        why_kwargs["chain"] = []
    else:
        why_kwargs[missing] = ""
    from control_kernel.authorize import Decision

    decision = Decision(
        allowed=True,
        actor="agent:coder",
        tool="read_file",
        target=None,
        occurrence="session:occ-1",
        why=Why(**why_kwargs),
        outcome="allow",
    )
    finalized = finalize_decision(decision)
    assert finalized.allowed is False
    assert finalized.outcome == "deny"
    assert finalized.denied_reason == "incomplete_why"
