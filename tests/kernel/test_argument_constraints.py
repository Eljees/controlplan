from __future__ import annotations

from pathlib import Path

import pytest

from control_kernel.authorize import authorize
from control_kernel.catalog import grant_record
from control_kernel.constraints import (
    ConstraintError,
    constraints_is_subset,
    constraints_satisfy,
    merge_constraint_flags,
    merge_tightest,
    normalize_constraints,
    parse_constraint_flag,
)
from control_kernel.entities import EntityStore
from control_kernel.workspace import Workspace


def _payments(tmp_path: Path) -> tuple[Workspace, str, str, str]:
    ws = Workspace(tmp_path / "ws")
    owner = ws.entities.register_user("owner")
    coder = ws.entities.register_agent("coder", serves=owner)
    cap = ws.entities.register_capability("payments", tools=["transfer_funds"])
    return ws, owner, coder, cap


def test_parse_and_unknown_operator() -> None:
    parsed = parse_constraint_flag("amount.maximum=1000")
    assert parsed == {"amount": {"maximum": 1000}}
    assert parse_constraint_flag("to.const=acc_456") == {"to": {"const": "acc_456"}}
    assert parse_constraint_flag("currency.in=USD,EUR") == {"currency": {"in": ["USD", "EUR"]}}
    with pytest.raises(ConstraintError, match="unknown constraint operator"):
        parse_constraint_flag("amount.regex=^[0-9]+$")
    with pytest.raises(ConstraintError, match="unknown constraint operator"):
        normalize_constraints({"amount": {"foo": 1}})


def test_tightest_merge_wins() -> None:
    agent = parse_constraint_flag("amount.maximum=1000")
    server = parse_constraint_flag("amount.max=250")
    assert merge_tightest(agent, server) == {"amount": {"maximum": 250}}
    assert merge_tightest(
        {"to": {"const": "acc_456"}},
        {"amount": {"maximum": 100}},
    ) == {"amount": {"maximum": 100}, "to": {"const": "acc_456"}}
    with pytest.raises(ConstraintError, match="conflicting const"):
        merge_tightest({"to": {"const": "acc_1"}}, {"to": {"const": "acc_2"}})
    with pytest.raises(ConstraintError, match="in intersection is empty"):
        merge_tightest({"currency": {"in": ["USD"]}}, {"currency": {"in": ["EUR"]}})


def test_child_cannot_loosen_parent_maximum() -> None:
    parent = {"amount": {"maximum": 500}}
    assert constraints_is_subset({"amount": {"maximum": 500}}, parent)
    assert constraints_is_subset({"amount": {"maximum": 100}}, parent)
    assert not constraints_is_subset({"amount": {"maximum": 5000}}, parent)
    assert not constraints_is_subset({}, parent)
    assert constraints_is_subset(parent, {})


def test_satisfy_const_max_missing_and_unknown() -> None:
    bounds = merge_constraint_flags(["amount.maximum=1000", "to.const=acc_456"])
    assert constraints_satisfy(bounds, {"amount": 500, "to": "acc_456"}) is None
    assert constraints_satisfy(bounds, {"amount": 1000, "to": "acc_456"}) is None
    assert constraints_satisfy(bounds, {"amount": 1001, "to": "acc_456"}) == "constraint_violation"
    assert constraints_satisfy(bounds, {"amount": 500, "to": "acc_999"}) == "constraint_violation"
    assert constraints_satisfy(bounds, None) == "missing_arguments"
    assert constraints_satisfy(bounds, {"amount": 500}) == "missing_arguments"
    assert constraints_satisfy("unknown_constraint_operator", {"amount": 1}) == (
        "unknown_constraint_operator"
    )
    assert constraints_satisfy({}, {"amount": 1}) is None


def test_grant_enforces_transfer_funds_bounds(tmp_path: Path) -> None:
    ws, owner, coder, cap = _payments(tmp_path)
    ws.entities.grant(
        principal=coder,
        capability_id=cap,
        grantor=owner,
        constraints={"amount": {"maximum": 1000}, "to": {"const": "acc_456"}},
    )
    ok = authorize(
        ws.entities,
        coder,
        "transfer_funds",
        None,
        "session:pay-1",
        arguments={"amount": 250, "to": "acc_456"},
    )
    assert ok.allowed is True
    assert ok.why is not None
    assert ok.why.constraints["amount"]["maximum"] == 1000
    over = authorize(
        ws.entities,
        coder,
        "transfer_funds",
        None,
        "session:pay-2",
        arguments={"amount": 5000, "to": "acc_456"},
    )
    assert over.allowed is False
    assert over.denied_reason == "constraint_violation"
    missing = authorize(ws.entities, coder, "transfer_funds", None, "session:pay-3")
    assert missing.denied_reason == "missing_arguments"


def test_unconstrained_grant_still_allows_without_arguments(tmp_path: Path) -> None:
    ws, owner, coder, cap = _payments(tmp_path)
    ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    allowed = authorize(ws.entities, coder, "transfer_funds", None, "session:open")
    assert allowed.allowed is True


def test_request_approve_tightest_of_agent_and_server(tmp_path: Path) -> None:
    ws, owner, coder, cap = _payments(tmp_path)
    pending = ws.entities.request(
        principal=coder,
        capability_id=cap,
        constraints={"amount": {"maximum": 1000}, "to": {"const": "acc_456"}},
    )
    assert authorize(
        ws.entities,
        coder,
        "transfer_funds",
        None,
        "session:pending",
        arguments={"amount": 10, "to": "acc_456"},
    ).allowed is False
    ws.entities.approve(pending, by=owner, constraints={"amount": {"maximum": 250}})
    store = ws.entities
    auth = store.get(pending)
    assert auth is not None
    row = grant_record(store, auth, at=ws.clock.now())
    assert row["constraints"] == {"amount": {"maximum": 250}, "to": {"const": "acc_456"}}
    assert row["requested_constraints"]["amount"]["maximum"] == 1000
    assert (
        authorize(
            store,
            coder,
            "transfer_funds",
            None,
            "session:ok",
            arguments={"amount": 250, "to": "acc_456"},
        ).allowed
        is True
    )
    assert (
        authorize(
            store,
            coder,
            "transfer_funds",
            None,
            "session:over",
            arguments={"amount": 251, "to": "acc_456"},
        ).denied_reason
        == "constraint_violation"
    )


def test_approve_conflict_stays_pending(tmp_path: Path) -> None:
    ws, owner, coder, cap = _payments(tmp_path)
    pending = ws.entities.request(
        principal=coder,
        capability_id=cap,
        constraints={"to": {"const": "acc_1"}},
    )
    with pytest.raises(ConstraintError, match="conflicting const"):
        ws.entities.approve(pending, by=owner, constraints={"to": {"const": "acc_2"}})
    assert ws.entities.authorization_status(ws.entities.get(pending)) == "pending"


def test_unknown_operator_on_stored_grant_is_not_ignored(tmp_path: Path) -> None:
    ws, owner, coder, cap = _payments(tmp_path)
    auth = ws.entities.grant(principal=coder, capability_id=cap, grantor=owner)
    ws.entities.get(auth).properties["constraints"] = '{"amount":{"regex":"\\\\d+"}}'
    ws.entities._invalidate_policy_cache()
    denied = authorize(
        ws.entities,
        coder,
        "transfer_funds",
        None,
        "session:bad",
        arguments={"amount": 1},
    )
    assert denied.allowed is False
    assert denied.denied_reason == "unknown_constraint_operator"


def test_scope_and_constraints_are_independent(tmp_path: Path) -> None:
    ws, owner, coder, _cap = _payments(tmp_path)
    files = ws.entities.register_capability("files", tools=["write_file"])
    ws.entities.grant(
        principal=coder,
        capability_id=files,
        grantor=owner,
        scoped_to=["src/**"],
        constraints={"path": {"const": "src/app.py"}},
    )
    ok = authorize(
        ws.entities,
        coder,
        "write_file",
        "src/app.py",
        "session:file",
        arguments={"path": "src/app.py"},
    )
    assert ok.allowed is True
    outside = authorize(
        ws.entities,
        coder,
        "write_file",
        "tests/app.py",
        "session:file-2",
        arguments={"path": "src/app.py"},
    )
    assert outside.allowed is False
    assert outside.denied_reason == "no_authorization"


def test_grant_rejects_unknown_operator(tmp_path: Path) -> None:
    store = EntityStore(tmp_path / "entities.sqlite")
    owner = store.register_user("owner")
    coder = store.register_agent("coder", serves=owner)
    cap = store.register_capability("payments", tools=["transfer_funds"])
    with pytest.raises(ConstraintError, match="unknown constraint operator"):
        store.grant(
            principal=coder,
            capability_id=cap,
            grantor=owner,
            constraints={"amount": {"regex": "x"}},
        )
