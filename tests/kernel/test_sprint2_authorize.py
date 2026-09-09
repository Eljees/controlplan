from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from control_kernel.authorize import authorize
from control_kernel.entities import EntityStore
from control_kernel.ids import Kind, make_id


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _setup(tmp_path: Path) -> tuple[EntityStore, str, str, str]:
    store = EntityStore(tmp_path / "entities.sqlite")
    owner = store.register_user("owner")
    coder = store.register_agent("coder", serves=owner)
    cap = store.register_capability("read_file", tools=["read_file"])
    return store, owner, coder, cap


def test_closed_default_denies_every_tool(tmp_path: Path) -> None:
    store, owner, coder, _cap = _setup(tmp_path)
    decision = authorize(store, coder, "read_file", "artifact:repo", "session:occ-1")
    assert decision.allowed is False
    assert decision.why is None


def test_exact_tool_allow_includes_reverse_why(tmp_path: Path) -> None:
    store, owner, coder, cap = _setup(tmp_path)
    auth_id = store.grant(
        principal=coder, capability_id=cap, grantor=owner
    )
    decision = authorize(store, coder, "read_file", None, "session:occ-1")
    assert decision.allowed is True
    assert decision.why is not None
    assert decision.why.authorization == auth_id
    assert decision.why.grantor == owner
    assert decision.why.capability == cap
    assert decision.why.chain[-1] == owner
    assert decision.actor == coder
    assert decision.tool == "read_file"
    assert decision.occurrence == "session:occ-1"


def test_substring_and_prefix_tool_deny(tmp_path: Path) -> None:
    store, owner, coder, cap = _setup(tmp_path)
    store.grant(principal=coder, capability_id=cap, grantor=owner)
    for tool in ("xread_file", "read_filex", "read"):
        decision = authorize(store, coder, tool, None, "session:occ-1")
        assert decision.allowed is False, tool


def test_normalize_strips_runtime_prefix(tmp_path: Path) -> None:
    store, owner, coder, cap = _setup(tmp_path)
    store.grant(principal=coder, capability_id=cap, grantor=owner)
    decision = authorize(store, coder, "hermes:read_file", None, "session:occ-1")
    assert decision.allowed is True
    assert decision.tool == "read_file"


def test_scoped_target_missing_and_wrong_deny(tmp_path: Path) -> None:
    store, owner, coder, cap = _setup(tmp_path)
    repo_a = make_id(Kind.ARTIFACT, "repo-a")
    store.grant(
        principal=coder, capability_id=cap, grantor=owner, scoped_to=repo_a
    )
    assert authorize(store, coder, "read_file", None, "session:occ-1").allowed is False
    assert (
        authorize(store, coder, "read_file", make_id(Kind.ARTIFACT, "repo-b"), "session:occ-1").allowed
        is False
    )
    allowed = authorize(store, coder, "read_file", repo_a, "session:occ-1")
    assert allowed.allowed is True
    assert allowed.why is not None
    assert repo_a in allowed.why.scope


def test_expired_grant_denies(tmp_path: Path) -> None:
    store, owner, coder, cap = _setup(tmp_path)
    past = (datetime.now(timezone.utc) - timedelta(hours=1)).replace(microsecond=0).isoformat()
    store.grant(
        principal=coder, capability_id=cap, grantor=owner, valid_until=past
    )
    decision = authorize(store, coder, "read_file", None, "session:occ-1", at=_now())
    assert decision.allowed is False


def test_revoked_grant_denies_and_busts_cache(tmp_path: Path) -> None:
    store, owner, coder, cap = _setup(tmp_path)
    auth_id = store.grant(principal=coder, capability_id=cap, grantor=owner)
    first = authorize(store, coder, "read_file", None, "session:occ-1")
    assert first.allowed is True
    store.revoke(auth_id, revoked_by=owner)
    second = authorize(store, coder, "read_file", None, "session:occ-1")
    assert second.allowed is False


def test_relate_busts_policy_cache(tmp_path: Path) -> None:
    store, owner, coder, cap = _setup(tmp_path)
    repo_a = make_id(Kind.ARTIFACT, "repo-a")
    auth_id = store.grant(principal=coder, capability_id=cap, grantor=owner)
    assert authorize(store, coder, "read_file", repo_a, "session:occ-1").allowed is True
    store.relate(auth_id, "scoped_to", repo_a)
    assert authorize(store, coder, "read_file", None, "session:occ-1").allowed is False
    assert authorize(store, coder, "read_file", repo_a, "session:occ-1").allowed is True


def test_delegation_without_occurrence_denies(tmp_path: Path) -> None:
    store, owner, coder, cap = _setup(tmp_path)
    helper = store.register_agent("helper", serves=owner)
    store.grant(principal=coder, capability_id=cap, grantor=owner)
    store.relate(helper, "delegated_by", coder)  # naked edge, no occurrence
    decision = authorize(store, helper, "read_file", None, "session:occ-1")
    assert decision.allowed is False


def test_delegation_with_matching_occurrence_allows(tmp_path: Path) -> None:
    store, owner, coder, cap = _setup(tmp_path)
    helper = store.register_agent("helper", serves=owner)
    store.grant(principal=coder, capability_id=cap, grantor=owner)
    occ = "session:occ-aa11"
    store.delegate(helper, coder, occurrence=occ)
    decision = authorize(store, helper, "read_file", None, occ)
    assert decision.allowed is True
    assert decision.why is not None
    assert decision.why.mode == "delegated"
    assert helper in decision.why.chain
    assert coder in decision.why.chain
    assert decision.why.chain[-1] == owner
    wrong = authorize(store, helper, "read_file", None, "session:other")
    assert wrong.allowed is False


def test_authorize_exception_denies(tmp_path: Path) -> None:
    store, owner, coder, cap = _setup(tmp_path)
    store.grant(principal=coder, capability_id=cap, grantor=owner)

    def boom(*_a, **_k):
        raise RuntimeError("policy exploded")

    store.live_authorizations = boom  # type: ignore[method-assign]
    decision = authorize(store, coder, "read_file", None, "session:occ-1")
    assert decision.allowed is False
    assert decision.denied_reason == "authorize_exception"


def test_must_confirm_is_not_an_allow(tmp_path: Path) -> None:
    store, owner, coder, cap = _setup(tmp_path)
    store.grant(principal=coder, capability_id=cap, grantor=owner, must_confirm=True)
    decision = authorize(store, coder, "read_file", None, "session:occ-1")
    assert decision.outcome == "confirm"
    assert decision.allowed is False
    assert decision.why is not None
    assert decision.why.grantor == owner


def test_allow_without_complete_why_is_invalid(tmp_path: Path) -> None:
    from control_kernel.authorize import Decision, Why, finalize_decision

    incomplete = Decision(
        allowed=True,
        actor="agent:coder",
        tool="read_file",
        target=None,
        occurrence="session:occ-1",
        denied_reason=None,
        why=Why(
            authorization="",
            grantor="user:owner",
            capability="capability:read-file",
            chain=["agent:coder", "user:owner"],
            mode="direct",
            scope=[],
            valid_from=None,
            valid_until=None,
        ),
    )
    fixed = finalize_decision(incomplete)
    assert fixed.allowed is False
    assert fixed.why is None
    assert fixed.denied_reason == "incomplete_why"
