"""Registry and engine with a fake OpenFGA: fail closed, time rules, emergency stop and teams."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from lifecycle.clock import iso, parse_timestamp
from lifecycle.fga import Tuple
from lifecycle.registry.engine import effective
from lifecycle.registry.scim import AGENT_CONFIGURATION, URN_AGENT
from tests.unit.conftest import Registry


async def _active_agent(registry: Registry, **extra: Any) -> tuple[str, str, str]:
    """(owner, team, agent) with a confirmed agent."""
    owner = await registry.human(f"emp-{len(registry.tokens)}")
    team = await registry.team(f"team-{len(registry.tokens)}", owner)
    agent = await registry.agent(owner, **extra)
    assert (await registry.confirm(agent)).status_code == 200
    return owner, team, agent


def _ext(record: dict[str, object]) -> dict[str, object]:
    value = record[URN_AGENT]
    assert isinstance(value, dict)
    return value


async def test_confirmation_after_missed_sync_replaces_the_expiry_date(registry: Registry) -> None:
    # The extension coincided with an OpenFGA outage: the old `user#agent` tuple was left behind.
    # The confirmation replaces it with the one that has the new expiry date.
    _, _, agent = await _active_agent(registry)
    registry.fga.fail = True
    new = iso(registry.service.clock.now() + timedelta(days=60))
    extend = [{"op": "replace", "path": f"{URN_AGENT}:expiry_date", "value": new}]
    assert (
        await registry.patch(f"/scim/v2/Users/{agent}", "administrator", extend)
    ).status_code == 200
    registry.fga.fail = False
    assert (await registry.confirm(agent)).status_code == 200
    [access] = [
        t for t in registry.fga.tuples if t.user == f"agent:{agent}" and t.relation == "agent"
    ]
    assert access.expiry_date == registry.saved(agent)["expiry_date"]


async def test_confirmation_without_sync_does_not_activate(registry: Registry) -> None:
    owner = await registry.human("sanne")
    await registry.team("work", owner)
    agent = await registry.agent(owner)
    registry.fga.fail = True
    reply = await registry.confirm(agent)
    assert reply.status_code == 503
    assert registry.saved(agent)["lifecycleStatus"] == "review_required"
    assert "tuples_not_synchronized" in registry.events(agent)
    registry.fga.fail = False
    assert not any(t.user == f"agent:{agent}" for t in registry.fga.tuples)


async def test_check_removes_tuples_of_removed_agent_and_employee(
    registry: Registry,
) -> None:
    owner, team, agent = await _active_agent(registry)
    colleague = await registry.human("colleague")
    await registry.team("second", colleague)
    case_tuple = Tuple(f"team:{team}", "team", "case:2026-0142")  # belongs to the gateway
    registry.fga.tuples.add(case_tuple)
    registry.fga.fail = True
    assert (
        await registry.request("DELETE", f"/scim/v2/Users/{agent}", "administrator")
    ).status_code == 204
    assert (
        await registry.request("DELETE", f"/scim/v2/Users/{colleague}", "source")
    ).status_code == 204
    registry.fga.fail = False

    def tuples_of(id_: str) -> set[Tuple]:
        return {
            t
            for t in registry.fga.tuples
            if id_ in (t.user.partition(":")[2], t.object.partition(":")[2])
        }

    # The cleanup after the DELETE failed; the rebuild per existing resource no longer sees them.
    assert len(tuples_of(agent)) == 3
    assert len(tuples_of(colleague)) == 1
    assert registry.events(agent)[-1] == "tuples_not_synchronized"
    # The colleague had no agents; their failed cleanup is in the audit log too.
    assert [
        r["caseworkers"]
        for r in registry.service.storage.audit_log()
        if r.get("event") == "tuples_not_synchronized" and "caseworkers" in r
    ] == [[colleague]]
    await registry.ok("POST", "/admin/check", "administrator")
    assert not tuples_of(agent)
    assert not tuples_of(colleague)
    assert case_tuple in registry.fga.tuples
    assert Tuple(f"user:{owner}", "member", f"team:{team}") in registry.fga.tuples


async def test_mover_blocks_even_without_openfga(registry: Registry) -> None:
    owner, team, agent = await _active_agent(registry)
    registry.fga.fail = True
    remove = [{"op": "remove", "path": f'members[value eq "{owner}"]'}]
    await registry.patch(f"/scim/v2/Groups/{team}", "source", remove)
    # The block is in the same transaction as the group mutation, before the synchronization.
    e = registry.saved(agent)
    assert (e["lifecycleStatus"], e["status_reason"]) == (
        "review_required",
        "owner_changed_team",
    )
    group = registry.service.storage.fetch("Group", team)
    assert group is not None
    assert group["members"] == []


async def test_check_sets_expired(registry: Registry) -> None:
    _, _, agent = await _active_agent(registry, days=1)
    assert any(t.user == f"agent:{agent}" for t in registry.fga.tuples)
    registry.service.clock.advance(timedelta(days=2))
    expiry_date = parse_timestamp(str(registry.saved(agent)["expiry_date"]))
    transitions = (await registry.ok("POST", "/admin/check", "administrator"))["transitions"]
    [transition] = [t for t in transitions if t["agent"] == agent]
    assert (transition["from_status"], transition["to_status"], transition["reason"]) == (
        "active",
        "expired",
        "expiry_date_reached",
    )
    assert parse_timestamp(transition["since"]) == expiry_date
    e = registry.saved(agent)
    assert (e["lifecycleStatus"], parse_timestamp(str(e["statusSince"]))) == (
        "expired",
        expiry_date,
    )
    assert not any(t.user == f"agent:{agent}" for t in registry.fga.tuples)
    record = await registry.record(agent)
    assert record["active"] is False


def _agent_record(**ext: object) -> dict[str, object]:
    return {
        "id": "a1",
        "userName": "agent",
        "userType": "agent",
        URN_AGENT: {
            "owner": {"value": "m1"},
            "expiry_date": "2027-01-01T00:00:00Z",
            "lifecycleStatus": "active",
            "status_reason": "confirmed_by_owner",
            **ext,
        },
    }


def test_review_elapsed_before_check() -> None:
    next_review = datetime(2026, 11, 1, tzinfo=UTC)
    agent = _agent_record(nextReview=iso(next_review), confirmation_window="P14D")
    # One day after the period ended, without a review run: the status follows from the time rules.
    e = _ext(effective(agent, next_review + timedelta(days=1), "P14D"))
    assert (e["lifecycleStatus"], e["status_reason"]) == (
        "review_required",
        "periodic_review",
    )
    assert parse_timestamp(str(e["statusSince"])) == next_review
    assert parse_timestamp(str(e["confirmation_deadline"])) == next_review + timedelta(days=14)
    # The deadline runs from the end of the period, not from the moment of looking.
    later = _ext(effective(agent, next_review + timedelta(days=14, seconds=1), "P14D"))
    assert (later["lifecycleStatus"], later["status_reason"]) == (
        "deactivated",
        "not_reviewed",
    )
    assert parse_timestamp(str(later["statusSince"])) == next_review + timedelta(days=14)
    assert _ext(agent)["lifecycleStatus"] == "active"


def test_emergency_stop_dominant_in_time_rules() -> None:
    agent = _agent_record(
        lifecycleStatus="deactivated",
        status_reason="disabled_by_administrator",
        expiry_date="2026-01-01T00:00:00Z",
    )
    result = effective(agent, datetime(2027, 1, 1, tzinfo=UTC), "P14D")
    e = _ext(result)
    assert (e["lifecycleStatus"], e["status_reason"]) == (
        "deactivated",
        "disabled_by_administrator",
    )
    assert result["active"] is False


async def test_emergency_stop_dominant(registry: Registry) -> None:
    owner, team, agent = await _active_agent(registry)
    path = f"/scim/v2/Users/{agent}"
    disable = [{"op": "replace", "path": "active", "value": False}]
    assert (await registry.patch(path, "administrator", disable)).status_code == 200
    new_owner = await registry.human("kees")
    changes = [
        # The owner changes teams (mover).
        ("source", f"/scim/v2/Groups/{team}", [{"op": "remove", "path": "members"}]),
        # Change of owner and a new expiry date by the administrator.
        (
            "administrator",
            path,
            [
                {
                    "op": "replace",
                    "path": f"{URN_AGENT}:owner",
                    "value": {"value": new_owner},
                }
            ],
        ),
        (
            "administrator",
            path,
            [
                {
                    "op": "replace",
                    "path": f"{URN_AGENT}:expiry_date",
                    "value": iso(registry.service.clock.now() + timedelta(days=90)),
                }
            ],
        ),
    ]
    for role, target, operations in changes:
        assert (await registry.patch(target, role, operations)).status_code == 200, target
        e = registry.saved(agent)
        assert (e["lifecycleStatus"], e["status_reason"]) == (
            "deactivated",
            "disabled_by_administrator",
        ), target
    assert (await registry.confirm(agent)).status_code == 409
    assert owner != new_owner


async def test_confirmation_is_traceable_after_a_later_change(registry: Registry) -> None:
    owner = await registry.human("sanne")
    agent = await registry.agent(owner, permittedTools=["read_case", "add_note"])
    read = await registry.record(agent)
    assert (await registry.confirm(agent)).status_code == 200
    reply = await registry.patch(
        f"/scim/v2/Users/{agent}",
        "administrator",
        [
            {"op": "replace", "path": f"{URN_AGENT}:purpose", "value": "change cases"},
            {"op": "replace", "path": f"{URN_AGENT}:permittedTools", "value": ["read_case"]},
        ],
    )
    assert reply.status_code == 200
    assert registry.saved(agent)["purpose"] == "change cases"

    [confirmed] = [
        r
        for r in registry.service.storage.audit_log()
        if r.get("agent") == agent and r.get("event") == "confirmed"
    ]
    e, cfg = _ext(read), registry.service.cfg
    assert confirmed["confirmedVersion"] == read["meta"]["version"]
    assert confirmed["configuration"] == {
        "purpose": "summarize cases",
        "expiry_date": e["expiry_date"],
        "permittedTools": ["add_note", "read_case"],
        "publicKey": e["publicKey"],
        "reviewPeriod": cfg.default_review,
        "confirmation_window": cfg.default_confirmation_window,
    }
    assert set(confirmed["configuration"]) == set(AGENT_CONFIGURATION)


async def test_agent_created_disabled_needs_the_administrator_first(
    registry: Registry,
) -> None:
    owner = await registry.human("sanne")
    agent = await registry.agent(owner, active=False)
    record = await registry.record(agent)
    assert record["active"] is False
    assert (_ext(record)["lifecycleStatus"], _ext(record)["status_reason"]) == (
        "deactivated",
        "disabled_by_administrator",
    )
    assert (await registry.confirm(agent)).status_code == 409
    assert registry.saved(agent)["lifecycleStatus"] == "deactivated"

    enable = [{"op": "replace", "path": "active", "value": True}]
    assert (
        await registry.patch(f"/scim/v2/Users/{agent}", "administrator", enable)
    ).status_code == 200
    assert registry.saved(agent)["status_reason"] == "reactivated_by_administrator"
    assert (await registry.confirm(agent)).status_code == 200
    assert registry.saved(agent)["lifecycleStatus"] == "active"


async def test_confirmation_synchronizes_teams(registry: Registry) -> None:
    owner = await registry.human("sanne")
    await registry.team("work", owner)
    agent = await registry.agent(owner)
    # Because of an error, a mover left a tuple on an old team behind.
    stale = Tuple(f"user:{owner}", "member", "team:old-team")
    registry.fga.tuples.add(stale)
    assert (await registry.confirm(agent)).status_code == 200
    teams = {
        t.object
        for t in registry.fga.tuples
        if t.user == f"user:{owner}" and t.object.startswith("team:")
    }
    assert stale.object not in teams
    assert len(teams) == 1


async def _not_reviewed(registry: Registry, check: bool) -> tuple[str, str, str]:
    """Active agent whose confirmation window after the review has already ended.

    It is still stored as `active`, but effectively it is `deactivated`; with `check` the review run
    has already stored that.
    """
    owner, team, agent = await _active_agent(
        registry, reviewPeriod="P1D", confirmation_window="P1D"
    )
    registry.service.clock.advance(timedelta(days=3))
    if check:
        await registry.ok("POST", "/admin/check", "administrator")
    expected = "deactivated" if check else "active"
    assert registry.saved(agent)["lifecycleStatus"] == expected
    return owner, team, agent


def _status(registry: Registry, agent: str) -> tuple[object, object]:
    e = registry.saved(agent)
    return e["lifecycleStatus"], e["status_reason"]


@pytest.mark.parametrize("check", [False, True])
async def test_group_change_does_not_reactivate_an_expired_confirmation(
    registry: Registry, check: bool
) -> None:
    owner, team, agent = await _not_reviewed(registry, check)
    remove = [{"op": "remove", "path": f'members[value eq "{owner}"]'}]
    assert (await registry.patch(f"/scim/v2/Groups/{team}", "source", remove)).status_code == 200
    assert _status(registry, agent) == ("deactivated", "not_reviewed")
    # Without a review run as well: the stored transition takes the access tuples along.
    assert not any(t.user == f"agent:{agent}" for t in registry.fga.tuples)
    assert (await registry.confirm(agent)).status_code == 409


@pytest.mark.parametrize("check", [False, True])
async def test_configuration_change_does_not_reactivate_an_expired_confirmation(
    registry: Registry, check: bool
) -> None:
    _, _, agent = await _not_reviewed(registry, check)
    tools = [{"op": "replace", "path": f"{URN_AGENT}:permittedTools", "value": ["read_case"]}]
    assert (
        await registry.patch(f"/scim/v2/Users/{agent}", "administrator", tools)
    ).status_code == 200
    assert _status(registry, agent) == ("deactivated", "not_reviewed")
    assert (await registry.confirm(agent)).status_code == 409


@pytest.mark.parametrize("check", [False, True])
async def test_leaver_leaves_an_expired_agent_expired(registry: Registry, check: bool) -> None:
    owner, _, agent = await _active_agent(registry, days=1)
    registry.service.clock.advance(timedelta(days=2))
    if check:
        await registry.ok("POST", "/admin/check", "administrator")
    disable = [{"op": "replace", "path": "active", "value": False}]
    assert (await registry.patch(f"/scim/v2/Users/{owner}", "source", disable)).status_code == 200
    assert _status(registry, agent) == ("expired", "expiry_date_reached")
    assert not any(t.user == f"agent:{agent}" for t in registry.fga.tuples)
