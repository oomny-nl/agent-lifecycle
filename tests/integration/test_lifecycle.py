"""Lifecycle against the real chain: leaver, emergency stop, expiry, review, changes.

Time jumps are small (hours), so that they do not push the agents of other tests over their periods.
"""

from __future__ import annotations

import os
import uuid

import httpx2
import pytest
from mcp.shared.exceptions import MCPError

from lifecycle.admin import read_token
from lifecycle.agent.connection import AgentAuth, connect
from lifecycle.assertion import KeyPair
from lifecycle.clock import parse_timestamp
from lifecycle.fga import Fga, FgaIds, Tuple
from lifecycle.gateway.case_data import TEAM_INCOME
from lifecycle.registry.scim import URN_AGENT
from tests.integration.conftest import CONFIG, Chain, ProvisionedAgent

pytestmark = pytest.mark.integration

CASE_ID = "2026-0142"


def _fga(chain: Chain) -> Fga:
    """OpenFGA with the ids that the registry returns (the tests have the preshared key)."""
    ids = chain.admin.openfga()
    return Fga(
        CONFIG.openfga_url,
        os.environ["OPENFGA_PRESHARED_KEY"],
        FgaIds(ids["store_id"], ids["model_id"]),
    )


async def _access(chain: Chain, agent: ProvisionedAgent) -> set[Tuple]:
    fga = _fga(chain)
    subject = f"agent:{agent.id}"
    return await fga.read_by_subject(subject, "user") | await fga.read_by_subject(subject, "tool")


def _patch_agent(
    chain: Chain, agent: ProvisionedAgent, operations: list[dict[str, object]]
) -> None:
    chain.administrator.patch("Users", agent.id, operations)


async def test_leaver_during_task(chain: Chain) -> None:
    agent = chain.active_agent()
    auth = AgentAuth(agent.pair, agent.id, CONFIG.gateway_url)
    async with connect(CONFIG.gateway_url, auth) as client:
        first = await client.call_tool("read_case", {"case_id": CASE_ID})
        assert not first.is_error
        chain.departure(agent.owner)
        with pytest.raises(MCPError):
            await client.call_tool("add_note", {"case_id": CASE_ID, "text": "x"})
    assert auth.last_denial is not None
    assert auth.last_denial.code == "agent_deactivated"
    assert "owner_departed" in auth.last_denial.reason
    assert not any(n["agent"] == agent.id for n in chain.notes(CASE_ID))
    last = chain.tool_records(agent)[-1]
    assert (last["tool"], last["decision"]) == ("add_note", "denied")


async def test_leaver_deactivates_agent(chain: Chain) -> None:
    agent = chain.active_agent()
    assert await _access(chain, agent)
    chain.departure(agent.owner)
    record = chain.record(agent)
    e = record[URN_AGENT]
    assert record["active"] is False
    assert (e["lifecycleStatus"], e["status_reason"]) == ("deactivated", "owner_departed")
    assert await _access(chain, agent) == set()
    entry = chain.admin.agent(agent.name)
    assert (entry["status"], entry["reason"]) == ("deactivated", "owner_departed")
    reply = chain.toolcall(agent, "read_case", CASE_ID)
    assert (reply.status, reply.code) == (403, "agent_deactivated")


def test_emergency_stop(chain: Chain) -> None:
    agent = chain.active_agent()
    _patch_agent(chain, agent, [{"op": "replace", "path": "active", "value": False}])
    e = chain.ext(agent)
    assert (e["lifecycleStatus"], e["status_reason"]) == (
        "deactivated",
        "disabled_by_administrator",
    )
    reply = chain.toolcall(agent, "read_case", CASE_ID)
    assert (reply.status, reply.code) == (403, "agent_deactivated")
    _patch_agent(chain, agent, [{"op": "replace", "path": "active", "value": True}])
    e = chain.ext(agent)
    assert (e["lifecycleStatus"], e["status_reason"]) == (
        "review_required",
        "reactivated_by_administrator",
    )
    assert chain.toolcall(agent, "read_case", CASE_ID).code == "review_required"
    chain.confirm(agent)
    assert chain.toolcall(agent, "read_case", CASE_ID).status == 200


def test_expired_before_check(chain: Chain) -> None:
    agent = chain.active_agent(expiry_days=1 / 24)
    assert chain.toolcall(agent, "read_case", CASE_ID).status == 200
    chain.clock("PT2H")
    reply = chain.toolcall(agent, "read_case", CASE_ID)
    assert (reply.status, reply.code) == (403, "agent_expired")
    e = chain.ext(agent)
    assert (e["lifecycleStatus"], e["status_reason"]) == ("expired", "expiry_date_reached")
    assert parse_timestamp(e["statusSince"]) == parse_timestamp(e["expiry_date"])
    transitions = {t["agent"]: t for t in chain.admin.check()["transitions"]}
    assert transitions[agent.id]["to_status"] == "expired"
    assert parse_timestamp(transitions[agent.id]["since"]) == parse_timestamp(e["expiry_date"])


def test_openfga_denies_expired_agent_independently_of_gateway(chain: Chain) -> None:
    agent = chain.active_agent(expiry_days=1 / 24)
    assert chain.admin.relationship_check(agent.id, CASE_ID)["allowed"] is True
    chain.clock("PT2H")
    # No review run yet: the tuple user#agent still exists, the condition denies.
    assert chain.admin.relationship_check(agent.id, CASE_ID)["allowed"] is False


async def test_check_removes_orphaned_registry_tuples(chain: Chain) -> None:
    # Tuples of an agent and an employee that are not in the registry, as after a DELETE whose
    # cleanup failed. The gateway's case relationships are left alone.
    fga = _fga(chain)
    agent, human = f"agent:{uuid.uuid4()}", f"user:{uuid.uuid4()}"
    team = f"team:{chain.teams[TEAM_INCOME]}"
    await fga.synchronize_subject(agent, "tool", {Tuple(agent, "allowed", "tool:read_case")})
    await fga.synchronize_subject(human, "team", {Tuple(human, "member", team)})
    await fga.synchronize(agent, "owner", {Tuple(human, "owner", agent)})
    cases = await fga.read(f"case:{CASE_ID}", "team")
    assert cases
    chain.admin.check()
    assert await fga.read_by_subject(agent, "tool") == set()
    assert await fga.read_by_subject(human, "team") == set()
    assert await fga.read(agent) == set()
    assert await fga.read(f"case:{CASE_ID}", "team") == cases


def test_not_reviewed_becomes_deactivated(chain: Chain) -> None:
    agent = chain.active_agent(reviewPeriod="PT1H", confirmation_window="PT1H")
    next_review = parse_timestamp(chain.ext(agent)["nextReview"])
    chain.clock("PT61M")
    e = chain.ext(agent)
    assert (e["lifecycleStatus"], e["status_reason"]) == (
        "review_required",
        "periodic_review",
    )
    assert parse_timestamp(e["statusSince"]) == next_review
    assert chain.toolcall(agent, "read_case", CASE_ID).code == "review_required"
    chain.clock("PT1H")
    e = chain.ext(agent)
    assert (e["lifecycleStatus"], e["status_reason"]) == ("deactivated", "not_reviewed")
    assert chain.toolcall(agent, "read_case", CASE_ID).code == "agent_deactivated"
    chain.admin.check()
    assert chain.record(agent)["active"] is False


def test_configuration_change_requires_review(chain: Chain) -> None:
    agent = chain.active_agent()
    new = KeyPair.new()
    _patch_agent(
        chain,
        agent,
        [{"op": "replace", "path": f"{URN_AGENT}:publicKey", "value": new.public_jwk()}],
    )
    e = chain.ext(agent)
    assert (e["lifecycleStatus"], e["status_reason"]) == (
        "review_required",
        "configuration_changed",
    )
    old_key = chain.toolcall(agent, "read_case", CASE_ID)
    assert (old_key.status, old_key.code) == (401, "assertion_invalid")
    with_new = ProvisionedAgent(agent.id, agent.name, agent.owner, new)
    new_key = chain.toolcall(with_new, "read_case", CASE_ID)
    assert (new_key.status, new_key.code) == (403, "review_required")
    chain.confirm(agent)
    assert chain.toolcall(with_new, "read_case", CASE_ID).status == 200


async def test_tool_revocation_removes_tuple(chain: Chain) -> None:
    agent = chain.active_agent()
    tools = {t.object for t in await _access(chain, agent) if t.relation == "allowed"}
    assert tools == {"tool:read_case", "tool:add_note"}
    _patch_agent(
        chain,
        agent,
        [{"op": "replace", "path": f"{URN_AGENT}:permittedTools", "value": ["read_case"]}],
    )
    chain.confirm(agent)
    tools = {t.object for t in await _access(chain, agent) if t.relation == "allowed"}
    assert tools == {"tool:read_case"}
    reply = chain.toolcall(agent, "add_note", CASE_ID)
    assert reply.code == "tool_not_allowed"


async def test_failed_owner_change_leaves_no_old_relationship(chain: Chain) -> None:
    agent = chain.active_agent()
    old = agent.owner
    new = chain.human()
    _patch_agent(
        chain,
        agent,
        [{"op": "replace", "path": f"{URN_AGENT}:owner", "value": {"value": new}}],
    )
    e = chain.ext(agent)
    assert (e["lifecycleStatus"], e["status_reason"]) == (
        "review_required",
        "new_owner",
    )
    # Simulate a failed synchronization: the delegation line to the old owner is still there. The
    # confirmation reads per subject and removes it.
    fga = _fga(chain)
    stale = Tuple(f"agent:{agent.id}", "agent", f"user:{old}", e["expiry_date"])
    await fga.synchronize_subject(f"agent:{agent.id}", "user", {stale})
    chain.confirm(agent, new)
    delegation = await fga.read_by_subject(f"agent:{agent.id}", "user")
    assert {t.object for t in delegation} == {f"user:{new}"}
    owner = await fga.read(f"agent:{agent.id}", "owner")
    assert {t.user for t in owner} == {f"user:{new}"}


def test_admission_after_interim_mover_denied(chain: Chain) -> None:
    agent = chain.active_agent()
    gateway = httpx2.Client(
        base_url=CONFIG.registry_url,
        headers={"Authorization": f"Bearer {read_token(CONFIG.lab_secrets_dir / 'gateway.token')}"},
        timeout=30,
    )
    # Steps 1 and 2 of the gateway: active record, version v.
    read = gateway.get(f"/scim/v2/Users/{agent.id}").json()
    assert read[URN_AGENT]["lifecycleStatus"] == "active"
    # Between reading and the audit record: a mover and a new confirmation.
    chain.move(agent.owner, "work-and-income", "care")
    chain.confirm(agent)
    reply = gateway.post(
        "/audit_log",
        json={
            "kind": "toolcall",
            "agent": agent.id,
            "agent_name": agent.name,
            "tool": "read_case",
            "case_id": "2026-0301",
            "decision": "allowed",
            "checks": dict.fromkeys(
                ("assertion", "lifecycle", "tool", "relationship", "audit_log"), "ok"
            ),
            "record_version": read["meta"]["version"],
            "jti": "integration-test-interim",
        },
    )
    assert reply.status_code == 409
    record = reply.json()
    assert record["decision"] == "denied"
    assert record["reason"].startswith("state_changed")
