"""The gateway fails closed (ASI08): no tool runs without registry, OpenFGA or audit log.

The real gateway (middleware, MCP server, checks, SQLite) runs through Starlette's TestClient; the
registry is a `MockTransport` and OpenFGA the `FakeFga`.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx2
import jwt
import pytest
from starlette.testclient import TestClient

from lifecycle.assertion import KeyPair
from lifecycle.fga import Tuple
from lifecycle.gateway.access import STEPS, Access, _record
from lifecycle.gateway.app import create_app
from lifecycle.gateway.registry import Registry
from lifecycle.gateway.storage import GatewayStorage
from lifecycle.registry import app as registry_app
from lifecycle.registry.app import create_app as create_registry_app
from lifecycle.registry.scim import URN_AGENT
from tests.unit.conftest import FakeFga, settings
from tests.unit.conftest import Registry as RegistryFixture

# An id as the registry issues it (`str(uuid.uuid4())`).
AGENT = "3f2b8c1e-5d4a-4e6f-9a7b-1c2d3e4f5a6b"
CASE_ID = "2026-0142"
AUD = "http://gateway.test/mcp"


@dataclass
class FakeRegistry:
    """The registry as the gateway sees it over HTTP.

    `unreachable` makes reading records fail, `audit_log` controls the answer to the audit record,
    `teams` is the SCIM id per group name.
    """

    pair: KeyPair
    unreachable: bool = False
    audit_log: str = "201"
    other_id: bool = False
    logged: list[dict[str, Any]] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    teams: dict[str, str] = field(default_factory=lambda: {"work-and-income": "t1", "care": "t2"})

    def agent_record(self) -> dict[str, Any]:
        return {
            "id": AGENT,
            "userName": "case_assistant",
            "userType": "agent",
            "active": True,
            "meta": {"version": 'W/"3"'},
            URN_AGENT: {
                "owner": {"value": "m1", "display": "Sanne"},
                "publicKey": self.pair.public_jwk(),
                "lifecycleStatus": "active",
                "status_reason": "confirmed_by_owner",
                "reviewedAt": "2026-10-17T12:00:00Z",
            },
        }

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        self.paths.append(request.url.raw_path.decode())
        if self.unreachable and path.startswith("/scim/"):
            raise httpx2.ConnectError("registry is down (test)", request=request)
        if path == f"/scim/v2/Users/{AGENT}":
            record = self.agent_record()
            if self.other_id:
                record["id"] = "0e0e0e0e-0000-4000-8000-000000000000"
            return httpx2.Response(200, json=record)
        if path == "/scim/v2/Groups":
            name = json.loads(request.url.params["filter"].removeprefix("displayName eq "))
            teams = [{"id": self.teams[name], "displayName": name}] if name in self.teams else []
            return httpx2.Response(200, json={"totalResults": len(teams), "Resources": teams})
        if path == "/openfga":
            return httpx2.Response(200, json={"store_id": "store", "model_id": "model"})
        if path == "/audit_log" and request.method == "POST":
            return self._log(json.loads(request.content))
        return httpx2.Response(404)

    def _log(self, record: dict[str, Any]) -> httpx2.Response:
        self.logged.append(record)
        if self.audit_log == "gone":
            raise httpx2.ConnectError("audit log is down (test)")
        if self.audit_log == "503":
            return httpx2.Response(503, json={"detail": "anchor write failed"})
        if self.audit_log == "409":
            checks = {**record["checks"], "audit_log": "denied"}
            rejected = {
                **record,
                "decision": "denied",
                "reason": "state_changed",
                "explanation": "record version is stale",
                "checks": checks,
            }
            return httpx2.Response(409, json=rejected)
        return httpx2.Response(201, json={"number": len(self.logged), **record})


@dataclass
class Lab:
    client: TestClient
    registry: FakeRegistry
    fga: FakeFga
    storage: GatewayStorage
    pair: KeyPair

    def note(self, assertion: str | None = None) -> httpx2.Response:
        message = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "add_note",
                "arguments": {"case_id": CASE_ID, "text": "concept"},
            },
        }
        headers = {
            "Authorization": f"Bearer {assertion or self.pair.assertion(AGENT, AUD)}",
            "Accept": "application/json, text/event-stream",
        }
        return self.client.post("/mcp", json=message, headers=headers)


def _access(tmp_path: Path, pair: KeyPair) -> tuple[Access, FakeRegistry, FakeFga]:
    fake = FakeRegistry(pair)
    registry = Registry("http://registry.test", "gateway-token")
    registry._http = httpx2.AsyncClient(
        transport=httpx2.MockTransport(fake), base_url="http://registry.test"
    )
    fga = FakeFga()
    storage = GatewayStorage(tmp_path / "gateway.db")
    return Access(settings(tmp_path), registry, fga, storage), fake, fga


@pytest.fixture
def lab(tmp_path: Path) -> Iterator[Lab]:
    pair = KeyPair.new()
    access, fake, fga = _access(tmp_path, pair)
    app = create_app(access, access.storage, access.registry)
    with TestClient(app, base_url="http://gateway.test") as client:
        yield Lab(client, fake, fga, access.storage, pair)


async def test_concurrent_toolcalls_link_the_case_once(tmp_path: Path) -> None:
    # After a restart or a team change the gateway does not know the link yet; two concurrent tool
    # calls must not both write `case#team` then (the second write would fail).
    pair = KeyPair.new()
    access, fake, fga = _access(tmp_path, pair)
    decisions, _ = await asyncio.gather(
        asyncio.gather(
            *(
                access.verify(f"Bearer {pair.assertion(AGENT, AUD)}", "read_case", CASE_ID)
                for _ in range(3)
            )
        ),
        access.recover(),
    )
    assert [b.record["decision"] for b in decisions] == ["allowed"] * 3
    assert Tuple("team:t1", "team", f"case:{CASE_ID}") in fga.tuples
    # Only the explicit recovery asks for `/openfga`: no failed write that forces a second recovery
    # and a repeated check.
    assert fake.paths.count("/openfga") == 1


def _code(reply: Any) -> str:
    return str(reply.headers.get("www-authenticate", ""))


def test_allowed_toolcall_runs_the_tool(lab: Lab) -> None:
    reply = lab.note()
    assert reply.status_code == 200, reply.text
    assert len(lab.storage.notes(CASE_ID)) == 1
    assert lab.registry.logged[-1]["decision"] == "allowed"


def test_recreated_team_gets_the_case_relationship(lab: Lab) -> None:
    def case_relationship() -> set[Tuple]:
        return {t for t in lab.fga.tuples if t.object == f"case:{CASE_ID}"}

    assert lab.note().status_code == 200
    assert case_relationship() == {Tuple("team:t1", "team", f"case:{CASE_ID}")}
    # Team removed and created again: a new SCIM id, and the relationship moves along.
    lab.registry.teams["work-and-income"] = "t9"
    assert lab.note().status_code == 200
    assert case_relationship() == {Tuple("team:t9", "team", f"case:{CASE_ID}")}
    # Team gone: the case keeps no relationship with a team that no longer exists.
    del lab.registry.teams["work-and-income"]
    lab.note()
    assert case_relationship() == set()


async def test_team_outside_the_first_groups_page_found(registry: RegistryFixture) -> None:
    for i in range(120):
        await registry.team(f"team-{i:03}")
    searched = await registry.team("Work-and-Income")
    client = Registry("http://registry.test", registry.tokens["gateway"])
    client._http = httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=create_registry_app(registry.service)),
        base_url="http://registry.test",
        headers={"Authorization": f"Bearer {registry.tokens['gateway']}"},
    )
    # The default page has one hundred groups; the one we need is number 121.
    assert await client.team_id("work-and-income") == searched
    assert await client.team_id("unknown-team") is None


def test_registry_unreachable_fails_closed(lab: Lab) -> None:
    lab.registry.unreachable = True
    reply = lab.note()
    assert reply.status_code == 503
    assert 'error="registry_unreachable"' in _code(reply)
    assert lab.storage.notes(CASE_ID) == []
    assert lab.registry.logged[-1]["checks"]["assertion"] == "denied"
    # If the audit log is down too, the gateway stays closed with audit_not_recorded.
    lab.registry.audit_log = "gone"
    assert lab.note().status_code == 503
    assert lab.storage.notes(CASE_ID) == []


def test_openfga_unreachable_fails_closed(lab: Lab) -> None:
    lab.fga.fail = True
    reply = lab.note()
    assert reply.status_code == 503
    assert 'error="openfga_unreachable"' in _code(reply)
    assert lab.storage.notes(CASE_ID) == []
    record = lab.registry.logged[-1]
    assert (record["decision"], record["checks"]["tool"]) == ("denied", "denied")


@pytest.mark.parametrize("outage", ["503", "gone"])
def test_audit_log_unreachable_fails_closed(lab: Lab, outage: str) -> None:
    lab.registry.audit_log = outage
    reply = lab.note()
    assert reply.status_code == 503
    assert 'error="audit_not_recorded"' in _code(reply)
    assert lab.storage.notes(CASE_ID) == []


def test_state_changed_does_not_run_the_tool(lab: Lab) -> None:
    lab.registry.audit_log = "409"
    reply = lab.note()
    assert reply.status_code == 403
    assert 'error="state_changed"' in _code(reply)
    assert "record version is stale" in _code(reply)
    assert lab.storage.notes(CASE_ID) == []


def test_denied_toolcall_recorded_with_audit_log_ok(lab: Lab) -> None:
    # Step 5 also records an earlier denial, so the record does not say `not_executed`.
    lab.fga.allowed = False
    assert lab.note().status_code == 403
    [record] = lab.registry.logged
    assert record["checks"] == {
        "assertion": "ok",
        "lifecycle": "ok",
        "tool": "denied",
        "relationship": "not_executed",
        "audit_log": "ok",
    }


def test_toolcall_record_follows_the_registry_schema() -> None:
    checks = {**dict.fromkeys(STEPS, "ok"), "audit_log": "not_executed"}
    record = _record(None, "read_case", None, checks, None)
    assert record["checks"]["audit_log"] == "ok"
    assert set(record) == set(registry_app.TOOLCALL_FIELDS)
    assert STEPS == registry_app.STEPS
    assert registry_app._validate_toolcall(record) == record


def _assertion(lab: Lab, sub: str = AGENT, **claims: Any) -> str:
    now = int(time.time())
    base = {"iss": sub, "sub": sub, "aud": AUD, "iat": now, "exp": now + 30, "jti": "j" * 24}
    return jwt.encode(
        {**base, **claims}, lab.pair.private, algorithm="ES256", headers={"typ": "JWT"}
    )


@pytest.mark.parametrize(
    "claims",
    [{"iat": f"{int(time.time())}"}, {"exp": 10**400}, {"iat": -(10**400)}],
    ids=["string", "exp-outside-float", "iat-outside-float"],
)
def test_invalid_time_claim_becomes_logged_denial(lab: Lab, claims: dict[str, Any]) -> None:
    reply = lab.note(_assertion(lab, **claims))
    assert reply.status_code == 401
    assert 'error="assertion_invalid"' in _code(reply)
    record = lab.registry.logged[-1]
    assert (record["reason"], record["checks"]["assertion"]) == ("assertion_invalid", "denied")
    assert lab.storage.notes(CASE_ID) == []


@pytest.mark.parametrize(
    "sub", ["../../../openfga", "x?filter=1", "x/../y", AGENT.upper(), "{" + AGENT + "}", "agent-1"]
)
def test_sub_outside_the_id_format_never_reaches_the_registry(lab: Lab, sub: str) -> None:
    lab.registry.paths.clear()
    reply = lab.note(_assertion(lab, sub))
    assert reply.status_code == 401
    assert 'error="agent_unknown"' in _code(reply)
    assert lab.registry.paths == ["/audit_log"]
    assert lab.storage.notes(CASE_ID) == []


def test_registry_with_other_record_fails_closed(lab: Lab) -> None:
    lab.registry.other_id = True
    reply = lab.note()
    assert reply.status_code == 503
    assert lab.storage.notes(CASE_ID) == []
    assert lab.registry.logged[-1]["checks"]["assertion"] == "denied"


def test_jti_survives_restart(tmp_path: Path) -> None:
    path = tmp_path / "gateway.db"
    assert GatewayStorage(path).reserve_jti(AGENT, "j" * 24, 2_000_000_000)
    after_restart = GatewayStorage(path)
    assert not after_restart.reserve_jti(AGENT, "j" * 24, 2_000_000_000)
    assert after_restart.reserve_jti(AGENT, "k" * 24, 2_000_000_000)
