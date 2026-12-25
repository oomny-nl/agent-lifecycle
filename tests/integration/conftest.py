"""Shared helpers for the integration tests against the real chain (OpenFGA, registry, gateway).

The tests run in the container `tests` (networks `internal` and `front`, secrets read-only) with
`make integration`. Each test creates its own employees and agents with a unique name; the teams
`work-and-income` and `care` are shared, because the gateway's cases are tied to those team names.
Some tests move the registry clock forward, so times are always computed from the current registry
time.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import httpx2
import pytest

from lifecycle.admin import Admin, AdminError, Scim, agent_resource, read_token
from lifecycle.agent.connection import Denial
from lifecycle.assertion import KeyPair
from lifecycle.clock import iso, parse_timestamp
from lifecycle.config import Settings
from lifecycle.gateway.case_data import TEAM_CARE, TEAM_INCOME
from lifecycle.registry.scim import URN_AGENT

CONFIG = Settings.from_environment()
ACCEPT = "application/json, text/event-stream"


@dataclass(frozen=True)
class ProvisionedAgent:
    """An agent provisioned in the test, with its key pair."""

    id: str
    name: str
    owner: str
    pair: KeyPair


@dataclass(frozen=True)
class Reply:
    """Outcome of a raw `tools/call` on the gateway."""

    status: int
    code: str | None
    text: str


def unique(prefix: str) -> str:
    """Unique `userName`, so that tests do not touch each other or the demo."""
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


@dataclass
class Chain:
    """Clients for all roles, as the demo orchestration has them too."""

    source: Scim
    administrator: Scim
    admin: Admin
    administrator_token: str
    teams: dict[str, str]

    # Time and tokens --------------------------------------------------------------------------

    def registry_time(self) -> datetime:
        """The registry clock (with the demo offset)."""
        return parse_timestamp(self.admin.overview()["timestamp"])

    def clock(self, forward: str) -> None:
        """Move the registry clock forward (`DEMO_CLOCK=1` in the Compose chain)."""
        self.admin.clock(forward)

    @staticmethod
    def owner_token(owner_id: str) -> str:
        """Owner token from the secrets directory, created by the registry."""
        return read_token(CONFIG.lab_secrets_dir / "owners" / f"{owner_id}.token")

    # People and teams -------------------------------------------------------------------------

    def human(self, team: str | None = TEAM_INCOME) -> str:
        """Create an employee (optionally member of a team); returns the SCIM id."""
        name = unique("emp")
        user = self.source.create("Users", {"userName": name, "displayName": name.capitalize()})
        if team is not None:
            self.add_member(team, user["id"])
        return str(user["id"])

    def add_member(self, team: str, user_id: str) -> None:
        """Make an employee a member of a team (PATCH add)."""
        self.source.patch(
            "Groups",
            self.teams[team],
            [{"op": "add", "path": "members", "value": [{"value": user_id}]}],
        )

    def move(self, user_id: str, old_team: str, new_team: str) -> None:
        """Mover: remove from one team and add to the other."""
        self.source.patch(
            "Groups",
            self.teams[old_team],
            [{"op": "remove", "path": f'members[value eq "{user_id}"]'}],
        )
        self.add_member(new_team, user_id)

    def departure(self, user_id: str) -> None:
        """Leaver: the source sets the employee to `active=false`."""
        self.source.patch("Users", user_id, [{"op": "replace", "path": "active", "value": False}])

    # Agents -----------------------------------------------------------------------------------

    def agent(
        self,
        owner_id: str,
        tools: tuple[str, ...] = ("read_case", "add_note"),
        expiry_days: float = 365,
        **extra: Any,
    ) -> ProvisionedAgent:
        """The administrator provisions an agent; the key pair is created here."""
        pair = KeyPair.new()
        name = unique("agent")
        expiry_date = iso(self.registry_time() + timedelta(days=expiry_days))
        body = agent_resource(
            name,
            owner_id,
            pair.public_jwk(),
            {
                "purpose": f"integration test {name}",
                "expiry_date": expiry_date,
                "risk_class": "low",
                "permittedTools": list(tools),
                **extra,
            },
        )
        user = self.administrator.create("Users", body)
        return ProvisionedAgent(str(user["id"]), name, owner_id, pair)

    def record(self, agent: ProvisionedAgent) -> dict[str, Any]:
        """The SCIM record with the effective status (administrator token)."""
        return self.administrator.fetch("Users", agent.id)

    def ext(self, agent: ProvisionedAgent) -> dict[str, Any]:
        """The agent extension of the current record."""
        return dict(self.record(agent)[URN_AGENT])

    def confirm(self, agent: ProvisionedAgent, owner_id: str | None = None) -> dict[str, Any]:
        """The owner (or another owner) confirms the purpose and the current version."""
        record = self.record(agent)
        return self.admin.confirm(
            agent.id,
            self.owner_token(owner_id or agent.owner),
            record[URN_AGENT]["purpose"],
            record["meta"]["version"],
        )

    def active_agent(self, team: str = TEAM_INCOME, **extra: Any) -> ProvisionedAgent:
        """Employee in a team with a confirmed agent."""
        agent = self.agent(self.human(team), **extra)
        self.confirm(agent)
        return agent

    # Gateway ----------------------------------------------------------------------------------

    def toolcall(
        self,
        agent: ProvisionedAgent,
        tool: str,
        case_id: str,
        *,
        assertion: str | None = None,
    ) -> Reply:
        """Raw MCP `tools/call` (stateless streamable HTTP) with a fresh or given assertion."""
        arguments = {"case_id": case_id}
        if tool == "add_note":
            arguments["text"] = f"integration test {uuid.uuid4().hex[:6]}"
        token = assertion or agent.pair.assertion(agent.id, CONFIG.gateway_url)
        return raw(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments},
            },
            f"Bearer {token}",
        )

    def notes(self, case_id: str) -> list[dict[str, Any]]:
        """Notes in the case system (administrator token on the gateway)."""
        base = CONFIG.gateway_url.rsplit("/", 1)[0]
        reply = httpx2.get(
            f"{base}/cases/{case_id}/notes",
            headers={"Authorization": f"Bearer {self.administrator_token}"},
            timeout=30,
        )
        reply.raise_for_status()
        return list(reply.json()["notes"])

    def tool_records(self, agent: ProvisionedAgent) -> list[dict[str, Any]]:
        """Tool call records of this agent in the audit log."""
        return [
            r
            for r in self.admin.audit_log()
            if r["kind"] == "toolcall" and r.get("agent") == agent.id
        ]


def raw(message: dict[str, Any] | bytes, authorization: str | None) -> Reply:
    """POST to the gateway; reads the denial code from `WWW-Authenticate`."""
    headers = {"Accept": ACCEPT, "Content-Type": "application/json"}
    if authorization is not None:
        headers["Authorization"] = authorization
    if isinstance(message, bytes):
        reply = httpx2.post(CONFIG.gateway_url, content=message, headers=headers, timeout=30)
    else:
        reply = httpx2.post(CONFIG.gateway_url, json=message, headers=headers, timeout=30)
    code = Denial.from_reply(reply).code if reply.status_code >= 400 else None
    return Reply(reply.status_code, code, reply.text)


def _ensure_team(source: Scim, name: str) -> str:
    found = source.search("Groups", f'displayName eq "{name}"')
    if found:
        return str(found[0]["id"])
    return str(source.create("Groups", {"displayName": name, "members": []})["id"])


@pytest.fixture(scope="session")
def chain() -> Chain:
    """The chain with the teams of the cases; creates the teams if they do not exist yet."""
    administrator = read_token(CONFIG.lab_secrets_dir / "administrator.token")
    source = Scim(CONFIG.scim_url, read_token(CONFIG.lab_secrets_dir / "source.token"))
    try:
        teams = {t: _ensure_team(source, t) for t in (TEAM_INCOME, TEAM_CARE)}
    except AdminError as error:
        pytest.fail(f"registry is unreachable or refuses the source: {error}")
    return Chain(
        source,
        Scim(CONFIG.scim_url, administrator),
        Admin(CONFIG.registry_url, administrator),
        administrator,
        teams,
    )
