"""The five checks per tool call (DESIGN section 4.4): assertion, lifecycle, tool, relationship,
audit log.

The first denial determines the reason; skipped steps are in the record as `not_executed`. Registry
or OpenFGA unreachable: fail closed. Loss of the OpenFGA store: one recovery through the registry,
then one retry.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any

from lifecycle.assertion import AgentAssertionError, unverified_subject, verify_assertion
from lifecycle.config import Settings
from lifecycle.fga import Fga, FgaError, FgaIds, Tuple
from lifecycle.gateway.case_data import CASES, TOOLS
from lifecycle.gateway.registry import Registry, RegistryError
from lifecycle.gateway.storage import GatewayStorage
from lifecycle.registry.scim import URN_AGENT

log = logging.getLogger("gateway")
STEPS = ("assertion", "lifecycle", "tool", "relationship", "audit_log")
STATUS_REASON = {
    "deactivated": "agent_deactivated",
    "review_required": "review_required",
    "expired": "agent_expired",
}


class Denied(Exception):
    """One check rejected the call.

    Attributes:
        step: Name of the check.
        code: Machine-readable reason.
        reason: Explanation for humans and the audit log.
        status: HTTP status (401 identity, 403 authorization, 503 dependency).
    """

    def __init__(self, step: str, code: str, reason: str, status: int) -> None:
        super().__init__(reason)
        self.step, self.code, self.reason, self.status = step, code, reason, status


@dataclass
class Agent:
    """What the tools may know about the admitted agent."""

    id: str
    name: str
    owner_name: str | None
    record_version: str
    jti: str
    reviewed_op: str
    record: dict[str, Any] = field(repr=False)


@dataclass
class Decision:
    """Outcome of the checks, as written to the audit log."""

    allowed: bool
    agent: Agent | None
    record: dict[str, Any]
    error: Denied | None = None


class Access:
    """The checks, with their dependencies.

    Args:
        cfg: Settings (`gateway_url` is the `aud`).
        registry: Registry client with the gateway token.
        fga: OpenFGA access (the ids come from the registry).
        storage: Gateway storage for `jti` reservations.
    """

    def __init__(
        self, cfg: Settings, registry: Registry, fga: Fga, storage: GatewayStorage
    ) -> None:
        self.cfg = cfg
        self.registry = registry
        self.fga = fga
        self.storage = storage
        self._case_teams: dict[str, str | None] = {}
        # One writer at a time on `case#team`: two tool calls that write the same tuple at the same
        # time make the second write fail (OpenFGA rejects an existing tuple), and a recovery must
        # not get mixed up with a link on the old store.
        self._case_lock = asyncio.Lock()

    # Steps 1 and 2 ----------------------------------------------------------------------------

    async def _assertion(self, authorization: str, checks: dict[str, str]) -> Agent:
        if not authorization.lower().startswith("bearer "):
            raise Denied("assertion", "assertion_missing", "Bearer assertion missing", 401)
        token = authorization[7:].strip()
        try:
            sub = unverified_subject(token)
        except AgentAssertionError as error:
            raise Denied("assertion", error.code, error.reason, 401) from error
        try:
            record = await self.registry.fetch_agent(sub)
        except RegistryError as error:
            raise Denied("assertion", "registry_unreachable", str(error), 503) from error
        if record is None:
            raise Denied("assertion", "agent_unknown", f"no agent with id {sub}", 401)
        e = record[URN_AGENT]
        try:
            claims = verify_assertion(
                token, e["publicKey"], self.cfg.gateway_url, self.cfg.max_skew
            )
        except AgentAssertionError as error:
            raise Denied("assertion", error.code, error.reason, 401) from error
        if not self.storage.reserve_jti(sub, claims["jti"], int(claims["exp"]) + self.cfg.max_skew):
            raise Denied("assertion", "assertion_reused", "this assertion was already used", 401)
        checks["assertion"] = "ok"
        return Agent(
            id=record["id"],
            name=record["userName"],
            owner_name=e["owner"].get("display"),
            record_version=record["meta"]["version"],
            jti=claims["jti"],
            reviewed_op=e["reviewedAt"],
            record=record,
        )

    @staticmethod
    def _lifecycle(agent: Agent, checks: dict[str, str]) -> None:
        e = agent.record[URN_AGENT]
        status = e.get("lifecycleStatus")
        if status == "active" and agent.record.get("active") is True:
            checks["lifecycle"] = "ok"
            return
        code = STATUS_REASON.get(str(status), "agent_deactivated")
        raise Denied("lifecycle", code, f"agent is {status} ({e.get('status_reason')})", 403)

    # Steps 3 and 4 ----------------------------------------------------------------------------

    async def _check(
        self, user: str, relationship: str, obj: str, context: dict[str, Any] | None
    ) -> bool:
        """OpenFGA check with one recovery attempt after loss of the store."""
        try:
            return await self.fga.check(user, relationship, obj, context)
        except FgaError as error:
            log.warning("OpenFGA check failed (%s); recovering through the registry", error)
            await self.recover()
            return await self.fga.check(user, relationship, obj, context)

    async def _tool(self, agent: Agent, tool: str, checks: dict[str, str]) -> None:
        try:
            allowed = await self._check(f"agent:{agent.id}", "allowed", f"tool:{tool}", None)
        except (FgaError, RegistryError) as error:
            raise Denied("tool", "openfga_unreachable", str(error), 503) from error
        if not allowed:
            raise Denied("tool", "tool_not_allowed", f"tool {tool} is not in permittedTools", 403)
        checks["tool"] = "ok"

    async def _relationship(
        self, agent: Agent, tool: str, case_id: str | None, checks: dict[str, str]
    ) -> None:
        relationship = TOOLS.get(tool)
        if relationship is None:
            raise Denied("relationship", "tool_unknown", f"tool {tool} does not exist", 403)
        if not case_id or case_id not in CASES:
            raise Denied("relationship", "case_unknown", f"case {case_id!r} does not exist", 403)
        try:
            await self._link_case(case_id)
            allowed = await self._check(
                f"agent:{agent.id}",
                relationship,
                f"case:{case_id}",
                {"current_timestamp": agent.reviewed_op},
            )
        except (FgaError, RegistryError) as error:
            raise Denied("relationship", "openfga_unreachable", str(error), 503) from error
        if not allowed:
            raise Denied(
                "relationship",
                "missing_relationship",
                f"no relationship {relationship} of {agent.name} on case {case_id}",
                403,
            )
        checks["relationship"] = "ok"

    # Case relationships and recovery ----------------------------------------------------------

    async def sync_cases(self) -> None:
        """Make `case#team` of every case equal to its current team (idempotent)."""
        async with self._case_lock:
            for number in CASES:
                await self._link(number)

    async def _link_case(self, number: str) -> None:
        """Bring `case#team` of one case in line with the current SCIM id of its team.

        A team that is removed and created again gets a new id. The gateway therefore asks for that
        id at every relationship check and writes only if it differs. If the team does not exist,
        the case has no team relationship and the check denies.
        """
        async with self._case_lock:
            await self._link(number)

    async def _link(self, number: str) -> None:
        """`_link_case` for a caller that already holds the case lock."""
        team_id = await self.registry.team_id(CASES[number]["team"])
        if number in self._case_teams and self._case_teams[number] == team_id:
            return
        desired = {Tuple(f"team:{team_id}", "team", f"case:{number}")} if team_id else set()
        await self.fga.synchronize(f"case:{number}", "team", desired)
        self._case_teams[number] = team_id

    async def recover(self) -> None:
        """Get new ids from the registry (which restores store and model); rewrite the cases."""
        async with self._case_lock:
            store_id, model_id = await self.registry.openfga_ids()
            if self.fga.update_ids(FgaIds(store_id, model_id)):
                log.warning("OpenFGA store or model is new; rewriting the case relationships")
            self._case_teams.clear()
            for number in CASES:
                await self._link(number)

    # All together -----------------------------------------------------------------------------

    async def verify(self, authorization: str, tool: str | None, case_id: str | None) -> Decision:
        """Run the checks; for `tools/call` also the audit record (step 5).

        Args:
            authorization: Value of the Authorization header.
            tool: Tool name for `tools/call`, else None (`initialize`, `tools/list`).
            case_id: Case number from the arguments.

        Returns:
            The decision; for a denial with the `Denied` error in it.
        """
        checks = dict.fromkeys(STEPS, "not_executed")
        agent: Agent | None = None
        error: Denied | None = None
        try:
            agent = await self._assertion(authorization, checks)
            self._lifecycle(agent, checks)
            if tool is not None:
                await self._tool(agent, tool, checks)
                await self._relationship(agent, tool, case_id, checks)
        except Denied as denied:
            error = denied
            checks[denied.step] = "denied"
        record = _record(agent, tool, case_id, checks, error)
        if tool is None:
            return Decision(error is None, agent, record, error)
        return await self._log(agent, record, error)

    async def _log(
        self, agent: Agent | None, record: dict[str, Any], error: Denied | None
    ) -> Decision:
        try:
            status, logged = await self.registry.log(record)
        except RegistryError as unlogged:
            denial = Denied("audit_log", "audit_not_recorded", str(unlogged), 503)
            record["checks"]["audit_log"] = "denied"
            record.update(decision="denied", reason=denial.code)
            return Decision(False, agent, record, denial)
        if status == 409:
            denial = Denied("audit_log", "state_changed", str(logged.get("explanation")), 403)
            return Decision(False, agent, logged, denial)
        return Decision(error is None, agent, logged, error)


def _record(
    agent: Agent | None,
    tool: str | None,
    case_id: str | None,
    checks: dict[str, str],
    error: Denied | None,
) -> dict[str, Any]:
    if tool is not None:
        # Step 5 records every tools/call decision, also an earlier denial; if that fails, `_log`
        # sets it to denied.
        checks["audit_log"] = "ok"
    return {
        "kind": "toolcall",
        "agent": agent.id if agent else None,
        "agent_name": agent.name if agent else None,
        "owner_name": agent.owner_name if agent else None,
        "tool": tool,
        "case_id": case_id,
        "decision": "denied" if error else "allowed",
        "reason": error.code if error else None,
        "explanation": error.reason if error else None,
        "checks": checks,
        "record_version": agent.record_version if agent else None,
        "jti": agent.jti if agent else None,
    }
