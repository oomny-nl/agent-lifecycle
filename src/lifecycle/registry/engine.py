"""Lifecycle engine: effective status, transitions and tuple synchronization (DESIGN 4.2, 4.3).

Consistency contract: away from `active`, the SCIM mutation and the new status of all agents
involved are stored in one transaction (`block_*`/`register_*`, synchronous) and only then are the
relationships synchronized (`sync_*`, asynchronous); towards `active`, it synchronizes and reads
back first and stores afterwards. Synchronization reads per subject, so that relationships on
former objects disappear too.
"""

from __future__ import annotations

import copy
import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from lifecycle.clock import Clock, iso, parse_timestamp
from lifecycle.config import Settings
from lifecycle.duration import parse_duration
from lifecycle.fga import Fga, FgaError, Tuple
from lifecycle.registry.scim import (
    AGENT_CONFIGURATION,
    URN_AGENT,
    ScimError,
    is_agent,
    members_of,
)
from lifecycle.registry.storage import Storage

log = logging.getLogger("engine")

ACTIVE = "active"
REVIEW = "review_required"
DEACTIVATED = "deactivated"
EXPIRED = "expired"
EMERGENCY_STOP = "disabled_by_administrator"
ENABLED = (ACTIVE, REVIEW)
STATUS_FIELDS = (
    "lifecycleStatus",
    "status_reason",
    "statusSince",
    "lastConfirmation",
    "confirmedVersion",
    "nextReview",
    "confirmation_deadline",
)
# Tuples the registry writes, with for each relation the side that holds the user or agent whose
# synchronization owns the tuple. `case#team` belongs to the gateway and is left out.
REGISTRY_TUPLES = {
    ("user", "agent"): "user",
    ("agent", "owner"): "object",
    ("team", "member"): "user",
    ("tool", "allowed"): "user",
}


@dataclass(frozen=True)
class Transition:
    """One status transition, as returned by the review run."""

    agent: str
    agent_name: str
    from_status: str
    to_status: str
    reason: str
    since: str


def ext(agent: dict[str, Any]) -> dict[str, Any]:
    """The agent extension of a User resource."""
    return agent.setdefault(URN_AGENT, {})


def is_emergency_stop(agent: dict[str, Any]) -> bool:
    """Whether the stored status is an emergency stop (dominant)."""
    e = ext(agent)
    return e.get("lifecycleStatus") == DEACTIVATED and e.get("status_reason") == EMERGENCY_STOP


def effective(agent: dict[str, Any], now: datetime, default_period: str) -> dict[str, Any]:
    """Determine the effective status at `now` (time rules 1 to 5 of the design) on a copy.

    Args:
        agent: Stored User resource of an agent.
        now: Registry time.
        default_period: Default `confirmation_window` if the record has none.

    Returns:
        Copy of the resource with the effective `lifecycleStatus`, `status_reason`, `statusSince`,
        `confirmation_deadline`, `reviewedAt` and the derived `active`.
    """
    snapshot = copy.deepcopy(agent)
    e = ext(snapshot)
    e["reviewedAt"] = iso(now)
    if not is_emergency_stop(snapshot):
        _apply_time_rules(e, now, default_period)
    snapshot["active"] = e.get("lifecycleStatus") in ENABLED
    return snapshot


def _apply_time_rules(e: dict[str, Any], now: datetime, default_period: str) -> None:
    expiry = parse_timestamp(e["expiry_date"])
    if expiry <= now:
        _set_status(e, EXPIRED, "expiry_date_reached", expiry)
        return
    next_review = e.get("nextReview")
    if e.get("lifecycleStatus") == ACTIVE and next_review and parse_timestamp(next_review) <= now:
        period = parse_duration(e.get("confirmation_window", default_period))
        _set_status(e, REVIEW, "periodic_review", parse_timestamp(next_review))
        e["confirmation_deadline"] = iso(parse_timestamp(next_review) + period)
    deadline = e.get("confirmation_deadline")
    if e.get("lifecycleStatus") == REVIEW and deadline and parse_timestamp(deadline) <= now:
        _set_status(e, DEACTIVATED, "not_reviewed", parse_timestamp(deadline))


def _set_status(e: dict[str, Any], status: str, reason: str, since: datetime) -> None:
    e["lifecycleStatus"] = status
    e["status_reason"] = reason
    e["statusSince"] = iso(since)
    e.pop("confirmation_deadline", None)


def holder(t: Tuple) -> str | None:
    """Id of the user or agent that owns a registry tuple; None for other tuples."""
    side = REGISTRY_TUPLES.get((t.object.partition(":")[0], t.relation))
    if side is None:
        return None
    return (t.user if side == "user" else t.object).partition(":")[2]


def _event(status: str) -> str:
    return {
        ACTIVE: "confirmed",
        REVIEW: "review_required",
        DEACTIVATED: "deactivated",
        EXPIRED: "expired",
    }[status]


class Engine:
    """Transitions and synchronization; one instance per registry process.

    Args:
        storage: Registry storage.
        fga: OpenFGA access.
        clock: Registry clock.
        settings: Default periods.
    """

    def __init__(self, storage: Storage, fga: Fga, clock: Clock, settings: Settings) -> None:
        self.storage = storage
        self.fga = fga
        self.clock = clock
        self.settings = settings

    # Reading ----------------------------------------------------------------------------------

    def effective(self, agent: dict[str, Any]) -> dict[str, Any]:
        """Effective status at the current registry time, enriched with the owner's details."""
        snapshot = effective(agent, self.clock.now(), self.settings.default_confirmation_window)
        e = ext(snapshot)
        owner = self.storage.fetch("User", e["owner"]["value"])
        if owner is not None:
            e["owner"] = {
                "value": owner["id"],
                "$ref": owner["meta"]["location"],
                "display": owner.get("displayName") or owner["userName"],
            }
        return snapshot

    def owner_of(self, agent: dict[str, Any]) -> dict[str, Any] | None:
        """The owner resource of an agent, or None."""
        return self.storage.fetch("User", ext(agent)["owner"]["value"])

    def verify_owner(self, owner_id: str) -> dict[str, Any]:
        """The owner must exist, be active and be human.

        Raises:
            ScimError: `400 invalidValue` otherwise.
        """
        owner = self.storage.fetch("User", owner_id)
        if owner is None:
            raise ScimError(400, f"owner {owner_id} does not exist", "invalidValue")
        if is_agent(owner):
            raise ScimError(400, "The owner of an agent must be human", "invalidValue")
        if not owner.get("active", True):
            raise ScimError(400, f"owner {owner['userName']} is not active", "invalidValue")
        return owner

    def _agents_of(self, owners: set[str]) -> list[dict[str, Any]]:
        return [a for a in self.storage.agents() if ext(a)["owner"]["value"] in owners]

    # Storing the status -----------------------------------------------------------------------

    def _save_status(
        self,
        agent: dict[str, Any],
        status: str,
        reason: str,
        actor: str,
        *,
        evidence: dict[str, Any] | None = None,
        **fields: Any,
    ) -> dict[str, Any]:
        """Store a new status (which increases the version) and log the transition.

        `fields` go into the extension, `evidence` only into the lifecycle record.
        """
        now = self.clock.now()
        e = ext(agent)
        from_status = e.get("lifecycleStatus", "new")
        _set_status(e, status, reason, now)
        if status == REVIEW:
            period = parse_duration(
                e.get("confirmation_window", self.settings.default_confirmation_window)
            )
            e["confirmation_deadline"] = iso(now + period)
        e.update(fields)
        agent["active"] = status in ENABLED
        with self.storage.transaction():
            saved = self.storage.replace("User", agent["id"], agent, iso(now))
            self._log_lifecycle(
                saved, _event(status), actor, reason, from_status=from_status, **(evidence or {})
            )
        return saved

    def _log_lifecycle(
        self, agent: dict[str, Any], event: str, actor: str, reason: str, **extra: Any
    ) -> None:
        owner = self.owner_of(agent)
        self.storage.log(
            {
                "kind": "lifecycle",
                "event": event,
                "agent": agent["id"],
                "agent_name": agent["userName"],
                "owner": ext(agent)["owner"]["value"],
                "owner_name": (owner.get("displayName") or owner["userName"]) if owner else None,
                "actor": actor,
                "reason": reason,
                "status": ext(agent).get("lifecycleStatus"),
                **extra,
            },
            self.clock.now(),
        )

    # Synchronization per subject --------------------------------------------------------------

    def _desired_teams(self, user_id: str) -> set[Tuple]:
        return {
            Tuple(f"user:{user_id}", "member", f"team:{g['id']}")
            for g in self.storage.all("Group")
            if user_id in members_of(g)
        }

    async def _sync_teams_of(self, user_id: str) -> None:
        """All `team#member` tuples of this user, also on deleted or former groups."""
        desired = self._desired_teams(user_id) if self._is_human(user_id) else set()
        await self.fga.synchronize_subject(f"user:{user_id}", "team", desired)

    def _is_human(self, user_id: str) -> bool:
        user = self.storage.fetch("User", user_id)
        return user is not None and not is_agent(user)

    async def _sync_owner(self, agent: dict[str, Any]) -> None:
        owner = ext(agent)["owner"]["value"]
        desired = {Tuple(f"user:{owner}", "owner", f"agent:{agent['id']}")}
        await self.fga.synchronize(f"agent:{agent['id']}", "owner", desired)

    async def _sync_access(self, agent: dict[str, Any], *, as_active: bool = False) -> None:
        """Access relationships with this agent as subject: only when `active`, otherwise none."""
        e = ext(agent)
        active = as_active or e.get("lifecycleStatus") == ACTIVE
        subject = f"agent:{agent['id']}"
        owner: set[Tuple] = set()
        tools: set[Tuple] = set()
        if active:
            owner = {Tuple(subject, "agent", f"user:{e['owner']['value']}", e["expiry_date"])}
            tools = {Tuple(subject, "allowed", f"tool:{t}") for t in e.get("permittedTools", [])}
        await self.fga.synchronize_subject(subject, "user", owner)
        await self.fga.synchronize_subject(subject, "tool", tools)

    async def _sync_logged(self, agents: list[dict[str, Any]], owners: set[str]) -> None:
        """Synchronize the access of these agents and the teams of these employees; log errors.

        An error is logged per agent and, if teams were involved, once for the employees: that way
        an employee without agents leaves a trace too.
        """
        try:
            for owner in owners:
                await self._sync_teams_of(owner)
            for agent in agents:
                await self._sync_access(agent)
        except FgaError as error:
            log.error("tuples not synchronized: %s", error)
            for agent in agents:
                self._log_lifecycle(agent, "tuples_not_synchronized", "registry", str(error))
            if owners:
                self.storage.log(
                    {
                        "kind": "lifecycle",
                        "event": "tuples_not_synchronized",
                        "caseworkers": sorted(owners),
                        "actor": "registry",
                        "reason": str(error),
                    },
                    self.clock.now(),
                )

    async def rebuild_all(self) -> None:
        """Derive all registry tuples from the SCIM records (review run, recovery of the store)."""
        for user in self.storage.all("User"):
            if not is_agent(user):
                await self._sync_teams_of(user["id"])
        for agent in self.storage.agents():
            await self._sync_owner(agent)
            await self._sync_access(agent)
        await self._remove_orphaned_tuples()

    async def _remove_orphaned_tuples(self) -> None:
        """Remove registry tuples of a user or agent that no longer exists.

        The rebuild above only covers existing resources; a cleanup that failed after a `DELETE`
        is still done here. Runs under the process lock of the registry, so no SCIM mutation
        comes in between.
        """
        # ponytail: one read of the whole store per review run; ample for a registry with
        # thousands of tuples. Beyond that, a durable delete job (outbox) per DELETE.
        tuples = await self.fga.read_all()
        existing = {u["id"] for u in self.storage.all("User")}
        orphaned = {t for t in tuples if (h := holder(t)) is not None and h not in existing}
        if orphaned:
            await self.fga.remove(orphaned)
            log.warning("%d orphaned tuples removed", len(orphaned))

    # Joiner -----------------------------------------------------------------------------------

    def register_creation(self, agent: dict[str, Any], actor: str) -> dict[str, Any]:
        """Joiner, in the transaction of the `POST`: status `review_required`.

        An explicit `active=false` is the emergency stop from the start: the owner cannot activate
        such an agent; the administrator has to enable it first.
        """
        if parse_timestamp(ext(agent)["expiry_date"]) <= self.clock.now():
            raise ScimError(400, "expiry_date must be in the future", "invalidValue")
        if agent["active"] is False:
            return self._save_status(agent, DEACTIVATED, EMERGENCY_STOP, actor)
        return self._save_status(agent, REVIEW, "awaiting_owner", actor)

    async def sync_after_creation(self, agent: dict[str, Any]) -> None:
        """Write the governance relationship; an error is logged and repaired by the review run."""
        try:
            await self._sync_owner(agent)
        except FgaError as error:
            self._log_lifecycle(agent, "tuples_not_synchronized", "registry", str(error))

    # Confirmation -----------------------------------------------------------------------------

    def _verify_confirmation(
        self, agent: dict[str, Any], owner_id: str, purpose: str, version: str
    ) -> None:
        e = ext(agent)
        if e["owner"]["value"] != owner_id:
            raise ScimError(403, "only the owner can confirm this agent")
        self.verify_owner(owner_id)
        eff = ext(self.effective(agent))
        if eff["lifecycleStatus"] not in ENABLED:
            raise ScimError(
                409,
                f"agent is {eff['lifecycleStatus']} ({eff['status_reason']}); "
                "only the administrator can reactivate it",
            )
        if purpose != e["purpose"]:
            raise ScimError(409, "purpose does not match the agent's current purpose")
        if version != agent["meta"]["version"]:
            raise ScimError(409, "version is stale; read the agent again and then confirm")

    async def confirm(
        self, agent: dict[str, Any], owner_id: str, purpose: str, version: str
    ) -> dict[str, Any]:
        """Confirmation by the owner; activates only after a successful synchronization.

        Raises:
            ScimError: 403 (not the owner), 409 (status, expiry or version), 503 (OpenFGA).
        """
        self._verify_confirmation(agent, owner_id, purpose, version)
        e = ext(agent)
        try:
            await self._sync_teams_of(owner_id)
            await self._sync_owner(agent)
            await self._sync_access(agent, as_active=True)
        except FgaError as error:
            self._log_lifecycle(agent, "tuples_not_synchronized", "owner", str(error))
            raise ScimError(
                503, f"relationships not synchronized, agent not activated: {error}"
            ) from error
        now = self.clock.now()
        period = parse_duration(e.get("reviewPeriod", self.settings.default_review))
        return self._save_status(
            agent,
            ACTIVE,
            "confirmed_by_owner",
            "owner",
            evidence={"confirmedVersion": version, "configuration": self._configuration(e)},
            lastConfirmation=iso(now),
            confirmedVersion=version,
            nextReview=iso(now + period),
        )

    def _configuration(self, e: dict[str, Any]) -> dict[str, Any]:
        """What the owner confirms, with the default periods filled in; for the audit log."""
        default = {
            "reviewPeriod": self.settings.default_review,
            "confirmation_window": self.settings.default_confirmation_window,
        }
        return {k: e.get(k, default.get(k)) for k in AGENT_CONFIGURATION}

    # Mover ------------------------------------------------------------------------------------

    def block_after_group_change(
        self, old: dict[str, Any] | None, new: dict[str, Any] | None
    ) -> tuple[set[str], list[dict[str, Any]]]:
        """Mover, in the transaction of the group mutation.

        Returns:
            The owners whose membership actually changed, and those of their agents whose status
            changed: blocked by this change or by a time rule that had already taken effect.
        """
        old_members = members_of(old) if old else set()
        new_members = members_of(new) if new else set()
        changed = old_members ^ new_members
        reason = "owner_changed_team"
        affected = []
        for current, status_changed in map(self._current, self._agents_of(changed)):
            status = ext(current).get("lifecycleStatus")
            if status == ACTIVE:
                affected.append(self._save_status(current, REVIEW, reason, "source"))
                continue
            if status == REVIEW:
                self._increase_version(current, reason, "source")
            if status_changed:
                affected.append(current)
        return changed, affected

    def _increase_version(self, agent: dict[str, Any], reason: str, actor: str) -> None:
        """New record version without a status change: a version read earlier no longer confirms.

        For an agent already awaiting confirmation; status and confirmation deadline stay as is.
        """
        e = ext(agent)
        e["status_reason"] = reason
        with self.storage.transaction():
            saved = self.storage.replace("User", agent["id"], agent, iso(self.clock.now()))
            self._log_lifecycle(saved, REVIEW, actor, reason, from_status=REVIEW)

    async def sync_after_group_change(
        self, owners: set[str], affected: list[dict[str, Any]]
    ) -> None:
        """Team tuples of the changed members and access of the blocked agents."""
        await self._sync_logged(affected, owners)

    # Leaver -----------------------------------------------------------------------------------

    def block_after_user_change(
        self, old: dict[str, Any], new: dict[str, Any] | None
    ) -> list[dict[str, Any]]:
        """Leaver, in the transaction of the user mutation: disables the owner's agents.

        Returns:
            The agents whose status changed, also through a time rule that had already taken effect.
        """
        was_active = old.get("active", True)
        still_active = new is not None and new.get("active", True)
        if not was_active or still_active:
            return []
        affected = []
        for current, status_changed in map(self._current, self._agents_of({old["id"]})):
            if ext(current).get("lifecycleStatus") in ENABLED and not is_emergency_stop(current):
                affected.append(self._save_status(current, DEACTIVATED, "owner_departed", "source"))
            elif status_changed:
                affected.append(current)
        return affected

    async def sync_after_user_change(self, user_id: str, affected: list[dict[str, Any]]) -> None:
        """Teams of the user (none after deletion) and access of their agents."""
        await self._sync_logged(affected, {user_id})

    # Administrator change ---------------------------------------------------------------------

    def register_agent_change(
        self, old: dict[str, Any], new: dict[str, Any], actor: str, switch: bool | None
    ) -> dict[str, Any]:
        """Administrator change, in the transaction of the `PUT`/`PATCH`.

        Change of owner, configuration change, emergency stop and reactivation; stored status
        fields are preserved (readOnly). `switch` is the administrator's explicit `active`
        instruction (None if they do not set `active`); it is never derived from a difference
        between the stored and the effective state.
        """
        old, _ = self._current(old)
        old_ext, new_ext = ext(old), ext(new)
        for key in STATUS_FIELDS:
            if key in old_ext:
                new_ext[key] = old_ext[key]
            else:
                new_ext.pop(key, None)
        new["active"] = old.get("active", True)
        new_owner = new_ext["owner"]["value"] != old_ext["owner"]["value"]
        if new_owner:
            self.verify_owner(new_ext["owner"]["value"])
        configuration = any(old_ext.get(k) != new_ext.get(k) for k in AGENT_CONFIGURATION)
        saved = self.storage.replace("User", old["id"], new, iso(self.clock.now()))
        saved = self._process_switch(saved, switch, actor)
        if is_emergency_stop(saved):
            return saved
        status = ext(saved).get("lifecycleStatus")
        if new_owner:
            return self._save_status(saved, REVIEW, "new_owner", actor)
        if configuration and status == ACTIVE:
            return self._save_status(saved, REVIEW, "configuration_changed", actor)
        if configuration and status == EXPIRED:
            return self._save_status(saved, REVIEW, "expiry_date_extended", actor)
        return saved

    async def sync_after_agent_change(self, agent: dict[str, Any]) -> None:
        """Governance relationship (new owner) and access of the agent."""
        try:
            await self._sync_owner(agent)
        except FgaError as error:
            self._log_lifecycle(agent, "tuples_not_synchronized", "registry", str(error))
            return
        await self._sync_logged([agent], set())

    def _process_switch(
        self, agent: dict[str, Any], switch: bool | None, actor: str
    ) -> dict[str, Any]:
        """Emergency stop on an explicit `active=false`, in any status; reactivation on `true`."""
        if switch is False and not is_emergency_stop(agent):
            return self._save_status(agent, DEACTIVATED, EMERGENCY_STOP, actor)
        enabled = ext(self.effective(agent))["lifecycleStatus"] in ENABLED
        if switch is True and not enabled:
            try:
                self.verify_owner(ext(agent)["owner"]["value"])
            except ScimError as error:
                raise ScimError(409, f"cannot reactivate: {error.detail}") from error
            return self._save_status(agent, REVIEW, "reactivated_by_administrator", actor)
        return agent

    # Removal ----------------------------------------------------------------------------------

    def register_removal(self, agent: dict[str, Any], actor: str) -> None:
        """Log the removal (in the transaction of the `DELETE`)."""
        self._log_lifecycle(agent, "removed", actor, "removed_by_administrator")

    async def sync_after_removal(self, agent: dict[str, Any]) -> None:
        """Remove all tuples of the agent: access (per subject) and governance (per object)."""
        try:
            subject = f"agent:{agent['id']}"
            await self.fga.synchronize_subject(subject, "user", set())
            await self.fga.synchronize_subject(subject, "tool", set())
            await self.fga.remove_object(subject)
        except FgaError as error:
            # The next review run still removes them (`_remove_orphaned_tuples`).
            log.error("tuples of removed agent not cleaned up: %s", error)
            self._log_lifecycle(agent, "tuples_not_synchronized", "registry", str(error))

    # Review run and admission -----------------------------------------------------------------

    def _current(self, agent: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        """The agent with any time rule already in effect stored, before an event acts on it.

        That way a group change, leaver or administrator change builds on the effective status: an
        agent that has already expired or been deactivated does not return to `review_required`,
        and the outcome does not depend on whether the review run has run.

        Returns:
            The stored agent and whether its status changed; if so, its access tuples have to be
            synchronized as well.
        """
        saved, transition = self._persist_status(agent, "registry")
        return saved, transition is not None

    def _persist_status(
        self, agent: dict[str, Any], actor: str = "check"
    ) -> tuple[dict[str, Any], Transition | None]:
        eff = ext(self.effective(agent))
        e = ext(agent)
        if (eff["lifecycleStatus"], eff["status_reason"]) == (
            e.get("lifecycleStatus"),
            e.get("status_reason"),
        ):
            return agent, None
        from_status = str(e.get("lifecycleStatus"))
        for key in ("lifecycleStatus", "status_reason", "statusSince"):
            e[key] = eff[key]
        if "confirmation_deadline" in eff:
            e["confirmation_deadline"] = eff["confirmation_deadline"]
        else:
            e.pop("confirmation_deadline", None)
        agent["active"] = eff["lifecycleStatus"] in ENABLED
        with self.storage.transaction():
            saved = self.storage.replace("User", agent["id"], agent, iso(self.clock.now()))
            self._log_lifecycle(
                saved,
                _event(eff["lifecycleStatus"]),
                actor,
                eff["status_reason"],
                from_status=from_status,
            )
        return saved, Transition(
            agent["id"],
            agent["userName"],
            from_status,
            eff["lifecycleStatus"],
            eff["status_reason"],
            eff["statusSince"],
        )

    def persist_statuses(self) -> list[Transition]:
        """Make the effective status of every agent persistent and log every transition."""
        transitions = [self._persist_status(agent)[1] for agent in self.storage.agents()]
        return [t for t in transitions if t is not None]

    async def check(self) -> list[Transition]:
        """Review run: make statuses persistent, then rebuild all tuples."""
        transitions = self.persist_statuses()
        await self.rebuild_all()
        return transitions

    def verify_admission(self, record: dict[str, Any]) -> str | None:
        """Definitive admission under the mutation lock (DESIGN 4.4, step 5).

        Returns:
            None if the admission holds, otherwise the explanation for `state_changed`.
        """
        agent = self.storage.fetch("User", str(record.get("agent", "")))
        if agent is None or not is_agent(agent):
            return "agent no longer exists"
        if agent["meta"]["version"] != record.get("record_version"):
            return "record version is stale"
        if ext(self.effective(agent))["lifecycleStatus"] != ACTIVE:
            return "agent is no longer active"
        return None

    async def relationship_check(
        self, agent: dict[str, Any], relationship: str, case_id: str
    ) -> bool:
        """Ask OpenFGA directly, with the registry time as `current_timestamp`."""
        return await self.fga.check(
            f"agent:{agent['id']}",
            relationship,
            f"case:{case_id}",
            {"current_timestamp": iso(self.clock.now())},
        )
