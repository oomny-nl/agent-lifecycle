"""Registry: SCIM 2.0 server, lifecycle engine, admin API and audit log (FastAPI).

Role separation: the source (HR/IdP) manages people and groups, the administrator agents, the owner
confirms, the gateway reads agents and writes tool call records. All mutations go through one
asyncio lock; a SCIM mutation and the status change of the agents involved share one SQLite
transaction.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException

from lifecycle.clock import Clock, iso
from lifecycle.config import Settings
from lifecycle.duration import parse_duration
from lifecycle.fga import Fga, FgaError, FgaIds, ensure_store
from lifecycle.registry import scim
from lifecycle.registry.engine import Engine, ext
from lifecycle.registry.scim import ScimError, is_agent
from lifecycle.registry.storage import AuditLogError, Storage

log = logging.getLogger("registry")
READERS = ("source", "administrator", "gateway")
MUTATORS = ("source", "administrator")
RELATIONSHIPS = ("read", "write_note", "decision_make")
MAX_BODY = 256 * 1024
# Always returned, also with `attributes` (RFC 7643 section 3.1, `returned: always`).
ALWAYS = ("id", "schemas")
# `If-Match = "*" / #entity-tag` (RFC 9110 sections 13.1.1 and 8.8.3); empty list elements do not
# count (section 5.6.1). An opaque tag can contain a comma itself, so the list is parsed as a whole.
_ETAG = r'(?:W/)?"[\x21\x23-\x7e\x80-\xff]*"'
_ETAG_LIST = re.compile(rf"[ \t,]*{_ETAG}(?:[ \t]*,[ \t,]*{_ETAG})*[ \t,]*")
# The tool call record of the gateway (DESIGN sections 4.4 and 4.6); same as
# `gateway.access._record`.
STEPS = ("assertion", "lifecycle", "tool", "relationship", "audit_log")
OUTCOMES = ("ok", "denied", "not_executed")
TOOLCALL_TEXT = (
    "agent",
    "agent_name",
    "owner_name",
    "tool",
    "case_id",
    "reason",
    "explanation",
    "record_version",
    "jti",
)
TOOLCALL_FIELDS = ("kind", "decision", "checks", *TOOLCALL_TEXT)


@dataclass(frozen=True)
class Principal:
    """Authenticated caller: `source`, `administrator`, `gateway` or `owner` (with SCIM id)."""

    kind: str
    subject: str | None = None


@dataclass(frozen=True)
class Mutation:
    """One write request on Users: who, which operation and the explicit `active` instruction.

    `switch` is only set if the administrator explicitly sets `active` on an existing agent
    (emergency stop or reactivation); otherwise None.
    """

    principal: Principal
    op: str
    switch: bool | None = None


@dataclass
class Service:
    """Shared parts of the registry.

    Attributes:
        cfg: Settings.
        clock: Registry clock (demo mode through `DEMO_CLOCK=1`).
        storage: SQLite storage.
        api_token: Preshared key of OpenFGA.
        model: Authorization model in JSON form (`openfga/model.json`).
        fga: OpenFGA access (after `start`).
        engine: Lifecycle engine (after `start`).
        rebuild_pending: True until a rebuild of the tuples has completed.
    """

    cfg: Settings
    clock: Clock
    storage: Storage
    api_token: str
    model: dict[str, Any]
    fga: Fga | None = None
    engine: Engine | None = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    rebuild_pending: bool = False

    async def start(self, attempts: int = 30) -> None:
        """Verify the audit log, create the principal tokens and ensure store and model."""
        outcome = self.storage.verify_at_start()
        log.info("audit log at start: %s", outcome.reason)
        self.clock.restore(demo_clock_offset(self.storage.audit_log()))
        for name in READERS:
            self.storage.token_for(name, None, self.cfg.lab_secrets_dir / f"{name}.token")
        for attempt in range(attempts):
            try:
                ids = await self._ensure_ids()
                break
            except FgaError as error:
                if attempt == attempts - 1:
                    raise
                log.warning("OpenFGA not ready yet (%s); retrying in 2 s", error)
                await asyncio.sleep(2)
        self.fga = Fga(self.cfg.openfga_url, self.api_token, ids)
        self.engine = Engine(self.storage, self.fga, self.clock, self.cfg)
        await self.engine.rebuild_all()

    async def _ensure_ids(self) -> FgaIds:
        return await ensure_store(
            self.cfg.openfga_url, self.api_token, self.cfg.openfga_store, self.model
        )

    async def recover_fga(self) -> FgaIds:
        """Check or create store and model; rebuild all tuples if the ids are new."""
        ids = await self._ensure_ids()
        if self.live_fga.update_ids(ids):
            log.warning("OpenFGA store or model created again; rebuilding the tuples")
            self.rebuild_pending = True
        if self.rebuild_pending:
            # Stays pending until a full rebuild succeeds; a partial rebuild is resumed.
            await self.live_engine.rebuild_all()
            self.rebuild_pending = False
        return ids

    @property
    def live_engine(self) -> Engine:
        """The engine; only after `start`."""
        if self.engine is None:
            raise ScimError(503, "registry is still starting")
        return self.engine

    @property
    def live_fga(self) -> Fga:
        """OpenFGA access; only after `start`."""
        if self.fga is None:
            raise ScimError(503, "registry is still starting")
        return self.fga


# Helpers -----------------------------------------------------------------------------------------


def demo_clock_offset(records: list[dict[str, Any]]) -> timedelta:
    """The demo clock offset according to the verified audit log: the sum of all steps forward."""
    steps = (
        parse_duration(str(r.get("reason")))
        for r in records
        if r.get("kind") == "lifecycle" and r.get("event") == "demo_clock_forward"
    )
    return sum(steps, timedelta(0))


def _principal(service: Service, request: Request, *allowed: str) -> Principal:
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        raise ScimError(401, "Bearer token missing")
    found = service.storage.principal_of(header[7:].strip())
    if found is None:
        raise ScimError(401, "token unknown")
    principal = Principal(*found)
    if allowed and principal.kind not in allowed:
        raise ScimError(403, f"{principal.kind} may not do this; allowed: {', '.join(allowed)}")
    return principal


async def _json(request: Request) -> dict[str, Any]:
    body = await request.body()
    if len(body) > MAX_BODY:
        raise ScimError(413, "request too large")
    try:
        data = json.loads(body or b"{}")
    except ValueError as error:
        raise ScimError(400, f"not valid JSON: {error}", "invalidSyntax") from error
    if not isinstance(data, dict):
        raise ScimError(400, "a JSON object was expected", "invalidSyntax")
    return data


@dataclass(frozen=True)
class Projection:
    """`attributes` or `excludedAttributes` (RFC 7644 section 3.9), case-insensitive.

    Profile limit: only whole attributes, with or without the core schema prefix, and the agent
    extension as a whole. A sub-attribute or another schema gives `400 invalidValue` instead of a
    silently incomplete selection.
    """

    include: frozenset[str] = frozenset()
    exclude: frozenset[str] = frozenset()

    @classmethod
    def from_request(cls, request: Request) -> Projection:
        """Read and check the parameters, before any mutation: an error then changes nothing."""
        params = request.query_params
        if "attributes" in params and "excludedAttributes" in params:
            raise ScimError(
                400, "attributes and excludedAttributes are mutually exclusive", "invalidValue"
            )
        return cls(
            _selection(params.get("attributes", "")),
            _selection(params.get("excludedAttributes", "")),
        )

    def apply(self, resource: dict[str, Any]) -> dict[str, Any]:
        """The resource with only the requested attributes."""

        def visible(name: str) -> bool:
            key = name.lower()
            if key in ALWAYS:
                return True
            return key in self.include if self.include else key not in self.exclude

        return {k: v for k, v in resource.items() if visible(k)}


def _selection(text: str) -> frozenset[str]:
    names = set()
    for raw in (part.strip() for part in text.split(",")):
        name = scim.without_core_prefix(raw)
        if not name:
            continue
        if name.lower() != scim.URN_AGENT.lower() and (
            "." in name or "[" in name or name.lower().startswith("urn:")
        ):
            raise ScimError(
                400, f"{raw!r} is outside the profile: only whole attributes", "invalidValue"
            )
        names.add(name.lower())
    return frozenset(names)


def _reply(
    resource: dict[str, Any], projection: Projection | None = None, status: int = 200
) -> Response:
    """SCIM response; `ETag` and `Location` come from the full resource, before the projection."""
    headers = {}
    if "meta" in resource:
        headers["ETag"] = resource["meta"]["version"]
        headers["Location"] = resource["meta"]["location"]
    content = projection.apply(resource) if projection else resource
    return JSONResponse(content, status_code=status, media_type=scim.MEDIA, headers=headers)


def _require_version(request: Request, current: dict[str, Any]) -> None:
    """`If-Match` on PUT, PATCH and DELETE (RFC 7644 section 3.14); `412` for another version.

    Weak comparison: SCIM uses weak ETags (`W/"3"`) with `If-Match` on purpose (RFC 7644 section
    3.14), while RFC 9110 section 13.1.1 prescribes strong comparison for `If-Match`, with which a
    weak ETag would never match. Without the header last write wins. A value that is neither `*` nor
    a list of entity tags cannot match: also `412`, before anything changes.
    """
    headers = request.headers.getlist("if-match")
    if not headers:
        return
    value = ", ".join(headers).strip(" \t")
    if value == "*":
        return
    version = str(current["meta"]["version"])
    if not _ETAG_LIST.fullmatch(value):
        raise ScimError(
            412, f"If-Match {value!r} is neither * nor a list of entity tags (RFC 9110 13.1.1)"
        )
    tags = {t.removeprefix("W/") for t in re.findall(_ETAG, value)}
    if version.removeprefix("W/") not in tags:
        raise ScimError(412, f"If-Match does not match the current version {version}")


def _log_scim(
    service: Service, principal: Principal, operation: str, target: str, outcome: str
) -> None:
    service.storage.log(
        {
            "kind": "scim",
            "actor": principal.kind,
            "operation": operation,
            "resource": target,
            "outcome": outcome,
        },
        service.clock.now(),
    )


def _verify_role(
    service: Service,
    principal: Principal,
    old: dict[str, Any] | None,
    new: dict[str, Any],
    operation: str,
) -> None:
    """Role separation on the stored resource and the result; the `userType` class never changes."""
    kind = "agent" if is_agent(new) else "human"
    target = f"User {new.get('userName', old['userName'] if old else '?')}"
    if old is not None and is_agent(old) != is_agent(new):
        _log_scim(service, principal, operation, target, "denied_role_change")
        raise ScimError(400, "userType cannot change between human and agent", "mutability")
    expected = {"source": "human", "administrator": "agent"}.get(principal.kind)
    if expected != kind:
        _log_scim(service, principal, operation, target, "denied_role_separation")
        raise ScimError(403, f"{principal.kind} may not manage a resource of type {kind}")


def _enrich(service: Service, resource: dict[str, Any]) -> dict[str, Any]:
    """Outgoing User: effective status for agents, `groups` for people."""
    if is_agent(resource):
        return service.live_engine.effective(resource)
    resource["groups"] = [
        {"value": g["id"], "display": g["displayName"], "$ref": g["meta"]["location"]}
        for g in service.storage.all("Group")
        if resource["id"] in scim.members_of(g)
    ]
    return resource


def _int_param(request: Request, name: str, default: int) -> int:
    value = request.query_params.get(name)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError as error:
        raise ScimError(400, f"{name} must be an integer", "invalidValue") from error


def _entries(items: list[dict[str, Any]], request: Request) -> Response:
    """List with filter and pagination (RFC 7644 section 3.4.2); sorting is outside the profile."""
    params = request.query_params
    if "sortBy" in params or "sortOrder" in params:
        raise ScimError(400, "sorting is not supported (sort.supported is false)", "invalidValue")
    projection = Projection.from_request(request)
    pairs = scim.parse_filter(params["filter"]) if "filter" in params else []
    found = [r for r in items if scim.meets(r, pairs)]
    # Less than 1 counts as 1, negative as 0 (RFC 7644 section 3.4.2.4); at most maxResults.
    start = max(_int_param(request, "startIndex", 1), 1)
    count = min(max(_int_param(request, "count", 100), 0), 200)
    page = found[start - 1 : start - 1 + count]
    return JSONResponse(
        {
            "schemas": [scim.URN_LIST],
            "totalResults": len(found),
            "itemsPerPage": len(page),
            "startIndex": start,
            "Resources": [projection.apply(r) for r in page],
        },
        media_type=scim.MEDIA,
    )


def _fetch(service: Service, kind: str, id_: str) -> dict[str, Any]:
    found = service.storage.fetch(kind, id_)
    if found is None:
        raise ScimError(404, f"{kind} {id_} does not exist")
    return found


# Users -------------------------------------------------------------------------------------------


async def _write_user(
    service: Service, mutation: Mutation, old: dict[str, Any] | None, body: dict[str, Any]
) -> dict[str, Any]:
    """Shared route for POST, PUT and PATCH on Users (within the lock)."""
    principal, op = mutation.principal, mutation.op
    new = scim.validate_user(scim.strip_server(body, scim.USER_SERVER))
    _verify_role(service, principal, old, new, op)
    now = iso(service.clock.now())
    if is_agent(new):
        saved = await _write_agent(service, mutation, old, new)
    elif old is None:
        with service.storage.transaction():
            saved = service.storage.create("User", new, now)
            _log_scim(service, principal, op, f"User {saved['userName']}", "ok")
        path = service.cfg.lab_secrets_dir / "owners" / f"{saved['id']}.token"
        service.storage.token_for("owner", saved["id"], path)
    else:
        with service.storage.transaction():
            saved = service.storage.replace("User", old["id"], new, now)
            affected = service.live_engine.block_after_user_change(old, saved)
            _log_scim(service, principal, op, f"User {saved['userName']}", "ok")
        await service.live_engine.sync_after_user_change(old["id"], affected)
    return saved


async def _write_agent(
    service: Service, mutation: Mutation, old: dict[str, Any] | None, new: dict[str, Any]
) -> dict[str, Any]:
    actor = mutation.principal.kind
    # An active owner is only required on creation. On a change the engine checks the owner for a
    # change of owner or a reactivation, so that the emergency stop also works after a leaver.
    if old is None:
        service.live_engine.verify_owner(ext(new)["owner"]["value"])
    with service.storage.transaction():
        if old is None:
            created = service.storage.create("User", new, iso(service.clock.now()))
            saved = service.live_engine.register_creation(created, actor)
        else:
            saved = service.live_engine.register_agent_change(old, new, actor, mutation.switch)
        _log_scim(service, mutation.principal, mutation.op, f"User {saved['userName']}", "ok")
    if old is None:
        await service.live_engine.sync_after_creation(saved)
    else:
        await service.live_engine.sync_after_agent_change(saved)
    return saved


async def _remove_user(service: Service, principal: Principal, old: dict[str, Any]) -> None:
    _verify_role(service, principal, old, old, "DELETE")
    with service.storage.transaction():
        if is_agent(old):
            service.live_engine.register_removal(old, principal.kind)
            affected: list[dict[str, Any]] = []
        else:
            affected = service.live_engine.block_after_user_change(old, None)
            affected += _remove_memberships(service, principal, old["id"])
            service.storage.revoke_tokens(old["id"])
        service.storage.remove("User", old["id"])
        _log_scim(service, principal, "DELETE", f"User {old['userName']}", "ok")
    if is_agent(old):
        await service.live_engine.sync_after_removal(old)
    else:
        await service.live_engine.sync_after_user_change(old["id"], affected)


def _remove_memberships(
    service: Service, principal: Principal, user_id: str
) -> list[dict[str, Any]]:
    """Remove a deleted employee from every group, in the transaction of the deletion.

    Without this step a member that points to a User that no longer exists stays behind, and every
    later `PUT` or `PATCH` on that group is rejected (`member ... is not an existing employee`).
    """
    affected: list[dict[str, Any]] = []
    for group in service.storage.all("Group"):
        if user_id not in scim.members_of(group):
            continue
        new = dict(group, members=[m for m in group["members"] if m["value"] != user_id])
        saved = service.storage.replace("Group", group["id"], new, iso(service.clock.now()))
        affected += service.live_engine.block_after_group_change(group, saved)[1]
        _log_scim(service, principal, "DELETE", f"Group {group['displayName']}", "member_removed")
    return affected


def _switch_from_put(service: Service, old: dict[str, Any], body: dict[str, Any]) -> bool | None:
    """`active` from a PUT on an agent, only if it differs from the effective value.

    A PUT contains the whole resource; writing back an agent unchanged is no instruction. An
    explicit emergency stop on an agent that is already deactivated goes through PATCH.
    """
    if not is_agent(old):
        return None
    desired = scim.normalize_names(body, scim.CORE).get("active")
    if not isinstance(desired, bool):
        return None
    return desired if desired != service.live_engine.effective(old)["active"] else None


def _users(app: FastAPI, service: Service) -> None:
    base = "/scim/v2/Users"

    @app.get(base)
    async def entries(request: Request) -> Response:
        _principal(service, request, *READERS)
        return _entries([_enrich(service, u) for u in service.storage.all("User")], request)

    @app.get(base + "/{id_}")
    async def one(id_: str, request: Request) -> Response:
        _principal(service, request, *READERS)
        projection = Projection.from_request(request)
        return _reply(_enrich(service, _fetch(service, "User", id_)), projection)

    @app.post(base)
    async def create(request: Request) -> Response:
        principal = _principal(service, request, *MUTATORS)
        projection, body = Projection.from_request(request), await _json(request)
        async with service.lock:
            saved = await _write_user(service, Mutation(principal, "POST"), None, body)
        return _reply(_enrich(service, saved), projection, 201)

    @app.put(base + "/{id_}")
    async def replace(id_: str, request: Request) -> Response:
        principal = _principal(service, request, *MUTATORS)
        projection, body = Projection.from_request(request), await _json(request)
        async with service.lock:
            old = _fetch(service, "User", id_)
            _require_version(request, old)
            mutation = Mutation(principal, "PUT", _switch_from_put(service, old, body))
            saved = await _write_user(service, mutation, old, body)
        return _reply(_enrich(service, saved), projection)

    @app.patch(base + "/{id_}")
    async def change(id_: str, request: Request) -> Response:
        principal = _principal(service, request, *MUTATORS)
        projection, body = Projection.from_request(request), await _json(request)
        async with service.lock:
            old = _fetch(service, "User", id_)
            _require_version(request, old)
            # The form that was read (effective status, groups): readOnly values may come back
            # unchanged.
            new = scim.apply_patch(_enrich(service, dict(old)), body, "User")
            mutation = Mutation(principal, "PATCH", scim.switch_from_patch(body))
            saved = await _write_user(service, mutation, old, new)
        return _reply(_enrich(service, saved), projection)

    @app.delete(base + "/{id_}")
    async def remove(id_: str, request: Request) -> Response:
        principal = _principal(service, request, *MUTATORS)
        async with service.lock:
            old = _fetch(service, "User", id_)
            _require_version(request, old)
            await _remove_user(service, principal, old)
        return Response(status_code=204)


# Groups ------------------------------------------------------------------------------------------


def _verify_members(service: Service, group: dict[str, Any]) -> None:
    for member in scim.members_of(group):
        user = service.storage.fetch("User", member)
        if user is None or is_agent(user):
            raise ScimError(400, f"member {member} is not an existing employee", "invalidValue")


async def _write_group(
    service: Service,
    principal: Principal,
    old: dict[str, Any] | None,
    body: dict[str, Any],
    op: str,
) -> dict[str, Any]:
    new = scim.validate_group(scim.strip_server(body, scim.GROUP_SERVER))
    _verify_members(service, new)
    now = iso(service.clock.now())
    with service.storage.transaction():
        if old is None:
            saved = service.storage.create("Group", new, now)
        else:
            saved = service.storage.replace("Group", old["id"], new, now)
        owners, affected = service.live_engine.block_after_group_change(old, saved)
        _log_scim(service, principal, op, f"Group {saved['displayName']}", "ok")
    await service.live_engine.sync_after_group_change(owners, affected)
    return saved


def _groups(app: FastAPI, service: Service) -> None:
    base = "/scim/v2/Groups"

    @app.get(base)
    async def entries(request: Request) -> Response:
        _principal(service, request, *READERS)
        return _entries(service.storage.all("Group"), request)

    @app.get(base + "/{id_}")
    async def one(id_: str, request: Request) -> Response:
        _principal(service, request, *READERS)
        return _reply(_fetch(service, "Group", id_), Projection.from_request(request))

    @app.post(base)
    async def create(request: Request) -> Response:
        principal = _principal(service, request, "source")
        projection, body = Projection.from_request(request), await _json(request)
        async with service.lock:
            saved = await _write_group(service, principal, None, body, "POST")
        return _reply(saved, projection, 201)

    @app.put(base + "/{id_}")
    async def replace(id_: str, request: Request) -> Response:
        principal = _principal(service, request, "source")
        projection, body = Projection.from_request(request), await _json(request)
        async with service.lock:
            old = _fetch(service, "Group", id_)
            _require_version(request, old)
            saved = await _write_group(service, principal, old, body, "PUT")
        return _reply(saved, projection)

    @app.patch(base + "/{id_}")
    async def change(id_: str, request: Request) -> Response:
        principal = _principal(service, request, "source")
        projection, body = Projection.from_request(request), await _json(request)
        async with service.lock:
            old = _fetch(service, "Group", id_)
            _require_version(request, old)
            new = scim.apply_patch(old, body, "Group")
            saved = await _write_group(service, principal, old, new, "PATCH")
        return _reply(saved, projection)

    @app.delete(base + "/{id_}")
    async def remove(id_: str, request: Request) -> Response:
        principal = _principal(service, request, "source")
        async with service.lock:
            old = _fetch(service, "Group", id_)
            _require_version(request, old)
            with service.storage.transaction():
                service.storage.remove("Group", id_)
                owners, affected = service.live_engine.block_after_group_change(old, None)
                _log_scim(service, principal, "DELETE", f"Group {old['displayName']}", "ok")
            await service.live_engine.sync_after_group_change(owners, affected)
        return Response(status_code=204)


# Discovery ---------------------------------------------------------------------------------------


def _discovery_reply(request: Request, content: dict[str, Any]) -> Response:
    """Discovery ignores query parameters, but a filter gets `403` (RFC 7644 section 4)."""
    if "filter" in request.query_params:
        raise ScimError(403, "filtering on discovery endpoints is not supported")
    return JSONResponse(content, media_type=scim.MEDIA)


def _find_by_id(resources: list[dict[str, Any]], id_: str, kind: str) -> dict[str, Any]:
    for resource in resources:
        if str(resource["id"]).lower() == id_.lower():
            return resource
    raise ScimError(404, f"{kind} {id_} does not exist")


def _discovery(app: FastAPI, service: Service) -> None:
    def base() -> str:
        return service.storage.base_url

    def schemas() -> list[dict[str, Any]]:
        return [*scim.core_schemas(base()), scim.agent_schema(base())]

    @app.get("/scim/v2/ServiceProviderConfig")
    async def spc(request: Request) -> Response:
        return _discovery_reply(request, scim.service_provider_config(base()))

    @app.get("/scim/v2/ResourceTypes")
    async def resource_types(request: Request) -> Response:
        return _discovery_reply(request, scim.list_response(scim.resource_types(base())))

    @app.get("/scim/v2/ResourceTypes/{id_}")
    async def resource_type(id_: str, request: Request) -> Response:
        found = _find_by_id(scim.resource_types(base()), id_, "ResourceType")
        return _discovery_reply(request, found)

    @app.get("/scim/v2/Schemas")
    async def all_schemas(request: Request) -> Response:
        return _discovery_reply(request, scim.list_response(schemas()))

    @app.get("/scim/v2/Schemas/{id_}")
    async def schema(id_: str, request: Request) -> Response:
        return _discovery_reply(request, _find_by_id(schemas(), id_, "Schema"))


def _not_supported(app: FastAPI) -> None:
    """Outside the profile: `501` in SCIM format (RFC 7644 sections 3.11 and 3.12, table 8)."""
    methods = ["GET", "POST", "PUT", "PATCH", "DELETE"]

    async def not_supported(request: Request) -> Response:
        raise ScimError(501, f"{request.url.path} is not supported in this profile")

    app.add_api_route("/scim/v2/Me", not_supported, methods=methods)
    for path in ("Bulk", ".search", "Users/.search", "Groups/.search"):
        app.add_api_route(f"/scim/v2/{path}", not_supported, methods=["POST"])


# Admin -------------------------------------------------------------------------------------------


def _summary_row(service: Service, agent: dict[str, Any]) -> dict[str, Any]:
    eff = service.live_engine.effective(agent)
    e = ext(eff)
    owner_id = e["owner"]["value"]
    groups = service.storage.all("Group")
    return {
        "id": agent["id"],
        "agent": agent["userName"],
        "owner": e["owner"].get("display"),
        "owner_id": owner_id,
        "teams": [g["displayName"] for g in groups if owner_id in scim.members_of(g)],
        "purpose": e["purpose"],
        "risk_class": e["risk_class"],
        "status": e["lifecycleStatus"],
        "reason": e["status_reason"],
        "statusSince": e["statusSince"],
        "expiry_date": e["expiry_date"],
        "lastConfirmation": e.get("lastConfirmation"),
        "nextReview": e.get("nextReview"),
        "confirmation_deadline": e.get("confirmation_deadline"),
        "version": agent["meta"]["version"],
    }


def _agent(service: Service, id_: str) -> dict[str, Any]:
    agent = service.storage.fetch("User", id_)
    if agent is None or not is_agent(agent):
        raise ScimError(404, f"agent {id_} does not exist")
    return agent


async def _confirm(
    service: Service, principal: Principal, id_: str, body: dict[str, Any]
) -> Response:
    if principal.subject is None:
        raise ScimError(403, "owner token without a subject")
    async with service.lock:
        agent = _agent(service, id_)
        try:
            saved = await service.live_engine.confirm(
                agent, principal.subject, str(body.get("purpose", "")), str(body.get("version", ""))
            )
        except ScimError as error:
            if error.status == 403:
                _log_scim(
                    service,
                    principal,
                    "confirmation",
                    f"User {agent['userName']}",
                    "denied_not_owner",
                )
            raise
    return _reply(service.live_engine.effective(saved))


def _admin(app: FastAPI, service: Service) -> None:
    @app.get("/admin/agents")
    async def overview(request: Request) -> Response:
        _principal(service, request, "administrator")
        entries = [_summary_row(service, a) for a in service.storage.agents()]
        return JSONResponse({"timestamp": iso(service.clock.now()), "agents": entries})

    @app.post("/admin/check")
    async def check(request: Request) -> Response:
        _principal(service, request, "administrator")
        async with service.lock:
            transitions = service.live_engine.persist_statuses()
            try:
                await service.recover_fga()
                await service.live_engine.rebuild_all()
            except FgaError as error:
                raise ScimError(503, f"check incomplete, tuples not rebuilt: {error}") from error
        return JSONResponse(
            {
                "timestamp": iso(service.clock.now()),
                "transitions": [t.__dict__ for t in transitions],
            }
        )

    @app.post("/admin/agents/{id_}/confirmation")
    async def confirmation(id_: str, request: Request) -> Response:
        principal = _principal(service, request, "owner")
        return await _confirm(service, principal, id_, await _json(request))

    @app.get("/admin/agents/{id_}/relationship_check")
    async def relationship_check(id_: str, request: Request) -> Response:
        _principal(service, request, "administrator")
        return await _relationship_check(service, _agent(service, id_), request)

    if service.clock.demo_mode:
        _demo_clock(app, service)


async def _relationship_check(
    service: Service, agent: dict[str, Any], request: Request
) -> Response:
    relationship = request.query_params.get("relationship", "read")
    case_id = request.query_params.get("case_id", "")
    if relationship not in RELATIONSHIPS or not case_id:
        raise ScimError(400, f"relationship ({'|'.join(RELATIONSHIPS)}) and case_id are required")
    try:
        allowed = await service.live_engine.relationship_check(agent, relationship, case_id)
    except FgaError as error:
        raise ScimError(503, str(error)) from error
    return JSONResponse(
        {
            "agent": agent["userName"],
            "relationship": relationship,
            "case_id": case_id,
            "current_timestamp": iso(service.clock.now()),
            "allowed": allowed,
        }
    )


def _demo_clock(app: FastAPI, service: Service) -> None:
    @app.post("/admin/clock")
    async def clock(request: Request) -> Response:
        _principal(service, request, "administrator")
        body = await _json(request)
        async with service.lock:
            try:
                now = service.clock.advance(parse_duration(str(body.get("forward", ""))))
            except ValueError as error:
                raise ScimError(400, str(error), "invalidValue") from error
            service.storage.log(
                {
                    "kind": "lifecycle",
                    "event": "demo_clock_forward",
                    "actor": "administrator",
                    "reason": body.get("forward"),
                },
                now,
            )
        return JSONResponse(
            {"timestamp": iso(now), "offset_seconds": service.clock.offset.total_seconds()}
        )


# Audit log and OpenFGA ---------------------------------------------------------------------------


def _validate_toolcall(body: dict[str, Any]) -> dict[str, Any]:
    """The tool call record of the gateway: only known fields, with the right type.

    Raises:
        ScimError: `400 invalidValue` for another kind of record, an unknown or reserved field
            (the registry itself sets `timestamp`, `number`, `previous`, `hash`), or an invalid
            value.
    """
    if body.get("kind") != "toolcall":
        raise ScimError(400, "the gateway only writes records of kind toolcall", "invalidValue")
    unknown = sorted(set(body) - set(TOOLCALL_FIELDS))
    if unknown:
        raise ScimError(400, f"unknown fields in the tool call record: {unknown}", "invalidValue")
    if not isinstance(body.get("tool"), str) or not body["tool"]:
        raise ScimError(400, "tool is required", "invalidValue")
    for field_name in TOOLCALL_TEXT:
        if body.get(field_name) is not None and not isinstance(body[field_name], str):
            raise ScimError(400, f"{field_name} must be a string or null", "invalidValue")
    _require_checks(body.get("checks"), body.get("decision"))
    return body


def _require_checks(checks: Any, decision: Any) -> None:
    if (
        not isinstance(checks, dict)
        or set(checks) != set(STEPS)
        or any(outcome not in OUTCOMES for outcome in checks.values())
    ):
        raise ScimError(400, f"checks requires {STEPS} with one of {OUTCOMES}", "invalidValue")
    if decision not in ("allowed", "denied"):
        raise ScimError(400, "decision must be allowed or denied", "invalidValue")
    if decision == "allowed" and set(checks.values()) != {"ok"}:
        raise ScimError(400, "an allowed tool call requires ok for every step", "invalidValue")


async def _write_toolcall(service: Service, body: dict[str, Any]) -> Response:
    """Tool call record of the gateway; for `allowed` the final admission under the lock."""
    body = _validate_toolcall(body)
    async with service.lock:
        rejection = None
        if body["decision"] == "allowed":
            rejection = service.live_engine.verify_admission(body)
            if rejection is not None:
                body = {
                    **body,
                    "decision": "denied",
                    "reason": "state_changed",
                    "explanation": rejection,
                    "checks": {**body["checks"], "audit_log": "denied"},
                }
        record = service.storage.log(body, service.clock.now())
    return JSONResponse(record, status_code=409 if rejection else 201)


def _audit_log(app: FastAPI, service: Service) -> None:
    @app.get("/audit_log")
    async def read(request: Request) -> Response:
        _principal(service, request, "administrator", "gateway")
        return JSONResponse({"records": service.storage.audit_log()})

    @app.post("/audit_log")
    async def write(request: Request) -> Response:
        _principal(service, request, "gateway")
        return await _write_toolcall(service, await _json(request))

    @app.get("/openfga")
    async def openfga(request: Request) -> Response:
        _principal(service, request, "administrator", "gateway")
        async with service.lock:
            try:
                ids = await service.recover_fga()
            except FgaError as error:
                raise ScimError(503, str(error)) from error
        return JSONResponse({"store_id": ids.store_id, "model_id": ids.model_id})

    @app.get("/health")
    async def health() -> Response:
        ready = service.engine is not None and not service.storage.blocked
        return JSONResponse(
            {"status": "ok" if ready else "not ready", "audit_log": service.storage.blocked},
            status_code=200 if ready else 503,
        )


def create_app(service: Service) -> FastAPI:
    """Build the FastAPI app around a service (tests pass their own service)."""

    @asynccontextmanager
    async def lifetime(_: FastAPI) -> AsyncGenerator[None]:
        if service.engine is None:
            await service.start()
        yield

    app = FastAPI(title="agent-lifecycle registry", lifespan=lifetime)

    @app.exception_handler(ScimError)
    async def scim_error(_: Request, error: ScimError) -> Response:
        return JSONResponse(error.resource(), status_code=error.status, media_type=scim.MEDIA)

    @app.exception_handler(AuditLogError)
    async def audit_log_error(_: Request, error: AuditLogError) -> Response:
        return JSONResponse(
            ScimError(503, str(error)).resource(), status_code=503, media_type=scim.MEDIA
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, error: StarletteHTTPException) -> Response:
        # Unknown path or method under /scim/v2: a SCIM error resource there too (RFC 7644 3.12).
        if not request.url.path.startswith("/scim/v2"):
            return await http_exception_handler(request, error)
        return JSONResponse(
            ScimError(error.status_code, str(error.detail)).resource(),
            status_code=error.status_code,
            media_type=scim.MEDIA,
            headers=error.headers,
        )

    _not_supported(app)
    _discovery(app, service)
    _users(app, service)
    _groups(app, service)
    _admin(app, service)
    _audit_log(app, service)
    return app


def create_service(cfg: Settings | None = None) -> Service:
    """Service from the environment: preshared key, demo clock (`DEMO_CLOCK=1`) and model file."""
    cfg = cfg or Settings.from_environment()
    key = os.environ.get("OPENFGA_PRESHARED_KEY", "")
    if not key:
        raise SystemExit("OPENFGA_PRESHARED_KEY missing; `make` puts it in .env")
    model_path = Path(os.environ.get("OPENFGA_MODEL_PATH", "/app/openfga/model.json"))
    clock = Clock(demo_mode=os.environ.get("DEMO_CLOCK") == "1")
    base = os.environ.get("REGISTRY_BASE", cfg.registry_url)
    storage = Storage(cfg.db_path, cfg.anchor_path, base)
    return Service(cfg, clock, storage, key, json.loads(model_path.read_text(encoding="utf-8")))


def main() -> None:
    """Start the registry."""
    logging.basicConfig(level=logging.INFO)
    uvicorn.run(create_app(create_service()), host="0.0.0.0", port=8000, log_level="info")  # noqa: S104
