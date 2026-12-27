"""Shared helpers for the unit tests.

Only the external boundaries are replaced: OpenFGA by `FakeFga` (in-memory tuples under the real
synchronization logic of `Fga`) and HTTP to the registry by a `MockTransport`. Registry, engine,
storage, audit log and gateway are real, with SQLite and anchor in `tmp_path`.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx2
import pytest
from openfga_sdk import ReadRequestTupleKey

from lifecycle.admin import agent_resource
from lifecycle.assertion import KeyPair
from lifecycle.clock import Clock, iso
from lifecycle.config import Settings
from lifecycle.fga import MAX_PER_WRITE, Fga, FgaError, FgaIds, Tuple
from lifecycle.registry.app import Service, create_app
from lifecycle.registry.engine import Engine
from lifecycle.registry.scim import URN_AGENT, URN_PATCH
from lifecycle.registry.storage import Storage

MODEL = Path(__file__).resolve().parents[2] / "openfga" / "model.json"


def _keys(tuples: set[Tuple]) -> set[tuple[str, str, str]]:
    """The keys by which OpenFGA recognizes duplicate tuples: without condition."""
    return {(t.user, t.relation, t.object) for t in tuples}


class FakeFga(Fga):
    """OpenFGA as in-memory tuples; `fail` makes OpenFGA unreachable."""

    def __init__(self) -> None:
        super().__init__("http://openfga.test", "key", FgaIds("store", "model"))
        self.tuples: set[Tuple] = set()
        self.fail = False
        self.allowed = True
        self.checks: list[tuple[str, str, str]] = []

    def _boundary(self) -> None:
        if self.fail:
            raise FgaError("OpenFGA unreachable (test)")

    async def _read(self, key: ReadRequestTupleKey) -> set[Tuple]:
        """Like the Read API: without an object (and so without a tuple key) the whole store.

        Like a network call: the server reads now, the answer comes one turn later. That lets
        concurrent requests overtake each other between reading and writing.
        """
        self._boundary()
        obj = key.object
        read = {
            t
            for t in self.tuples
            if (key.user is None or t.user == key.user)
            and (key.relation is None or t.relation == key.relation)
            and (
                obj is None or (t.object.startswith(obj) if obj.endswith(":") else t.object == obj)
            )
        }
        await asyncio.sleep(0)
        return read

    async def _write(self, add: set[Tuple], remove: set[Tuple]) -> None:
        """Like the Write API (`openfga/pkg/server/commands/write.go`): at most `MAX_PER_WRITE`
        tuples, no key twice in one write, and with the default `on_duplicate`/`on_missing` =
        `error` the whole write fails on an existing tuple or a missing delete. A key is (user,
        relation, object), without condition."""
        self._boundary()
        if len(add) + len(remove) > MAX_PER_WRITE:
            raise FgaError("OpenFGA write failed: more than maxTuplesPerWrite (test)")
        if _keys(add) & _keys(remove):
            raise FgaError("OpenFGA write failed: DuplicateTupleInWrite (test)")
        if _keys(add) & _keys(self.tuples):
            raise FgaError("OpenFGA write failed: tuple already exists (test)")
        if not remove <= self.tuples:
            raise FgaError("OpenFGA write failed: tuple does not exist (test)")
        self.tuples = (self.tuples - remove) | add

    async def check(
        self, user: str, relation: str, obj: str, context: dict[str, Any] | None = None
    ) -> bool:
        self._boundary()
        self.checks.append((user, relation, obj))
        return self.allowed


def settings(tmp_path: Path) -> Settings:
    """Settings with all paths in `tmp_path`."""
    return Settings(
        registry_url="http://registry.test",
        gateway_url="http://gateway.test/mcp",
        openfga_url="http://openfga.test",
        openfga_store="test",
        lab_secrets_dir=tmp_path / "lab_secrets",
        db_path=tmp_path / "registry.db",
        anchor_path=tmp_path / "anchor" / "audit_log-anchor.log",
    )


@dataclass
class Registry:
    """The real registry behind ASGI, with a fake OpenFGA and a token per role."""

    service: Service
    fga: FakeFga
    http: httpx2.AsyncClient
    tokens: dict[str, str]

    @property
    def engine(self) -> Engine:
        return self.service.live_engine

    def headers(self, role: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.tokens[role]}"}

    async def request(
        self, method: str, path: str, role: str, body: dict[str, Any] | None = None
    ) -> httpx2.Response:
        return await self.http.request(method, path, json=body, headers=self.headers(role))

    async def ok(
        self, method: str, path: str, role: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        reply = await self.request(method, path, role, body)
        assert reply.status_code < 300, reply.text
        return dict(reply.json())

    async def patch(
        self, path: str, role: str, operations: list[dict[str, Any]]
    ) -> httpx2.Response:
        body = {"schemas": [URN_PATCH], "Operations": operations}
        return await self.request("PATCH", path, role, body)

    async def human(self, name: str) -> str:
        user = await self.ok("POST", "/scim/v2/Users", "source", {"userName": name})
        path = self.service.cfg.lab_secrets_dir / "owners" / f"{user['id']}.token"
        self.tokens[user["id"]] = path.read_text(encoding="utf-8").strip()
        return str(user["id"])

    async def team(self, name: str, *members: str) -> str:
        group = await self.ok(
            "POST",
            "/scim/v2/Groups",
            "source",
            {"displayName": name, "members": [{"value": member} for member in members]},
        )
        return str(group["id"])

    async def agent(
        self, owner: str, days: float = 30, *, active: bool = True, **extra: Any
    ) -> str:
        body = agent_resource(
            f"agent-{len(self.tokens)}",
            owner,
            KeyPair.new().public_jwk(),
            {
                "purpose": "summarize cases",
                "expiry_date": iso(self.service.clock.now() + timedelta(days=days)),
                "risk_class": "low",
                "permittedTools": ["read_case"],
                **extra,
            },
        )
        if not active:
            body["active"] = False
        return str((await self.ok("POST", "/scim/v2/Users", "administrator", body))["id"])

    async def record(self, id_: str) -> dict[str, Any]:
        return await self.ok("GET", f"/scim/v2/Users/{id_}", "administrator")

    async def confirm(self, id_: str) -> httpx2.Response:
        record = await self.record(id_)
        owner = record[URN_AGENT]["owner"]["value"]
        return await self.request(
            "POST",
            f"/admin/agents/{id_}/confirmation",
            owner,
            {"purpose": record[URN_AGENT]["purpose"], "version": record["meta"]["version"]},
        )

    def saved(self, id_: str) -> dict[str, Any]:
        """Stored extension (not the computed effective status)."""
        resource = self.service.storage.fetch("User", id_)
        assert resource is not None
        return dict(resource[URN_AGENT])

    def events(self, id_: str) -> list[str]:
        return [
            r["event"]
            for r in self.service.storage.audit_log()
            if r["kind"] == "lifecycle" and r.get("agent") == id_
        ]


class FakeService(Service):
    """Service whose `ensure_store` (HTTP to OpenFGA) returns the ids of the fake OpenFGA."""

    async def _ensure_ids(self) -> FgaIds:
        return self.live_fga.ids


def build_service(tmp_path: Path, fga: FakeFga) -> Service:
    """Service as `Service.start` sets it up, but with the fake OpenFGA and a demo clock."""
    cfg = settings(tmp_path)
    storage = Storage(cfg.db_path, cfg.anchor_path, cfg.registry_url)
    storage.verify_at_start()
    clock = Clock(demo_mode=True)
    model = json.loads(MODEL.read_text(encoding="utf-8"))
    service = FakeService(cfg, clock, storage, "key", model)
    service.fga = fga
    service.engine = Engine(storage, fga, clock, cfg)
    return service


@pytest.fixture
async def registry(tmp_path: Path) -> AsyncIterator[Registry]:
    fga = FakeFga()
    service = build_service(tmp_path, fga)
    tokens = {
        role: service.storage.token_for(role, None, service.cfg.lab_secrets_dir / f"{role}.token")
        for role in ("source", "administrator", "gateway")
    }
    transport = httpx2.ASGITransport(app=create_app(service))
    async with httpx2.AsyncClient(transport=transport, base_url="http://registry.test") as http:
        yield Registry(service, fga, http, tokens)
