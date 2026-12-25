"""Client of the gateway for the registry: read agents, write the audit log, OpenFGA ids."""

from __future__ import annotations

import json
import uuid
from typing import Any
from urllib.parse import quote

import httpx2

from lifecycle.registry.scim import URN_AGENT


class RegistryError(Exception):
    """The registry is unreachable or returned an unexpected error; the gateway fails closed."""


def _is_registry_id(text: str) -> bool:
    """Is `text` a SCIM id in the form the registry creates (`str(uuid.uuid4())`)?"""
    try:
        return str(uuid.UUID(text)) == text
    except ValueError:
        return False


class Registry:
    """HTTP client with the `gateway` token.

    Args:
        url: Base URL of the registry.
        token: The `gateway` token from the secrets directory.
    """

    def __init__(self, url: str, token: str) -> None:
        self._url = url.rstrip("/")
        self._http = httpx2.AsyncClient(
            base_url=self._url, headers={"Authorization": f"Bearer {token}"}, timeout=10
        )

    async def _get(self, path: str, **params: str) -> httpx2.Response:
        try:
            return await self._http.get(path, params=params or None)
        except httpx2.HTTPError as error:
            raise RegistryError(f"registry unreachable: {error}") from error

    async def fetch_agent(self, id_: str) -> dict[str, Any] | None:
        """The SCIM record of an agent with effective status, or None (unknown or not an agent).

        `id_` comes from an assertion that is not verified yet. Only the form the registry issues (a
        UUID in canonical spelling) leads to a request, as one encoded path segment.

        Raises:
            RegistryError: For an error of the registry or a record with another `id`.
        """
        if not _is_registry_id(id_):
            return None
        reply = await self._get(f"/scim/v2/Users/{quote(id_, safe='')}")
        if reply.status_code == 404:
            return None
        if reply.status_code != 200:
            raise RegistryError(f"registry returned {reply.status_code} on reading the agent")
        record = reply.json()
        if record.get("id") != id_:
            raise RegistryError(f"registry returned record {record.get('id')!r} for id {id_!r}")
        return record if URN_AGENT in record and record.get("userType") == "agent" else None

    async def team_id(self, name: str) -> str | None:
        """SCIM id of the group with this `displayName`, or None if that group does not exist.

        One filtered request, so independent of the number of groups and of pagination.
        `displayName` is unique and case-insensitive (RFC 7643 section 4.2, `uniqueness` server).

        Raises:
            RegistryError: For an error of the registry, or if it returns more than one group or a
                group with another name.
        """
        reply = await self._get(
            "/scim/v2/Groups",
            filter=f"displayName eq {json.dumps(name)}",
            excludedAttributes="members",
        )
        if reply.status_code != 200:
            raise RegistryError(f"registry returned {reply.status_code} on looking up {name!r}")
        found = reply.json().get("Resources", [])
        if not found:
            return None
        if len(found) > 1 or found[0].get("displayName", "").casefold() != name.casefold():
            raise RegistryError(f"registry returned no unique group for {name!r}")
        return str(found[0]["id"])

    async def openfga_ids(self) -> tuple[str, str]:
        """Store and model id; the registry restores store and model if they are missing."""
        reply = await self._get("/openfga")
        if reply.status_code != 200:
            raise RegistryError(f"registry returned {reply.status_code} on /openfga")
        ids = reply.json()
        return ids["store_id"], ids["model_id"]

    async def log(self, record: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Write a tool call record; (201, record) or (409, record as denied)."""
        try:
            reply = await self._http.post("/audit_log", json=record)
        except httpx2.HTTPError as error:
            raise RegistryError(f"audit log unreachable: {error}") from error
        if reply.status_code not in (201, 409):
            raise RegistryError(f"audit log returned {reply.status_code}: {reply.text[:200]}")
        return reply.status_code, reply.json()

    async def is_administrator(self, authorization: str) -> bool:
        """Is this token the administrator token? The registry decides."""
        try:
            reply = await self._http.get("/admin/agents", headers={"Authorization": authorization})
        except httpx2.HTTPError as error:
            raise RegistryError(f"registry unreachable: {error}") from error
        return reply.status_code == 200
