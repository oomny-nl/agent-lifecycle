"""Clients for the registry: SCIM provisioning (source, administrator) and the admin API.

The admin CLI and the demo use the same functions (DESIGN section 4.7). Everything is synchronous:
the administrator and HR are people with a terminal, not agents.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx2

from lifecycle.audit_log import ChainCheck, read_anchor, verify_against_anchor
from lifecycle.registry.scim import MEDIA, URN_AGENT, URN_PATCH

TIMEOUT = 30


class AdminError(Exception):
    """The registry rejected a request or is unreachable.

    Attributes:
        status: HTTP status (0 for a connection error).
        detail: Text from the registry.
    """

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(f"HTTP {status}: {detail}" if status else detail)
        self.status, self.detail = status, detail


def _verify(reply: httpx2.Response) -> dict[str, Any]:
    if reply.status_code >= 400:
        try:
            body = reply.json()
        except ValueError:
            body = {}
        raise AdminError(reply.status_code, str(body.get("detail") or reply.text))
    if reply.status_code == 204 or not reply.content:
        return {}
    return dict(reply.json())


def read_token(path: Path) -> str:
    """Read a token from the secrets directory.

    Raises:
        AdminError: If the file is missing (the registry creates it on first start).
    """
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError as error:
        raise AdminError(0, f"cannot read token {path}: {error}") from error


class Scim:
    """SCIM client for one principal (source or administrator).

    Args:
        scim_url: Base of the SCIM endpoints (`.../scim/v2`).
        token: Bearer token of the principal.
    """

    def __init__(self, scim_url: str, token: str) -> None:
        self._http = httpx2.Client(
            base_url=scim_url,
            headers={"Authorization": f"Bearer {token}", "Accept": MEDIA},
            timeout=TIMEOUT,
        )

    def create(self, kind: str, body: dict[str, Any]) -> dict[str, Any]:
        """`POST /Users` or `POST /Groups`."""
        return _verify(self._http.post(f"/{kind}", json=body))

    def fetch(self, kind: str, id_: str) -> dict[str, Any]:
        """`GET /{kind}/{id}`."""
        return _verify(self._http.get(f"/{kind}/{id_}"))

    def all(self, kind: str) -> list[dict[str, Any]]:
        """`GET /{kind}`; returns all resources (first page of 200)."""
        entries = _verify(self._http.get(f"/{kind}", params={"count": 200}))
        return list(entries.get("Resources", []))

    def search(self, kind: str, filter_: str) -> list[dict[str, Any]]:
        """`GET /{kind}?filter=...`; returns the resources."""
        entries = _verify(self._http.get(f"/{kind}", params={"filter": filter_}))
        return list(entries.get("Resources", []))

    def patch(self, kind: str, id_: str, operations: list[dict[str, Any]]) -> dict[str, Any]:
        """`PATCH /{kind}/{id}` with a PatchOp."""
        body = {"schemas": [URN_PATCH], "Operations": operations}
        return _verify(self._http.patch(f"/{kind}/{id_}", json=body))

    def replace(self, kind: str, id_: str, body: dict[str, Any]) -> dict[str, Any]:
        """`PUT /{kind}/{id}`."""
        return _verify(self._http.put(f"/{kind}/{id_}", json=body))

    def remove(self, kind: str, id_: str) -> None:
        """`DELETE /{kind}/{id}`."""
        _verify(self._http.delete(f"/{kind}/{id_}"))


def agent_resource(
    name: str, owner_id: str, public_jwk: str, extension: dict[str, Any]
) -> dict[str, Any]:
    """Build the SCIM record of an agent for `POST /Users` by the administrator.

    Args:
        name: `userName` (also `displayName`).
        owner_id: SCIM id of the human owner.
        public_jwk: Public key as JWK JSON.
        extension: Other extension attributes (`purpose`, `expiry_date`, `risk_class`,
            `permittedTools`, optionally the periods).
    """
    return {
        "userName": name,
        "displayName": name,
        "userType": "agent",
        URN_AGENT: {
            "owner": {"value": owner_id},
            "publicKey": public_jwk,
            **extension,
        },
    }


class Admin:
    """Client for the admin API with the administrator token.

    Args:
        registry_url: Base URL of the registry.
        token: Administrator token.
    """

    def __init__(self, registry_url: str, token: str) -> None:
        self._base = registry_url
        self._http = httpx2.Client(
            base_url=registry_url, headers={"Authorization": f"Bearer {token}"}, timeout=TIMEOUT
        )

    def overview(self) -> dict[str, Any]:
        """`GET /admin/agents`: registry time and one entry per agent."""
        return _verify(self._http.get("/admin/agents"))

    def agent(self, name: str) -> dict[str, Any]:
        """The overview entry of one agent, by `userName`.

        Raises:
            AdminError: If the agent does not exist.
        """
        for entry in self.overview()["agents"]:
            if entry["agent"] == name:
                return entry
        raise AdminError(404, f"agent {name!r} is not in the registry")

    def check(self) -> dict[str, Any]:
        """`POST /admin/check`: persists the statuses and rebuilds the tuples."""
        return _verify(self._http.post("/admin/check"))

    def relationship_check(
        self, agent_id: str, case_id: str, relationship: str = "read"
    ) -> dict[str, Any]:
        """`GET /admin/agents/{id}/relationship_check`: asks OpenFGA directly, not the gateway."""
        return _verify(
            self._http.get(
                f"/admin/agents/{agent_id}/relationship_check",
                params={"case_id": case_id, "relationship": relationship},
            )
        )

    def audit_log(self) -> list[dict[str, Any]]:
        """`GET /audit_log`: all records."""
        return list(_verify(self._http.get("/audit_log"))["records"])

    def clock(self, forward: str) -> dict[str, Any]:
        """`POST /admin/clock` (only with `DEMO_CLOCK=1`)."""
        return _verify(self._http.post("/admin/clock", json={"forward": forward}))

    def openfga(self) -> dict[str, Any]:
        """`GET /openfga`: store and model id (restores them if needed)."""
        return _verify(self._http.get("/openfga"))

    def confirm(
        self, agent_id: str, owner_token: str, purpose: str, version: str
    ) -> dict[str, Any]:
        """`POST /admin/agents/{id}/confirmation` with the owner's token."""
        reply = httpx2.post(
            f"{self._base}/admin/agents/{agent_id}/confirmation",
            headers={"Authorization": f"Bearer {owner_token}"},
            json={"purpose": purpose, "version": version},
            timeout=TIMEOUT,
        )
        return _verify(reply)


def verify_audit_log(records: list[dict[str, Any]], anchor_path: Path) -> ChainCheck:
    """Verify the chain from `GET /audit_log` against the anchor file."""
    return verify_against_anchor(records, read_anchor(anchor_path))
