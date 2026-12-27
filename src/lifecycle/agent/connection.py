"""MCP connection of the agent, with a fresh short-lived assertion per request (DESIGN section 4.4).

The agent knows its SCIM id and its private key and nothing else: no token for the registry, no
route to OpenFGA. Every HTTP request to the gateway carries its own ES256 assertion with a unique
`jti`; the gateway accepts each `jti` once.
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncGenerator, Generator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import httpx2
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

from lifecycle.assertion import KeyPair

_CODE = re.compile(r'error="([^"]*)"')
_REASON = re.compile(r'error_description="([^"]*)"')


@dataclass(frozen=True)
class Denial:
    """An HTTP denial by the gateway, from the `WWW-Authenticate` header.

    Attributes:
        status: HTTP status (401 or 403, 503 for an outage).
        code: Machine-readable reason (`missing_relationship`, `agent_deactivated`, ...).
        reason: Explanation.
    """

    status: int
    code: str
    reason: str

    @classmethod
    def from_reply(cls, reply: httpx2.Response) -> Denial:
        """Read code and explanation from the `WWW-Authenticate` challenge (the body streams)."""
        challenge = reply.headers.get("www-authenticate", "")
        code = _CODE.search(challenge)
        reason = _REASON.search(challenge)
        if code is None:
            return cls(reply.status_code, "unknown", "HTTP denial without explanation")
        return cls(reply.status_code, code.group(1), reason.group(1) if reason else "")


@dataclass
class AgentAuth(httpx2.Auth):
    """httpx2 authentication: puts a fresh assertion on every request as Bearer.

    Attributes:
        key_pair: Key pair of the agent.
        sub: SCIM id of the agent.
        aud: Canonical URL of the gateway.
        validity: Lifetime of the assertion in seconds.
    """

    key_pair: KeyPair
    sub: str
    aud: str
    validity: int = 60
    requires_request_body = True
    last_denial: Denial | None = field(default=None, init=False)
    last_method: str | None = field(default=None, init=False)

    def auth_flow(self, request: httpx2.Request) -> Generator[httpx2.Request, httpx2.Response]:
        """Add the assertion and remember a denial."""
        self.last_method = None
        if request.content:
            try:
                self.last_method = json.loads(request.content).get("method")
            except (ValueError, AttributeError):
                self.last_method = None
        request.headers["Authorization"] = (
            f"Bearer {self.key_pair.assertion(self.sub, self.aud, self.validity)}"
        )
        reply = yield request
        if reply.status_code >= 400:
            self.last_denial = Denial.from_reply(reply)


def is_denial(error: BaseException) -> bool:
    """Is a (possibly nested) exception an MCP error, such as a denied initialize?"""
    if isinstance(error, MCPError):
        return True
    if isinstance(error, BaseExceptionGroup):
        return error.subgroup(MCPError) is not None
    return False


@asynccontextmanager
async def connect(gateway_url: str, auth: AgentAuth) -> AsyncGenerator[Client]:
    """Open an MCP session with the gateway as this agent.

    `initialize` already goes through the checks on assertion and lifecycle; a denied agent does
    not even get a session. The denial is then in `auth.last_denial`.

    Args:
        gateway_url: Canonical URL of the gateway (connection and `aud`).
        auth: Authentication of the agent.
    """
    async with (
        httpx2.AsyncClient(auth=auth, timeout=30) as http,
        Client(streamable_http_client(gateway_url, http_client=http)) as client,
    ):
        yield client
