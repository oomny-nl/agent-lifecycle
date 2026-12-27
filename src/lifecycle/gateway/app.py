"""The gateway: MCP server (streamable HTTP) behind an ASGI middleware that checks every tool call.

Tools: `read_case(case_id)` and `add_note(case_id, text)`. Recording a decision is not a tool: that
stays a human action. `GET /cases/{case_id}/notes` (administrator token) serves the check on side
effects in demo and tests.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

import uvicorn
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from lifecycle.clock import iso
from lifecycle.config import Settings
from lifecycle.fga import Fga, FgaError, FgaIds
from lifecycle.gateway.access import Access, Agent, Decision
from lifecycle.gateway.case_data import CASES
from lifecycle.gateway.registry import Registry, RegistryError
from lifecycle.gateway.storage import GatewayStorage

log = logging.getLogger("gateway")
MAX_BODY = 64 * 1024


class TooLarge(Exception):
    """Request larger than MAX_BODY."""


async def _read_body(receive: Receive) -> bytes:
    parts: list[bytes] = []
    size = 0
    while True:
        message = await receive()
        part = message.get("body", b"")
        size += len(part)
        if size > MAX_BODY:
            raise TooLarge
        parts.append(part)
        if not message.get("more_body"):
            return b"".join(parts)


def tool_call(body: bytes) -> tuple[str | None, str | None]:
    """Tool name and case from a JSON-RPC `tools/call`, else (None, None)."""
    try:
        request = json.loads(body)
    except ValueError:
        return None, None
    if not isinstance(request, dict) or request.get("method") != "tools/call":
        return None, None
    params = request.get("params")
    if not isinstance(params, dict):
        return "(invalid)", None
    arguments = params.get("arguments")
    case_id = arguments.get("case_id") if isinstance(arguments, dict) else None
    return str(params.get("name")), str(case_id) if case_id else None


Starter = Callable[[], Awaitable[None]]


class Gateway:
    """ASGI middleware that guards `/mcp` with the five checks.

    Args:
        app: The MCP app.
        access: The checks.
        start: Coroutine that runs at `lifespan.startup` (fetch ids, synchronize cases); that way
            all asynchronous state uses the event loop of the server.
    """

    def __init__(self, app: ASGIApp, access: Access, start: Starter | None = None) -> None:
        self.app = app
        self.access = access
        self._start = start

    async def _lifespan(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def on_startup() -> Message:
            message = await receive()
            if message["type"] == "lifespan.startup" and self._start is not None:
                await self._start()
            return message

        await self.app(scope, on_startup, send)

    @staticmethod
    async def _deny(send: Send, decision: Decision) -> None:
        error = decision.error
        if error is None:
            raise RuntimeError("denial without an error")
        reason = error.reason.replace('"', "'")
        header = f'Bearer error="{error.code}", error_description="{reason}"'
        body = json.dumps(
            {"error": error.code, "error_description": error.reason, "step": error.step}
        ).encode()
        await send(
            {
                "type": "http.response.start",
                "status": error.status,
                "headers": [
                    (b"www-authenticate", header.encode()),
                    (b"content-type", b"application/json"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Process an ASGI request."""
        if scope["type"] == "lifespan":
            await self._lifespan(scope, receive, send)
            return
        if scope["type"] != "http" or not scope["path"].startswith("/mcp"):
            await self.app(scope, receive, send)
            return
        headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
        try:
            body = await _read_body(receive)
        except TooLarge:
            await send({"type": "http.response.start", "status": 413, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        tool, case_id = tool_call(body)
        decision = await self.access.verify(headers.get("authorization", ""), tool, case_id)
        if not decision.allowed:
            await self._deny(send, decision)
            return
        scope.setdefault("state", {})["agent"] = decision.agent
        sent = False

        async def replay() -> Message:
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)


def _agent(ctx: Context) -> Agent:
    request = ctx.request_context.request
    if request is None:
        raise ToolError("tool call without an HTTP request; only streamable HTTP is allowed")
    return request.scope["state"]["agent"]


def create_mcp(storage: GatewayStorage, registry: Registry) -> MCPServer:
    """Build the MCP server with the two tools and the admin routes."""
    mcp = MCPServer(
        "cases-lindevoort",
        instructions=(
            "Cases of the fictional municipality of Lindevoort; the gateway checks every tool call."
        ),
    )

    @mcp.tool(description="Read a case, including documents, attachments and notes.")
    async def read_case(case_id: str, ctx: Context) -> str:
        _agent(ctx)
        content = {**CASES[case_id], "notes": storage.notes(case_id)}
        return json.dumps(content, ensure_ascii=False, indent=2)

    @mcp.tool(description="Add a draft note to a case.")
    async def add_note(case_id: str, text: str, ctx: Context) -> str:
        agent = _agent(ctx)
        number = storage.add_note(
            case_id,
            text,
            {"id": agent.id, "name": agent.name, "owner_name": agent.owner_name},
            iso(datetime.now(UTC)),
        )
        return f"Note {number} added to {case_id} (draft, by {agent.name})"

    @mcp.custom_route("/cases/{case_id}/notes", methods=["GET"])
    async def notes(request: Request) -> Response:
        try:
            administrator = await registry.is_administrator(
                request.headers.get("authorization", "")
            )
        except RegistryError as error:
            return JSONResponse({"error": str(error)}, status_code=503)
        if not administrator:
            return JSONResponse({"error": "administrator token required"}, status_code=403)
        case_id = request.path_params["case_id"]
        if case_id not in CASES:
            return JSONResponse({"error": "case unknown"}, status_code=404)
        return JSONResponse({"case_id": case_id, "notes": storage.notes(case_id)})

    @mcp.custom_route("/health", methods=["GET"])
    async def health(_: Request) -> Response:
        return JSONResponse({"status": "ok"})

    return mcp


def create_app(
    access: Access, storage: GatewayStorage, registry: Registry, start: Starter | None = None
) -> Gateway:
    """The complete ASGI app: MCP plus routes, behind the gateway."""
    mcp = create_mcp(storage, registry)
    app = mcp.streamable_http_app(stateless_http=True, json_response=True, host="0.0.0.0")  # noqa: S104
    return Gateway(app, access, start)


def create_access(cfg: Settings, api_token: str) -> tuple[Access, GatewayStorage, Registry]:
    """Build the checks from the environment; the ids come from the registry at start."""
    token = (cfg.lab_secrets_dir / "gateway.token").read_text(encoding="utf-8").strip()
    registry = Registry(cfg.registry_url, token)
    fga = Fga(cfg.openfga_url, api_token, FgaIds("", ""))
    storage = GatewayStorage(cfg.db_path)
    return Access(cfg, registry, fga, storage), storage, registry


async def start_access(access: Access, attempts: int = 30) -> None:
    """Get store and model id from the registry and write `case#team`; waits for the registry."""
    for attempt in range(attempts):
        try:
            await access.recover()
            return
        except (RegistryError, FgaError) as error:
            if attempt == attempts - 1:
                raise
            log.warning("registry or OpenFGA not ready yet (%s); retrying in 2 s", error)
            await asyncio.sleep(2)


def main() -> None:
    """Start the gateway (on port 8000 in the container)."""
    logging.basicConfig(level=logging.INFO)
    cfg = Settings.from_environment()
    key = os.environ.get("OPENFGA_PRESHARED_KEY", "")
    if not key:
        raise SystemExit("OPENFGA_PRESHARED_KEY missing; `make` puts it in .env")
    access, storage, registry = create_access(cfg, key)

    async def start() -> None:
        await start_access(access)

    app = create_app(access, storage, registry, start)
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="info")  # noqa: S104


__all__ = [
    "Gateway",
    "create_access",
    "create_app",
    "create_mcp",
    "main",
    "start_access",
    "tool_call",
]
