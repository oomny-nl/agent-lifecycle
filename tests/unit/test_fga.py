"""The OpenFGA adapter with the real SDK: every transport error becomes `FgaError` (fail closed)."""

from __future__ import annotations

import socket
from typing import Any

import aiohttp
import pytest

from lifecycle.fga import Fga, FgaError, FgaIds, Tuple, ensure_store
from tests.unit.conftest import FakeFga

IDS = FgaIds("01ARZ3NDEKTSV4RRFFQ69G5FAV", "01ARZ3NDEKTSV4RRFFQ69G5FAW")


def _closed_port() -> str:
    """URL of a port where nobody listens: the connection is refused."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return f"http://127.0.0.1:{port}"


async def test_refused_connection_becomes_fga_error() -> None:
    url = _closed_port()
    fga = Fga(url, "key", IDS)
    with pytest.raises(FgaError, match="check failed"):
        await fga.check("agent:a", "allowed", "tool:read_case")
    with pytest.raises(FgaError, match="read failed"):
        await fga.read("case:2026-0142")
    with pytest.raises(FgaError, match="read failed"):
        await fga.read_all()
    with pytest.raises(FgaError, match="write failed"):
        await fga.remove({Tuple("user:x", "member", "team:t")})
    with pytest.raises(FgaError, match="store or model"):
        await ensure_store(url, "key", "lifecycle", {})


@pytest.mark.parametrize(
    "error", [TimeoutError(), aiohttp.ServerTimeoutError(), aiohttp.ServerDisconnectedError()]
)
async def test_timeout_and_broken_connection_become_fga_error(
    monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    # The HTTP boundary of the SDK: aiohttp itself.
    async def fail(*_: Any, **__: Any) -> None:
        raise error

    monkeypatch.setattr(aiohttp.ClientSession, "_request", fail)
    with pytest.raises(FgaError, match="check failed"):
        await Fga("http://openfga.invalid", "key", IDS).check("agent:a", "allowed", "tool:x")


async def test_synchronization_above_maxtuplesperwrite_in_batches() -> None:
    fga = FakeFga()
    desired = {Tuple("user:x", "member", f"team:t{i:03}") for i in range(250)}
    assert await fga.synchronize_subject("user:x", "team", desired)
    assert fga.tuples == desired
    assert await fga.synchronize_subject("user:x", "team", set())
    assert fga.tuples == set()


async def test_new_condition_on_same_tuple_deletes_before_writing() -> None:
    # OpenFGA refuses the same key in the deletes and writes of one request.
    fga = FakeFga()
    fga.tuples = {Tuple("agent:a", "agent", "user:m", "2026-11-01T00:00:00.000Z")}
    new = {Tuple("agent:a", "agent", "user:m", "2027-01-01T00:00:00.000Z")}
    assert await fga.synchronize_subject("agent:a", "user", new)
    assert fga.tuples == new
