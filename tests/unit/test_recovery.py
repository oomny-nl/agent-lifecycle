"""Recovery of the registry: a partial OpenFGA rebuild and the demo clock after a restart."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from lifecycle.clock import Clock
from lifecycle.fga import FgaIds
from lifecycle.registry.app import demo_clock_offset
from lifecycle.registry.storage import Storage
from tests.unit.conftest import Registry, settings


async def test_partial_rebuild_is_resumed(
    registry: Registry, monkeypatch: pytest.MonkeyPatch
) -> None:
    owner = await registry.human("sanne")
    await registry.team("work", owner)
    agent = await registry.agent(owner)
    assert (await registry.confirm(agent)).status_code == 200
    # Store loss: new ids, an empty store, and the first rebuild fails halfway.
    registry.fga.tuples.clear()

    async def new_ids() -> FgaIds:
        return FgaIds("store-2", "model-2")

    monkeypatch.setattr(registry.service, "_ensure_ids", new_ids)
    registry.fga.fail = True
    assert (await registry.request("GET", "/openfga", "gateway")).status_code == 503
    registry.fga.fail = False
    # The same ids as in the failed attempt: the rebuild still has to run.
    assert (await registry.request("GET", "/openfga", "gateway")).status_code == 200
    assert any(t.user == f"agent:{agent}" for t in registry.fga.tuples)
    assert not registry.service.rebuild_pending


async def test_demo_clock_survives_restart(registry: Registry, tmp_path: Path) -> None:
    for step in ("P31D", "P60D"):
        reply = await registry.request("POST", "/admin/clock", "administrator", {"forward": step})
        assert reply.status_code == 200, reply.text
    cfg = settings(tmp_path)
    restart = Storage(cfg.db_path, cfg.anchor_path, cfg.registry_url)
    restart.verify_at_start()
    clock = Clock(demo_mode=True)
    clock.restore(demo_clock_offset(restart.audit_log()))
    assert clock.offset == timedelta(days=91)
    with pytest.raises(PermissionError, match="DEMO_CLOCK"):
        Clock(demo_mode=False).restore(clock.offset)
