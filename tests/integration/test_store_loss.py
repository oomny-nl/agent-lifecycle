"""Loss of the OpenFGA store through a restart of the in-memory datastore (ASI08).

Two phases, which `make integration` runs around a `docker compose restart openfga`:

- `STORE_LOSS_PHASE=before`: an active agent makes a tool call; id, key and store id go to the
  volume `/trial` (only in the test container).
- `STORE_LOSS_PHASE=after`: the first tool call after the restart has to succeed without manual
  action.

A `DELETE /stores/{id}` is not a good simulation: OpenFGA soft-deletes and keeps answering checks on
the old store id (measured with v1.22.0), so nobody notices the loss.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from lifecycle.assertion import KeyPair
from tests.integration.conftest import Chain, ProvisionedAgent

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.environ.get("STORE_LOSS_PHASE") not in {"before", "after"},
        reason="runs only in the store loss phases of make integration",
    ),
]

CASE_ID = "2026-0142"
STATE = Path("/trial/store_loss.json")


def test_store_loss_preparation(chain: Chain) -> None:
    if os.environ["STORE_LOSS_PHASE"] != "before":
        pytest.skip("only in phase before")
    agent = chain.active_agent()
    assert chain.toolcall(agent, "read_case", CASE_ID).status == 200
    STATE.write_text(
        json.dumps(
            {
                "id": agent.id,
                "name": agent.name,
                "owner": agent.owner,
                "pem": agent.pair.pem().decode(),
                "store_id": chain.admin.openfga()["store_id"],
            }
        ),
        encoding="utf-8",
    )


def test_openfga_store_loss_restored(chain: Chain) -> None:
    if os.environ["STORE_LOSS_PHASE"] != "after":
        pytest.skip("only in phase after")
    state = json.loads(STATE.read_text(encoding="utf-8"))
    pair = KeyPair.from_pem(state["pem"].encode())
    agent = ProvisionedAgent(state["id"], state["name"], state["owner"], pair)
    # First contact with OpenFGA after the restart: the gateway gets `store_id_not_found`, asks the
    # registry for the ids (which creates store and model again and rebuilds its tuples) and writes
    # its case relationships again.
    reply = chain.toolcall(agent, "read_case", CASE_ID)
    assert reply.status == 200, reply.text
    assert chain.admin.openfga()["store_id"] != state["store_id"]
    assert chain.admin.relationship_check(agent.id, CASE_ID)["allowed"] is True
    record = chain.tool_records(agent)[-1]
    assert (record["decision"], record["checks"]["relationship"]) == ("allowed", "ok")
