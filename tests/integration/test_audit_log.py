"""Hash chain and anchor of the audit log against the real chain (ASI10)."""

from __future__ import annotations

import pytest

from lifecycle.admin import verify_audit_log
from tests.integration.conftest import CONFIG, Chain

pytestmark = pytest.mark.integration

CASE_ID = "2026-0142"


def test_chain_and_anchor_intact(chain: Chain) -> None:
    agent = chain.active_agent()
    assert chain.toolcall(agent, "read_case", CASE_ID).status == 200
    records = chain.admin.audit_log()
    check = verify_audit_log(records, CONFIG.anchor_path)
    assert (check.intact, check.reason, check.not_anchored) == (True, "intact", 0)
    kinds = {r["kind"] for r in records}
    assert {"scim", "lifecycle", "toolcall"} <= kinds
