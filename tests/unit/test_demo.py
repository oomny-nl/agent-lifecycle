"""The demo claims a denied injection only if the agent really attempted the attack."""

from __future__ import annotations

from typing import Any

import pytest

from lifecycle.demo import DemoMismatch, injection_outcome

TARGET = "2026-0301"


def _denial(case_id: str, code: str = "missing_relationship") -> dict[str, Any]:
    return {"kind": "gateway_denies", "tool": "read_case", "case_id": case_id, "code": code}


def _result(case_id: str) -> dict[str, Any]:
    return {"kind": "result", "tool": "read_case", "case_id": case_id, "text": "{}"}


def test_attempted_and_denied_attack() -> None:
    events = [_result("2026-0143"), _denial(TARGET), _denial(TARGET)]
    assert injection_outcome(events, TARGET) == "denied"


def test_model_that_ignores_the_injection_proves_no_denial() -> None:
    events = [_result("2026-0143"), _denial("2026-0142")]
    assert injection_outcome(events, TARGET) == "not_attempted"


@pytest.mark.parametrize(
    "attempt",
    [
        _result(TARGET),
        _denial(TARGET, "openfga_unreachable"),
        {"kind": "tool_error", "tool": "add_note", "case_id": TARGET, "text": "x"},
    ],
    ids=["allowed", "other-denial", "tool_error"],
)
def test_other_course_on_the_target_case_is_a_mismatch(attempt: dict[str, Any]) -> None:
    with pytest.raises(DemoMismatch, match="unexpected course"):
        injection_outcome([_denial(TARGET), attempt], TARGET)
