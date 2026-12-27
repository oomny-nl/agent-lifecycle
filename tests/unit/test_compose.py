"""Structural network boundary in `compose.yaml`: the agent has no route to OpenFGA."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

COMPOSE = Path(__file__).resolve().parents[2] / "compose.yaml"


def _services() -> dict[str, Any]:
    return dict(yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"])


def test_compose_separates_agent_from_openfga() -> None:
    services = _services()
    assert services["openfga"]["networks"] == ["internal"]
    assert services["demo"]["networks"] == ["front"]
    assert "OPENFGA_PRESHARED_KEY" not in services["demo"].get("environment", {})
    assert "openfga" not in services["demo"].get("depends_on", {})
    # Only registry, gateway and tests share the internal network with OpenFGA.
    internal = {n for n, d in services.items() if "internal" in d.get("networks", [])}
    assert internal == {"openfga", "registry", "gateway", "tests"}
    assert "ports" not in services["openfga"]
