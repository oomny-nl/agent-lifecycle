"""The demo agent cannot reach OpenFGA: no route and no preshared key.

`make integration` gives both containers the internal IP address of OpenFGA (`OPENFGA_IP`, from
`docker inspect`). The positive control runs in the container `tests` (networks `internal` and
`front`), where that address is reachable. The boundary test runs in the container `demo` (only
network `front`, `DEMO_NETWORK_TEST=1`): both the name and the address itself fail there, so the
boundary is more than a missing DNS name. The structural check of `compose.yaml` is in
`tests/unit/test_compose.py`.
"""

from __future__ import annotations

import os
import socket

import httpx2
import pytest

from lifecycle.config import Settings

pytestmark = pytest.mark.integration
IN_DEMO = os.environ.get("DEMO_NETWORK_TEST") == "1"
OPENFGA_PORT = 8080


def _openfga_ip() -> str:
    ip = os.environ.get("OPENFGA_IP", "")
    assert ip, "OPENFGA_IP is missing: start this test with make integration"
    return ip


def _connects(ip: str) -> bool:
    """Whether a TCP connection to OpenFGA at this address succeeds (timeout or no route: no)."""
    try:
        socket.create_connection((ip, OPENFGA_PORT), timeout=5).close()
    except OSError:
        return False
    return True


@pytest.mark.skipif(IN_DEMO, reason="positive control: runs in the tests container")
def test_openfga_ip_reachable_from_the_internal_network() -> None:
    ip = _openfga_ip()
    assert ip in {a[4][0] for a in socket.getaddrinfo("openfga", OPENFGA_PORT)}
    assert _connects(ip)


@pytest.mark.skipif(not IN_DEMO, reason="runs only in the demo container (make integration)")
def test_agent_cannot_reach_openfga() -> None:
    cfg = Settings.from_environment()
    assert "OPENFGA_PRESHARED_KEY" not in os.environ
    with pytest.raises(socket.gaierror):
        socket.getaddrinfo("openfga", OPENFGA_PORT)
    with pytest.raises(httpx2.ConnectError):
        httpx2.get(f"{cfg.openfga_url}/stores", timeout=5)
    # Also the address itself, without name resolution: no route from front to internal.
    assert not _connects(_openfga_ip())
    # The gateway itself is reachable: the boundary is OpenFGA, not the whole network.
    assert httpx2.post(cfg.gateway_url, json={}, timeout=5).status_code == 401
