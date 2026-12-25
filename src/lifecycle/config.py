"""Settings from the environment, shared by registry, gateway, agent, admin CLI and demo."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass(frozen=True)
class Settings:
    """Configuration of the demo stack.

    Attributes:
        registry_url: Base URL of the SCIM registry as the containers reach it.
        gateway_url: Canonical URL of the MCP gateway; also the `aud` of agent assertions.
        openfga_url: HTTP API of OpenFGA.
        openfga_store: Name of the store; the registry creates and owns it.
        lab_secrets_dir: Directory with locally generated tokens and keys (never in git).
        db_path: SQLite file of the registry (SCIM resources, audit log) or of the gateway.
        anchor_path: Separate file (own volume) with the chain head of the audit log per record.
        max_skew: Maximum clock skew in seconds between agent and gateway.
        assertion_validity: Maximum lifetime of an agent assertion in seconds.
        default_review: Default duration (ISO 8601) of a confirmation.
        default_confirmation_window: Default time (ISO 8601) to confirm after "review required".
    """

    registry_url: str
    gateway_url: str
    openfga_url: str
    openfga_store: str
    lab_secrets_dir: Path
    db_path: Path
    anchor_path: Path
    max_skew: int = 5
    assertion_validity: int = 60
    default_review: str = "P90D"
    default_confirmation_window: str = "P14D"

    @property
    def scim_url(self) -> str:
        """Base of the SCIM endpoints."""
        return f"{self.registry_url}/scim/v2"

    @classmethod
    def from_environment(cls) -> Settings:
        """Read the settings from the environment; the defaults match the Compose stack."""
        return cls(
            registry_url=_env("REGISTRY_URL", "http://registry:8000").rstrip("/"),
            gateway_url=_env("GATEWAY_URL", "http://gateway:8000/mcp"),
            openfga_url=_env("OPENFGA_URL", "http://openfga:8080").rstrip("/"),
            openfga_store=_env("OPENFGA_STORE", "lindevoort"),
            lab_secrets_dir=Path(_env("LAB_SECRETS_DIR", "/lab_secrets")),
            db_path=Path(_env("DB_PATH", "/data/lifecycle.db")),
            anchor_path=Path(_env("ANCHOR_PATH", "/anchor/audit_log-anchor.log")),
            max_skew=int(_env("MAX_SKEW", "5")),
            assertion_validity=int(_env("ASSERTION_VALIDITY", "60")),
            default_review=_env("DEFAULT_REVIEW", "P90D"),
            default_confirmation_window=_env("DEFAULT_CONFIRMATION_WINDOW", "P14D"),
        )
