"""Agent assertion: a self-signed JWT (ES256) with which an agent identifies itself at the gateway.

Own profile, modelled on RFC 7523 section 2.2: `iss == sub == SCIM id`, `aud` = canonical URL of
the gateway, `iat`, `exp` (at most 60 s after `iat`) and a unique `jti`. The key comes from the SCIM
record of `sub` only; header references (`jku`, `x5u`, `x5c`, `kid`) are ignored.
"""

from __future__ import annotations

import base64
import json
import math
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from jwt.algorithms import ECAlgorithm

ALG = "ES256"
MAX_VALIDITY = 60
JTI_MIN, JTI_MAX = 16, 128
# A P-256 coordinate is 32 bytes (RFC 7518 section 6.2.1.2); base64url without padding: 43 chars.
_COORDINATE = re.compile(r"[A-Za-z0-9_-]{43}")


class AgentAssertionError(Exception):
    """Invalid assertion; `code` is the machine-readable reason."""

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason


@dataclass(frozen=True)
class KeyPair:
    """P-256 key pair of an agent."""

    private: ec.EllipticCurvePrivateKey

    @classmethod
    def new(cls) -> KeyPair:
        """Generate a new key pair."""
        return cls(ec.generate_private_key(ec.SECP256R1()))

    @classmethod
    def from_pem(cls, pem: bytes) -> KeyPair:
        """Load a private key from PEM."""
        key = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise TypeError("key is not an EC key")
        return cls(key)

    def pem(self) -> bytes:
        """Private key as PEM (PKCS#8, unencrypted; only for the demo volumes)."""
        return self.private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def public_jwk(self) -> str:
        """Public key as JWK JSON, as stored in the SCIM record."""
        jwk = json.loads(ECAlgorithm.to_jwk(self.private.public_key()))
        jwk["alg"] = ALG
        jwk["use"] = "sig"
        return json.dumps(jwk, sort_keys=True)

    def assertion(self, sub: str, aud: str, validity: int = MAX_VALIDITY) -> str:
        """Create an assertion for one request.

        Args:
            sub: SCIM id of the agent (also `iss`).
            aud: Canonical URL of the gateway.
            validity: Lifetime in seconds (at most 60).
        """
        now = int(time.time())
        claims = {
            "iss": sub,
            "sub": sub,
            "aud": aud,
            "iat": now,
            "exp": now + min(validity, MAX_VALIDITY),
            "jti": secrets.token_urlsafe(24),
        }
        return jwt.encode(claims, self.private, algorithm=ALG, headers={"typ": "JWT"})


def verify_jwk(text: str) -> dict[str, Any]:
    """Verify that a `publicKey` is a usable public P-256 JWK.

    The key is actually constructed (RFC 7518 section 6.2.1): `x` and `y` have to be canonical
    base64url strings of 32 bytes without padding (RFC 7515 section 2) and together form a point on
    the curve. PyJWT's decoder silently skips characters outside the alphabet and padding, so the
    form is checked exactly beforehand. `alg` and `use` are optional, but if present they have to be
    `ES256` and `sig`.

    Returns:
        The JWK as a dict.

    Raises:
        ValueError: For invalid JSON, another key type, another curve, a private part, unusable
            coordinates or conflicting metadata.
    """
    try:
        jwk = json.loads(text)
    except ValueError as error:
        raise ValueError(f"publicKey is not JSON: {error}") from error
    if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError("publicKey must be a JWK with kty EC and crv P-256")
    if "d" in jwk:
        raise ValueError("publicKey contains a private part (d)")
    if not all(_is_coordinate(jwk.get(c)) for c in ("x", "y")):
        raise ValueError("publicKey: x and y must be base64url strings of 32 bytes without padding")
    if jwk.get("alg", ALG) != ALG or jwk.get("use", "sig") != "sig":
        raise ValueError(f"publicKey is only usable with alg {ALG} and use sig")
    try:
        key = ECAlgorithm.from_jwk(jwk)
    except (jwt.InvalidKeyError, ValueError) as error:
        raise ValueError(f"publicKey is not a valid P-256 key: {error}") from error
    if not isinstance(key, EllipticCurvePublicKey):
        raise ValueError("publicKey is not a public key")
    return jwk


def _is_coordinate(value: Any) -> bool:
    """Is a value the only base64url form of 32 bytes without padding?"""
    if not isinstance(value, str) or not _COORDINATE.fullmatch(value):
        return False
    back = base64.urlsafe_b64encode(base64.urlsafe_b64decode(value + "="))
    return back.rstrip(b"=").decode() == value


def unverified_subject(token: str) -> str:
    """Read `sub` without verification, to look up the SCIM record.

    Raises:
        AgentAssertionError: If the token cannot be read or `iss` and `sub` are wrong.
    """
    try:
        header = jwt.get_unverified_header(token)
        claims = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError as error:
        raise AgentAssertionError("assertion_invalid", f"cannot read assertion: {error}") from error
    _verify_header(header)
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub or claims.get("iss") != sub:
        raise AgentAssertionError("assertion_invalid", "iss and sub must be present and equal")
    return sub


def _verify_header(header: dict[str, Any]) -> None:
    if header.get("alg") != ALG:
        raise AgentAssertionError("assertion_invalid", f"alg must be {ALG}")
    if header.get("typ") != "JWT":
        raise AgentAssertionError("assertion_invalid", "typ must be JWT")


def _instant(claims: dict[str, Any], name: str) -> float:
    """A `NumericDate` (RFC 7519 section 2): a finite JSON number.

    For `iat` and `exp` PyJWT also lets a numeric string or a boolean through; calculating with
    those would raise a `TypeError` instead of a logged denial. An integer outside the range of a
    float (`10**400`) raises an `OverflowError` on conversion and counts as infinite.
    """
    value = claims[name]
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise AgentAssertionError("assertion_invalid", f"{name} must be a number (NumericDate)")
    try:
        timestamp = float(value)
    except OverflowError:
        timestamp = math.inf
    if not math.isfinite(timestamp):
        raise AgentAssertionError(
            "assertion_invalid", f"{name} must be a finite number (NumericDate)"
        )
    return timestamp


def _verify_claims(claims: dict[str, Any], aud: str, max_skew: int) -> None:
    # PyJWT also accepts a list that contains `aud`; the profile requires exactly one URL.
    if not isinstance(claims["aud"], str) or claims["aud"] != aud:
        raise AgentAssertionError("assertion_invalid", "aud must be exactly the URL of the gateway")
    if claims["iss"] != claims["sub"]:
        raise AgentAssertionError("assertion_invalid", "iss and sub differ")
    iat, exp = _instant(claims, "iat"), _instant(claims, "exp")
    if iat > time.time() + max_skew:
        raise AgentAssertionError("assertion_invalid", "iat is in the future")
    duration = exp - iat
    if not 0 < duration <= MAX_VALIDITY:
        raise AgentAssertionError(
            "assertion_invalid", f"exp - iat must be between 1 and {MAX_VALIDITY} s"
        )


def verify_assertion(token: str, jwk: str, aud: str, max_skew: int) -> dict[str, Any]:
    """Verify an assertion against the key from the SCIM record.

    Args:
        token: Compact JWT from the Authorization header.
        jwk: `publicKey` from the SCIM record of `sub`.
        aud: Canonical URL of the gateway.
        max_skew: Permitted clock skew in seconds.

    Returns:
        The verified claims.

    Raises:
        AgentAssertionError: For any deviation from the profile.
    """
    try:
        _verify_header(jwt.get_unverified_header(token))
    except jwt.PyJWTError as error:
        raise AgentAssertionError("assertion_invalid", f"cannot read assertion: {error}") from error
    try:
        key = ECAlgorithm.from_jwk(jwk)
        if not isinstance(key, EllipticCurvePublicKey):
            raise AgentAssertionError("assertion_invalid", "publicKey is not a public key")
        claims = jwt.decode(
            token,
            key,
            algorithms=[ALG],
            audience=aud,
            leeway=max_skew,
            options={"require": ["iss", "sub", "aud", "iat", "exp", "jti"]},
        )
    except jwt.ExpiredSignatureError as error:
        raise AgentAssertionError("assertion_expired", "assertion has expired") from error
    except jwt.PyJWTError as error:
        raise AgentAssertionError("assertion_invalid", f"invalid assertion: {error}") from error
    except ValueError as error:
        raise AgentAssertionError("assertion_invalid", f"unusable key: {error}") from error
    _verify_claims(claims, aud, max_skew)
    jti = claims["jti"]
    if not isinstance(jti, str) or not JTI_MIN <= len(jti) <= JTI_MAX:
        raise AgentAssertionError(
            "assertion_invalid", f"jti must have {JTI_MIN} to {JTI_MAX} characters"
        )
    return claims
