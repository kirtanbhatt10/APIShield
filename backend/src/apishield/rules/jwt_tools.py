"""Offline JWT inspection and safe tamper-token construction (no signing keys involved)."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


def _b64d(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def looks_like_jwt(token: str | None) -> bool:
    if not token or token.count(".") != 2:
        return False
    try:
        header = json.loads(_b64d(token.split(".")[0]))
        return isinstance(header, dict) and "alg" in header
    except (ValueError, UnicodeDecodeError):
        return False


@dataclass
class JwtInspection:
    header: dict[str, Any]
    claims: dict[str, Any]
    issues: list[tuple[str, str]] = field(default_factory=list)  # (severity, message)

    @property
    def algorithm(self) -> str:
        return str(self.header.get("alg", ""))

    def summary(self) -> dict[str, Any]:
        def ts(name: str) -> str | None:
            v = self.claims.get(name)
            if isinstance(v, (int, float)):
                return datetime.fromtimestamp(v, UTC).isoformat()
            return None

        aud = self.claims.get("aud")
        return {"alg": self.algorithm, "typ": self.header.get("typ"), "kid": self.header.get("kid"),
                "iss": self.claims.get("iss"), "aud": aud, "exp": ts("exp"), "nbf": ts("nbf"),
                "iat": ts("iat"), "claims": sorted(self.claims.keys())}


def inspect_jwt(token: str, now: datetime | None = None) -> JwtInspection:
    """Static inspection. This describes the *token*, not how the server validates it."""
    h, c, _sig = token.split(".")
    header = json.loads(_b64d(h))
    claims = json.loads(_b64d(c))
    if not isinstance(claims, dict):
        claims = {}
    result = JwtInspection(header, claims)
    now = now or datetime.now(UTC)
    alg = result.algorithm.lower()
    if alg == "none":
        result.issues.append(("high", "Token uses alg 'none' (unsigned)"))
    elif alg.startswith("hs"):
        result.issues.append(("info", "Symmetric HMAC algorithm: anyone who can verify tokens "
                                      "can also mint them; keep the secret long and private"))
    if "jku" in header or "x5u" in header:
        result.issues.append(("medium", "Header references a remote key URL (jku/x5u); servers "
                                        "must never fetch keys from token-supplied URLs"))
    exp = claims.get("exp")
    if exp is None:
        result.issues.append(("medium", "Token has no 'exp' claim (never expires)"))
    elif isinstance(exp, (int, float)):
        iat = claims.get("iat")
        start = iat if isinstance(iat, (int, float)) else now.timestamp()
        lifetime_h = (exp - start) / 3600
        if lifetime_h > 24:
            result.issues.append(("low", f"Long token lifetime (~{lifetime_h:.0f} hours)"))
        if exp < now.timestamp():
            result.issues.append(("info", "Supplied token is already expired"))
    if "aud" not in claims:
        result.issues.append(("low", "Token has no 'aud' (audience) claim"))
    if "iss" not in claims:
        result.issues.append(("low", "Token has no 'iss' (issuer) claim"))
    sensitive = [k for k in claims if k.lower() in ("password", "pwd", "secret", "ssn", "card")]
    if sensitive:
        result.issues.append(("medium", f"Sensitive data stored in readable claims: {sensitive}"))
    return result


def unsigned_variant(token: str) -> str:
    """Same claims, header ``alg: none`` and empty signature."""
    h, c, _ = token.split(".")
    header = json.loads(_b64d(h))
    header["alg"] = "none"
    return _b64e(json.dumps(header, separators=(",", ":")).encode()) + "." + c + "."


def tampered_signature(token: str) -> str:
    """Same header/claims with a corrupted signature."""
    h, c, sig = token.split(".")
    raw = bytearray(_b64d(sig) or b"\x00")
    raw[-1] ^= 0x01
    return f"{h}.{c}.{_b64e(bytes(raw))}"


def tampered_claims(token: str) -> str:
    """Modified payload (adds a harmless claim) with the original signature."""
    h, c, sig = token.split(".")
    claims = json.loads(_b64d(c))
    if isinstance(claims, dict):
        claims["apishield_probe"] = True
    return f"{h}.{_b64e(json.dumps(claims, separators=(',', ':')).encode())}.{sig}"
