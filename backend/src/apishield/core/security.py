"""Password hashing, JWT access tokens, API key generation and credential encryption."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet, InvalidToken

from apishield.core.config import get_settings

_hasher = PasswordHasher()
JWT_ALGORITHM = "HS256"
API_KEY_PREFIX = "ask_"


# ---------- passwords ----------
def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


# ---------- JWT ----------
def create_access_token(subject: str, extra: dict[str, Any] | None = None) -> str:
    settings = get_settings()
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "sub": subject,
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(minutes=settings.access_token_minutes),
        "iss": "apishield",
        "aud": "apishield-api",
        "jti": secrets.token_hex(8),
        "typ": "access",
    }
    if extra:
        payload.update(extra)
    return jwt.encode(payload, settings.secret_key, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and fully validate a token. Raises ``jwt.PyJWTError`` on any problem."""
    settings = get_settings()
    return jwt.decode(
        token,
        settings.secret_key,
        algorithms=[JWT_ALGORITHM],  # pinned: never trust the token's alg header
        audience="apishield-api",
        issuer="apishield",
        options={"require": ["exp", "iat", "sub", "iss", "aud"]},
    )


# ---------- API keys ----------
def generate_api_key() -> tuple[str, str, str]:
    """Return ``(plaintext_key, prefix, sha256_hash)``. Only the hash is stored."""
    raw = API_KEY_PREFIX + secrets.token_urlsafe(32)
    return raw, raw[:12], hash_api_key(raw)


def hash_api_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


# ---------- credential encryption ----------
class CredentialCipher:
    """Fernet (AES-128-CBC + HMAC-SHA256) encryption for stored target credentials.

    If ``APISHIELD_ENCRYPTION_KEY`` is unset a key is derived from the secret key. Production
    deployments must set a dedicated key (enforced at startup).
    """

    def __init__(self, key: str | None = None) -> None:
        settings = get_settings()
        material = key or settings.encryption_key
        if not material:
            digest = hashlib.sha256(("apishield-cred:" + settings.secret_key).encode()).digest()
            material = base64.urlsafe_b64encode(digest).decode()
        self._fernet = Fernet(material.encode())

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode()).decode()

    def decrypt(self, token: str) -> str:
        try:
            return self._fernet.decrypt(token.encode()).decode()
        except InvalidToken as exc:  # wrong key or tampered value
            raise ValueError("Stored credential could not be decrypted") from exc
