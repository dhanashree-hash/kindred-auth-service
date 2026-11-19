"""Password hashing and JWT utilities for the auth service."""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
from datetime import datetime, timedelta, timezone

import jwt

from . import config

logger = logging.getLogger("auth_service.security")

_N, _R, _P = 2**14, 8, 1


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            logger.error("Password verify failed: unsupported hash scheme=%s", scheme)
            return False
        candidate = hashlib.scrypt(
            password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p)
        )
        return hmac.compare_digest(candidate, bytes.fromhex(digest))
    except (ValueError, TypeError):
        logger.error("Password verify failed: stored hash is malformed")
        return False


# Compared against when the email is unknown so login timing doesn't reveal
# which emails exist.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def _now_utc() -> datetime:
    return datetime.now(tz=timezone.utc)


def create_access_token(user_id: int, session_version: int) -> str:
    """Short-lived token carrying user identity claims."""
    payload = {
        "sub": str(user_id),
        "sv": session_version,
        "type": "access",
        "iat": _now_utc(),
        "exp": _now_utc() + timedelta(seconds=config.ACCESS_TOKEN_EXPIRE_SECONDS),
    }
    return jwt.encode(payload, config.SECRET_KEY, algorithm=config.JWT_ALGORITHM)


def create_refresh_token(user_id: int, session_version: int) -> str:
    """Long-lived token used only to obtain a new access token."""
    payload = {
        "sub": str(user_id),
        "sv": session_version,
        "type": "refresh",
        "iat": _now_utc(),
        "exp": _now_utc() + timedelta(seconds=config.REFRESH_TOKEN_EXPIRE_SECONDS),
    }
    return jwt.encode(payload, config.SECRET_KEY, algorithm=config.JWT_ALGORITHM)


def decode_token(token: str) -> dict:
    """Decode and verify a JWT; raises jwt.PyJWTError on failure."""
    return jwt.decode(token, config.SECRET_KEY, algorithms=[config.JWT_ALGORITHM])
