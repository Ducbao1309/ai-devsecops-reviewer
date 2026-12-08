"""Stateless HMAC-signed session token utilities for GitHub OAuth & Demo Login."""

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass

from fastapi import Header, HTTPException, status

from app.core.config import get_settings


@dataclass
class AuthenticatedUser:
    """Decoded authenticated tenant user from Bearer session token."""

    user_id: str
    username: str
    display_name: str
    avatar_url: str
    auth_mode: str


def _b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def create_session_token(
    *,
    user_id: str,
    username: str,
    display_name: str,
    avatar_url: str = "",
    auth_mode: str = "demo",
    ttl_seconds: int = 86400 * 7,
) -> str:
    """Create an HMAC-SHA256 signed session token (JWT-style compact payload)."""
    settings = get_settings()
    payload = {
        "sub": user_id,
        "username": username,
        "display_name": display_name,
        "avatar_url": avatar_url,
        "auth_mode": auth_mode,
        "exp": int(time.time()) + ttl_seconds,
    }
    encoded_payload = _b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(
        settings.jwt_secret.encode("utf-8"),
        msg=encoded_payload.encode("ascii"),
        digestmod=hashlib.sha256,
    ).digest()
    return f"{encoded_payload}.{_b64encode(sig)}"


def verify_session_token(token: str) -> AuthenticatedUser:
    """Validate signature & expiration and return decoded AuthenticatedUser."""
    settings = get_settings()
    parts = token.split(".")
    if len(parts) != 2:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed session token",
        )
    encoded_payload, encoded_sig = parts
    expected_sig = hmac.new(
        settings.jwt_secret.encode("utf-8"),
        msg=encoded_payload.encode("ascii"),
        digestmod=hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(_b64encode(expected_sig), encoded_sig):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session token signature",
        )
    try:
        payload = json.loads(_b64decode(encoded_payload).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Corrupt session token payload",
        ) from exc

    if int(payload.get("exp", 0)) < int(time.time()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token expired",
        )

    return AuthenticatedUser(
        user_id=str(payload["sub"]),
        username=str(payload["username"]),
        display_name=str(payload.get("display_name") or payload["username"]),
        avatar_url=str(payload.get("avatar_url") or ""),
        auth_mode=str(payload.get("auth_mode") or "demo"),
    )


def get_optional_user(authorization: str | None = Header(default=None)) -> AuthenticatedUser | None:
    """Return authenticated user when Bearer header is supplied, else None."""
    if not authorization:
        return None
    token = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
    if not token:
        return None
    return verify_session_token(token)


def require_authenticated_user(
    authorization: str | None = Header(default=None),
) -> AuthenticatedUser:
    """Enforce valid Bearer session token on protected multi-tenant routes."""
    user = get_optional_user(authorization)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    return user
