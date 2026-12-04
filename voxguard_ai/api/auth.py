"""Authentication, PBKDF2 password hashing, HS256 JWT, and RBAC dependencies."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from uuid import NAMESPACE_DNS, UUID, uuid5

import jwt
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from voxguard_ai.core.config import Settings
from voxguard_ai.database.models import Role, User

PBKDF2_SCHEME = "pbkdf2_sha256"
PBKDF2_ITERATIONS = 120_000


@dataclass(frozen=True, slots=True)
class AuthenticatedUser:
    """Resolved authenticated caller principal."""

    id: str
    username: str
    role: Role
    is_active: bool = True


def hash_password(password: str, *, iterations: int = PBKDF2_ITERATIONS) -> str:
    """Hash a plaintext password using PBKDF2-HMAC-SHA256."""
    salt_hex = secrets.token_hex(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        iterations,
    )
    return f"{PBKDF2_SCHEME}${iterations}${salt_hex}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification of a password against a stored PBKDF2 hash."""
    parts = stored_hash.split("$")
    if len(parts) != 4:
        return False
    scheme, iter_raw, salt_hex, hash_hex = parts
    if scheme != PBKDF2_SCHEME:
        return False
    try:
        iterations = int(iter_raw)
        if iterations <= 0:
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except ValueError:
        return False

    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(derived, expected)


def create_access_token(
    *,
    user_id: str,
    username: str,
    role: Role,
    settings: Settings,
) -> tuple[str, int]:
    """Create a signed HS256 JWT access token and return (token, expires_in_seconds)."""
    now = datetime.now(UTC)
    expires_in = settings.jwt_expire_minutes * 60
    payload = {
        "sub": user_id,
        "username": username,
        "role": role.value,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.jwt_expire_minutes)).timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    return token, expires_in


def decode_access_token(token: str, settings: Settings) -> dict[str, Any]:
    """Decode and validate an HS256 JWT access token."""
    return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])


async def ensure_default_users_seeded(
    session: AsyncSession,
    settings: Settings,
    *,
    commit: bool = False,
) -> list[User]:
    """Idempotently and concurrency-safely seed default RBAC users."""
    defaults: list[tuple[str, str, Role]] = [
        ("admin", settings.default_admin_password, Role.ADMIN),
        ("reviewer", settings.default_reviewer_password, Role.REVIEWER),
        ("operator", settings.default_operator_password, Role.OPERATOR),
        ("viewer", settings.default_viewer_password, Role.VIEWER),
    ]
    default_usernames = [username for username, _, _ in defaults]
    existing_usernames = set(
        (
            await session.scalars(
                select(User.username).where(User.username.in_(default_usernames))
            )
        ).all()
    )

    missing_rows = [
        {
            "username": username,
            "password_hash": hash_password(password),
            "role": role,
            "is_active": True,
        }
        for username, password, role in defaults
        if username not in existing_usernames
    ]

    if missing_rows:
        await session.execute(
            pg_insert(User)
            .values(missing_rows)
            .on_conflict_do_nothing(index_elements=["username"])
        )
        await session.flush()

    if commit:
        await session.commit()

    return list(
        (
            await session.scalars(
                select(User)
                .where(User.username.in_(default_usernames))
                .order_by(User.username.asc())
            )
        ).all()
    )


def _unauthorized(detail: str = "Authentication required") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def _resolve_api_key_principal(api_key: str, settings: Settings) -> AuthenticatedUser:
    raw_entry = settings.api_keys.get(api_key)
    if not raw_entry:
        raise _unauthorized("Invalid API key")

    if ":" in raw_entry:
        username, role_raw = raw_entry.split(":", 1)
    else:
        role_raw = raw_entry
        username = f"api-key-{role_raw.lower()}"

    username = username.strip()
    if not username:
        raise _unauthorized("Invalid API key mapping")

    try:
        role = Role(role_raw.strip().upper())
    except ValueError as exc:
        raise _unauthorized("Invalid API key role") from exc

    return AuthenticatedUser(
        id=str(uuid5(NAMESPACE_DNS, f"voxguard-api-key:{username}")),
        username=username,
        role=role,
        is_active=True,
    )


async def get_current_user(request: Request) -> AuthenticatedUser:
    """Resolve the current principal from Bearer JWT, X-API-Key, or dev bypass."""
    settings: Settings = request.app.state.settings
    auth_header = request.headers.get("Authorization")
    api_key = request.headers.get("X-API-Key")

    if auth_header is not None:
        scheme, _, token = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise _unauthorized("Invalid authorization header")
        try:
            claims = decode_access_token(token.strip(), settings)
            user_id = UUID(str(claims.get("sub", "")))
        except (jwt.PyJWTError, ValueError) as exc:
            raise _unauthorized("Invalid or expired token") from exc

        session_factory = request.app.state.database.session_factory
        async with session_factory() as session:
            user = await session.get(User, user_id)
            if user is None or not user.is_active:
                raise _unauthorized("User account not found or inactive")
            return AuthenticatedUser(
                id=str(user.id),
                username=user.username,
                role=user.role,
                is_active=user.is_active,
            )

    if api_key is not None:
        return _resolve_api_key_principal(api_key, settings)

    if not settings.auth_enabled:
        return AuthenticatedUser(
            id=str(uuid5(NAMESPACE_DNS, "voxguard-auth-disabled-admin")),
            username="dev-admin",
            role=Role.ADMIN,
            is_active=True,
        )

    raise _unauthorized("Authentication required")


def require_roles(*roles: Role) -> Callable[..., AuthenticatedUser]:
    """Require the authenticated principal to hold one of the permitted roles."""
    allowed = set(roles)

    async def _dependency(
        current_user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    ) -> AuthenticatedUser:
        if current_user.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role permissions",
            )
        return current_user

    return _dependency
