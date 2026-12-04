"""Authentication and user-management routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from voxguard_ai.api.auth import (
    AuthenticatedUser,
    create_access_token,
    ensure_default_users_seeded,
    get_current_user,
    hash_password,
    require_roles,
    verify_password,
)
from voxguard_ai.api.schemas import (
    LoginRequest,
    LoginResponse,
    UserCreateRequest,
    UserListResponse,
    UserPrincipalResponse,
    UserResponse,
)
from voxguard_ai.database.models import Role, User

router = APIRouter(tags=["auth"])


def _to_user_response(user: User) -> UserResponse:
    return UserResponse(
        id=str(user.id),
        username=user.username,
        role=user.role,
        is_active=user.is_active,
        created_at=user.created_at,
    )


@router.post("/login", response_model=LoginResponse)
async def login(payload: LoginRequest, request: Request) -> LoginResponse:
    """Authenticate a user with username/password and issue an HS256 JWT."""
    settings = request.app.state.settings
    session_factory = request.app.state.database.session_factory

    async with session_factory() as session:
        user_count = await session.scalar(select(func.count()).select_from(User))
        if not user_count:
            await ensure_default_users_seeded(session, settings, commit=True)

        user = await session.scalar(select(User).where(User.username == payload.username))
        if (
            user is None
            or not user.is_active
            or not verify_password(payload.password, user.password_hash)
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password",
                headers={"WWW-Authenticate": "Bearer"},
            )

        token, expires_in = create_access_token(
            user_id=str(user.id),
            username=user.username,
            role=user.role,
            settings=settings,
        )
        return LoginResponse(
            access_token=token,
            token_type="bearer",
            expires_in=expires_in,
            user=UserPrincipalResponse(
                id=str(user.id),
                username=user.username,
                role=user.role,
                is_active=user.is_active,
            ),
        )


@router.get("/me", response_model=UserPrincipalResponse)
async def get_me(
    current_user: Annotated[AuthenticatedUser, Depends(get_current_user)],
) -> UserPrincipalResponse:
    """Return the authenticated caller's identity and role."""
    return UserPrincipalResponse(
        id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        is_active=current_user.is_active,
    )


@router.get("/users", response_model=UserListResponse)
async def list_users(
    request: Request,
    _: Annotated[AuthenticatedUser, Depends(require_roles(Role.ADMIN))],
) -> UserListResponse:
    """List all configured users (ADMIN only)."""
    session_factory = request.app.state.database.session_factory
    async with session_factory() as session:
        users = list((await session.scalars(select(User).order_by(User.username.asc()))).all())
        return UserListResponse(
            items=[_to_user_response(user) for user in users],
            total=len(users),
        )


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def create_user(
    payload: UserCreateRequest,
    request: Request,
    _: Annotated[AuthenticatedUser, Depends(require_roles(Role.ADMIN))],
) -> UserResponse:
    """Create a new platform user (ADMIN only)."""
    session_factory = request.app.state.database.session_factory
    async with session_factory() as session:
        existing = await session.scalar(select(User.id).where(User.username == payload.username))
        if existing is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Username already exists",
            )
        user = User(
            username=payload.username,
            password_hash=hash_password(payload.password),
            role=payload.role,
            is_active=True,
        )
        session.add(user)
        try:
            await session.commit()
        except IntegrityError as exc:
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Username already exists",
            ) from exc
        await session.refresh(user)
        return _to_user_response(user)
