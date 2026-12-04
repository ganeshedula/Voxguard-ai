"""Safety policy registry and versioning routes."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from voxguard_ai.api.auth import AuthenticatedUser, require_roles
from voxguard_ai.api.schemas import (
    PolicyCreateRequest,
    PolicyDetail,
    PolicyListResponse,
    PolicySummary,
    PolicyUpdateRequest,
    PolicyVersionCreateRequest,
    PolicyVersionDetail,
)
from voxguard_ai.database.models import Policy, PolicyVersion, Role
from voxguard_ai.safety.policies import ensure_default_policies_seeded

router = APIRouter(tags=["policies"])


async def _ensure_policies_seeded_if_empty(session: AsyncSession) -> None:
    count = await session.scalar(select(func.count()).select_from(Policy))
    if not count:
        await ensure_default_policies_seeded(session, commit=True)


def _to_policy_summary(policy: Policy, versions: list[PolicyVersion]) -> PolicySummary:
    ordered = sorted(versions, key=lambda v: v.version, reverse=True)
    latest = ordered[0]
    return PolicySummary(
        id=str(policy.id),
        policy_key=policy.policy_key,
        name=policy.name,
        enabled=policy.enabled,
        latest_version=latest.version,
        latest_version_id=str(latest.id),
        configuration=latest.configuration,
        version_count=len(ordered),
        updated_at=policy.updated_at,
    )


def _to_policy_detail(policy: Policy, versions: list[PolicyVersion]) -> PolicyDetail:
    ordered = sorted(versions, key=lambda v: v.version, reverse=True)
    summary = _to_policy_summary(policy, ordered)
    return PolicyDetail(
        **summary.model_dump(),
        versions=[
            PolicyVersionDetail(
                id=str(version.id),
                version=version.version,
                configuration=version.configuration,
                created_at=version.created_at,
            )
            for version in ordered
        ],
    )


async def _load_policy_versions(
    session: AsyncSession, policy_id: object
) -> list[PolicyVersion]:
    return list(
        (
            await session.scalars(
                select(PolicyVersion)
                .where(PolicyVersion.policy_id == policy_id)
                .order_by(PolicyVersion.version.desc())
            )
        ).all()
    )


@router.get("", response_model=PolicyListResponse)
async def list_policies(
    request: Request,
    _: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.ADMIN, Role.OPERATOR, Role.REVIEWER, Role.VIEWER)),
    ],
) -> PolicyListResponse:
    """List all safety policies with their latest version metadata."""
    session_factory = request.app.state.database.session_factory
    async with session_factory() as session:
        await _ensure_policies_seeded_if_empty(session)
        policies = list(
            (await session.scalars(select(Policy).order_by(Policy.policy_key.asc()))).all()
        )
        if not policies:
            return PolicyListResponse(items=[], total=0)
        versions = list(
            (
                await session.scalars(
                    select(PolicyVersion)
                    .where(PolicyVersion.policy_id.in_([policy.id for policy in policies]))
                    .order_by(PolicyVersion.policy_id.asc(), PolicyVersion.version.desc())
                )
            ).all()
        )
    versions_by_policy: dict[object, list[PolicyVersion]] = {}
    for version in versions:
        versions_by_policy.setdefault(version.policy_id, []).append(version)

    items = [
        _to_policy_summary(policy, versions_by_policy[policy.id])
        for policy in policies
        if versions_by_policy.get(policy.id)
    ]
    return PolicyListResponse(items=items, total=len(items))


@router.get("/{policy_key}", response_model=PolicyDetail)
async def get_policy(
    policy_key: str,
    request: Request,
    _: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.ADMIN, Role.OPERATOR, Role.REVIEWER, Role.VIEWER)),
    ],
) -> PolicyDetail:
    """Get a single safety policy and its complete version history."""
    session_factory = request.app.state.database.session_factory
    async with session_factory() as session:
        await _ensure_policies_seeded_if_empty(session)
        policy = await session.scalar(select(Policy).where(Policy.policy_key == policy_key))
        if policy is None:
            raise HTTPException(status_code=404, detail="policy not found")
        versions = await _load_policy_versions(session, policy.id)
        if not versions:
            raise HTTPException(status_code=404, detail="policy has no versions")
        return _to_policy_detail(policy, versions)


@router.post("", response_model=PolicyDetail, status_code=status.HTTP_201_CREATED)
async def create_policy(
    payload: PolicyCreateRequest,
    request: Request,
    _: Annotated[AuthenticatedUser, Depends(require_roles(Role.ADMIN))],
) -> PolicyDetail:
    """Create a new safety policy and initial version 1 (ADMIN only)."""
    session_factory = request.app.state.database.session_factory
    async with session_factory() as session:
        await _ensure_policies_seeded_if_empty(session)
        existing = await session.scalar(
            select(Policy.id).where(Policy.policy_key == payload.policy_key)
        )
        if existing is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Policy '{payload.policy_key}' already exists",
            )
        policy = Policy(
            policy_key=payload.policy_key,
            name=payload.name,
            enabled=payload.enabled,
        )
        session.add(policy)
        await session.flush()
        version = PolicyVersion(
            policy_id=policy.id,
            version=1,
            configuration=payload.configuration.model_dump(mode="json"),
        )
        session.add(version)
        try:
            await session.commit()
        except IntegrityError as exc:
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Policy '{payload.policy_key}' already exists",
            ) from exc
        await session.refresh(policy)
        await session.refresh(version)
        return _to_policy_detail(policy, [version])


@router.patch("/{policy_key}", response_model=PolicyDetail)
async def update_policy(
    policy_key: str,
    payload: PolicyUpdateRequest,
    request: Request,
    _: Annotated[AuthenticatedUser, Depends(require_roles(Role.ADMIN))],
) -> PolicyDetail:
    """Update a policy's display name or enabled flag (ADMIN only)."""
    session_factory = request.app.state.database.session_factory
    async with session_factory() as session:
        await _ensure_policies_seeded_if_empty(session)
        policy = await session.scalar(select(Policy).where(Policy.policy_key == policy_key))
        if policy is None:
            raise HTTPException(status_code=404, detail="policy not found")

        if payload.name is not None:
            policy.name = payload.name
        if payload.enabled is not None:
            policy.enabled = payload.enabled
        policy.updated_at = datetime.now(UTC)

        await session.commit()
        await session.refresh(policy)
        versions = await _load_policy_versions(session, policy.id)
        return _to_policy_detail(policy, versions)


@router.post(
    "/{policy_key}/versions",
    response_model=PolicyDetail,
    status_code=status.HTTP_201_CREATED,
)
async def create_policy_version(
    policy_key: str,
    payload: PolicyVersionCreateRequest,
    request: Request,
    _: Annotated[AuthenticatedUser, Depends(require_roles(Role.ADMIN))],
) -> PolicyDetail:
    """Create a new monotonically incrementing PolicyVersion (ADMIN only)."""
    session_factory = request.app.state.database.session_factory
    async with session_factory() as session:
        await _ensure_policies_seeded_if_empty(session)
        policy = await session.scalar(
            select(Policy).where(Policy.policy_key == policy_key).with_for_update()
        )
        if policy is None:
            raise HTTPException(status_code=404, detail="policy not found")

        max_version = await session.scalar(
            select(func.max(PolicyVersion.version)).where(PolicyVersion.policy_id == policy.id)
        )
        next_version = int(max_version or 0) + 1
        version = PolicyVersion(
            policy_id=policy.id,
            version=next_version,
            configuration=payload.configuration.model_dump(mode="json"),
        )
        session.add(version)
        policy.updated_at = datetime.now(UTC)
        await session.commit()
        await session.refresh(policy)
        versions = await _load_policy_versions(session, policy.id)
        return _to_policy_detail(policy, versions)
