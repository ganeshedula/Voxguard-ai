"""Call ingestion and retrieval endpoints."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status

from voxguard_ai.api.auth import AuthenticatedUser, require_roles
from voxguard_ai.database.models import Call, Role
from voxguard_ai.ingestion.schemas import (
    BulkCallCreate,
    CallCreate,
    CallDetailResponse,
    CallListResponse,
    CallResponse,
    TranscriptTurnInput,
)
from voxguard_ai.ingestion.service import IngestionService

router = APIRouter(tags=["calls"])


def get_service(request: Request) -> IngestionService:
    return request.app.state.ingestion_service


def to_response(call: Call, published: bool, duplicate: bool = False) -> CallResponse:
    return CallResponse(
        id=str(call.id),
        status=call.status,
        idempotency_key=call.idempotency_key,
        event_published=published,
        duplicate=duplicate,
    )


@router.post("", response_model=CallResponse, status_code=status.HTTP_202_ACCEPTED)
async def create_call(
    payload: CallCreate,
    request: Request,
    _: Annotated[AuthenticatedUser, Depends(require_roles(Role.ADMIN, Role.OPERATOR))],
    idempotency_key: str = Header(alias="Idempotency-Key", min_length=1, max_length=128),
) -> CallResponse:
    service = get_service(request)
    call, duplicate, published = await service.ingest(payload, idempotency_key)
    return to_response(call, published, duplicate)


@router.post("/bulk", response_model=list[CallResponse], status_code=status.HTTP_202_ACCEPTED)
async def create_calls_bulk(
    payload: BulkCallCreate,
    request: Request,
    _: Annotated[AuthenticatedUser, Depends(require_roles(Role.ADMIN, Role.OPERATOR))],
) -> list[CallResponse]:
    service = get_service(request)
    results = []
    for item in payload.calls:
        call, duplicate, published = await service.ingest(
            CallCreate(turns=item.turns, audio_metadata=item.audio_metadata), item.idempotency_key
        )
        results.append(to_response(call, published, duplicate))
    return results


@router.get("", response_model=CallListResponse)
async def list_calls(
    request: Request,
    _: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.ADMIN, Role.OPERATOR, Role.REVIEWER, Role.VIEWER)),
    ],
    limit: int = 50,
    offset: int = 0,
) -> CallListResponse:
    if not 1 <= limit <= 100 or offset < 0:
        raise HTTPException(
            status_code=422, detail="limit must be 1-100 and offset must be non-negative"
        )
    calls, total = await get_service(request).list_calls(limit, offset)
    return CallListResponse(
        items=[to_response(call, call.event_published_at is not None) for call in calls],
        total=total,
    )


@router.get("/{call_id}", response_model=CallDetailResponse)
async def get_call(
    call_id: UUID,
    request: Request,
    _: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.ADMIN, Role.OPERATOR, Role.REVIEWER, Role.VIEWER)),
    ],
) -> CallDetailResponse:
    call = await get_service(request).get_call(call_id)
    if call is None:
        raise HTTPException(status_code=404, detail="call not found")
    return CallDetailResponse(
        **to_response(call, call.event_published_at is not None).model_dump(),
        created_at=call.created_at,
        audio_metadata=call.audio_metadata,
        turns=[
            TranscriptTurnInput(
                speaker=turn.speaker, content=turn.original_content, timestamp=turn.occurred_at
            )
            for turn in sorted(call.turns, key=lambda item: item.sequence_number)
        ],
    )


@router.get("/{call_id}/status", response_model=CallResponse)
async def get_call_status(
    call_id: UUID,
    request: Request,
    _: Annotated[
        AuthenticatedUser,
        Depends(require_roles(Role.ADMIN, Role.OPERATOR, Role.REVIEWER, Role.VIEWER)),
    ],
) -> CallResponse:
    call = await get_service(request).get_call(call_id)
    if call is None:
        raise HTTPException(status_code=404, detail="call not found")
    return to_response(call, call.event_published_at is not None)
