"""Idempotent call ingestion with a durable Redis Streams outbox."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import selectinload

from voxguard_ai.database.models import Call, ConversationTurn, OutboxEvent
from voxguard_ai.ingestion.normalization import normalize_content
from voxguard_ai.ingestion.schemas import CallCreate

CALL_STREAM = "voxguard:call_ingestion"


class IngestionService:
    def __init__(self, session_factory: async_sessionmaker, redis: Redis) -> None:
        self._session_factory = session_factory
        self._redis = redis

    async def ingest(self, payload: CallCreate, idempotency_key: str) -> tuple[Call, bool, bool]:
        """Persist a call once, then publish its durable outbox event when Redis is available."""
        call, duplicate = await self._create_or_get(payload, idempotency_key)
        published = await self.publish_pending(call.id)
        async with self._session_factory() as session:
            refreshed = await self._get_call(session, call.id)
            return refreshed, duplicate, published

    async def _create_or_get(self, payload: CallCreate, idempotency_key: str) -> tuple[Call, bool]:
        async with self._session_factory() as session:
            existing = await session.scalar(
                select(Call)
                .where(Call.idempotency_key == idempotency_key)
                .options(selectinload(Call.turns))
            )
            if existing is not None:
                return existing, True

            original_transcript = {
                "turns": [turn.model_dump(mode="json") for turn in payload.turns]
            }
            call = Call(
                idempotency_key=idempotency_key,
                original_transcript=original_transcript,
                audio_metadata=payload.audio_metadata,
            )
            call.turns = [
                ConversationTurn(
                    sequence_number=index,
                    speaker=turn.speaker,
                    occurred_at=turn.timestamp,
                    original_content=turn.content,
                    normalized_content=normalize_content(turn.content),
                )
                for index, turn in enumerate(payload.turns)
            ]
            session.add(call)
            await session.flush()
            session.add(
                OutboxEvent(
                    call_id=call.id,
                    event_type="call.accepted",
                    payload={"call_id": str(call.id), "idempotency_key": idempotency_key},
                )
            )
            try:
                await session.commit()
            except IntegrityError:
                await session.rollback()
                existing = await session.scalar(
                    select(Call)
                    .where(Call.idempotency_key == idempotency_key)
                    .options(selectinload(Call.turns))
                )
                if existing is None:
                    raise
                return existing, True
            return call, False

    async def publish_pending(self, call_id: UUID) -> bool:
        """Publish the durable event, retaining it for retry if Redis is unavailable."""
        async with self._session_factory() as session:
            event = await session.scalar(
                select(OutboxEvent).where(
                    OutboxEvent.call_id == call_id,
                    OutboxEvent.published_at.is_(None),
                )
            )
            if event is None:
                return True
            try:
                message_id = await self._redis.xadd(
                    CALL_STREAM,
                    {"event_type": event.event_type, "call_id": str(call_id)},
                )
            except Exception:
                return False
            event.stream_message_id = (
                message_id.decode() if isinstance(message_id, bytes) else message_id
            )
            event.published_at = datetime.now(UTC)
            call = await session.get(Call, call_id)
            if call is not None:
                call.event_published_at = event.published_at
            await session.commit()
            return True

    async def get_call(self, call_id: UUID) -> Call | None:
        async with self._session_factory() as session:
            result = await session.scalar(
                select(Call).where(Call.id == call_id).options(selectinload(Call.turns))
            )
            return result

    async def list_calls(self, limit: int, offset: int) -> tuple[list[Call], int]:
        async with self._session_factory() as session:
            calls = list(
                (
                    await session.scalars(
                        select(Call)
                        .options(selectinload(Call.turns))
                        .order_by(Call.created_at.desc())
                        .limit(limit)
                        .offset(offset)
                    )
                ).all()
            )
            total = len((await session.scalars(select(Call.id))).all())
            return calls, total

    async def _get_call(self, session, call_id: UUID) -> Call:
        call = await session.scalar(
            select(Call).where(Call.id == call_id).options(selectinload(Call.turns))
        )
        if call is None:
            raise RuntimeError("persisted call unexpectedly missing")
        return call
