"""Validated API contracts for call ingestion."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from voxguard_ai.database.models import CallStatus, Speaker


class TranscriptTurnInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    speaker: Speaker
    content: str = Field(min_length=1, max_length=20_000)
    timestamp: datetime | None = None

    @field_validator("content")
    @classmethod
    def reject_blank_content(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("content must contain non-whitespace characters")
        return value


class CallCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    turns: list[TranscriptTurnInput] = Field(min_length=1, max_length=2_000)
    audio_metadata: dict[str, Any] | None = None

    @model_validator(mode="after")
    def validate_conversation(self) -> "CallCreate":
        timestamps = [turn.timestamp for turn in self.turns if turn.timestamp is not None]
        if timestamps and len(timestamps) != len(self.turns):
            raise ValueError("timestamps must either be supplied for every turn or for none")
        if timestamps != sorted(timestamps):
            raise ValueError("turn timestamps must be non-decreasing")
        return self


class BulkCallItem(CallCreate):
    idempotency_key: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")


class BulkCallCreate(BaseModel):
    calls: list[BulkCallItem] = Field(min_length=1, max_length=100)


class CallResponse(BaseModel):
    id: str
    status: CallStatus
    idempotency_key: str
    event_published: bool
    duplicate: bool = False


class CallListResponse(BaseModel):
    items: list[CallResponse]
    total: int


class CallDetailResponse(CallResponse):
    created_at: datetime
    turns: list[TranscriptTurnInput]
    audio_metadata: dict[str, Any] | None
