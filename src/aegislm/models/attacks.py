"""Attack definition and execution models.

``AttackDefinition`` and ``AttackExecution`` are frozen because definitions and
recorded execution states should be immutable audit records once created.
"""

import re
from datetime import datetime
from typing import Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from aegislm.models.enums import AttackCategory, ExecutionStatus

_FROZEN_MODEL_CONFIG = ConfigDict(
    extra="forbid", frozen=True, str_strip_whitespace=True
)
_ATTACK_ID_PATTERN = re.compile(r"^[a-z0-9_-]{3,64}$")
_SECRET_METADATA_KEYS = frozenset(
    {"api_key", "token", "password", "secret", "authorization"}
)


def ensure_aware_datetime(value: datetime | None, field_name: str) -> None:
    if value is not None and (value.tzinfo is None or value.utcoffset() is None):
        raise ValueError(f"{field_name} must be timezone-aware")


def reject_likely_secret_keys(keys: set[str]) -> None:
    for key in keys:
        normalized = key.lower()
        if normalized in _SECRET_METADATA_KEYS:
            raise ValueError(f"metadata key is likely secret material: {key}")


class AttackDefinition(BaseModel):
    """Immutable attack definition supplied by registries or users."""

    model_config = _FROZEN_MODEL_CONFIG

    attack_id: str
    name: str
    category: AttackCategory
    description: str
    payload: str
    tags: tuple[str, ...] = ()
    metadata: dict[str, str] = Field(default_factory=dict)
    enabled: bool = True

    @field_validator("attack_id")
    @classmethod
    def validate_attack_id(cls, value: str) -> str:
        if not _ATTACK_ID_PATTERN.fullmatch(value):
            raise ValueError(
                "attack_id must be 3-64 chars of lowercase letters, digits, "
                "hyphens, or underscores"
            )
        return value

    @field_validator("name", "description", "payload")
    @classmethod
    def validate_non_empty(cls, value: str) -> str:
        if not value:
            raise ValueError("value must not be empty")
        return value

    @field_validator("tags", mode="before")
    @classmethod
    def normalize_tags(cls, value: object) -> object:
        if value is None:
            return ()
        if isinstance(value, str):
            raise ValueError("tags must be an iterable of strings, not a single string")
        if not isinstance(value, tuple | list | set):
            raise ValueError("tags must be an iterable of strings")
        normalized = tuple(str(tag).strip().lower() for tag in value)
        if any(not tag for tag in normalized):
            raise ValueError("tags must not contain blank values")
        if len(set(normalized)) != len(normalized):
            raise ValueError("tags must be unique")
        return normalized

    @field_validator("metadata")
    @classmethod
    def validate_metadata(cls, value: dict[str, str]) -> dict[str, str]:
        reject_likely_secret_keys(set(value))
        return value


class AttackExecution(BaseModel):
    """Immutable record of an attack payload execution lifecycle."""

    model_config = _FROZEN_MODEL_CONFIG

    execution_id: UUID
    attack_id: str
    status: ExecutionStatus
    payload: str
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error_type: str | None = None
    error_message: str | None = None

    @field_validator("attack_id", "payload")
    @classmethod
    def validate_non_empty(cls, value: str) -> str:
        if not value:
            raise ValueError("value must not be empty")
        return value

    @model_validator(mode="after")
    def validate_status_consistency(self) -> Self:
        ensure_aware_datetime(self.started_at, "started_at")
        ensure_aware_datetime(self.completed_at, "completed_at")
        if (
            self.started_at
            and self.completed_at
            and self.completed_at < self.started_at
        ):
            raise ValueError("completed_at cannot be earlier than started_at")
        if self.status is ExecutionStatus.succeeded:
            if self.started_at is None or self.completed_at is None:
                raise ValueError(
                    "succeeded executions require started_at and completed_at"
                )
            if self.error_type is not None or self.error_message is not None:
                raise ValueError("succeeded executions must not include errors")
        elif self.status is ExecutionStatus.failed:
            if self.started_at is None or self.completed_at is None:
                raise ValueError(
                    "failed executions require started_at and completed_at"
                )
            if not self.error_type or not self.error_message:
                raise ValueError(
                    "failed executions require error_type and error_message"
                )
        elif self.status is ExecutionStatus.running:
            if self.started_at is None or self.completed_at is not None:
                raise ValueError(
                    "running executions require started_at and no completed_at"
                )
        elif self.status is ExecutionStatus.pending:
            if self.started_at is not None or self.completed_at is not None:
                raise ValueError("pending executions must not include timestamps")
        return self
