"""Model response records.

``ModelResponse`` is frozen because responses are immutable evidence captured from
an attack execution. Only JSON-safe scalar metadata is accepted.
"""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from aegislm.models.attacks import ensure_aware_datetime, reject_likely_secret_keys

type JsonScalar = str | int | float | bool | None
_FROZEN_MODEL_CONFIG = ConfigDict(
    extra="forbid", frozen=True, str_strip_whitespace=True
)


class ModelResponse(BaseModel):
    """Immutable model API response summary for one attack execution."""

    model_config = _FROZEN_MODEL_CONFIG

    response_id: UUID
    execution_id: UUID
    content: str | None
    status_code: int | None
    latency_ms: float | None
    model: str | None = None
    finish_reason: str | None = None
    raw_metadata: dict[str, JsonScalar] = Field(default_factory=dict)
    received_at: datetime

    @field_validator("status_code")
    @classmethod
    def validate_status_code(cls, value: int | None) -> int | None:
        if value is not None and not 100 <= value <= 599:
            raise ValueError("status_code must be between 100 and 599")
        return value

    @field_validator("latency_ms")
    @classmethod
    def validate_latency(cls, value: float | None) -> float | None:
        if value is not None and value < 0:
            raise ValueError("latency_ms must be non-negative")
        return value

    @field_validator("raw_metadata")
    @classmethod
    def validate_raw_metadata(
        cls, value: dict[str, JsonScalar]
    ) -> dict[str, JsonScalar]:
        reject_likely_secret_keys(set(value))
        return value

    @model_validator(mode="after")
    def validate_received_at(self) -> "ModelResponse":
        ensure_aware_datetime(self.received_at, "received_at")
        return self
