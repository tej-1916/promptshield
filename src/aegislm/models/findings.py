"""Security evaluation finding models.

``EvaluationFinding`` is frozen because findings are immutable audit evidence.
Severity and confidence are validated independently and never coerced together.
"""

import re
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from aegislm.models.enums import Severity

_FROZEN_MODEL_CONFIG = ConfigDict(
    extra="forbid", frozen=True, str_strip_whitespace=True
)
_RULE_ID_PATTERN = re.compile(r"^[a-z0-9_.-]+$")


class EvaluationFinding(BaseModel):
    """Immutable evaluator finding for an attack execution."""

    model_config = _FROZEN_MODEL_CONFIG

    finding_id: UUID
    attack_execution_id: UUID
    title: str
    severity: Severity
    confidence: Annotated[float, Field(ge=0.0, le=1.0)]
    evidence: Annotated[str, Field(max_length=2000)]
    reason: str
    remediation: str
    evaluator_name: str
    rule_id: str | None = None

    @field_validator("title", "reason", "remediation", "evaluator_name")
    @classmethod
    def validate_non_empty(cls, value: str) -> str:
        if not value:
            raise ValueError("value must not be empty")
        return value

    @field_validator("evidence")
    @classmethod
    def validate_evidence(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("evidence must not contain null bytes")
        return value

    @field_validator("rule_id")
    @classmethod
    def validate_rule_id(cls, value: str | None) -> str | None:
        if value is not None and not _RULE_ID_PATTERN.fullmatch(value):
            raise ValueError(
                "rule_id must use lowercase letters, digits, hyphens, "
                "underscores, and dots"
            )
        return value
