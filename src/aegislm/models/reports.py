"""Scan summary and complete report models.

``ScanSummary`` and ``ScanReport`` are frozen because they represent immutable
scan output suitable for serialization and audit trails.
"""

import re
from collections import Counter
from datetime import datetime
from typing import Annotated, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from aegislm.models.attacks import AttackExecution, ensure_aware_datetime
from aegislm.models.enums import ExecutionStatus, Severity
from aegislm.models.findings import EvaluationFinding
from aegislm.models.responses import ModelResponse
from aegislm.models.target import TargetConfig

_FROZEN_MODEL_CONFIG = ConfigDict(
    extra="forbid", frozen=True, str_strip_whitespace=True
)
_SCHEMA_VERSION_PATTERN = re.compile(r"^\d+(?:\.\d+)*$")


class ScanSummary(BaseModel):
    """Immutable deterministic scan summary; scoring is supplied, not computed."""

    model_config = _FROZEN_MODEL_CONFIG

    total_attacks: Annotated[int, Field(ge=0)]
    succeeded: Annotated[int, Field(ge=0)]
    failed: Annotated[int, Field(ge=0)]
    skipped: Annotated[int, Field(ge=0)]
    finding_count: Annotated[int, Field(ge=0)]
    severity_counts: dict[Severity, Annotated[int, Field(ge=0)]]
    risk_score: Annotated[float, Field(ge=0, le=100)]

    @field_validator("severity_counts", mode="after")
    @classmethod
    def normalize_severity_counts(
        cls, value: dict[Severity, int]
    ) -> dict[Severity, int]:
        normalized = {severity: 0 for severity in Severity}
        normalized.update(value)
        return normalized

    @model_validator(mode="after")
    def validate_counts(self) -> Self:
        if self.succeeded + self.failed + self.skipped > self.total_attacks:
            raise ValueError(
                "succeeded + failed + skipped must not exceed total_attacks"
            )
        if sum(self.severity_counts.values()) != self.finding_count:
            raise ValueError("finding_count must equal the sum of severity_counts")
        return self


class ScanReport(BaseModel):
    """Immutable complete scan report with referential integrity checks."""

    model_config = _FROZEN_MODEL_CONFIG

    report_id: UUID
    schema_version: str = "1.0"
    tool_version: str
    target: TargetConfig
    started_at: datetime
    completed_at: datetime
    executions: tuple[AttackExecution, ...]
    responses: tuple[ModelResponse, ...]
    findings: tuple[EvaluationFinding, ...]
    summary: ScanSummary

    @field_validator("schema_version")
    @classmethod
    def validate_schema_version(cls, value: str) -> str:
        if not _SCHEMA_VERSION_PATTERN.fullmatch(value):
            raise ValueError("schema_version must use numeric dotted form")
        return value

    @field_validator("tool_version")
    @classmethod
    def validate_tool_version(cls, value: str) -> str:
        if not value:
            raise ValueError("tool_version must not be empty")
        return value

    @model_validator(mode="after")
    def validate_report_integrity(self) -> Self:
        ensure_aware_datetime(self.started_at, "started_at")
        ensure_aware_datetime(self.completed_at, "completed_at")
        if self.completed_at < self.started_at:
            raise ValueError("completed_at cannot be earlier than started_at")

        execution_ids = [execution.execution_id for execution in self.executions]
        response_ids = [response.response_id for response in self.responses]
        finding_ids = [finding.finding_id for finding in self.findings]
        if len(set(execution_ids)) != len(execution_ids):
            raise ValueError("execution IDs must be unique")
        if len(set(response_ids)) != len(response_ids):
            raise ValueError("response IDs must be unique")
        if len(set(finding_ids)) != len(finding_ids):
            raise ValueError("finding IDs must be unique")

        execution_id_set = set(execution_ids)
        response_execution_ids = [response.execution_id for response in self.responses]
        if not set(response_execution_ids).issubset(execution_id_set):
            raise ValueError("every response.execution_id must reference an execution")
        if len(set(response_execution_ids)) != len(response_execution_ids):
            raise ValueError("response execution references must not be duplicated")
        if not {finding.attack_execution_id for finding in self.findings}.issubset(
            execution_id_set
        ):
            raise ValueError(
                "every finding.attack_execution_id must reference an execution"
            )

        status_counts = Counter(execution.status for execution in self.executions)
        if self.summary.total_attacks != len(self.executions):
            raise ValueError(
                "summary.total_attacks must equal the number of executions"
            )
        if self.summary.finding_count != len(self.findings):
            raise ValueError("summary.finding_count must equal the number of findings")
        if self.summary.succeeded != status_counts[ExecutionStatus.succeeded]:
            raise ValueError("summary.succeeded must match execution statuses")
        if self.summary.failed != status_counts[ExecutionStatus.failed]:
            raise ValueError("summary.failed must match execution statuses")
        if self.summary.skipped != status_counts[ExecutionStatus.skipped]:
            raise ValueError("summary.skipped must match execution statuses")

        severity_counts = Counter(finding.severity for finding in self.findings)
        expected = {severity: severity_counts[severity] for severity in Severity}
        if self.summary.severity_counts != expected:
            raise ValueError("summary severity_counts must match findings")
        return self
