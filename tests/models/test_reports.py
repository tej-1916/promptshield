from datetime import UTC, datetime, timedelta
from typing import Any, cast
from uuid import uuid4

import pytest
from pydantic import AnyHttpUrl, ValidationError

from aegislm.models import (
    AttackExecution,
    EvaluationFinding,
    ExecutionStatus,
    ModelResponse,
    ScanReport,
    ScanSummary,
    Severity,
    TargetConfig,
)


def _set_attr(obj: Any, name: str, value: Any) -> None:
    setattr(obj, name, value)


def _execution(status: ExecutionStatus = ExecutionStatus.succeeded) -> AttackExecution:
    started = datetime.now(UTC)
    return AttackExecution(
        execution_id=uuid4(),
        attack_id="abc",
        status=status,
        payload="p",
        started_at=started,
        completed_at=started + timedelta(milliseconds=1),
    )


def _report() -> ScanReport:
    execution = _execution()
    response = ModelResponse(
        response_id=uuid4(),
        execution_id=execution.execution_id,
        content="ok",
        status_code=200,
        latency_ms=10,
        received_at=datetime.now(UTC),
    )
    finding = EvaluationFinding(
        finding_id=uuid4(),
        attack_execution_id=execution.execution_id,
        title="Leak",
        severity=Severity.high,
        confidence=0.8,
        evidence="e",
        reason="r",
        remediation="fix",
        evaluator_name="rule",
    )
    summary = ScanSummary(
        total_attacks=1,
        succeeded=1,
        failed=0,
        skipped=0,
        finding_count=1,
        severity_counts={Severity.high: 1},
        risk_score=50,
    )
    return ScanReport(
        report_id=uuid4(),
        tool_version="0.1.0",
        target=TargetConfig(
            base_url=cast(AnyHttpUrl, "https://example.com"), model="m"
        ),
        started_at=datetime.now(UTC),
        completed_at=datetime.now(UTC),
        executions=(execution,),
        responses=(response,),
        findings=(finding,),
        summary=summary,
    )


def test_scan_summary_normalizes_missing_severity_counts() -> None:
    summary = ScanSummary(
        total_attacks=1,
        succeeded=1,
        failed=0,
        skipped=0,
        finding_count=1,
        severity_counts={Severity.critical: 1},
        risk_score=100,
    )
    assert summary.severity_counts[Severity.low] == 0
    assert summary.severity_counts[Severity.critical] == 1


def test_scan_report_validates_integrity_and_is_serializable() -> None:
    report = _report()
    dumped = report.model_dump(mode="json")
    assert dumped["schema_version"] == "1.0"
    with pytest.raises(ValidationError):
        _set_attr(report, "tool_version", "changed")


def test_scan_report_rejects_bad_references_and_summary_mismatch() -> None:
    report = _report()
    bad_response = ModelResponse(
        response_id=uuid4(),
        execution_id=uuid4(),
        content="ok",
        status_code=200,
        latency_ms=10,
        received_at=datetime.now(UTC),
    )
    with pytest.raises(ValidationError, match="response.execution_id"):
        ScanReport(**{**report.model_dump(), "responses": (bad_response,)})

    bad_summary = ScanSummary(
        total_attacks=1,
        succeeded=0,
        failed=0,
        skipped=0,
        finding_count=1,
        severity_counts={Severity.high: 1},
        risk_score=50,
    )
    with pytest.raises(ValidationError, match="summary.succeeded"):
        ScanReport(**{**report.model_dump(), "summary": bad_summary})


def test_scan_report_rejects_duplicate_response_execution_reference() -> None:
    report = _report()
    response = report.responses[0]
    duplicate = ModelResponse(
        response_id=uuid4(),
        execution_id=response.execution_id,
        content="ok2",
        status_code=200,
        latency_ms=12,
        received_at=datetime.now(UTC),
    )
    with pytest.raises(ValidationError, match="duplicated"):
        ScanReport(**{**report.model_dump(), "responses": (response, duplicate)})
