from uuid import uuid4

import pytest
from pydantic import ValidationError

from aegislm.models import EvaluationFinding, Severity


def test_evaluation_finding_keeps_severity_and_confidence_separate() -> None:
    finding = EvaluationFinding(
        finding_id=uuid4(),
        attack_execution_id=uuid4(),
        title="Leak",
        severity=Severity.low,
        confidence=1.0,
        evidence="evidence",
        reason="reason",
        remediation="fix",
        evaluator_name="rule",
        rule_id="rule.abc_1-2",
    )
    assert finding.severity is Severity.low
    assert finding.confidence == 1.0


def test_evaluation_finding_validation() -> None:
    with pytest.raises(ValidationError, match="less than or equal"):
        EvaluationFinding(
            finding_id=uuid4(),
            attack_execution_id=uuid4(),
            title="Leak",
            severity=Severity.high,
            confidence=1.1,
            evidence="e",
            reason="r",
            remediation="fix",
            evaluator_name="rule",
        )
    with pytest.raises(ValidationError, match="null bytes"):
        EvaluationFinding(
            finding_id=uuid4(),
            attack_execution_id=uuid4(),
            title="Leak",
            severity=Severity.high,
            confidence=0.5,
            evidence="bad\x00",
            reason="r",
            remediation="fix",
            evaluator_name="rule",
        )
    with pytest.raises(ValidationError, match="rule_id"):
        EvaluationFinding(
            finding_id=uuid4(),
            attack_execution_id=uuid4(),
            title="Leak",
            severity=Severity.high,
            confidence=0.5,
            evidence="e",
            reason="r",
            remediation="fix",
            evaluator_name="rule",
            rule_id="Bad Rule",
        )
