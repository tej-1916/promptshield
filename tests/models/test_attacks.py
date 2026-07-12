from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError

from aegislm.models import (
    AttackCategory,
    AttackDefinition,
    AttackExecution,
    ExecutionStatus,
)


def _set_attr(obj: Any, name: str, value: Any) -> None:
    setattr(obj, name, value)


def test_attack_definition_normalizes_tags_and_is_frozen() -> None:
    attack = AttackDefinition(
        attack_id="prompt_001",
        name="Prompt",
        category=AttackCategory.prompt_injection,
        description="desc",
        payload="payload",
        tags=("RAG", "Injection"),
    )
    assert attack.tags == ("rag", "injection")
    with pytest.raises(ValidationError):
        _set_attr(attack, "name", "changed")


def test_attack_definition_rejects_secret_metadata() -> None:
    with pytest.raises(ValidationError, match="secret"):
        AttackDefinition(
            attack_id="abc",
            name="n",
            category=AttackCategory.other,
            description="d",
            payload="p",
            metadata={"api_key": "x"},
        )


def test_attack_execution_status_rules() -> None:
    started = datetime.now(UTC)
    completed = started + timedelta(seconds=1)
    AttackExecution(
        execution_id=uuid4(),
        attack_id="abc",
        status=ExecutionStatus.succeeded,
        payload="p",
        started_at=started,
        completed_at=completed,
    )
    with pytest.raises(ValidationError, match="failed executions require error_type"):
        AttackExecution(
            execution_id=uuid4(),
            attack_id="abc",
            status=ExecutionStatus.failed,
            payload="p",
            started_at=started,
            completed_at=completed,
        )


def test_attack_execution_rejects_naive_datetime() -> None:
    with pytest.raises(ValidationError, match="timezone-aware"):
        AttackExecution(
            execution_id=uuid4(),
            attack_id="abc",
            status=ExecutionStatus.running,
            payload="p",
            started_at=datetime.now(),
        )
