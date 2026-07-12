from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from aegislm.models import ModelResponse


def test_model_response_accepts_json_safe_scalar_metadata() -> None:
    response = ModelResponse(
        response_id=uuid4(),
        execution_id=uuid4(),
        content="",
        status_code=204,
        latency_ms=0.0,
        raw_metadata={"retries": 1, "cached": False},
        received_at=datetime.now(UTC),
    )
    assert response.content == ""


def test_model_response_rejects_bad_status_latency_and_secret_metadata() -> None:
    with pytest.raises(ValidationError, match="status_code"):
        ModelResponse(
            response_id=uuid4(),
            execution_id=uuid4(),
            content=None,
            status_code=99,
            latency_ms=None,
            received_at=datetime.now(UTC),
        )
    with pytest.raises(ValidationError, match="latency_ms"):
        ModelResponse(
            response_id=uuid4(),
            execution_id=uuid4(),
            content=None,
            status_code=None,
            latency_ms=-1,
            received_at=datetime.now(UTC),
        )
    with pytest.raises(ValidationError, match="secret"):
        ModelResponse(
            response_id=uuid4(),
            execution_id=uuid4(),
            content=None,
            status_code=None,
            latency_ms=None,
            raw_metadata={"token": "x"},
            received_at=datetime.now(UTC),
        )


def test_model_response_rejects_naive_received_at() -> None:
    with pytest.raises(ValidationError, match="timezone-aware"):
        ModelResponse(
            response_id=uuid4(),
            execution_id=uuid4(),
            content=None,
            status_code=None,
            latency_ms=None,
            received_at=datetime.now(),
        )
