from typing import cast

import pytest
from pydantic import AnyHttpUrl, ValidationError

from aegislm.models import TargetConfig


def test_valid_target_config() -> None:
    target = TargetConfig(
        base_url=cast(AnyHttpUrl, "https://example.com"), model="gpt-test"
    )
    assert str(target.base_url) == "https://example.com/"
    assert target.endpoint_path == "/v1/chat/completions"


def test_rejects_invalid_endpoint_path() -> None:
    with pytest.raises(ValidationError, match="endpoint_path"):
        TargetConfig(
            base_url=cast(AnyHttpUrl, "https://example.com"),
            endpoint_path="https://evil.test/v1",
            model="m",
        )


def test_rejects_sensitive_extra_headers_and_crlf_values() -> None:
    with pytest.raises(ValidationError, match="Authorization"):
        TargetConfig(
            base_url=cast(AnyHttpUrl, "https://example.com"),
            model="m",
            extra_headers={"Authorization": "x"},
        )
    with pytest.raises(ValidationError, match="CR or LF"):
        TargetConfig(
            base_url=cast(AnyHttpUrl, "https://example.com"),
            model="m",
            extra_headers={"X-Test": "a\nb"},
        )


def test_extra_headers_default_is_not_shared() -> None:
    first = TargetConfig(base_url=cast(AnyHttpUrl, "https://example.com"), model="a")
    second = TargetConfig(base_url=cast(AnyHttpUrl, "https://example.org"), model="b")
    first.extra_headers["X-Test"] = "one"
    assert second.extra_headers == {}
