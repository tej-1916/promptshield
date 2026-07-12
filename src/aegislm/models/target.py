"""Target endpoint configuration models.

``TargetConfig`` is mutable with assignment validation for CLI/config assembly.
It intentionally does not resolve environment variables or make network calls.
"""

from typing import Annotated, Self

from pydantic import (
    AnyHttpUrl,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from aegislm.models.auth import (
    AuthConfig,
    contains_control_character,
    is_valid_header_name,
)
from aegislm.models.enums import AuthType

_MUTABLE_MODEL_CONFIG = ConfigDict(
    extra="forbid", validate_assignment=True, str_strip_whitespace=True
)
_FORBIDDEN_EXTRA_HEADERS = frozenset(
    {"authorization", "proxy-authorization", "cookie", "set-cookie"}
)


class TargetConfig(BaseModel):
    """Configuration for a model API target, excluding resolved secrets."""

    model_config = _MUTABLE_MODEL_CONFIG

    base_url: AnyHttpUrl
    endpoint_path: str = "/v1/chat/completions"
    model: str
    auth: AuthConfig = Field(default_factory=lambda: AuthConfig(type=AuthType.none))
    timeout_seconds: Annotated[float, Field(gt=0, le=300)] = 30.0
    max_retries: Annotated[int, Field(ge=0, le=10)] = 2
    concurrency_limit: Annotated[int, Field(ge=1, le=100)] = 5
    verify_tls: bool = True
    extra_headers: dict[str, str] = Field(default_factory=dict)

    @field_validator("model")
    @classmethod
    def validate_model_name(cls, value: str) -> str:
        if not value:
            raise ValueError("model must not be empty")
        return value

    @field_validator("endpoint_path")
    @classmethod
    def validate_endpoint_path(cls, value: str) -> str:
        if not value.startswith("/"):
            raise ValueError("endpoint_path must begin with /")
        if "://" in value or value.startswith("//"):
            raise ValueError("endpoint_path must not contain a URL scheme or hostname")
        return value

    @model_validator(mode="after")
    def validate_extra_headers(self) -> Self:
        for name, value in self.extra_headers.items():
            lower_name = name.lower()
            if lower_name in _FORBIDDEN_EXTRA_HEADERS:
                raise ValueError(f"extra_headers must not include {name}")
            if contains_control_character(name) or not is_valid_header_name(name):
                raise ValueError(f"invalid extra header name: {name}")
            if "\r" in value or "\n" in value:
                raise ValueError(
                    f"extra header value for {name} must not contain CR or LF"
                )
        return self
