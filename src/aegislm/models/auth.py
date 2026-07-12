"""Authentication configuration models.

``AuthConfig`` is mutable with assignment validation because users may build target
configuration incrementally. It never stores resolved secret values; only the
name of an environment variable may be serialized.
"""

import re
from typing import Self

from pydantic import BaseModel, ConfigDict, model_validator

from aegislm.models.enums import AuthType

ENV_VAR_PATTERN = re.compile(r"^[A-Z_][A-Z0-9_]*$")
HTTP_TOKEN_PATTERN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_SECRET_FIELD_NAMES = frozenset({"token", "api_key", "password", "secret"})


def is_valid_header_name(value: str) -> bool:
    """Return whether a string is a valid HTTP token-like header name."""

    return bool(HTTP_TOKEN_PATTERN.fullmatch(value))


def contains_control_character(value: str) -> bool:
    """Return whether a string contains ASCII control characters."""

    return any(ord(char) < 32 or ord(char) == 127 for char in value)


class AuthConfig(BaseModel):
    """Serializable authentication configuration that references secrets by env var."""

    model_config = ConfigDict(
        extra="forbid", validate_assignment=True, str_strip_whitespace=True
    )

    type: AuthType
    env_var: str | None = None
    header_name: str | None = None

    @model_validator(mode="before")
    @classmethod
    def reject_secret_fields(cls, data: object) -> object:
        if isinstance(data, dict):
            forbidden = _SECRET_FIELD_NAMES.intersection(data)
            if forbidden:
                names = ", ".join(sorted(forbidden))
                raise ValueError(
                    f"secret fields are not allowed in AuthConfig: {names}"
                )
        return data

    @model_validator(mode="after")
    def validate_auth_type_requirements(self) -> Self:
        if self.env_var is not None and not ENV_VAR_PATTERN.fullmatch(self.env_var):
            raise ValueError("env_var must match ^[A-Z_][A-Z0-9_]*$")
        if self.header_name is not None and (
            contains_control_character(self.header_name)
            or not is_valid_header_name(self.header_name)
        ):
            raise ValueError("header_name must be a valid HTTP token header name")

        if self.type is AuthType.none:
            if self.env_var is not None or self.header_name is not None:
                raise ValueError(
                    "AuthType.none must not include env_var or header_name"
                )
        elif self.type is AuthType.bearer_env:
            if self.env_var is None:
                raise ValueError("AuthType.bearer_env requires env_var")
            if self.header_name is not None:
                raise ValueError("AuthType.bearer_env must not include header_name")
        elif self.type is AuthType.custom_header_env and (
            self.env_var is None or self.header_name is None
        ):
            raise ValueError(
                "AuthType.custom_header_env requires env_var and header_name"
            )
        return self


NONE_AUTH = AuthConfig(type=AuthType.none)
