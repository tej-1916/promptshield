import pytest
from pydantic import ValidationError

from aegislm.models import AuthConfig, AuthType


def test_none_auth_serializes_without_secret_values() -> None:
    auth = AuthConfig(type=AuthType.none)
    assert auth.model_dump() == {
        "type": AuthType.none,
        "env_var": None,
        "header_name": None,
    }


def test_bearer_auth_requires_valid_env_var() -> None:
    auth = AuthConfig(type=AuthType.bearer_env, env_var="AEGIS_TOKEN")
    assert auth.env_var == "AEGIS_TOKEN"
    with pytest.raises(ValidationError, match="env_var"):
        AuthConfig(type=AuthType.bearer_env, env_var="token-value")


def test_custom_header_auth_validates_header_name() -> None:
    AuthConfig(
        type=AuthType.custom_header_env, env_var="API_TOKEN", header_name="X-API-Key"
    )
    with pytest.raises(ValidationError, match="header_name"):
        AuthConfig(
            type=AuthType.custom_header_env,
            env_var="API_TOKEN",
            header_name="Bad: Header",
        )


def test_rejects_direct_secret_fields() -> None:
    with pytest.raises(ValidationError, match="secret fields"):
        AuthConfig(type=AuthType.none, token="raw")  # type: ignore[call-arg]
