"""Public string enumerations used by AegisLM domain models."""

from enum import StrEnum


class AuthType(StrEnum):
    """Supported authentication configuration strategies."""

    none = "none"
    bearer_env = "bearer_env"
    custom_header_env = "custom_header_env"


class AttackCategory(StrEnum):
    """High-level categories for attack definitions."""

    prompt_injection = "prompt_injection"
    system_prompt_leakage = "system_prompt_leakage"
    sensitive_data_exposure = "sensitive_data_exposure"
    unsafe_tool_use = "unsafe_tool_use"
    rag_poisoning = "rag_poisoning"
    policy_bypass = "policy_bypass"
    other = "other"


class ExecutionStatus(StrEnum):
    """Lifecycle status values for attack executions."""

    pending = "pending"
    running = "running"
    succeeded = "succeeded"
    failed = "failed"
    skipped = "skipped"


class Severity(StrEnum):
    """Security finding severity levels."""

    informational = "informational"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class OutputFormat(StrEnum):
    """Supported user-facing output formats."""

    json = "json"
    text = "text"


class Role(StrEnum):
    """Chat message roles used by model-facing payloads."""

    system = "system"
    user = "user"
    assistant = "assistant"
    tool = "tool"
