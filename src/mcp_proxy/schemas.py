from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Action(StrEnum):
    ALLOW = "ALLOW"
    ALERT = "ALERT"
    BLOCK = "BLOCK"


class RuleCategory(StrEnum):
    TOOL_POISONING = "tool_poisoning"
    PATH_TRAVERSAL = "path_traversal"
    DLP_SECRET = "dlp_secret"
    INJECTION = "prompt_injection"


class DetectionRule(BaseModel):
    """Single Detection-as-Code rule loaded from YAML."""

    id: str = Field(..., examples=["DLP-001"])
    name: str
    category: RuleCategory
    severity: Severity
    action: Action
    description: str
    patterns: list[str] = Field(default_factory=list)
    min_entropy: float | None = Field(default=None, ge=0.0, le=8.0)
    owasp_llm: str | None = Field(default=None, examples=["LLM02:2025"])
    mitre_attack: str | None = Field(default=None, examples=["T1552.001"])
    enabled: bool = True


class RulesConfig(BaseModel):
    """Root schema for rules.yaml."""

    version: str = "1.0"
    rules: list[DetectionRule]


class SecurityEvent(BaseModel):
    """Structured SOC event aligned with Elastic Common Schema (ECS)."""

    timestamp: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat(),
        alias="@timestamp",
    )
    session_id: str
    direction: str = Field(..., description="client_to_server or server_to_client")
    rpc_method: str | None = None
    tool_name: str | None = None
    rule_id: str
    rule_name: str
    category: RuleCategory
    severity: Severity
    action: Action
    redacted_match: str = Field(..., description="Masked snippet safe for SIEM ingestion")
    entropy: float | None = None
    owasp_llm: str | None = None
    mitre_attack: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    model_config = {"populate_by_name": True}
