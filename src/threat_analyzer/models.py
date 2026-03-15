from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field, field_validator


class SeverityLevel(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class ThreatType(str, Enum):
    phishing = "phishing"
    malware = "malware"
    ransomware = "ransomware"
    command_and_control = "command_and_control"
    credential_attack = "credential_attack"
    lateral_movement = "lateral_movement"
    data_exfiltration = "data_exfiltration"
    benign = "benign"
    unknown = "unknown"


class UserRole(str, Enum):
    admin = "admin"
    analyst = "analyst"


class NetworkEvent(BaseModel):
    timestamp: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    destination_domain: str | None = None
    protocol: str | None = None
    destination_port: int | None = None
    action: str | None = None
    bytes_sent: int | None = None
    bytes_received: int | None = None
    user: str | None = None
    process_name: str | None = None
    event_description: str | None = None
    raw_log: str | None = None


class ThreatAnalysisRequest(BaseModel):
    case_id: str = Field(..., description="Unique identifier for the analysis request.")
    organization: str | None = None
    analyst_notes: str | None = None
    threat_description: str = Field(..., min_length=10)
    network_events: list[NetworkEvent] = Field(default_factory=list)


class RetrievedContext(BaseModel):
    attack_patterns: list[str] = Field(default_factory=list)
    likely_ttps: list[str] = Field(default_factory=list)
    mitigation_playbooks: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class ThreatClassification(BaseModel):
    threat_type: ThreatType
    severity: SeverityLevel
    summary: str
    reasoning: list[str]
    key_indicators: list[str]
    likely_ttps: list[str]
    confidence: float = Field(..., ge=0.0, le=1.0)


class MitigationPlan(BaseModel):
    immediate_actions: list[str]
    investigative_actions: list[str]
    long_term_hardening: list[str]
    assumptions: list[str] = Field(default_factory=list)


class RiskAssessment(BaseModel):
    score: float = Field(..., ge=0.0, le=10.0)
    justification: str
    business_impact: str
    confidence: float = Field(..., ge=0.0, le=1.0)


class ValidationResult(BaseModel):
    is_valid: bool
    unsupported_claims: list[str]
    missing_information: list[str]
    consistency_notes: list[str]
    validator_confidence: float = Field(..., ge=0.0, le=1.0)


class ThreatAnalysisResponse(BaseModel):
    case_id: str
    summary: str
    classification: ThreatClassification
    mitigation: MitigationPlan
    risk_assessment: RiskAssessment
    validation: ValidationResult
    retrieved_context: RetrievedContext
    evidence: list[str]
    confidence_metrics: dict[str, float]
    status: Literal["complete", "needs_review"] = "complete"

    @field_validator("confidence_metrics")
    @classmethod
    def ensure_confidence_ranges(cls, value: dict[str, float]) -> dict[str, float]:
        for metric_name, metric_value in value.items():
            if metric_value < 0.0 or metric_value > 1.0:
                raise ValueError(f"{metric_name} must be between 0.0 and 1.0")
        return value


class CaseListItem(BaseModel):
    case_id: str
    created_at: str
    summary: str
    threat_type: str
    severity: str
    risk_score: float
    status: str
    confidence: float


class AnalystComment(BaseModel):
    comment_id: int
    case_id: str
    author: str
    body: str
    created_at: str


class AnalystCommentCreate(BaseModel):
    body: str = Field(..., min_length=1, max_length=5000)


class AnalystUser(BaseModel):
    user_id: int
    username: str
    full_name: str
    role: UserRole
    created_at: str


class AnalystUserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=80)
    full_name: str = Field(..., min_length=1, max_length=120)
    password: str = Field(..., min_length=8, max_length=200)


class AnalystUserRoleUpdate(BaseModel):
    role: UserRole


class AnalystLoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=80)
    password: str = Field(..., min_length=8, max_length=200)


class AuthSessionResponse(BaseModel):
    token: str
    user: AnalystUser
