from enum import Enum
import re
from pydantic import BaseModel, ConfigDict, Field, field_validator

_CVE_REGEX = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


class AssetCriticality(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class InternetExposure(str, Enum):
    INTERNAL = "INTERNAL"
    PRIVATE = "PRIVATE"
    PUBLIC = "PUBLIC"


class DataSensitivity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ProductionStatus(str, Enum):
    DEVELOPMENT = "DEVELOPMENT"
    STAGING = "STAGING"
    PRODUCTION = "PRODUCTION"


class RiskPriority(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class ControlEffectiveness(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class AssessmentCompletenessStatus(str, Enum):
    COMPLETE = "COMPLETE"
    PROVISIONAL = "PROVISIONAL"
    INSUFFICIENT = "INSUFFICIENT"


class CompensatingControls(BaseModel):
    """Optional mitigating security controls with explicit effectiveness."""

    model_config = ConfigDict(extra="forbid")

    waf_enabled: bool = False
    mfa_required: bool = False
    network_segmented: bool = False
    rate_limited: bool = False
    control_effectiveness: ControlEffectiveness | None = None
    notes: str | None = Field(default=None, max_length=500)


class BusinessContext(BaseModel):
    """Validated business context; omitted fields stay None so missing context is explicit."""

    model_config = ConfigDict(extra="forbid")

    asset_criticality: AssetCriticality | None = None
    internet_exposure: InternetExposure | None = None
    data_sensitivity: DataSensitivity | None = None
    production_status: ProductionStatus | None = None
    compensating_controls: CompensatingControls | None = None


class RiskAssessmentRequest(BaseModel):
    """Input payload for deterministic vulnerability risk assessment."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    title: str = Field(..., min_length=1, max_length=300)
    description: str = Field(..., min_length=1, max_length=10000)
    cve_id: str | None = Field(default=None, max_length=50)
    cwe_id: str | None = Field(default=None, max_length=50)
    cvss_vector: str | None = Field(default=None, max_length=200)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    business_context: BusinessContext | None = None
    include_llm_explanation: bool = False

    @field_validator("cve_id", mode="before")
    @classmethod
    def validate_cve(cls, value: object) -> object:
        if value is None:
            return None
        if isinstance(value, str):
            cleaned = value.strip().upper()
            if not cleaned:
                return None
            if not _CVE_REGEX.match(cleaned):
                raise ValueError("Invalid CVE identifier format. Expected e.g. CVE-2024-37890.")
            return cleaned
        return value


class CvssResult(BaseModel):
    available: bool
    version: str | None = None
    base_score: float | None = None
    severity: str | None = None
    normalized_vector: str | None = None
    source: str | None = None
    error: str | None = None


class EpssResult(BaseModel):
    available: bool
    cve_id: str | None = None
    epss_probability: float | None = None
    percentile: float | None = None
    retrieved_at: str | None = None
    source: str = "FIRST EPSS API"
    cached: bool = False
    error: str | None = None


class LlmRiskExplanation(BaseModel):
    available: bool
    summary: str | None = None
    business_impact_explanation: str | None = None
    remediation_guidance: list[str] = Field(default_factory=list)
    error: str | None = None


class LlmRiskExplanationOutput(BaseModel):
    """Structured JSON schema expected from Groq for optional risk explanation."""

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(..., min_length=1)
    business_impact_explanation: str = Field(..., min_length=1)
    remediation_guidance: list[str] = Field(default_factory=list)


class AssessmentCompleteness(BaseModel):
    """Explicit metadata describing whether the assessment is complete or provisional."""

    status: AssessmentCompletenessStatus
    cvss_available: bool
    epss_available: bool
    business_context_supplied: bool
    missing_dimensions: list[str] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)


class ScoreBreakdown(BaseModel):
    """Transparent arithmetic breakdown of the internal business risk score."""

    technical_weight: float
    technical_raw_score: float | None = None
    technical_contribution: float
    exploit_weight: float
    exploit_raw_score: float | None = None
    exploit_contribution: float
    business_weight: float
    business_raw_score: float | None = None
    business_contribution: float
    control_reduction_applied: float = 0.0
    applied_controls: list[str] = Field(default_factory=list)
    ignored_controls: list[str] = Field(default_factory=list)
    final_internal_risk_score: float | None = None
    final_priority: RiskPriority


class RiskAssessmentResponse(BaseModel):
    finding_title: str
    cvss: CvssResult
    epss: EpssResult
    technical_severity: str
    exploit_likelihood: str
    business_impact: str
    internal_risk_score: float | None = None
    overall_priority: RiskPriority
    completeness: AssessmentCompleteness
    score_breakdown: ScoreBreakdown
    risk_factors: list[str] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    priority_explanation: str
    methodology_note: str
    llm_explanation: LlmRiskExplanation | None = None


class BatchRiskAssessRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings: list[RiskAssessmentRequest] = Field(..., min_length=1, max_length=25)


class BatchRiskAssessResponse(BaseModel):
    total: int
    priority_counts: dict[str, int]
    highest_priority: RiskPriority
    assessments: list[RiskAssessmentResponse]

