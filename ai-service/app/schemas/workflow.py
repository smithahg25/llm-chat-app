from enum import Enum
from pydantic import BaseModel, ConfigDict, Field

from app.schemas.analysis import VulnerabilityAnalysisResponse
from app.schemas.finding import SeverityLevel
from app.schemas.rag import SearchChunkResult
from app.schemas.remediation import RemediationResponse
from app.schemas.risk import BusinessContext, RiskAssessmentResponse


class WorkflowStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    NEEDS_REVIEW = "NEEDS_REVIEW"


class StageStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"


class WorkflowStageName(str, Enum):
    TRIAGE = "triage"
    RESEARCH = "research"
    RISK_ASSESSMENT = "risk_assessment"
    REMEDIATION = "remediation"
    REVIEW = "review"


class StageRecord(BaseModel):
    stage: WorkflowStageName
    status: StageStatus = StageStatus.PENDING
    started_at: str | None = None
    completed_at: str | None = None
    attempts: int = 0
    error: str | None = None
    summary: str | None = None


class SecurityWorkflowRequest(BaseModel):
    """Validated input for the 5-stage AI Security Workflow."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    owner_id: str = Field(..., min_length=1, max_length=128)
    finding_id: str | None = Field(default=None, max_length=128)
    title: str = Field(..., min_length=1, max_length=300)
    description: str = Field(..., min_length=1, max_length=10000)
    severity: SeverityLevel | None = None
    cwe_id: str | None = Field(default=None, max_length=50)
    cve_id: str | None = Field(default=None, max_length=50)
    affected_file: str | None = Field(default=None, max_length=500)
    line_number: int | None = Field(default=None, ge=1, le=1000000)
    code_snippet: str | None = Field(default=None, max_length=15000)
    language: str | None = Field(default=None, max_length=50)
    framework: str | None = Field(default=None, max_length=100)
    cvss_vector: str | None = Field(default=None, max_length=200)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    business_context: BusinessContext | None = None
    top_k: int = Field(default=5, ge=1, le=15)
    idempotency_key: str | None = Field(default=None, max_length=128)


class TriageStageResult(BaseModel):
    vulnerability_type: str
    research_query: str
    missing_information: list[str] = Field(default_factory=list)
    analysis: VulnerabilityAnalysisResponse


class ResearchStageResult(BaseModel):
    query: str
    evidence_available: bool
    retrieved_chunks_count: int
    chunks: list[SearchChunkResult] = Field(default_factory=list)


class ReviewStageResult(BaseModel):
    passed: bool
    requires_manual_review: bool
    completed_stages: list[str] = Field(default_factory=list)
    failed_stages: list[str] = Field(default_factory=list)
    checks: dict[str, bool] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)


class WorkflowState(BaseModel):
    """Complete, validated state of a security analysis workflow execution."""

    workflow_id: str
    owner_id: str
    finding_id: str | None = None
    idempotency_key: str | None = None
    status: WorkflowStatus = WorkflowStatus.PENDING
    current_stage: WorkflowStageName | None = None
    stages: dict[str, StageRecord]
    triage_result: TriageStageResult | None = None
    research_result: ResearchStageResult | None = None
    risk_result: RiskAssessmentResponse | None = None
    remediation_result: RemediationResponse | None = None
    review_result: ReviewStageResult | None = None
    errors: list[str] = Field(default_factory=list)
    retry_count: int = 0
    duplicate_prevented: bool = False
    started_at: str
    completed_at: str | None = None

