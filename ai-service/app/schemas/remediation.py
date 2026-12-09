from typing import Any
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.analysis import ConfidenceLevel
from app.schemas.rag import RagSourceItem


class RemediationRequest(BaseModel):
    """Validated input payload for AI-powered vulnerability remediation generation."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    owner_id: str = Field(..., min_length=1, max_length=128)
    finding_id: str | None = Field(default=None, max_length=128)
    title: str = Field(..., min_length=1, max_length=300)
    description: str = Field(..., min_length=1, max_length=10000)
    cwe_id: str | None = Field(default=None, max_length=50)
    cve_id: str | None = Field(default=None, max_length=50)
    affected_file: str | None = Field(default=None, max_length=500)
    line_number: int | None = Field(default=None, ge=1, le=1000000)
    code_snippet: str | None = Field(default=None, max_length=15000)
    language: str | None = Field(default=None, max_length=50)
    framework: str | None = Field(default=None, max_length=100)
    existing_analysis: dict[str, Any] | None = None
    existing_risk_assessment: dict[str, Any] | None = None
    top_k: int = Field(default=5, ge=1, le=15)


class CodeExample(BaseModel):
    """Before-and-after code example matching the identified language and framework."""

    model_config = ConfigDict(extra="forbid")

    language: str = Field(..., min_length=1)
    framework: str | None = None
    before_code: str = Field(..., min_length=1)
    after_code: str = Field(..., min_length=1)
    notes: str | None = None


class RemediationModelOutput(BaseModel):
    """Structured JSON output expected from Groq before source-metadata hydration."""

    model_config = ConfigDict(extra="forbid")

    vulnerability_summary: str = Field(..., min_length=1)
    root_cause: str = Field(..., min_length=1)
    potential_security_impact: str = Field(..., min_length=1)
    affected_code_location: str = Field(..., min_length=1)
    recommended_remediation: list[str] = Field(default_factory=list)
    code_example: CodeExample | None = None
    implementation_steps: list[str] = Field(default_factory=list)
    recommended_regression_tests: list[str] = Field(default_factory=list)
    verification_checklist: list[str] = Field(default_factory=list)
    breaking_changes_and_compatibility: list[str] = Field(default_factory=list)
    cited_chunk_ids: list[str] = Field(default_factory=list)
    confidence_level: ConfidenceLevel
    limitations: list[str] = Field(default_factory=list)

    @field_validator("confidence_level", mode="before")
    @classmethod
    def normalize_confidence(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().upper()
        return value


class RemediationResponse(BaseModel):
    """Final validated remediation response with verified RAG source references."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str | None = None
    vulnerability_summary: str
    root_cause: str
    potential_security_impact: str
    affected_code_location: str
    recommended_remediation: list[str] = Field(default_factory=list)
    code_example: CodeExample | None = None
    implementation_steps: list[str] = Field(default_factory=list)
    recommended_regression_tests: list[str] = Field(default_factory=list)
    verification_checklist: list[str] = Field(default_factory=list)
    breaking_changes_and_compatibility: list[str] = Field(default_factory=list)
    evidence_sources: list[RagSourceItem] = Field(default_factory=list)
    evidence_available: bool
    retrieved_chunks_count: int
    confidence_level: ConfidenceLevel
    requires_manual_review: bool
    limitations: list[str] = Field(default_factory=list)

