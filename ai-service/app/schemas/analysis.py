from enum import Enum
from pydantic import BaseModel, ConfigDict, Field


class ConfidenceLevel(str, Enum):
    """Qualitative confidence estimate (not a calibrated statistical probability)."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class VulnerabilityAnalysisResponse(BaseModel):
    """Structured defensive vulnerability analysis returned by the AI service."""

    model_config = ConfigDict(extra="forbid")

    vulnerability_type: str = Field(..., min_length=1, description="Identified vulnerability category.")
    summary: str = Field(..., min_length=1, description="Concise summary of the finding based on supplied data.")
    root_cause: str = Field(..., min_length=1, description="Technical root cause of the issue.")
    potential_impact: str = Field(..., min_length=1, description="Realistic potential impact without exaggeration.")
    exploitation_conditions: list[str] = Field(
        default_factory=list,
        description="Conditions required for exploitation, or explicit note if insufficient evidence.",
    )
    remediation: list[str] = Field(
        default_factory=list,
        description="Practical defensive remediation recommendations.",
    )
    validation_steps: list[str] = Field(
        default_factory=list,
        description="Concrete steps to verify that the fix works.",
    )
    assumptions: list[str] = Field(
        default_factory=list,
        description="Explicit assumptions made where context was incomplete.",
    )
    missing_information: list[str] = Field(
        default_factory=list,
        description="Information needed to confirm exploitability or refine remediation.",
    )
    confidence_level: ConfidenceLevel = Field(
        ...,
        description="Qualitative confidence estimate (LOW, MEDIUM, or HIGH).",
    )
    confidence_rationale: str = Field(
        ...,
        min_length=1,
        description="Explanation for the qualitative confidence level.",
    )
    evidence_used: list[str] = Field(
        default_factory=list,
        description="Specific facts or snippets from the submitted finding used in this analysis.",
    )

