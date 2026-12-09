from enum import Enum
from pydantic import BaseModel, ConfigDict, Field, field_validator


class SeverityLevel(str, Enum):
    """Supported vulnerability severity levels."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class VulnerabilityAnalysisRequest(BaseModel):
    """Validated input payload for AI-powered vulnerability analysis.

    Uses `extra="forbid"` so unexpected fields are rejected at the API boundary.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    title: str = Field(..., min_length=1, max_length=300, description="Short title of the security finding.")
    description: str = Field(..., min_length=1, max_length=10000, description="Detailed description of the finding.")
    severity: SeverityLevel | None = Field(default=None, description="Optional severity classification.")
    cwe: str | None = Field(default=None, max_length=50, description="Optional CWE identifier (e.g. CWE-89).")
    cve: str | None = Field(default=None, max_length=50, description="Optional CVE identifier (e.g. CVE-2024-37890).")
    affected_component: str | None = Field(
        default=None, max_length=500, description="Optional file path, endpoint, or package name."
    )
    evidence: str | None = Field(
        default=None, max_length=15000, description="Optional code snippet, log excerpt, or scanner evidence."
    )

    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, value: object) -> object:
        """Allow case-insensitive severity strings while rejecting invalid values."""
        if isinstance(value, str):
            cleaned = value.strip().upper()
            if not cleaned:
                return None
            return cleaned
        return value

