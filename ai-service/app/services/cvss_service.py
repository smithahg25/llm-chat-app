from cvss import CVSS3, CVSS4, CVSSError

from app.schemas.risk import CvssResult


class InvalidCvssVectorError(ValueError):
    """Raised when a user supplies a malformed or unsupported CVSS vector string."""


def score_to_severity(score: float) -> str:
    """Map a numeric 0.0–10.0 CVSS score to the standard qualitative severity label."""
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def evaluate_cvss(vector: str | None = None, supplied_score: float | None = None) -> CvssResult:
    """Deterministically calculate and validate CVSS v3.1 or v4.0 scores.

    Never invents a score when neither a valid vector nor a supplied score is present.
    """
    if vector is not None and vector.strip():
        cleaned = vector.strip()
        try:
            if cleaned.startswith("CVSS:3.1/"):
                parsed = CVSS3(cleaned)
                base_score = float(parsed.base_score)
                severity = str(parsed.severities()[0]).upper()
                return CvssResult(
                    available=True,
                    version="3.1",
                    base_score=base_score,
                    severity=severity,
                    normalized_vector=parsed.clean_vector(),
                    source="vector",
                )
            if cleaned.startswith("CVSS:4.0/"):
                parsed4 = CVSS4(cleaned)
                base_score = float(parsed4.base_score)
                severity = str(parsed4.severity).upper()
                return CvssResult(
                    available=True,
                    version="4.0",
                    base_score=base_score,
                    severity=severity,
                    normalized_vector=parsed4.clean_vector(),
                    source="vector",
                )
            raise InvalidCvssVectorError(
                "Unsupported CVSS vector version. Only CVSS:3.1/ and CVSS:4.0/ vectors are supported."
            )
        except InvalidCvssVectorError:
            raise
        except CVSSError as exc:
            raise InvalidCvssVectorError(f"Invalid CVSS vector string: {exc}") from exc
        except Exception as exc:
            raise InvalidCvssVectorError("Invalid CVSS vector string.") from exc

    if supplied_score is not None:
        score = round(float(supplied_score), 1)
        return CvssResult(
            available=True,
            version=None,
            base_score=score,
            severity=score_to_severity(score),
            normalized_vector=None,
            source="supplied_score",
        )

    return CvssResult(
        available=False,
        error="No CVSS vector or score provided.",
    )

