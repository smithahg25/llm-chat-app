from fastapi import APIRouter, Depends, HTTPException

from app.config import Settings, get_settings
from app.schemas.analysis import VulnerabilityAnalysisResponse
from app.schemas.finding import VulnerabilityAnalysisRequest
from app.security import verify_service_key
from app.services.groq_client import GroqClient, GroqServiceError
from app.services.vulnerability_analyzer import VulnerabilityAnalyzer

router = APIRouter(
    prefix="/api/v1/analysis",
    tags=["Vulnerability Analysis"],
    dependencies=[Depends(verify_service_key)],
)


def get_vulnerability_analyzer(settings: Settings = Depends(get_settings)) -> VulnerabilityAnalyzer:
    """FastAPI dependency that constructs the analyzer with current settings."""
    return VulnerabilityAnalyzer(GroqClient(settings=settings))


@router.post("/vulnerability", response_model=VulnerabilityAnalysisResponse)
async def analyze_vulnerability(
    payload: VulnerabilityAnalysisRequest,
    analyzer: VulnerabilityAnalyzer = Depends(get_vulnerability_analyzer),
) -> VulnerabilityAnalysisResponse:
    """Analyze a security finding using Groq and return validated structured output."""
    try:
        return await analyzer.analyze(payload)
    except GroqServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

