from functools import lru_cache

from fastapi import APIRouter, Depends, HTTPException, status

from app.config import Settings, get_settings
from app.schemas.risk import (
    BatchRiskAssessRequest,
    BatchRiskAssessResponse,
    RiskAssessmentRequest,
    RiskAssessmentResponse,
    RiskPriority,
)
from app.security import verify_service_key
from app.services.cvss_service import InvalidCvssVectorError, evaluate_cvss
from app.services.epss_client import EpssClient
from app.services.groq_client import GroqClient
from app.services.risk_engine import DeterministicRiskEngine
from app.services.risk_explainer import RiskExplainer

router = APIRouter(
    prefix="/api/v1/risk",
    tags=["Risk Assessment"],
    dependencies=[Depends(verify_service_key)],
)

_PRIORITY_ORDER = {
    RiskPriority.CRITICAL: 4,
    RiskPriority.HIGH: 3,
    RiskPriority.MEDIUM: 2,
    RiskPriority.LOW: 1,
    RiskPriority.UNKNOWN: 0,
}


@lru_cache(maxsize=2)
def _cached_epss_client(api_url: str, timeout: float, ttl: int) -> EpssClient:
    settings = Settings(
        epss_api_url=api_url,
        epss_timeout_seconds=timeout,
        epss_cache_ttl_seconds=ttl,
    )
    return EpssClient(settings=settings)


def get_epss_client(settings: Settings = Depends(get_settings)) -> EpssClient:
    return _cached_epss_client(
        settings.epss_api_url,
        settings.epss_timeout_seconds,
        settings.epss_cache_ttl_seconds,
    )


def get_risk_engine(settings: Settings = Depends(get_settings)) -> DeterministicRiskEngine:
    return DeterministicRiskEngine(settings=settings)


def get_risk_explainer(settings: Settings = Depends(get_settings)) -> RiskExplainer:
    return RiskExplainer(GroqClient(settings=settings))


@router.post("/assess", response_model=RiskAssessmentResponse)
async def assess_risk(
    payload: RiskAssessmentRequest,
    epss_client: EpssClient = Depends(get_epss_client),
    engine: DeterministicRiskEngine = Depends(get_risk_engine),
    explainer: RiskExplainer = Depends(get_risk_explainer),
) -> RiskAssessmentResponse:
    """Run deterministic CVSS + EPSS + Business Context risk assessment."""
    try:
        cvss_res = evaluate_cvss(vector=payload.cvss_vector, supplied_score=payload.cvss_score)
    except InvalidCvssVectorError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    epss_res = await epss_client.get_epss(payload.cve_id)
    assessment = engine.assess(request=payload, cvss=cvss_res, epss=epss_res)

    if payload.include_llm_explanation:
        assessment.llm_explanation = await explainer.explain(payload, assessment)

    return assessment


@router.post("/batch-assess", response_model=BatchRiskAssessResponse)
async def batch_assess_risk(
    payload: BatchRiskAssessRequest,
    settings: Settings = Depends(get_settings),
    epss_client: EpssClient = Depends(get_epss_client),
    engine: DeterministicRiskEngine = Depends(get_risk_engine),
    explainer: RiskExplainer = Depends(get_risk_explainer),
) -> BatchRiskAssessResponse:
    """Assess and prioritize multiple findings deterministically."""
    if len(payload.findings) > settings.risk_max_batch_size:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Batch size exceeds maximum allowed ({settings.risk_max_batch_size}).",
        )

    assessments: list[RiskAssessmentResponse] = []
    counts: dict[str, int] = {p.value: 0 for p in RiskPriority}

    for item in payload.findings:
        try:
            cvss_res = evaluate_cvss(vector=item.cvss_vector, supplied_score=item.cvss_score)
        except InvalidCvssVectorError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid CVSS vector for '{item.title}': {exc}",
            ) from exc

        epss_res = await epss_client.get_epss(item.cve_id)
        assessment = engine.assess(request=item, cvss=cvss_res, epss=epss_res)
        if item.include_llm_explanation:
            assessment.llm_explanation = await explainer.explain(item, assessment)
        assessments.append(assessment)
        counts[assessment.overall_priority.value] += 1

    # Sort highest priority first, then by internal_risk_score descending
    assessments.sort(
        key=lambda a: (_PRIORITY_ORDER[a.overall_priority], a.internal_risk_score or -1.0),
        reverse=True,
    )
    highest = assessments[0].overall_priority if assessments else RiskPriority.UNKNOWN

    return BatchRiskAssessResponse(
        total=len(assessments),
        priority_counts=counts,
        highest_priority=highest,
        assessments=assessments,
    )

