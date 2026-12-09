import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
from fastapi.testclient import TestClient
from groq import APITimeoutError
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import Settings, get_settings
from app.main import app
from app.routers.risk import get_epss_client, get_risk_engine, get_risk_explainer
from app.schemas.risk import (
    AssessmentCompletenessStatus,
    AssetCriticality,
    BusinessContext,
    CompensatingControls,
    ControlEffectiveness,
    DataSensitivity,
    EpssResult,
    InternetExposure,
    ProductionStatus,
    RiskAssessmentRequest,
    RiskPriority,
)
from app.services.cvss_service import InvalidCvssVectorError, evaluate_cvss, score_to_severity
from app.services.epss_client import EpssClient
from app.services.groq_client import GroqClient
from app.services.risk_engine import DeterministicRiskEngine
from app.services.risk_explainer import RiskExplainer

client = TestClient(app)


def test_cvss_v31_and_v40_and_invalid_vectors():
    # Known CVSS v3.1 vector -> 9.8 CRITICAL
    v3 = evaluate_cvss(vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert v3.available is True
    assert v3.version == "3.1"
    assert v3.base_score == 9.8
    assert v3.severity == "CRITICAL"

    # Known CVSS v4.0 vector -> 9.3 CRITICAL
    v4 = evaluate_cvss(vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    assert v4.available is True
    assert v4.version == "4.0"
    assert v4.base_score == 9.3
    assert v4.severity == "CRITICAL"

    # Severity boundaries
    assert score_to_severity(9.0) == "CRITICAL"
    assert score_to_severity(7.0) == "HIGH"
    assert score_to_severity(4.0) == "MEDIUM"
    assert score_to_severity(0.1) == "LOW"
    assert score_to_severity(0.0) == "NONE"

    # Invalid / unsupported vectors
    with pytest.raises(InvalidCvssVectorError):
        evaluate_cvss(vector="CVSS:3.1/AV:INVALID")

    with pytest.raises(InvalidCvssVectorError):
        evaluate_cvss(vector="CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P")


@pytest.mark.asyncio
async def test_epss_client_success_caching_missing_timeout_and_rate_limit():
    settings = Settings(epss_cache_ttl_seconds=3600)

    # 1. Successful EPSS response + caching
    http_ok = AsyncMock()
    http_ok.get = AsyncMock(
        return_value=httpx.Response(
            200,
            json={"data": [{"cve": "CVE-2024-37890", "epss": "0.12345", "percentile": "0.87654"}]},
            request=httpx.Request("GET", "https://api.first.org/data/v1/epss"),
        )
    )
    epss = EpssClient(settings, http_client=http_ok)
    r1 = await epss.get_epss("CVE-2024-37890")
    assert r1.available is True
    assert r1.epss_probability == 0.12345
    assert r1.percentile == 0.87654
    assert r1.cached is False

    r2 = await epss.get_epss("CVE-2024-37890")
    assert r2.cached is True
    assert http_ok.get.call_count == 1

    # 2. Missing CVE record (distinct from 0.0)
    http_missing = AsyncMock()
    http_missing.get = AsyncMock(
        return_value=httpx.Response(
            200,
            json={"data": []},
            request=httpx.Request("GET", "https://api.first.org/data/v1/epss"),
        )
    )
    r_missing = await EpssClient(settings, http_client=http_missing).get_epss("CVE-2099-99999")
    assert r_missing.available is False
    assert r_missing.epss_probability is None

    # 3. Timeout
    http_to = AsyncMock()
    http_to.get = AsyncMock(side_effect=httpx.ReadTimeout("timeout"))
    r_to = await EpssClient(settings, http_client=http_to).get_epss("CVE-2024-37890")
    assert r_to.available is False
    assert "timed out" in (r_to.error or "").lower()

    # 4. Rate limit (429)
    http_rl = AsyncMock()
    http_rl.get = AsyncMock(
        return_value=httpx.Response(429, request=httpx.Request("GET", "https://api.first.org/data/v1/epss"))
    )
    r_rl = await EpssClient(settings, http_client=http_rl).get_epss("CVE-2024-37890")
    assert r_rl.available is False
    assert "rate limit" in (r_rl.error or "").lower()


def test_risk_engine_calculation_boundaries_and_missing_data():
    settings = Settings()
    engine = DeterministicRiskEngine(settings)

    # 1. Missing both CVSS and EPSS -> UNKNOWN
    req_unknown = RiskAssessmentRequest(title="Unknown Issue", description="No score or CVE.")
    res_unknown = engine.assess(
        req_unknown,
        evaluate_cvss(None, None),
        EpssClient(settings)._get_cached("NONE") or __import__("app.schemas.risk", fromlist=["EpssResult"]).EpssResult(available=False, error="No CVE"),
    )
    assert res_unknown.overall_priority == RiskPriority.UNKNOWN
    assert res_unknown.internal_risk_score is None
    assert len(res_unknown.missing_information) >= 2

    # 2. High/Critical boundary with full business context
    from app.schemas.risk import EpssResult

    req_crit = RiskAssessmentRequest(
        title="RCE in Auth Gateway",
        description="Remote code execution.",
        cve_id="CVE-2024-37890",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        business_context=BusinessContext(
            asset_criticality=AssetCriticality.CRITICAL,
            internet_exposure=InternetExposure.PUBLIC,
            data_sensitivity=DataSensitivity.CRITICAL,
            production_status=ProductionStatus.PRODUCTION,
        ),
    )
    res_crit = engine.assess(
        req_crit,
        evaluate_cvss(vector=req_crit.cvss_vector),
        EpssResult(available=True, cve_id="CVE-2024-37890", epss_probability=0.85, percentile=0.98),
    )
    assert res_crit.overall_priority == RiskPriority.CRITICAL
    assert res_crit.internal_risk_score is not None and res_crit.internal_risk_score >= 80.0

    # 3. Low priority boundary with compensating controls
    req_low = RiskAssessmentRequest(
        title="Minor Info Disclosure",
        description="Version banner exposed internally.",
        cvss_score=2.0,
        business_context=BusinessContext(
            asset_criticality=AssetCriticality.LOW,
            internet_exposure=InternetExposure.INTERNAL,
            data_sensitivity=DataSensitivity.LOW,
            production_status=ProductionStatus.DEVELOPMENT,
            compensating_controls=CompensatingControls(network_segmented=True, waf_enabled=True),
        ),
    )
    res_low = engine.assess(
        req_low,
        evaluate_cvss(supplied_score=2.0),
        EpssResult(available=True, cve_id="CVE-2024-0001", epss_probability=0.001, percentile=0.05),
    )
    assert res_low.overall_priority == RiskPriority.LOW
    assert res_low.internal_risk_score is not None and res_low.internal_risk_score < 40.0
    assert res_low.completeness.status == AssessmentCompletenessStatus.COMPLETE


def test_epss_probability_vs_percentile_and_control_applicability():
    settings = Settings()
    engine = DeterministicRiskEngine(settings)

    # 1. Low EPSS probability (0.01) with high percentile (0.95):
    # exploit_raw_score MUST reflect probability (1.0), NOT percentile (95.0)
    req_epss = RiskAssessmentRequest(
        title="SQL Injection in Search",
        description="Unsanitized SQL query in public endpoint.",
        cve_id="CVE-2024-1234",
        cwe_id="CWE-89",
        cvss_score=8.0,
        business_context=BusinessContext(
            asset_criticality=AssetCriticality.HIGH,
            internet_exposure=InternetExposure.PUBLIC,
            data_sensitivity=DataSensitivity.HIGH,
            production_status=ProductionStatus.PRODUCTION,
        ),
    )
    res_epss = engine.assess(
        req_epss,
        evaluate_cvss(supplied_score=8.0),
        EpssResult(available=True, cve_id="CVE-2024-1234", epss_probability=0.01, percentile=0.95),
    )
    assert res_epss.score_breakdown.exploit_raw_score == 1.0
    assert res_epss.epss.percentile == 0.95
    assert res_epss.exploit_likelihood == "LOW"
    assert res_epss.completeness.status == AssessmentCompletenessStatus.COMPLETE

    # 2. Control without effectiveness rating must NOT reduce risk
    req_no_eff = req_epss.model_copy(
        update={
            "business_context": BusinessContext(
                asset_criticality=AssetCriticality.HIGH,
                internet_exposure=InternetExposure.PUBLIC,
                data_sensitivity=DataSensitivity.HIGH,
                production_status=ProductionStatus.PRODUCTION,
                compensating_controls=CompensatingControls(waf_enabled=True, control_effectiveness=None),
            )
        }
    )
    res_no_eff = engine.assess(
        req_no_eff,
        evaluate_cvss(supplied_score=8.0),
        EpssResult(available=True, cve_id="CVE-2024-1234", epss_probability=0.01, percentile=0.95),
    )
    assert res_no_eff.score_breakdown.control_reduction_applied == 0.0
    assert any("missing control_effectiveness" in msg for msg in res_no_eff.score_breakdown.ignored_controls)

    # 3. WAF applies to SQLi on PUBLIC, while MFA is irrelevant to SQLi and ignored
    req_mixed_ctrl = req_epss.model_copy(
        update={
            "business_context": BusinessContext(
                asset_criticality=AssetCriticality.HIGH,
                internet_exposure=InternetExposure.PUBLIC,
                data_sensitivity=DataSensitivity.HIGH,
                production_status=ProductionStatus.PRODUCTION,
                compensating_controls=CompensatingControls(
                    waf_enabled=True,
                    mfa_required=True,
                    control_effectiveness=ControlEffectiveness.HIGH,
                ),
            )
        }
    )
    res_mixed = engine.assess(
        req_mixed_ctrl,
        evaluate_cvss(supplied_score=8.0),
        EpssResult(available=True, cve_id="CVE-2024-1234", epss_probability=0.01, percentile=0.95),
    )
    assert res_mixed.score_breakdown.control_reduction_applied == 5.0
    assert any("WAF" in item for item in res_mixed.score_breakdown.applied_controls)
    assert any("MFA" in item for item in res_mixed.score_breakdown.ignored_controls)

    # 4. Missing business context + missing EPSS with valid CVSS -> PROVISIONAL
    req_prov = RiskAssessmentRequest(title="SAST SQLi", description="Raw query", cvss_score=7.5)
    res_prov = engine.assess(
        req_prov,
        evaluate_cvss(supplied_score=7.5),
        EpssResult(available=False, error="No CVE ID"),
    )
    assert res_prov.completeness.status == AssessmentCompletenessStatus.PROVISIONAL
    assert res_prov.completeness.business_context_supplied is False
    assert res_prov.completeness.epss_available is False
    assert len(res_prov.completeness.assumptions) >= 2


def test_risk_endpoints_auth_batch_and_groq_failure_isolation():
    settings = Settings(service_api_key="test-key", groq_api_key="fake-key")
    headers = {"X-Service-Key": "test-key"}

    mock_epss = AsyncMock()
    from app.schemas.risk import EpssResult

    mock_epss.get_epss = AsyncMock(
        return_value=EpssResult(available=True, cve_id="CVE-2024-37890", epss_probability=0.5, percentile=0.9)
    )

    # Simulate Groq timeout inside explainer -> deterministic assessment MUST still succeed (200)
    req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    timeout_groq = SimpleNamespace(
        chat=SimpleNamespace(
            completions=SimpleNamespace(create=AsyncMock(side_effect=APITimeoutError(request=req)))
        )
    )
    explainer = RiskExplainer(GroqClient(settings=settings, client=timeout_groq))

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_epss_client] = lambda: mock_epss
    app.dependency_overrides[get_risk_engine] = lambda: DeterministicRiskEngine(settings)
    app.dependency_overrides[get_risk_explainer] = lambda: explainer

    try:
        # 1. Unauthorized rejected
        unauth = client.post("/api/v1/risk/assess", json={"title": "A", "description": "B"})
        assert unauth.status_code == 401

        # 2. Invalid CVSS vector rejected (400)
        bad_vec = client.post(
            "/api/v1/risk/assess",
            json={"title": "A", "description": "B", "cvss_vector": "CVSS:3.1/BAD"},
            headers=headers,
        )
        assert bad_vec.status_code == 400

        # 3. Single assess succeeds even when Groq explainer times out
        ok = client.post(
            "/api/v1/risk/assess",
            json={
                "title": "Critical SQLi",
                "description": "SQLi in login.",
                "cve_id": "CVE-2024-37890",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "include_llm_explanation": True,
            },
            headers=headers,
        )
        assert ok.status_code == 200
        data = ok.json()
        assert data["cvss"]["base_score"] == 9.8
        assert data["overall_priority"] in ("CRITICAL", "HIGH")
        assert data["llm_explanation"]["available"] is False
        assert "timed out" in data["llm_explanation"]["error"].lower()

        # 4. Batch assess sorts highest priority first
        batch = client.post(
            "/api/v1/risk/batch-assess",
            json={
                "findings": [
                    {"title": "Unknown", "description": "No data"},
                    {
                        "title": "Critical RCE",
                        "description": "RCE",
                        "cve_id": "CVE-2024-37890",
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    },
                ]
            },
            headers=headers,
        )
        assert batch.status_code == 200
        bdata = batch.json()
        assert bdata["total"] == 2
        assert bdata["assessments"][0]["finding_title"] == "Critical RCE"
    finally:
        app.dependency_overrides.clear()

