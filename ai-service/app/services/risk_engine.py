from app.config import Settings
from app.schemas.risk import (
    AssessmentCompleteness,
    AssessmentCompletenessStatus,
    AssetCriticality,
    BusinessContext,
    CompensatingControls,
    ControlEffectiveness,
    CvssResult,
    DataSensitivity,
    EpssResult,
    InternetExposure,
    ProductionStatus,
    RiskAssessmentRequest,
    RiskAssessmentResponse,
    RiskPriority,
    ScoreBreakdown,
)

_CRITICALITY_SCORES = {
    AssetCriticality.LOW: 25.0,
    AssetCriticality.MEDIUM: 50.0,
    AssetCriticality.HIGH: 75.0,
    AssetCriticality.CRITICAL: 100.0,
}

_EXPOSURE_SCORES = {
    InternetExposure.INTERNAL: 25.0,
    InternetExposure.PRIVATE: 60.0,
    InternetExposure.PUBLIC: 100.0,
}

_SENSITIVITY_SCORES = {
    DataSensitivity.LOW: 25.0,
    DataSensitivity.MEDIUM: 50.0,
    DataSensitivity.HIGH: 75.0,
    DataSensitivity.CRITICAL: 100.0,
}

_PRODUCTION_SCORES = {
    ProductionStatus.DEVELOPMENT: 20.0,
    ProductionStatus.STAGING: 55.0,
    ProductionStatus.PRODUCTION: 100.0,
}

_EFFECTIVENESS_MULTIPLIER = {
    ControlEffectiveness.LOW: 0.25,
    ControlEffectiveness.MEDIUM: 0.50,
    ControlEffectiveness.HIGH: 1.00,
}

# Neutral baseline (50/100) used when an optional sub-dimension is missing
# so missing data is never silently treated as zero risk.
_MISSING_NEUTRAL_BASELINE = 50.0
_MAX_CONTROL_REDUCTION = 12.0
_POINTS_PER_CONTROL_AT_HIGH = 5.0

_WAF_CWES = {"CWE-79", "CWE-89", "CWE-94", "CWE-20", "CWE-601", "CWE-918", "CWE-352"}
_WAF_KEYWORDS = ("sql injection", "sqli", "xss", "cross-site", "csrf", "ssrf", "redirect", "injection")

_MFA_CWES = {"CWE-287", "CWE-306", "CWE-798", "CWE-521", "CWE-288"}
_MFA_KEYWORDS = ("auth", "login", "password", "credential", "session", "jwt", "token", "account takeover")

_RATELIMIT_CWES = {"CWE-307", "CWE-770", "CWE-400"}
_RATELIMIT_KEYWORDS = ("brute", "dos", "denial of service", "enumeration", "flood", "rate limit")


def _score_to_label(score: float) -> str:
    if score >= 80.0:
        return "CRITICAL"
    if score >= 60.0:
        return "HIGH"
    if score >= 40.0:
        return "MEDIUM"
    return "LOW"


def _evaluate_controls(
    controls: CompensatingControls | None,
    request: RiskAssessmentRequest,
    exposure: InternetExposure | None,
) -> tuple[float, list[str], list[str], list[str]]:
    """Evaluate which enabled controls meaningfully apply and have explicit effectiveness.

    Returns: (reduction_points, applied_controls, ignored_controls, assumptions)
    """
    if controls is None:
        return 0.0, [], [], []

    enabled = [
        name
        for name, flag in (
            ("WAF", controls.waf_enabled),
            ("MFA", controls.mfa_required),
            ("Network Segmentation", controls.network_segmented),
            ("Rate Limiting", controls.rate_limited),
        )
        if flag
    ]
    if not enabled:
        return 0.0, [], [], []

    if controls.control_effectiveness is None:
        ignored = [
            f"{name} enabled but ignored (missing control_effectiveness rating)" for name in enabled
        ]
        assumptions = [
            "Compensating controls without an explicit control_effectiveness rating do not reduce risk."
        ]
        return 0.0, [], ignored, assumptions

    multiplier = _EFFECTIVENESS_MULTIPLIER[controls.control_effectiveness]
    cwe = (request.cwe_id or "").strip().upper()
    text = f"{request.title} {request.description}".lower()

    applied: list[str] = []
    ignored: list[str] = []

    for name in enabled:
        is_applicable = False
        reason = ""

        if name == "WAF":
            if exposure == InternetExposure.INTERNAL:
                reason = "not applicable to INTERNAL-only exposure"
            elif cwe in _WAF_CWES or any(kw in text for kw in _WAF_KEYWORDS):
                is_applicable = True
            else:
                reason = "not applicable to non-web/non-injection vulnerability"

        elif name == "MFA":
            if cwe in _MFA_CWES or any(kw in text for kw in _MFA_KEYWORDS):
                is_applicable = True
            else:
                reason = "not applicable to non-authentication vulnerability"

        elif name == "Network Segmentation":
            if exposure == InternetExposure.PUBLIC:
                reason = "does not mitigate direct PUBLIC internet exposure"
            elif exposure in (InternetExposure.INTERNAL, InternetExposure.PRIVATE) or any(
                kw in text for kw in ("lateral", "internal", "jndi", "ssrf", "rce")
            ):
                is_applicable = True
            else:
                reason = "exposure context insufficient to confirm segmentation mitigation"

        elif name == "Rate Limiting":
            if cwe in _RATELIMIT_CWES or any(kw in text for kw in _RATELIMIT_KEYWORDS):
                is_applicable = True
            else:
                reason = "not applicable to non-brute-force/non-DoS vulnerability"

        if is_applicable:
            applied.append(f"{name} ({controls.control_effectiveness.value} effectiveness)")
        else:
            ignored.append(f"{name} ignored ({reason})")

    raw_reduction = len(applied) * _POINTS_PER_CONTROL_AT_HIGH * multiplier
    reduction = round(min(_MAX_CONTROL_REDUCTION, raw_reduction), 2)
    return reduction, applied, ignored, []


class DeterministicRiskEngine:
    """Transparent, configurable vulnerability risk prioritization engine.

    - EPSS probability (not percentile) drives the exploitation-likelihood score.
    - EPSS percentile is preserved as separate relative-ranking metadata.
    - Official CVSS and EPSS values are kept strictly separate from `internal_risk_score`.
    """

    def __init__(self, settings: Settings) -> None:
        self.w_tech = settings.risk_weight_technical
        self.w_exp = settings.risk_weight_exploit_likelihood
        self.w_biz = settings.risk_weight_business_impact
        self.t_critical = settings.risk_threshold_critical
        self.t_high = settings.risk_threshold_high
        self.t_medium = settings.risk_threshold_medium

    def assess(
        self,
        request: RiskAssessmentRequest,
        cvss: CvssResult,
        epss: EpssResult,
    ) -> RiskAssessmentResponse:
        risk_factors: list[str] = []
        missing_info: list[str] = []
        assumptions: list[str] = []

        # 1. Technical severity component (0–100)
        if cvss.available and cvss.base_score is not None:
            tech_raw: float | None = round(cvss.base_score * 10.0, 2)
            tech_effective = tech_raw
            tech_severity = cvss.severity or _score_to_label(tech_effective)
            risk_factors.append(
                f"CVSS {cvss.version or 'score'} = {cvss.base_score} ({tech_severity})"
            )
        else:
            tech_raw = None
            tech_effective = _MISSING_NEUTRAL_BASELINE
            tech_severity = "UNKNOWN"
            missing_info.append("CVSS vector or base score is missing.")
            assumptions.append(
                f"Technical severity missing; neutral baseline {_MISSING_NEUTRAL_BASELINE} used if EPSS is present."
            )

        # 2. Exploit likelihood component (0–100) — EPSS probability ONLY
        if epss.available and epss.epss_probability is not None:
            exp_raw: float | None = round(epss.epss_probability * 100.0, 2)
            exp_effective = exp_raw
            perc_note = (
                f"; relative rank percentile {epss.percentile:.2%}"
                if epss.percentile is not None
                else ""
            )
            risk_factors.append(
                f"EPSS 30-day exploitation probability = {epss.epss_probability:.4f}{perc_note}"
            )

            if epss.epss_probability >= 0.50:
                exploit_likelihood = "HIGH"
            elif epss.epss_probability >= 0.10:
                exploit_likelihood = "MEDIUM"
            else:
                exploit_likelihood = "LOW"
        else:
            exp_raw = None
            exp_effective = _MISSING_NEUTRAL_BASELINE
            exploit_likelihood = "UNKNOWN"
            missing_info.append(epss.error or "EPSS exploit probability unavailable.")
            assumptions.append(
                f"EPSS probability unavailable; neutral baseline {_MISSING_NEUTRAL_BASELINE} used."
            )

        # 3. Business impact component (0–100) + applicability-checked compensating controls
        ctx: BusinessContext | None = request.business_context
        biz_components: list[float] = []
        applied_controls: list[str] = []
        ignored_controls: list[str] = []
        control_reduction = 0.0

        if ctx is None:
            missing_info.append(
                "Business context (asset_criticality, internet_exposure, data_sensitivity, production_status) not provided."
            )
            assumptions.append(
                f"Business context omitted; neutral baseline {_MISSING_NEUTRAL_BASELINE} used."
            )
            biz_raw: float | None = None
            biz_effective = _MISSING_NEUTRAL_BASELINE
            business_impact = "UNKNOWN"
        else:
            if ctx.asset_criticality is not None:
                biz_components.append(_CRITICALITY_SCORES[ctx.asset_criticality])
                risk_factors.append(f"Asset criticality: {ctx.asset_criticality.value}")
            else:
                missing_info.append("Business context missing: asset_criticality.")

            if ctx.internet_exposure is not None:
                biz_components.append(_EXPOSURE_SCORES[ctx.internet_exposure])
                risk_factors.append(f"Internet exposure: {ctx.internet_exposure.value}")
            else:
                missing_info.append("Business context missing: internet_exposure.")

            if ctx.data_sensitivity is not None:
                biz_components.append(_SENSITIVITY_SCORES[ctx.data_sensitivity])
                risk_factors.append(f"Data sensitivity: {ctx.data_sensitivity.value}")
            else:
                missing_info.append("Business context missing: data_sensitivity.")

            if ctx.production_status is not None:
                biz_components.append(_PRODUCTION_SCORES[ctx.production_status])
                risk_factors.append(f"Environment: {ctx.production_status.value}")
            else:
                missing_info.append("Business context missing: production_status.")

            control_reduction, applied_controls, ignored_controls, ctrl_assumptions = _evaluate_controls(
                ctx.compensating_controls, request, ctx.internet_exposure
            )
            assumptions.extend(ctrl_assumptions)
            if applied_controls:
                risk_factors.append(
                    f"Applicable compensating controls (-{control_reduction:.2f} biz pts): {', '.join(applied_controls)}"
                )

            if biz_components:
                raw_biz_mean = sum(biz_components) / len(biz_components)
                biz_raw = round(max(0.0, raw_biz_mean - control_reduction), 2)
                biz_effective = biz_raw
                business_impact = _score_to_label(biz_effective)
                if len(biz_components) < 4:
                    assumptions.append(
                        f"Business impact averaged over {len(biz_components)}/4 supplied context fields."
                    )
            else:
                biz_raw = None
                biz_effective = _MISSING_NEUTRAL_BASELINE
                business_impact = "UNKNOWN"
                assumptions.append(
                    f"All business context fields null; neutral baseline {_MISSING_NEUTRAL_BASELINE} used."
                )

        # 4. Contributions & overall priority
        tech_contrib = round(self.w_tech * tech_effective, 2)
        exp_contrib = round(self.w_exp * exp_effective, 2)
        biz_contrib = round(self.w_biz * biz_effective, 2)

        if not cvss.available and not epss.available:
            internal_risk_score = None
            overall_priority = RiskPriority.UNKNOWN
            completeness_status = AssessmentCompletenessStatus.INSUFFICIENT
            priority_explanation = (
                "Priority is UNKNOWN because both CVSS technical severity and EPSS exploit likelihood "
                "data are missing. Supply a CVSS vector/score or a valid CVE ID."
            )
        else:
            internal_risk_score = round(tech_contrib + exp_contrib + biz_contrib, 2)
            if internal_risk_score >= self.t_critical:
                overall_priority = RiskPriority.CRITICAL
            elif internal_risk_score >= self.t_high:
                overall_priority = RiskPriority.HIGH
            elif internal_risk_score >= self.t_medium:
                overall_priority = RiskPriority.MEDIUM
            else:
                overall_priority = RiskPriority.LOW

            is_complete = cvss.available and epss.available and len(biz_components) == 4
            completeness_status = (
                AssessmentCompletenessStatus.COMPLETE
                if is_complete
                else AssessmentCompletenessStatus.PROVISIONAL
            )
            priority_explanation = (
                f"Assigned {overall_priority.value} priority ({completeness_status.value}, "
                f"internal_risk_score={internal_risk_score}/100) from Technical ({tech_contrib:.2f}) + "
                f"Exploit Likelihood ({exp_contrib:.2f}) + Business Impact ({biz_contrib:.2f})."
            )

        completeness = AssessmentCompleteness(
            status=completeness_status,
            cvss_available=cvss.available,
            epss_available=epss.available,
            business_context_supplied=ctx is not None and len(biz_components) > 0,
            missing_dimensions=missing_info,
            assumptions=assumptions,
        )

        breakdown = ScoreBreakdown(
            technical_weight=self.w_tech,
            technical_raw_score=tech_raw,
            technical_contribution=tech_contrib,
            exploit_weight=self.w_exp,
            exploit_raw_score=exp_raw,
            exploit_contribution=exp_contrib,
            business_weight=self.w_biz,
            business_raw_score=biz_raw,
            business_contribution=biz_contrib,
            control_reduction_applied=control_reduction,
            applied_controls=applied_controls,
            ignored_controls=ignored_controls,
            final_internal_risk_score=internal_risk_score,
            final_priority=overall_priority,
        )

        methodology_note = (
            f"Internal weighted formula: {self.w_tech}*Technical(CVSS*10) + "
            f"{self.w_exp}*Exploit(EPSS_probability*100) + {self.w_biz}*BusinessImpact. "
            f"EPSS percentile is kept separate as relative-ranking metadata. "
            f"Thresholds: CRITICAL>={self.t_critical}, HIGH>={self.t_high}, "
            f"MEDIUM>={self.t_medium}, LOW<{self.t_medium}. Missing dimensions use neutral "
            f"baseline {_MISSING_NEUTRAL_BASELINE} (never zero)."
        )

        return RiskAssessmentResponse(
            finding_title=request.title,
            cvss=cvss,
            epss=epss,
            technical_severity=tech_severity,
            exploit_likelihood=exploit_likelihood,
            business_impact=business_impact,
            internal_risk_score=internal_risk_score,
            overall_priority=overall_priority,
            completeness=completeness,
            score_breakdown=breakdown,
            risk_factors=risk_factors,
            missing_information=missing_info,
            priority_explanation=priority_explanation,
            methodology_note=methodology_note,
        )
