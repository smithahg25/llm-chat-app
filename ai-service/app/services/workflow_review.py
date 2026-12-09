from app.schemas.workflow import (
    ReviewStageResult,
    SecurityWorkflowRequest,
    StageStatus,
    WorkflowStageName,
    WorkflowState,
)


class WorkflowReviewService:
    """Deterministic independent review stage.

    Verifies stage completeness, citation grounding, risk consistency,
    and manual-review requirements without altering authoritative CVSS/EPSS/risk scores.
    """

    def review(self, request: SecurityWorkflowRequest, state: WorkflowState) -> ReviewStageResult:
        core_stages = [
            WorkflowStageName.TRIAGE.value,
            WorkflowStageName.RESEARCH.value,
            WorkflowStageName.RISK_ASSESSMENT.value,
            WorkflowStageName.REMEDIATION.value,
        ]
        completed_stages = [
            name for name in core_stages if state.stages[name].status == StageStatus.COMPLETED
        ]
        failed_stages = [
            name for name in core_stages if state.stages[name].status == StageStatus.FAILED
        ]

        warnings: list[str] = []
        missing_info: list[str] = []

        # 1. All core stages completed?
        all_stages_completed = len(failed_stages) == 0 and len(completed_stages) == len(core_stages)
        if not all_stages_completed:
            warnings.append(
                f"Workflow did not complete all stages cleanly. Failed stages: {', '.join(failed_stages) or 'none'}."
            )

        # 2. Grounding check: remediation sources must exist in retrieved research chunks
        citations_grounded = True
        if state.remediation_result and state.remediation_result.evidence_sources:
            retrieved_ids = (
                {c.chunk_id for c in state.research_result.chunks}
                if state.research_result
                else set()
            )
            for src in state.remediation_result.evidence_sources:
                if src.chunk_id not in retrieved_ids:
                    citations_grounded = False
                    warnings.append(
                        f"Remediation source '{src.chunk_id}' was not present in retrieved research evidence."
                    )

        # 3. Deterministic risk consistency check
        risk_values_consistent = True
        if state.risk_result is not None:
            if (
                state.risk_result.internal_risk_score
                != state.risk_result.score_breakdown.final_internal_risk_score
                or state.risk_result.overall_priority != state.risk_result.score_breakdown.final_priority
            ):
                risk_values_consistent = False
                warnings.append("Risk assessment values do not match deterministic score breakdown.")
            missing_info.extend(state.risk_result.missing_information)
        else:
            risk_values_consistent = False
            warnings.append("Deterministic risk assessment unavailable.")

        # 4. Evidence availability & unsupported code check
        evidence_sufficient = bool(state.research_result and state.research_result.evidence_available)
        if not evidence_sufficient:
            warnings.append("No relevant security knowledge chunks met the similarity threshold.")

        no_unsupported_code = True
        if (
            state.remediation_result
            and state.remediation_result.code_example is not None
            and not (request.code_snippet and request.code_snippet.strip())
        ):
            no_unsupported_code = False
            warnings.append(
                "Remediation included a code example even though no source code snippet was supplied."
            )

        # Collect missing info from triage & remediation
        if state.triage_result:
            missing_info.extend(state.triage_result.missing_information)
        if state.remediation_result:
            missing_info.extend(state.remediation_result.limitations)

        # Deduplicate preserving order
        dedup_missing = list(dict.fromkeys(m for m in missing_info if m))

        requires_manual_review = (
            (not all_stages_completed)
            or (not citations_grounded)
            or (not risk_values_consistent)
            or (not evidence_sufficient)
            or (not no_unsupported_code)
            or bool(state.remediation_result and state.remediation_result.requires_manual_review)
        )

        passed = all_stages_completed and citations_grounded and risk_values_consistent and no_unsupported_code

        return ReviewStageResult(
            passed=passed,
            requires_manual_review=requires_manual_review,
            completed_stages=completed_stages,
            failed_stages=failed_stages,
            checks={
                "all_stages_completed": all_stages_completed,
                "citations_grounded": citations_grounded,
                "risk_values_consistent": risk_values_consistent,
                "evidence_sufficient": evidence_sufficient,
                "no_unsupported_code": no_unsupported_code,
            },
            warnings=warnings,
            missing_information=dedup_missing,
        )

