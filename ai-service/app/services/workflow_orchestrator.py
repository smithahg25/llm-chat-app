from datetime import datetime, timezone
import logging
import threading
import uuid

from app.schemas.finding import VulnerabilityAnalysisRequest
from app.schemas.remediation import RemediationRequest
from app.schemas.risk import RiskAssessmentRequest
from app.schemas.workflow import (
    ResearchStageResult,
    SecurityWorkflowRequest,
    StageRecord,
    StageStatus,
    TriageStageResult,
    WorkflowStageName,
    WorkflowState,
    WorkflowStatus,
)
from app.services.cvss_service import InvalidCvssVectorError, evaluate_cvss
from app.services.embedding_service import EmbeddingProvider
from app.services.epss_client import EpssClient
from app.services.groq_client import GroqRateLimitError, GroqTimeoutError
from app.services.remediation_service import RemediationService
from app.services.risk_engine import DeterministicRiskEngine
from app.services.vector_store import ChromaVectorStore
from app.services.vulnerability_analyzer import VulnerabilityAnalyzer
from app.services.workflow_review import WorkflowReviewService
from app.services.workflow_store import WorkflowStore

logger = logging.getLogger(__name__)

# Explicit allowlist of registered workflow tools (no arbitrary LLM tool execution)
REGISTERED_TOOLS = frozenset(
    {
        "triage_analyze",
        "rag_retrieve",
        "risk_assess",
        "remediate_generate",
        "independent_review",
    }
)


class DuplicateWorkflowError(Exception):
    """Raised when an identical workflow is already actively running."""


class UnregisteredToolError(RuntimeError):
    """Raised if an unknown tool name is ever requested."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class WorkflowOrchestrator:
    """Controlled 5-stage security analysis orchestrator with partial-failure resilience."""

    def __init__(
        self,
        analyzer: VulnerabilityAnalyzer,
        embedder: EmbeddingProvider,
        store: ChromaVectorStore,
        epss_client: EpssClient,
        risk_engine: DeterministicRiskEngine,
        remediation_service: RemediationService,
        review_service: WorkflowReviewService | None = None,
        workflow_store: WorkflowStore | None = None,
        similarity_threshold: float = 0.35,
        max_transient_retries: int = 1,
    ) -> None:
        self.analyzer = analyzer
        self.embedder = embedder
        self.store = store
        self.epss_client = epss_client
        self.risk_engine = risk_engine
        self.remediation_service = remediation_service
        self.review_service = review_service or WorkflowReviewService()
        self.workflow_store = workflow_store
        self.similarity_threshold = similarity_threshold
        self.max_transient_retries = max_transient_retries

        self._lock = threading.Lock()
        self._active_keys: set[str] = set()
        self._completed_by_key: dict[str, WorkflowState] = {}

    def list_workflows(self, owner_id: str, limit: int = 50) -> list[WorkflowState]:
        """List persisted workflow executions owned by owner_id."""
        if self.workflow_store is not None:
            return self.workflow_store.list_for_owner(owner_id, limit=limit)
        with self._lock:
            items = [
                st for st in self._completed_by_key.values() if st.owner_id == owner_id
            ]
        items.sort(key=lambda s: s.started_at, reverse=True)
        return items[:limit]

    def get_workflow(self, workflow_id: str, owner_id: str) -> WorkflowState | None:
        """Fetch a single workflow execution owned by owner_id."""
        if self.workflow_store is not None:
            return self.workflow_store.get_for_owner(workflow_id, owner_id)
        with self._lock:
            for st in self._completed_by_key.values():
                if st.workflow_id == workflow_id and st.owner_id == owner_id:
                    return st
        return None

    def _assert_tool(self, tool_name: str) -> None:
        if tool_name not in REGISTERED_TOOLS:
            raise UnregisteredToolError(f"Tool '{tool_name}' is not in REGISTERED_TOOLS.")

    async def _run_with_retry(self, fn, state: WorkflowState):
        for attempt in range(self.max_transient_retries + 1):
            try:
                return await fn(), attempt + 1
            except (GroqTimeoutError, GroqRateLimitError) as exc:
                if attempt < self.max_transient_retries:
                    state.retry_count += 1
                    continue
                raise exc

    async def run(self, request: SecurityWorkflowRequest) -> WorkflowState:
        dedup_key = (
            f"{request.owner_id}::{request.idempotency_key}"
            if request.idempotency_key
            else None
        )

        if dedup_key:
            with self._lock:
                if dedup_key in self._completed_by_key:
                    cached = self._completed_by_key[dedup_key]
                    return cached.model_copy(update={"duplicate_prevented": True})
                if dedup_key in self._active_keys:
                    raise DuplicateWorkflowError(
                        "An identical security workflow is already running."
                    )
                if self.workflow_store is not None and request.idempotency_key:
                    persisted = self.workflow_store.get_by_idempotency_key(
                        request.owner_id, request.idempotency_key
                    )
                    if persisted is not None and persisted.status != WorkflowStatus.RUNNING:
                        self._completed_by_key[dedup_key] = persisted
                        return persisted.model_copy(update={"duplicate_prevented": True})
                self._active_keys.add(dedup_key)

        workflow_id = f"wf-{uuid.uuid4().hex[:12]}"
        stages = {
            stage.value: StageRecord(stage=stage, status=StageStatus.PENDING)
            for stage in WorkflowStageName
        }
        state = WorkflowState(
            workflow_id=workflow_id,
            owner_id=request.owner_id,
            finding_id=request.finding_id,
            idempotency_key=request.idempotency_key,
            status=WorkflowStatus.RUNNING,
            current_stage=WorkflowStageName.TRIAGE,
            stages=stages,
            started_at=_now_iso(),
        )
        if self.workflow_store is not None:
            self.workflow_store.save(state)

        try:
            # -------------------------------------------------
            # Stage A: Triage
            # -------------------------------------------------
            self._assert_tool("triage_analyze")
            triage_rec = state.stages[WorkflowStageName.TRIAGE.value]
            triage_rec.status = StageStatus.RUNNING
            triage_rec.started_at = _now_iso()

            fallback_query = " ".join(
                p for p in (request.title, request.cwe_id or "", request.cve_id or "", request.description[:300]) if p
            ).strip()

            try:
                triage_req = VulnerabilityAnalysisRequest(
                    title=request.title,
                    description=request.description,
                    severity=request.severity,
                    cwe=request.cwe_id,
                    cve=request.cve_id,
                    affected_component=request.affected_file,
                    evidence=request.code_snippet,
                )
                analysis, attempts = await self._run_with_retry(
                    lambda: self.analyzer.analyze(triage_req), state
                )
                triage_rec.attempts = attempts
                research_query = (
                    f"{analysis.vulnerability_type} {request.cwe_id or ''} {request.cve_id or ''} {request.title}"
                ).strip()
                state.triage_result = TriageStageResult(
                    vulnerability_type=analysis.vulnerability_type,
                    research_query=research_query,
                    missing_information=analysis.missing_information,
                    analysis=analysis,
                )
                triage_rec.status = StageStatus.COMPLETED
                triage_rec.summary = f"Classified as {analysis.vulnerability_type}."
            except Exception as exc:
                triage_rec.attempts = max(1, triage_rec.attempts)
                triage_rec.status = StageStatus.FAILED
                triage_rec.error = str(exc) or type(exc).__name__
                state.errors.append(f"Triage failed: {triage_rec.error}")
                research_query = fallback_query
            finally:
                triage_rec.completed_at = _now_iso()

            # -------------------------------------------------
            # Stage B: Security Research (Owner-Isolated RAG)
            # -------------------------------------------------
            state.current_stage = WorkflowStageName.RESEARCH
            self._assert_tool("rag_retrieve")
            res_rec = state.stages[WorkflowStageName.RESEARCH.value]
            res_rec.status = StageStatus.RUNNING
            res_rec.started_at = _now_iso()
            res_rec.attempts = 1

            try:
                q_vec = self.embedder.embed_query(research_query)
                raw_chunks = self.store.similarity_search(
                    query_embedding=q_vec,
                    owner_id=request.owner_id,
                    top_k=request.top_k,
                )
                relevant = [
                    c for c in raw_chunks if c.similarity_score >= self.similarity_threshold
                ]
                state.research_result = ResearchStageResult(
                    query=research_query,
                    evidence_available=len(relevant) > 0,
                    retrieved_chunks_count=len(relevant),
                    chunks=relevant,
                )
                res_rec.status = StageStatus.COMPLETED
                res_rec.summary = f"Retrieved {len(relevant)} relevant chunks for owner '{request.owner_id}'."
            except Exception as exc:
                res_rec.status = StageStatus.FAILED
                res_rec.error = str(exc) or type(exc).__name__
                state.errors.append(f"Research failed: {res_rec.error}")
            finally:
                res_rec.completed_at = _now_iso()

            # -------------------------------------------------
            # Stage C: Deterministic Risk Assessment
            # -------------------------------------------------
            state.current_stage = WorkflowStageName.RISK_ASSESSMENT
            self._assert_tool("risk_assess")
            risk_rec = state.stages[WorkflowStageName.RISK_ASSESSMENT.value]
            risk_rec.status = StageStatus.RUNNING
            risk_rec.started_at = _now_iso()
            risk_rec.attempts = 1

            try:
                cvss_res = evaluate_cvss(vector=request.cvss_vector, supplied_score=request.cvss_score)
                epss_res = await self.epss_client.get_epss(request.cve_id)
                risk_req = RiskAssessmentRequest(
                    title=request.title,
                    description=request.description,
                    cve_id=request.cve_id,
                    cwe_id=request.cwe_id,
                    cvss_vector=request.cvss_vector,
                    cvss_score=request.cvss_score,
                    business_context=request.business_context,
                    include_llm_explanation=False,
                )
                risk_out = self.risk_engine.assess(risk_req, cvss_res, epss_res)
                state.risk_result = risk_out
                risk_rec.status = StageStatus.COMPLETED
                risk_rec.summary = (
                    f"Priority={risk_out.overall_priority.value}, "
                    f"InternalScore={risk_out.internal_risk_score}, "
                    f"Completeness={risk_out.completeness.status.value}."
                )
            except InvalidCvssVectorError as exc:
                risk_rec.status = StageStatus.FAILED
                risk_rec.error = str(exc)
                state.errors.append(f"Risk assessment failed: {exc}")
            except Exception as exc:
                risk_rec.status = StageStatus.FAILED
                risk_rec.error = str(exc) or type(exc).__name__
                state.errors.append(f"Risk assessment failed: {risk_rec.error}")
            finally:
                risk_rec.completed_at = _now_iso()

            # -------------------------------------------------
            # Stage D: Remediation Generation
            # -------------------------------------------------
            state.current_stage = WorkflowStageName.REMEDIATION
            self._assert_tool("remediate_generate")
            rem_rec = state.stages[WorkflowStageName.REMEDIATION.value]
            rem_rec.status = StageStatus.RUNNING
            rem_rec.started_at = _now_iso()

            try:
                rem_req = RemediationRequest(
                    owner_id=request.owner_id,
                    finding_id=request.finding_id,
                    title=request.title,
                    description=request.description,
                    cwe_id=request.cwe_id,
                    cve_id=request.cve_id,
                    affected_file=request.affected_file,
                    line_number=request.line_number,
                    code_snippet=request.code_snippet,
                    language=request.language,
                    framework=request.framework,
                    existing_analysis=(
                        state.triage_result.analysis.model_dump(mode="json")
                        if state.triage_result
                        else None
                    ),
                    existing_risk_assessment=(
                        state.risk_result.model_dump(mode="json")
                        if state.risk_result
                        else None
                    ),
                    top_k=request.top_k,
                )
                rem_out, rem_attempts = await self._run_with_retry(
                    lambda: self.remediation_service.generate_remediation(rem_req), state
                )
                rem_rec.attempts = rem_attempts
                state.remediation_result = rem_out
                rem_rec.status = StageStatus.COMPLETED
                rem_rec.summary = (
                    f"Generated remediation (confidence={rem_out.confidence_level.value}, "
                    f"manual_review={rem_out.requires_manual_review})."
                )
            except Exception as exc:
                rem_rec.attempts = max(1, rem_rec.attempts)
                rem_rec.status = StageStatus.FAILED
                rem_rec.error = str(exc) or type(exc).__name__
                state.errors.append(f"Remediation failed: {rem_rec.error}")
            finally:
                rem_rec.completed_at = _now_iso()

            # -------------------------------------------------
            # Stage E: Independent Review
            # -------------------------------------------------
            state.current_stage = WorkflowStageName.REVIEW
            self._assert_tool("independent_review")
            rev_rec = state.stages[WorkflowStageName.REVIEW.value]
            rev_rec.status = StageStatus.RUNNING
            rev_rec.started_at = _now_iso()
            rev_rec.attempts = 1

            try:
                review_out = self.review_service.review(request, state)
                state.review_result = review_out
                rev_rec.status = StageStatus.COMPLETED
                rev_rec.summary = (
                    f"Passed={review_out.passed}, ManualReview={review_out.requires_manual_review}."
                )
            except Exception as exc:
                rev_rec.status = StageStatus.FAILED
                rev_rec.error = str(exc) or type(exc).__name__
                state.errors.append(f"Review failed: {rev_rec.error}")
            finally:
                rev_rec.completed_at = _now_iso()

            # -------------------------------------------------
            # Final Workflow Status Determination
            # -------------------------------------------------
            core_statuses = [
                state.stages[s.value].status
                for s in (
                    WorkflowStageName.TRIAGE,
                    WorkflowStageName.RESEARCH,
                    WorkflowStageName.RISK_ASSESSMENT,
                    WorkflowStageName.REMEDIATION,
                )
            ]
            if all(st == StageStatus.FAILED for st in core_statuses):
                state.status = WorkflowStatus.FAILED
            elif (
                any(st == StageStatus.FAILED for st in core_statuses)
                or rev_rec.status == StageStatus.FAILED
                or (state.review_result is not None and state.review_result.requires_manual_review)
            ):
                state.status = WorkflowStatus.NEEDS_REVIEW
            else:
                state.status = WorkflowStatus.COMPLETED

            state.completed_at = _now_iso()

            if self.workflow_store is not None:
                self.workflow_store.save(state)
            if dedup_key:
                with self._lock:
                    self._completed_by_key[dedup_key] = state
            return state
        finally:
            if dedup_key:
                with self._lock:
                    self._active_keys.discard(dedup_key)

