from functools import lru_cache

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.config import Settings, get_settings
from app.routers.rag import get_embedding_service, get_groq_client, get_vector_store
from app.routers.risk import get_epss_client, get_risk_engine
from app.schemas.workflow import SecurityWorkflowRequest, WorkflowState
from app.security import verify_service_key
from app.services.embedding_service import EmbeddingProvider
from app.services.epss_client import EpssClient
from app.services.groq_client import GroqClient
from app.services.remediation_service import RemediationService
from app.services.risk_engine import DeterministicRiskEngine
from app.services.vector_store import ChromaVectorStore
from app.services.vulnerability_analyzer import VulnerabilityAnalyzer
from app.services.workflow_orchestrator import DuplicateWorkflowError, WorkflowOrchestrator
from app.services.workflow_store import WorkflowStore

router = APIRouter(
    prefix="/api/v1/workflows",
    tags=["Workflows"],
    dependencies=[Depends(verify_service_key)],
)


@lru_cache(maxsize=1)
def _get_shared_orchestrator(
    similarity_threshold: float,
    workflow_db_path: str,
) -> dict[str, WorkflowOrchestrator]:
    # Holds a singleton cache keyed by threshold & DB path so duplicate-execution tracking persists across requests
    return {}


def get_workflow_orchestrator(
    settings: Settings = Depends(get_settings),
    embedder: EmbeddingProvider = Depends(get_embedding_service),
    store: ChromaVectorStore = Depends(get_vector_store),
    groq_client: GroqClient = Depends(get_groq_client),
    epss_client: EpssClient = Depends(get_epss_client),
    risk_engine: DeterministicRiskEngine = Depends(get_risk_engine),
) -> WorkflowOrchestrator:
    cache = _get_shared_orchestrator(
        settings.rag_similarity_threshold, settings.workflow_db_path
    )
    if "instance" not in cache:
        analyzer = VulnerabilityAnalyzer(groq_client=groq_client)
        remediation_service = RemediationService(
            embedder=embedder,
            store=store,
            groq_client=groq_client,
            similarity_threshold=settings.rag_similarity_threshold,
        )
        workflow_store = WorkflowStore(settings.workflow_db_path)
        cache["instance"] = WorkflowOrchestrator(
            analyzer=analyzer,
            embedder=embedder,
            store=store,
            epss_client=epss_client,
            risk_engine=risk_engine,
            remediation_service=remediation_service,
            workflow_store=workflow_store,
            similarity_threshold=settings.rag_similarity_threshold,
        )
    return cache["instance"]


@router.post("/security-analysis", response_model=WorkflowState)
async def run_security_workflow(
    payload: SecurityWorkflowRequest,
    orchestrator: WorkflowOrchestrator = Depends(get_workflow_orchestrator),
) -> WorkflowState:
    """Execute the 5-stage controlled security workflow (Triage -> Research -> Risk -> Remediation -> Review)."""
    try:
        return await orchestrator.run(payload)
    except DuplicateWorkflowError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.get("", response_model=list[WorkflowState])
async def list_workflows(
    owner_id: str = Query(..., min_length=1, max_length=128),
    limit: int = Query(default=50, ge=1, le=200),
    orchestrator: WorkflowOrchestrator = Depends(get_workflow_orchestrator),
) -> list[WorkflowState]:
    """List persisted security workflow runs owned by owner_id."""
    return orchestrator.list_workflows(owner_id=owner_id, limit=limit)


@router.get("/{workflow_id}", response_model=WorkflowState)
async def get_workflow(
    workflow_id: str,
    owner_id: str = Query(..., min_length=1, max_length=128),
    orchestrator: WorkflowOrchestrator = Depends(get_workflow_orchestrator),
) -> WorkflowState:
    """Fetch a persisted security workflow run by ID (enforcing owner_id)."""
    state = orchestrator.get_workflow(workflow_id=workflow_id, owner_id=owner_id)
    if state is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Workflow run not found.",
        )
    return state

