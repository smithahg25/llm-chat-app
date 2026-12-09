import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import Settings, get_settings
from app.main import app
from app.routers.workflow import get_workflow_orchestrator
from app.schemas.risk import EpssResult
from app.schemas.workflow import SecurityWorkflowRequest, WorkflowStatus
from app.services.groq_client import GroqClient
from app.services.remediation_service import RemediationService
from app.services.risk_engine import DeterministicRiskEngine
from app.services.vector_store import ChromaVectorStore
from app.services.vulnerability_analyzer import VulnerabilityAnalyzer
from app.services.workflow_orchestrator import WorkflowOrchestrator
from app.services.workflow_store import WorkflowStore
from tests.test_workflow import (
    MockEmbedder,
    _mock_groq_completion,
    _remediation_json,
    _seed_doc,
    _triage_json,
)

client = TestClient(app)


def _build_orchestrator(tmp_path: Path, db_path: Path, fail_groq: bool = False) -> WorkflowOrchestrator:
    embedder = MockEmbedder()
    store = ChromaVectorStore(
        persist_directory=str(tmp_path / "chroma"),
        collection_name="wf_persist_test",
    )
    chunks = _seed_doc(
        store,
        embedder,
        "doc-sqli-1",
        "alice",
        "Use parameterized queries and prepared statements to prevent CWE-89 SQL injection.",
    )
    chunk_id = chunks[0].chunk_id

    if fail_groq:
        create_mock = AsyncMock(side_effect=RuntimeError("Simulated Groq outage"))
    else:
        create_mock = AsyncMock(
            side_effect=[
                _mock_groq_completion(_triage_json()),
                _mock_groq_completion(_remediation_json([chunk_id])),
            ]
        )

    mock_groq = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=create_mock))
    )
    settings = Settings(service_api_key="test-key", groq_api_key="fake", workflow_db_path=str(db_path))
    groq_client = GroqClient(settings=settings, client=mock_groq)

    epss_client = AsyncMock()
    epss_client.get_epss = AsyncMock(
        return_value=EpssResult(
            cve="CVE-2024-1234",
            epss_probability=0.42,
            percentile=0.85,
            retrieved_at="2026-01-01T00:00:00Z",
            available=True,
        )
    )

    workflow_store = WorkflowStore(str(db_path))
    return WorkflowOrchestrator(
        analyzer=VulnerabilityAnalyzer(groq_client=groq_client),
        embedder=embedder,
        store=store,
        epss_client=epss_client,
        risk_engine=DeterministicRiskEngine(settings=settings),
        remediation_service=RemediationService(
            embedder=embedder,
            store=store,
            groq_client=groq_client,
            similarity_threshold=0.05,
        ),
        workflow_store=workflow_store,
        similarity_threshold=0.05,
    )


def test_workflow_persists_across_orchestrator_restarts_and_enforces_owner_isolation(tmp_path: Path):
    db_path = tmp_path / "workflows.db"
    orch1 = _build_orchestrator(tmp_path, db_path)

    req = SecurityWorkflowRequest(
        owner_id="alice",
        finding_id="FIND-101",
        title="SQL Injection in login",
        description="User input concatenated into SQL query.",
        severity="HIGH",
        cwe_id="CWE-89",
        cve_id="CVE-2024-1234",
        code_snippet="db.raw('SELECT * FROM users WHERE u=' + req.body.u)",
        idempotency_key="idem-persist-1",
    )
    first_state = asyncio.run(orch1.run(req))
    assert first_state.status in (WorkflowStatus.COMPLETED, WorkflowStatus.NEEDS_REVIEW)
    assert first_state.duplicate_prevented is False

    # Simulate service restart: brand-new orchestrator instance with empty in-memory cache
    orch2 = _build_orchestrator(tmp_path, db_path)
    replayed_state = asyncio.run(orch2.run(req))
    assert replayed_state.workflow_id == first_state.workflow_id
    assert replayed_state.duplicate_prevented is True

    # Owner isolation via API routes
    settings = Settings(service_api_key="test-secret", workflow_db_path=str(db_path))
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_workflow_orchestrator] = lambda: orch2
    try:
        alice_list = client.get(
            "/api/v1/workflows",
            params={"owner_id": "alice"},
            headers={"X-Service-Key": "test-secret"},
        )
        assert alice_list.status_code == 200
        assert len(alice_list.json()) == 1
        assert alice_list.json()[0]["workflow_id"] == first_state.workflow_id

        bob_list = client.get(
            "/api/v1/workflows",
            params={"owner_id": "bob"},
            headers={"X-Service-Key": "test-secret"},
        )
        assert bob_list.status_code == 200
        assert bob_list.json() == []

        bob_get = client.get(
            f"/api/v1/workflows/{first_state.workflow_id}",
            params={"owner_id": "bob"},
            headers={"X-Service-Key": "test-secret"},
        )
        assert bob_get.status_code == 404

        alice_get = client.get(
            f"/api/v1/workflows/{first_state.workflow_id}",
            params={"owner_id": "alice"},
            headers={"X-Service-Key": "test-secret"},
        )
        assert alice_get.status_code == 200
        assert alice_get.json()["workflow_id"] == first_state.workflow_id
    finally:
        app.dependency_overrides.clear()


def test_partial_failure_workflow_is_persisted_and_inspectable(tmp_path: Path):
    db_path = tmp_path / "workflows_fail.db"
    orch = _build_orchestrator(tmp_path, db_path, fail_groq=True)

    req = SecurityWorkflowRequest(
        owner_id="alice",
        finding_id="FIND-ERR-1",
        title="Command injection",
        description="Unsanitized shell execution.",
        severity="CRITICAL",
        cwe_id="CWE-78",
    )
    state = asyncio.run(orch.run(req))
    assert state.status == WorkflowStatus.NEEDS_REVIEW
    assert len(state.errors) >= 1

    # Verify persisted record is readable from a fresh store instance
    store = WorkflowStore(str(db_path))
    loaded = store.get_for_owner(state.workflow_id, "alice")
    assert loaded is not None
    assert loaded.status == WorkflowStatus.NEEDS_REVIEW
    assert loaded.errors == state.errors
    assert store.get_for_owner(state.workflow_id, "bob") is None
