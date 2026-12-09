import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient
import pytest

from app.config import Settings, get_settings
from app.main import app
from app.routers.rag import get_embedding_service, get_vector_store
from app.schemas.rag import DocumentFormat
from app.services.document_processor import (
    DocumentProcessingError,
    DocumentProcessor,
    chunk_text,
    clean_text,
)
from app.services.vector_store import ChromaVectorStore

client = TestClient(app)


class MockEmbeddingProvider:
    """Deterministic lightweight 8-d embedder for offline unit tests."""

    model_name = "mock-bge-small"
    dimension = 8

    def _encode(self, text: str) -> list[float]:
        vec = [0.0] * self.dimension
        for token in text.lower().split():
            idx = sum(ord(ch) for ch in token) % self.dimension
            vec[idx] += 1.0
        norm = sum(v * v for v in vec) ** 0.5
        return [v / norm for v in vec] if norm > 0 else [1.0] + [0.0] * (self.dimension - 1)

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        return [self._encode(t) for t in texts]

    def embed_query(self, query: str) -> list[float]:
        return self._encode(query)


def test_clean_text_and_json_flattening():
    raw = "  Line one\r\n\r\n\r\n\tLine   two   "
    cleaned = clean_text(raw, DocumentFormat.TEXT)
    assert cleaned == "Line one\n\nLine two"

    json_raw = '{"cve": "CVE-2024-37890", "package": {"name": "express", "fixed": "4.19.2"}}'
    json_cleaned = clean_text(json_raw, DocumentFormat.JSON)
    assert "cve: CVE-2024-37890" in json_cleaned
    assert "package.name: express" in json_cleaned

    with pytest.raises(DocumentProcessingError):
        clean_text("   \n\t  ", DocumentFormat.TEXT)

    with pytest.raises(DocumentProcessingError):
        clean_text("{bad-json", DocumentFormat.JSON)


def test_chunk_text_overlap_and_metadata():
    text = " ".join(f"word{i}" for i in range(60))
    chunks = chunk_text(text, chunk_size=80, overlap=20)
    assert len(chunks) > 2
    # Adjacent chunks should share overlapping words
    first_tail = chunks[0].split()[-1]
    assert first_tail in chunks[1]

    processor = DocumentProcessor(chunk_size=80, chunk_overlap=20, max_chars=5000)
    doc_id, created_at, processed = processor.process(
        title="SQLi Guide",
        source="OWASP",
        content=text,
        owner_id="alice",
        doc_format=DocumentFormat.MARKDOWN,
    )
    assert doc_id.startswith("doc-")
    assert created_at
    assert processed[0].chunk_id == f"{doc_id}::chunk::0"
    assert processed[0].to_metadata()["owner_id"] == "alice"
    assert processed[0].to_metadata()["title"] == "SQLi Guide"


def test_mock_embedding_dimensions_and_normalization():
    embedder = MockEmbeddingProvider()
    vecs = embedder.embed_texts(["SQL injection", "Cross site scripting"])
    assert len(vecs) == 2
    assert len(vecs[0]) == 8
    norm = sum(x * x for x in vecs[0]) ** 0.5
    assert abs(norm - 1.0) < 1e-6


def test_rag_endpoints_auth_and_validation(tmp_path):
    store = ChromaVectorStore(persist_directory=str(tmp_path / "chroma"), collection_name="test_col")
    embedder = MockEmbeddingProvider()
    settings = Settings(service_api_key="test-service-key")

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_embedding_service] = lambda: embedder
    app.dependency_overrides[get_vector_store] = lambda: store

    try:
        # Unauthorized requests
        res_no_key = client.post(
            "/api/v1/rag/documents",
            json={"title": "Doc", "source": "Test", "content": "Hello", "owner_id": "alice"},
        )
        assert res_no_key.status_code == 401

        res_bad_key = client.post(
            "/api/v1/rag/search",
            json={"query": "SQLi", "owner_id": "alice"},
            headers={"X-Service-Key": "wrong"},
        )
        assert res_bad_key.status_code == 403

        headers = {"X-Service-Key": "test-service-key"}

        # Empty document rejected
        res_empty = client.post(
            "/api/v1/rag/documents",
            json={"title": "Doc", "source": "Test", "content": "   ", "owner_id": "alice"},
            headers=headers,
        )
        assert res_empty.status_code == 422

        # Invalid query / top_k / extra field rejected
        res_bad_search = client.post(
            "/api/v1/rag/search",
            json={"query": "SQLi", "top_k": 999, "owner_id": "alice"},
            headers=headers,
        )
        assert res_bad_search.status_code == 422
    finally:
        app.dependency_overrides.clear()


def test_rag_ingest_search_isolation_duplicate_and_delete(tmp_path):
    store = ChromaVectorStore(persist_directory=str(tmp_path / "chroma"), collection_name="test_col")
    embedder = MockEmbeddingProvider()
    settings = Settings(service_api_key="test-service-key")
    headers = {"X-Service-Key": "test-service-key"}

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_embedding_service] = lambda: embedder
    app.dependency_overrides[get_vector_store] = lambda: store

    try:
        # 1. Ingest document for alice
        res_alice = client.post(
            "/api/v1/rag/documents",
            json={
                "document_id": "doc-sqli-1",
                "title": "SQL Injection Defense",
                "source": "OWASP",
                "content": "Use parameterized queries to prevent SQL injection attacks.",
                "format": "markdown",
                "owner_id": "alice",
            },
            headers=headers,
        )
        assert res_alice.status_code == 201
        assert res_alice.json()["chunk_count"] >= 1
        assert res_alice.json()["embedding_dimension"] == 8

        # 2. Duplicate document_id by same owner replaces cleanly
        res_dup = client.post(
            "/api/v1/rag/documents",
            json={
                "document_id": "doc-sqli-1",
                "title": "SQL Injection Defense v2",
                "source": "OWASP",
                "content": "Always bind parameters in prepared statements.",
                "owner_id": "alice",
            },
            headers=headers,
        )
        assert res_dup.status_code == 201

        # 3. Duplicate document_id by bob is rejected (403)
        res_cross_overwrite = client.post(
            "/api/v1/rag/documents",
            json={
                "document_id": "doc-sqli-1",
                "title": "Hijacked",
                "source": "Evil",
                "content": "Malicious overwrite attempt.",
                "owner_id": "bob",
            },
            headers=headers,
        )
        assert res_cross_overwrite.status_code == 403

        # 4. Alice searches and finds her document
        res_search_alice = client.post(
            "/api/v1/rag/search",
            json={"query": "prepared statements", "top_k": 5, "owner_id": "alice"},
            headers=headers,
        )
        assert res_search_alice.status_code == 200
        alice_data = res_search_alice.json()
        assert alice_data["total_results"] == 1
        assert alice_data["results"][0]["title"] == "SQL Injection Defense v2"

        # 5. Bob searches and gets 0 results (owner isolation)
        res_search_bob = client.post(
            "/api/v1/rag/search",
            json={"query": "prepared statements", "top_k": 5, "owner_id": "bob"},
            headers=headers,
        )
        assert res_search_bob.status_code == 200
        assert res_search_bob.json()["total_results"] == 0

        # 6. Bob cannot delete Alice's document (403)
        res_del_bob = client.delete(
            "/api/v1/rag/documents/doc-sqli-1",
            params={"owner_id": "bob"},
            headers=headers,
        )
        assert res_del_bob.status_code == 403

        # 7. Alice deletes her own document (200)
        res_del_alice = client.delete(
            "/api/v1/rag/documents/doc-sqli-1",
            params={"owner_id": "alice"},
            headers=headers,
        )
        assert res_del_alice.status_code == 200
        assert res_del_alice.json()["deleted"] is True

        # 8. Deleting again returns 404
        res_del_missing = client.delete(
            "/api/v1/rag/documents/doc-sqli-1",
            params={"owner_id": "alice"},
            headers=headers,
        )
        assert res_del_missing.status_code == 404
    finally:
        app.dependency_overrides.clear()

