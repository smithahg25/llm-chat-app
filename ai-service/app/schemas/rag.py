from enum import Enum
from typing import Any
from pydantic import BaseModel, ConfigDict, Field, field_validator


class DocumentFormat(str, Enum):
    """Supported document formats for RAG ingestion."""

    TEXT = "text"
    MARKDOWN = "markdown"
    JSON = "json"
    PDF = "pdf"
    SARIF = "sarif"


class DocumentStatus(str, Enum):
    """Lifecycle status for an ingested security document."""

    PENDING = "pending"
    INDEXED = "indexed"
    FAILED = "failed"


class SecurityMetadata(BaseModel):
    """Optional structured security metadata extracted from advisories, SARIF, or uploads."""

    model_config = ConfigDict(extra="forbid")

    cve_id: str | None = Field(default=None, max_length=50)
    ghsa_id: str | None = Field(default=None, max_length=50)
    cwe_id: str | None = Field(default=None, max_length=50)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_version: str | None = Field(default=None, max_length=20)
    severity: str | None = Field(default=None, max_length=20)
    affected_product: str | None = Field(default=None, max_length=200)
    affected_package: str | None = Field(default=None, max_length=200)
    vulnerable_version_range: str | None = Field(default=None, max_length=200)
    patched_version: str | None = Field(default=None, max_length=200)
    published_at: str | None = Field(default=None, max_length=64)
    source_url: str | None = Field(default=None, max_length=500)
    document_type: str | None = Field(default=None, max_length=50)


class IngestDocumentRequest(BaseModel):
    """Request payload for indexing a document into local RAG storage."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    title: str = Field(..., min_length=1, max_length=300)
    source: str = Field(..., min_length=1, max_length=300)
    content: str = Field(..., min_length=1, max_length=100000)
    format: DocumentFormat = Field(default=DocumentFormat.TEXT)
    document_id: str | None = Field(default=None, max_length=128)
    owner_id: str = Field(..., min_length=1, max_length=128)

    @field_validator("document_id", mode="before")
    @classmethod
    def empty_doc_id_to_none(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value


class IngestDocumentResponse(BaseModel):
    """Summary returned after chunking, embedding, and storing a document."""

    document_id: str
    title: str
    source: str
    owner_id: str
    chunk_count: int
    embedding_model: str
    embedding_dimension: int
    created_at: str


class SearchRequest(BaseModel):
    """Request payload for owner-isolated semantic similarity search."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    query: str = Field(..., min_length=1, max_length=2000)
    top_k: int = Field(default=5, ge=1, le=50)
    owner_id: str = Field(..., min_length=1, max_length=128)


class SearchChunkResult(BaseModel):
    """Single retrieved chunk with similarity score and provenance metadata."""

    chunk_id: str
    document_id: str
    title: str
    source: str
    chunk_index: int
    content: str
    similarity_score: float
    created_at: str


class SearchResponse(BaseModel):
    """Response payload for semantic similarity search."""

    query: str
    top_k: int
    total_results: int
    results: list[SearchChunkResult]


class DeleteDocumentResponse(BaseModel):
    """Confirmation returned after deleting a document and its chunks."""

    deleted: bool
    document_id: str
    deleted_chunks: int


class EvidenceStatus(str, Enum):
    """Indicates how strongly the retrieved documents support the answer."""

    SUFFICIENT = "SUFFICIENT"
    PARTIAL = "PARTIAL"
    INSUFFICIENT = "INSUFFICIENT"


class RagChatRequest(BaseModel):
    """Request payload for grounded RAG question answering."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    question: str = Field(..., min_length=1, max_length=2000)
    top_k: int = Field(default=5, ge=1, le=20)
    owner_id: str = Field(..., min_length=1, max_length=128)


class RagSourceItem(BaseModel):
    """Verified source attribution mapped directly from retrieved ChromaDB chunks."""

    model_config = ConfigDict(extra="forbid")

    document_id: str
    document_title: str
    source: str
    chunk_id: str
    excerpt: str
    similarity_score: float


class RagChatModelOutput(BaseModel):
    """Structured JSON output expected from Groq before source-metadata hydration."""

    model_config = ConfigDict(extra="forbid")

    answer: str = Field(..., min_length=1)
    cited_chunk_ids: list[str] = Field(default_factory=list)
    evidence_status: EvidenceStatus


class RagChatResponse(BaseModel):
    """Final validated RAG question-answering response."""

    model_config = ConfigDict(extra="forbid")

    answer: str = Field(..., min_length=1)
    sources: list[RagSourceItem] = Field(default_factory=list)
    retrieved_chunks_count: int
    evidence_status: EvidenceStatus


class DocumentRecord(BaseModel):
    """Lifecycle record for an ingested security knowledge document."""

    document_id: str
    title: str
    source: str
    format: DocumentFormat
    owner_id: str
    status: DocumentStatus
    content_hash: str
    chunk_count: int = 0
    ingested_at: str
    duplicate_skipped: bool = False
    error: str | None = None
    metadata: SecurityMetadata = Field(default_factory=SecurityMetadata)


class DocumentListResponse(BaseModel):
    """List of documents belonging to the authenticated owner."""

    owner_id: str
    total: int
    documents: list[DocumentRecord]


class SarifImportRequest(BaseModel):
    """Request payload for importing a SARIF 2.1.0 report."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    title: str = Field(..., min_length=1, max_length=300)
    source: str = Field(default="SARIF Scanner Report", min_length=1, max_length=300)
    sarif_report: dict[str, Any]
    owner_id: str = Field(..., min_length=1, max_length=128)
    document_id: str | None = Field(default=None, max_length=128)


class NvdSyncRequest(BaseModel):
    """Request payload for syncing CVE advisories from NIST NVD."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    cve_id: str | None = Field(default=None, max_length=50)
    keyword_search: str | None = Field(default=None, max_length=200)
    results_per_page: int = Field(default=5, ge=1, le=25)
    start_index: int = Field(default=0, ge=0)
    owner_id: str = Field(..., min_length=1, max_length=128)


class GithubAdvisorySyncRequest(BaseModel):
    """Request payload for syncing GitHub Security Advisories."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    ghsa_id: str | None = Field(default=None, max_length=50)
    cve_id: str | None = Field(default=None, max_length=50)
    ecosystem: str | None = Field(default=None, max_length=50)
    severity: str | None = Field(default=None, max_length=20)
    per_page: int = Field(default=5, ge=1, le=25)
    owner_id: str = Field(..., min_length=1, max_length=128)


class AdvisorySyncResponse(BaseModel):
    """Summary returned after syncing advisories from NVD or GitHub."""

    source: str
    fetched_count: int
    indexed_count: int
    skipped_duplicates: int
    failed_count: int
    documents: list[DocumentRecord]

