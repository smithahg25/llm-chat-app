from datetime import datetime, timezone
from functools import lru_cache
import json

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status

from app.config import Settings, get_settings
from app.schemas.rag import (
    AdvisorySyncResponse,
    DeleteDocumentResponse,
    DocumentFormat,
    DocumentListResponse,
    DocumentRecord,
    DocumentStatus,
    GithubAdvisorySyncRequest,
    IngestDocumentRequest,
    IngestDocumentResponse,
    NvdSyncRequest,
    RagChatRequest,
    RagChatResponse,
    SarifImportRequest,
    SearchRequest,
    SearchResponse,
    SecurityMetadata,
)
from app.security import verify_service_key
from app.services.advisory_sync import (
    AdvisorySyncError,
    AdvisorySyncService,
    GithubAdvisoryClient,
    NvdAdvisoryClient,
)
from app.services.document_processor import (
    DocumentProcessingError,
    DocumentProcessor,
    generate_stable_document_id,
)
from app.services.document_registry import DocumentRegistry, compute_content_hash
from app.services.embedding_service import (
    EmbeddingProvider,
    EmbeddingServiceError,
    LocalEmbeddingService,
)
from app.services.groq_client import GroqClient, GroqServiceError
from app.services.rag_chat import RagChatService, VectorStoreOperationError
from app.services.sarif_parser import SarifParseError, parse_sarif_report
from app.services.vector_store import (
    ChromaVectorStore,
    DocumentNotFoundError,
    DocumentOwnershipError,
)

router = APIRouter(
    prefix="/api/v1/rag",
    tags=["RAG"],
    dependencies=[Depends(verify_service_key)],
)


@lru_cache(maxsize=2)
def _cached_vector_store(persist_dir: str, collection_name: str) -> ChromaVectorStore:
    return ChromaVectorStore(persist_directory=persist_dir, collection_name=collection_name)


@lru_cache(maxsize=2)
def _cached_registry(registry_path: str) -> DocumentRegistry:
    return DocumentRegistry(registry_path=registry_path)


def get_embedding_service(settings: Settings = Depends(get_settings)) -> EmbeddingProvider:
    return LocalEmbeddingService(
        model_name=settings.embedding_model_name,
        device=settings.embedding_device,
        normalize=settings.embedding_normalize,
    )


def get_document_processor(settings: Settings = Depends(get_settings)) -> DocumentProcessor:
    return DocumentProcessor(
        chunk_size=settings.rag_chunk_size,
        chunk_overlap=settings.rag_chunk_overlap,
        max_chars=settings.rag_max_document_chars,
    )


def get_vector_store(settings: Settings = Depends(get_settings)) -> ChromaVectorStore:
    return _cached_vector_store(
        settings.chroma_persist_directory,
        settings.chroma_collection_name,
    )


def get_document_registry(settings: Settings = Depends(get_settings)) -> DocumentRegistry:
    return _cached_registry(settings.document_registry_path)


def get_groq_client(settings: Settings = Depends(get_settings)) -> GroqClient:
    return GroqClient(settings=settings)


def get_rag_chat_service(
    settings: Settings = Depends(get_settings),
    embedder: EmbeddingProvider = Depends(get_embedding_service),
    store: ChromaVectorStore = Depends(get_vector_store),
    groq_client: GroqClient = Depends(get_groq_client),
) -> RagChatService:
    return RagChatService(
        embedder=embedder,
        store=store,
        groq_client=groq_client,
        similarity_threshold=settings.rag_similarity_threshold,
        max_top_k=settings.rag_max_top_k,
    )


def get_advisory_sync_service(
    settings: Settings = Depends(get_settings),
    processor: DocumentProcessor = Depends(get_document_processor),
    embedder: EmbeddingProvider = Depends(get_embedding_service),
    store: ChromaVectorStore = Depends(get_vector_store),
    registry: DocumentRegistry = Depends(get_document_registry),
) -> AdvisorySyncService:
    return AdvisorySyncService(
        processor=processor,
        embedder=embedder,
        store=store,
        registry=registry,
        nvd_client=NvdAdvisoryClient(settings=settings),
        github_client=GithubAdvisoryClient(settings=settings),
    )


@router.get("/documents", response_model=DocumentListResponse)
def list_documents(
    owner_id: str = Query(..., min_length=1, max_length=128),
    registry: DocumentRegistry = Depends(get_document_registry),
) -> DocumentListResponse:
    """List only documents belonging to the authenticated owner."""
    docs = registry.list_for_owner(owner_id)
    return DocumentListResponse(owner_id=owner_id, total=len(docs), documents=docs)


@router.post("/documents", response_model=IngestDocumentResponse, status_code=status.HTTP_201_CREATED)
def ingest_document(
    payload: IngestDocumentRequest,
    processor: DocumentProcessor = Depends(get_document_processor),
    embedder: EmbeddingProvider = Depends(get_embedding_service),
    store: ChromaVectorStore = Depends(get_vector_store),
    registry: DocumentRegistry = Depends(get_document_registry),
) -> IngestDocumentResponse:
    """Process, chunk, embed locally, and store a document in ChromaDB."""
    try:
        doc_id, created_at, chunks = processor.process(
            title=payload.title,
            source=payload.source,
            content=payload.content,
            owner_id=payload.owner_id,
            doc_format=payload.format,
            document_id=payload.document_id,
        )
        embeddings = embedder.embed_texts([c.content for c in chunks])
        chunk_count = store.upsert_document(
            document_id=doc_id,
            owner_id=payload.owner_id,
            chunks=chunks,
            embeddings=embeddings,
        )
        dim = len(embeddings[0]) if embeddings else embedder.dimension
        registry.save(
            DocumentRecord(
                document_id=doc_id,
                title=payload.title,
                source=payload.source,
                format=payload.format,
                owner_id=payload.owner_id,
                status=DocumentStatus.INDEXED,
                content_hash=compute_content_hash(payload.content),
                chunk_count=chunk_count,
                ingested_at=created_at,
                metadata=SecurityMetadata(document_type=payload.format.value),
            )
        )
        return IngestDocumentResponse(
            document_id=doc_id,
            title=payload.title,
            source=payload.source,
            owner_id=payload.owner_id,
            chunk_count=chunk_count,
            embedding_model=embedder.model_name,
            embedding_dimension=dim,
            created_at=created_at,
        )
    except DocumentProcessingError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except DocumentOwnershipError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except EmbeddingServiceError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=exc.message) from exc


@router.post("/documents/upload", response_model=DocumentRecord, status_code=status.HTTP_201_CREATED)
async def upload_document(
    file: UploadFile = File(...),
    title: str = Form(..., min_length=1, max_length=300),
    source: str = Form(..., min_length=1, max_length=300),
    owner_id: str = Form(..., min_length=1, max_length=128),
    document_id: str | None = Form(default=None),
    settings: Settings = Depends(get_settings),
    processor: DocumentProcessor = Depends(get_document_processor),
    embedder: EmbeddingProvider = Depends(get_embedding_service),
    store: ChromaVectorStore = Depends(get_vector_store),
    registry: DocumentRegistry = Depends(get_document_registry),
) -> DocumentRecord:
    """Upload and index PDF, TXT, Markdown, JSON, or SARIF files with deduplication."""
    raw_bytes = await file.read(settings.rag_max_upload_bytes + 1)
    if len(raw_bytes) > settings.rag_max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded file exceeds maximum allowed size of {settings.rag_max_upload_bytes} bytes.",
        )

    content_hash = compute_content_hash(raw_bytes)
    # Deduplicate only when no explicit document_id override is requested
    if not (document_id and document_id.strip()):
        existing = registry.find_by_hash(owner_id, content_hash)
        if existing is not None:
            return existing.model_copy(update={"duplicate_skipped": True})

    try:
        doc_format, doc_id, created_at, chunks, sec_meta = processor.process_upload(
            filename=file.filename or "",
            raw_bytes=raw_bytes,
            title=title.strip(),
            source=source.strip(),
            owner_id=owner_id.strip(),
            max_upload_bytes=settings.rag_max_upload_bytes,
            document_id=document_id,
        )
    except DocumentProcessingError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    pending = DocumentRecord(
        document_id=doc_id,
        title=title.strip(),
        source=source.strip(),
        format=doc_format,
        owner_id=owner_id.strip(),
        status=DocumentStatus.PENDING,
        content_hash=content_hash,
        chunk_count=0,
        ingested_at=created_at,
        metadata=sec_meta,
    )
    registry.save(pending)

    try:
        embeddings = embedder.embed_texts([c.content for c in chunks])
        chunk_count = store.upsert_document(doc_id, owner_id.strip(), chunks, embeddings)
        return registry.save(
            pending.model_copy(
                update={"status": DocumentStatus.INDEXED, "chunk_count": chunk_count}
            )
        )
    except DocumentOwnershipError as exc:
        registry.save(pending.model_copy(update={"status": DocumentStatus.FAILED, "error": str(exc)}))
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except EmbeddingServiceError as exc:
        registry.save(pending.model_copy(update={"status": DocumentStatus.FAILED, "error": exc.message}))
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=exc.message) from exc


@router.post("/documents/sarif", response_model=DocumentRecord, status_code=status.HTTP_201_CREATED)
def import_sarif(
    payload: SarifImportRequest,
    processor: DocumentProcessor = Depends(get_document_processor),
    embedder: EmbeddingProvider = Depends(get_embedding_service),
    store: ChromaVectorStore = Depends(get_vector_store),
    registry: DocumentRegistry = Depends(get_document_registry),
) -> DocumentRecord:
    """Parse and index a SARIF 2.1.0 scanner report."""
    try:
        parsed_text, sec_meta = parse_sarif_report(payload.sarif_report)
    except SarifParseError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    canonical_json = json.dumps(payload.sarif_report, sort_keys=True)
    content_hash = compute_content_hash(canonical_json)
    if not payload.document_id:
        existing = registry.find_by_hash(payload.owner_id, content_hash)
        if existing is not None:
            return existing.model_copy(update={"duplicate_skipped": True})

    doc_id_hint = payload.document_id or generate_stable_document_id(
        payload.owner_id, payload.title, payload.source
    )
    now_iso = datetime.now(timezone.utc).isoformat()
    pending = DocumentRecord(
        document_id=doc_id_hint,
        title=payload.title,
        source=payload.source,
        format=DocumentFormat.SARIF,
        owner_id=payload.owner_id,
        status=DocumentStatus.PENDING,
        content_hash=content_hash,
        chunk_count=0,
        ingested_at=now_iso,
        metadata=sec_meta,
    )
    registry.save(pending)

    try:
        doc_id, created_at, chunks = processor.process(
            title=payload.title,
            source=payload.source,
            content=parsed_text,
            owner_id=payload.owner_id,
            doc_format=DocumentFormat.TEXT,
            document_id=doc_id_hint,
            security_metadata=sec_meta,
        )
        embeddings = embedder.embed_texts([c.content for c in chunks])
        chunk_count = store.upsert_document(doc_id, payload.owner_id, chunks, embeddings)
        return registry.save(
            pending.model_copy(
                update={
                    "status": DocumentStatus.INDEXED,
                    "chunk_count": chunk_count,
                    "ingested_at": created_at,
                }
            )
        )
    except DocumentProcessingError as exc:
        registry.save(pending.model_copy(update={"status": DocumentStatus.FAILED, "error": str(exc)}))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except DocumentOwnershipError as exc:
        registry.save(pending.model_copy(update={"status": DocumentStatus.FAILED, "error": str(exc)}))
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except EmbeddingServiceError as exc:
        registry.save(pending.model_copy(update={"status": DocumentStatus.FAILED, "error": exc.message}))
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=exc.message) from exc


@router.post("/sources/nvd/sync", response_model=AdvisorySyncResponse)
async def sync_nvd_advisories(
    payload: NvdSyncRequest,
    sync_service: AdvisorySyncService = Depends(get_advisory_sync_service),
) -> AdvisorySyncResponse:
    """Synchronize CVE advisories from NIST NVD API v2.0."""
    try:
        return await sync_service.sync_nvd(payload)
    except AdvisorySyncError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc


@router.post("/sources/github/sync", response_model=AdvisorySyncResponse)
async def sync_github_advisories(
    payload: GithubAdvisorySyncRequest,
    sync_service: AdvisorySyncService = Depends(get_advisory_sync_service),
) -> AdvisorySyncResponse:
    """Synchronize public GitHub Security Advisories."""
    try:
        return await sync_service.sync_github(payload)
    except AdvisorySyncError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc


@router.post("/search", response_model=SearchResponse)
def search_documents(
    payload: SearchRequest,
    embedder: EmbeddingProvider = Depends(get_embedding_service),
    store: ChromaVectorStore = Depends(get_vector_store),
) -> SearchResponse:
    """Embed a query locally and retrieve top-k chunks belonging to owner_id."""
    try:
        query_vector = embedder.embed_query(payload.query)
        results = store.similarity_search(
            query_embedding=query_vector,
            owner_id=payload.owner_id,
            top_k=payload.top_k,
        )
        return SearchResponse(
            query=payload.query,
            top_k=payload.top_k,
            total_results=len(results),
            results=results,
        )
    except EmbeddingServiceError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=exc.message) from exc


@router.delete("/documents/{document_id}", response_model=DeleteDocumentResponse)
def delete_document(
    document_id: str,
    owner_id: str = Query(..., min_length=1, max_length=128),
    store: ChromaVectorStore = Depends(get_vector_store),
    registry: DocumentRegistry = Depends(get_document_registry),
) -> DeleteDocumentResponse:
    """Delete a document and its chunks if owned by owner_id."""
    try:
        deleted_count = store.delete_document(document_id=document_id, owner_id=owner_id)
        registry.delete(document_id=document_id, owner_id=owner_id)
        return DeleteDocumentResponse(
            deleted=True,
            document_id=document_id,
            deleted_chunks=deleted_count,
        )
    except DocumentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except DocumentOwnershipError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc


@router.post("/chat", response_model=RagChatResponse)
async def rag_chat(
    payload: RagChatRequest,
    rag_chat_service: RagChatService = Depends(get_rag_chat_service),
) -> RagChatResponse:
    """Answer a security question grounded in the owner's indexed RAG documents."""
    try:
        return await rag_chat_service.answer_question(payload)
    except EmbeddingServiceError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=exc.message) from exc
    except VectorStoreOperationError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=exc.message) from exc
    except GroqServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
