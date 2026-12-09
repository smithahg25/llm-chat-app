from pathlib import Path
import chromadb

from app.schemas.rag import SearchChunkResult
from app.services.document_processor import ProcessedChunk


class DocumentOwnershipError(PermissionError):
    """Raised when a user attempts to overwrite or delete another user's document."""


class DocumentNotFoundError(KeyError):
    """Raised when a requested document ID does not exist in the vector store."""


class ChromaVectorStore:
    """Persistent ChromaDB wrapper with strict owner_id isolation."""

    def __init__(
        self,
        persist_directory: str = "./data/chroma",
        collection_name: str = "nexusai_security_docs",
    ) -> None:
        Path(persist_directory).mkdir(parents=True, exist_ok=True)
        self._client = chromadb.PersistentClient(path=persist_directory)
        self._collection = self._client.get_or_create_collection(
            name=collection_name,
            metadata={"hnsw:space": "cosine"},
        )

    def upsert_document(
        self,
        document_id: str,
        owner_id: str,
        chunks: list[ProcessedChunk],
        embeddings: list[list[float]],
    ) -> int:
        """Store or safely replace a document's chunks for the given owner."""
        if len(chunks) != len(embeddings):
            raise ValueError("Chunks and embeddings count mismatch.")

        # Check for existing chunks with the same document_id
        existing = self._collection.get(
            where={"document_id": document_id},
            include=["metadatas"],
        )
        existing_ids = existing.get("ids") or []
        existing_metas = existing.get("metadatas") or []

        if existing_ids:
            for meta in existing_metas:
                if meta and meta.get("owner_id") != owner_id:
                    raise DocumentOwnershipError(
                        "Cannot overwrite a document owned by another user."
                    )
            # Delete previous chunks so re-indexing with fewer chunks leaves no stale data
            self._collection.delete(ids=existing_ids)

        if not chunks:
            return 0

        self._collection.add(
            ids=[c.chunk_id for c in chunks],
            documents=[c.content for c in chunks],
            embeddings=embeddings,
            metadatas=[c.to_metadata() for c in chunks],
        )
        return len(chunks)

    def similarity_search(
        self,
        query_embedding: list[float],
        owner_id: str,
        top_k: int = 5,
    ) -> list[SearchChunkResult]:
        """Run cosine similarity search strictly filtered to `owner_id`."""
        # Count owner's chunks first so Chroma never errors when n_results > available items
        owner_docs = self._collection.get(where={"owner_id": owner_id}, include=[])
        available_count = len(owner_docs.get("ids") or [])
        if available_count == 0:
            return []

        effective_k = min(top_k, available_count)
        raw = self._collection.query(
            query_embeddings=[query_embedding],
            n_results=effective_k,
            where={"owner_id": owner_id},
            include=["documents", "metadatas", "distances"],
        )

        ids = (raw.get("ids") or [[]])[0]
        docs = (raw.get("documents") or [[]])[0]
        metas = (raw.get("metadatas") or [[]])[0]
        distances = (raw.get("distances") or [[]])[0]

        results: list[SearchChunkResult] = []
        for chunk_id, doc_text, meta, dist in zip(ids, docs, metas, distances):
            # Defensive double-check against cross-tenant leakage
            if not meta or meta.get("owner_id") != owner_id:
                continue
            # Chroma cosine distance = 1 - cosine_similarity
            similarity = max(0.0, min(1.0, 1.0 - float(dist)))
            results.append(
                SearchChunkResult(
                    chunk_id=chunk_id,
                    document_id=str(meta.get("document_id", "")),
                    title=str(meta.get("title", "")),
                    source=str(meta.get("source", "")),
                    chunk_index=int(meta.get("chunk_index", 0)),
                    content=doc_text,
                    similarity_score=round(similarity, 6),
                    created_at=str(meta.get("created_at", "")),
                )
            )
        return results

    def delete_document(self, document_id: str, owner_id: str) -> int:
        """Delete all chunks for `document_id` only if owned by `owner_id`."""
        existing = self._collection.get(
            where={"document_id": document_id},
            include=["metadatas"],
        )
        existing_ids = existing.get("ids") or []
        existing_metas = existing.get("metadatas") or []

        if not existing_ids:
            raise DocumentNotFoundError(f"Document '{document_id}' not found.")

        for meta in existing_metas:
            if not meta or meta.get("owner_id") != owner_id:
                raise DocumentOwnershipError(
                    "You do not have permission to delete this document."
                )

        self._collection.delete(ids=existing_ids)
        return len(existing_ids)

