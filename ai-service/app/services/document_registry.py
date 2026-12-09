import hashlib
import json
from pathlib import Path
import threading

from app.schemas.rag import DocumentRecord


def compute_content_hash(data: str | bytes) -> str:
    """Compute a deterministic SHA-256 hex digest for deduplication."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


class DocumentRegistry:
    """Thread-safe JSON registry tracking document lifecycle, hashes, and ownership."""

    def __init__(self, registry_path: str = "./data/document_registry.json") -> None:
        self.path = Path(registry_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        if not self.path.exists():
            self._write_all({})

    def _read_all(self) -> dict[str, dict]:
        try:
            raw = self.path.read_text(encoding="utf-8")
            data = json.loads(raw) if raw.strip() else {}
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _write_all(self, data: dict[str, dict]) -> None:
        self.path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def get(self, document_id: str) -> DocumentRecord | None:
        with self._lock:
            all_docs = self._read_all()
            item = all_docs.get(document_id)
            return DocumentRecord.model_validate(item) if item else None

    def find_by_hash(self, owner_id: str, content_hash: str) -> DocumentRecord | None:
        """Return an existing indexed document with the same owner_id and content_hash."""
        with self._lock:
            all_docs = self._read_all()
            for item in all_docs.values():
                if (
                    item.get("owner_id") == owner_id
                    and item.get("content_hash") == content_hash
                    and item.get("status") == "indexed"
                ):
                    return DocumentRecord.model_validate(item)
            return None

    def save(self, record: DocumentRecord) -> DocumentRecord:
        with self._lock:
            all_docs = self._read_all()
            all_docs[record.document_id] = record.model_dump(mode="json")
            self._write_all(all_docs)
            return record

    def list_for_owner(self, owner_id: str) -> list[DocumentRecord]:
        with self._lock:
            all_docs = self._read_all()
            records = [
                DocumentRecord.model_validate(item)
                for item in all_docs.values()
                if item.get("owner_id") == owner_id
            ]
            records.sort(key=lambda r: r.ingested_at, reverse=True)
            return records

    def delete(self, document_id: str, owner_id: str) -> bool:
        with self._lock:
            all_docs = self._read_all()
            item = all_docs.get(document_id)
            if not item:
                return False
            if item.get("owner_id") != owner_id:
                raise PermissionError("Cannot delete another user's document.")
            del all_docs[document_id]
            self._write_all(all_docs)
            return True

