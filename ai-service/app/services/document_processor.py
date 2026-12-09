from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
from io import BytesIO
import json
from pathlib import Path
import re

from pypdf import PdfReader

from app.schemas.rag import DocumentFormat, SecurityMetadata
from app.services.sarif_parser import SarifParseError, parse_sarif_report


class DocumentProcessingError(ValueError):
    """Raised when document input is empty, oversized, unsupported, or malformed."""


ALLOWED_EXTENSIONS: dict[str, DocumentFormat] = {
    ".txt": DocumentFormat.TEXT,
    ".md": DocumentFormat.MARKDOWN,
    ".markdown": DocumentFormat.MARKDOWN,
    ".json": DocumentFormat.JSON,
    ".pdf": DocumentFormat.PDF,
    ".sarif": DocumentFormat.SARIF,
}


def sanitize_filename(filename: str) -> str:
    """Reject path traversal and return only the safe base filename."""
    if not filename or not filename.strip():
        raise DocumentProcessingError("Uploaded filename cannot be empty.")
    if ".." in Path(filename).parts:
        raise DocumentProcessingError("Invalid filename: path traversal is not permitted.")
    safe = Path(filename).name.strip()
    if not safe or safe in {".", ".."}:
        raise DocumentProcessingError("Invalid filename.")
    return safe


def detect_format_from_filename(filename: str) -> DocumentFormat:
    """Map validated file extension to a supported DocumentFormat."""
    safe = sanitize_filename(filename)
    ext = Path(safe).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise DocumentProcessingError(
            f"Unsupported file extension '{ext or 'none'}'. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}"
        )
    return ALLOWED_EXTENSIONS[ext]


def extract_pdf_text(data: bytes) -> str:
    """Safely extract readable text from PDF bytes without executing embedded content."""
    if not data:
        raise DocumentProcessingError("Uploaded PDF file is empty.")
    try:
        reader = PdfReader(BytesIO(data))
        if reader.is_encrypted:
            raise DocumentProcessingError("Encrypted PDF files are not supported.")
        pages: list[str] = []
        for idx, page in enumerate(reader.pages, start=1):
            text = (page.extract_text() or "").strip()
            if text:
                pages.append(f"[Page {idx}]\n{text}")
        combined = "\n\n".join(pages).strip()
        if not combined:
            raise DocumentProcessingError("PDF contains no extractable text.")
        return combined
    except DocumentProcessingError:
        raise
    except Exception as exc:
        raise DocumentProcessingError("Malformed or unreadable PDF file.") from exc


@dataclass(frozen=True)
class ProcessedChunk:
    chunk_id: str
    document_id: str
    title: str
    source: str
    format: str
    chunk_index: int
    content: str
    created_at: str
    owner_id: str
    security_metadata: SecurityMetadata = field(default_factory=SecurityMetadata)

    def to_metadata(self) -> dict[str, str | int | float]:
        meta: dict[str, str | int | float] = {
            "document_id": self.document_id,
            "title": self.title,
            "source": self.source,
            "format": self.format,
            "chunk_index": self.chunk_index,
            "created_at": self.created_at,
            "owner_id": self.owner_id,
        }
        sec_dict = self.security_metadata.model_dump(exclude_none=True)
        for key, val in sec_dict.items():
            if isinstance(val, (str, int, float)):
                meta[key] = val
        return meta


def _flatten_json(data: object, prefix: str = "") -> list[str]:
    """Convert parsed JSON into readable key-value lines without executing or dropping content."""
    lines: list[str] = []
    if isinstance(data, dict):
        for key, value in data.items():
            full_key = f"{prefix}.{key}" if prefix else str(key)
            lines.extend(_flatten_json(value, full_key))
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            full_key = f"{prefix}[{idx}]"
            lines.extend(_flatten_json(item, full_key))
    else:
        label = prefix or "value"
        lines.append(f"{label}: {data}")
    return lines


def clean_text(raw_text: str, doc_format: DocumentFormat = DocumentFormat.TEXT) -> str:
    """Normalize input format and clean unnecessary whitespace without discarding content."""
    if not raw_text or not raw_text.strip():
        raise DocumentProcessingError("Document content cannot be empty.")

    text = raw_text
    if doc_format == DocumentFormat.JSON:
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise DocumentProcessingError("Invalid JSON document content.") from exc
        flattened = _flatten_json(parsed)
        if not flattened:
            raise DocumentProcessingError("JSON document contains no indexable values.")
        text = "\n".join(flattened)
    elif doc_format == DocumentFormat.SARIF:
        try:
            parsed_sarif = json.loads(raw_text)
            text, _ = parse_sarif_report(parsed_sarif)
        except (json.JSONDecodeError, SarifParseError) as exc:
            raise DocumentProcessingError(f"Invalid SARIF 2.1.0 document: {exc}") from exc

    text = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned_lines = [re.sub(r"[ \t]+", " ", line).strip() for line in text.split("\n")]
    cleaned = "\n".join(cleaned_lines)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()

    if not cleaned:
        raise DocumentProcessingError("Document content is empty after whitespace normalization.")

    return cleaned


def chunk_text(text: str, chunk_size: int = 500, overlap: int = 80) -> list[str]:
    """Split text into overlapping chunks, preferring paragraph/heading boundaries and preserving code blocks."""
    if chunk_size <= 0:
        raise DocumentProcessingError("chunk_size must be a positive integer.")
    if overlap < 0 or overlap >= chunk_size:
        raise DocumentProcessingError("overlap must be >= 0 and strictly less than chunk_size.")

    if len(text) <= chunk_size:
        return [text]

    chunks: list[str] = []
    start = 0
    text_len = len(text)

    while start < text_len:
        end = min(start + chunk_size, text_len)

        if end < text_len:
            window_start = start + max(chunk_size // 2, 1)
            break_pos = text.rfind("\n\n", window_start, end)
            if break_pos == -1:
                break_pos = text.rfind("\n", window_start, end)
            if break_pos == -1:
                break_pos = text.rfind(" ", window_start, end)
            if break_pos > start:
                end = break_pos

            segment = text[start:end]
            if segment.count("```") % 2 == 1:
                fence_close = text.find("```", end)
                if fence_close != -1 and (fence_close + 3 - start) <= int(chunk_size * 1.5):
                    end = fence_close + 3

        piece = text[start:end].strip()
        if piece:
            chunks.append(piece)

        if end >= text_len:
            break

        next_start = end - overlap
        if next_start <= start:
            next_start = end
        start = next_start

    return chunks


def generate_stable_document_id(owner_id: str, title: str, source: str) -> str:
    """Create a deterministic document ID scoped to (owner_id, title, source)."""
    digest = hashlib.sha256(f"{owner_id}::{title}::{source}".encode("utf-8")).hexdigest()[:16]
    return f"doc-{digest}"


class DocumentProcessor:
    """Validates, cleans, chunks, and tags documents with provenance and security metadata."""

    def __init__(
        self,
        chunk_size: int = 500,
        chunk_overlap: int = 80,
        max_chars: int = 100000,
    ) -> None:
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap
        self.max_chars = max_chars

    def _build_chunk_prefix(self, title: str, meta: SecurityMetadata) -> str:
        tags = [title]
        if meta.cve_id:
            tags.append(meta.cve_id)
        if meta.ghsa_id:
            tags.append(meta.ghsa_id)
        if meta.cwe_id:
            tags.append(meta.cwe_id)
        return f"[{' | '.join(tags)}]\n" if len(tags) > 1 else ""

    def process(
        self,
        *,
        title: str,
        source: str,
        content: str,
        owner_id: str,
        doc_format: DocumentFormat = DocumentFormat.TEXT,
        document_id: str | None = None,
        security_metadata: SecurityMetadata | None = None,
    ) -> tuple[str, str, list[ProcessedChunk]]:
        if len(content) > self.max_chars:
            raise DocumentProcessingError(
                f"Document exceeds maximum allowed length of {self.max_chars} characters."
            )

        meta = security_metadata or SecurityMetadata()
        cleaned = clean_text(content, doc_format=doc_format)
        text_chunks = chunk_text(cleaned, chunk_size=self.chunk_size, overlap=self.chunk_overlap)
        doc_id = (document_id or "").strip() or generate_stable_document_id(owner_id, title, source)
        created_at = datetime.now(timezone.utc).isoformat()
        prefix = self._build_chunk_prefix(title, meta)

        processed = [
            ProcessedChunk(
                chunk_id=f"{doc_id}::chunk::{idx}",
                document_id=doc_id,
                title=title,
                source=source,
                format=doc_format.value,
                chunk_index=idx,
                content=f"{prefix}{chunk_content}" if prefix and idx > 0 else chunk_content,
                created_at=created_at,
                owner_id=owner_id,
                security_metadata=meta,
            )
            for idx, chunk_content in enumerate(text_chunks)
        ]
        return doc_id, created_at, processed

    def process_upload(
        self,
        *,
        filename: str,
        raw_bytes: bytes,
        title: str,
        source: str,
        owner_id: str,
        max_upload_bytes: int = 5 * 1024 * 1024,
        document_id: str | None = None,
    ) -> tuple[DocumentFormat, str, str, list[ProcessedChunk], SecurityMetadata]:
        if len(raw_bytes) == 0:
            raise DocumentProcessingError("Uploaded file is empty.")
        if len(raw_bytes) > max_upload_bytes:
            raise DocumentProcessingError(
                f"Uploaded file exceeds maximum allowed size of {max_upload_bytes} bytes."
            )

        doc_format = detect_format_from_filename(filename)
        sec_meta = SecurityMetadata(document_type=doc_format.value)

        if doc_format == DocumentFormat.PDF:
            text_content = extract_pdf_text(raw_bytes)
        else:
            try:
                text_content = raw_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise DocumentProcessingError("Uploaded text file must be valid UTF-8.") from exc

            if doc_format == DocumentFormat.SARIF:
                try:
                    parsed_sarif = json.loads(text_content)
                    text_content, sec_meta = parse_sarif_report(parsed_sarif)
                    doc_id, created_at, chunks = self.process(
                        title=title,
                        source=source,
                        content=text_content,
                        owner_id=owner_id,
                        doc_format=DocumentFormat.TEXT,
                        document_id=document_id,
                        security_metadata=sec_meta,
                    )
                    return DocumentFormat.SARIF, doc_id, created_at, chunks, sec_meta
                except (json.JSONDecodeError, SarifParseError) as exc:
                    raise DocumentProcessingError(f"Invalid SARIF 2.1.0 file: {exc}") from exc

        doc_id, created_at, chunks = self.process(
            title=title,
            source=source,
            content=text_content,
            owner_id=owner_id,
            doc_format=doc_format,
            document_id=document_id,
            security_metadata=sec_meta,
        )
        return doc_format, doc_id, created_at, chunks, sec_meta
