from datetime import datetime, timezone
import logging
from typing import Any

import httpx

from app.config import Settings
from app.schemas.rag import (
    AdvisorySyncResponse,
    DocumentFormat,
    DocumentRecord,
    DocumentStatus,
    GithubAdvisorySyncRequest,
    NvdSyncRequest,
    SecurityMetadata,
)
from app.services.document_processor import DocumentProcessor, generate_stable_document_id
from app.services.document_registry import DocumentRegistry, compute_content_hash
from app.services.embedding_service import EmbeddingProvider
from app.services.vector_store import ChromaVectorStore

logger = logging.getLogger(__name__)


class AdvisorySyncError(Exception):
    """Raised when an external advisory API fails or returns invalid data."""

    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class NvdAdvisoryClient:
    """Async client for NIST NVD CVE API v2.0."""

    def __init__(self, settings: Settings, http_client: httpx.AsyncClient | None = None) -> None:
        self.settings = settings
        self._http_client = http_client

    async def fetch_cves(self, req: NvdSyncRequest) -> list[dict[str, Any]]:
        params: dict[str, Any] = {
            "resultsPerPage": req.results_per_page,
            "startIndex": req.start_index,
        }
        if req.cve_id:
            params["cveId"] = req.cve_id.strip().upper()
        if req.keyword_search:
            params["keywordSearch"] = req.keyword_search.strip()

        headers = {"Accept": "application/json"}
        if self.settings.nvd_api_key.strip():
            headers["apiKey"] = self.settings.nvd_api_key.strip()

        try:
            if self._http_client is not None:
                resp = await self._http_client.get(
                    self.settings.nvd_api_base_url, params=params, headers=headers
                )
            else:
                async with httpx.AsyncClient(timeout=self.settings.external_sync_timeout_seconds) as client:
                    resp = await client.get(
                        self.settings.nvd_api_base_url, params=params, headers=headers
                    )
        except httpx.TimeoutException as exc:
            raise AdvisorySyncError("NVD API request timed out.", status_code=504) from exc
        except httpx.HTTPError as exc:
            raise AdvisorySyncError("Failed to connect to NVD API.", status_code=502) from exc

        if resp.status_code in (403, 429):
            raise AdvisorySyncError("NVD API rate limit exceeded. Please retry later.", status_code=429)
        if resp.status_code == 404:
            return []
        if resp.status_code >= 400:
            raise AdvisorySyncError(f"NVD API returned HTTP {resp.status_code}.", status_code=502)

        try:
            payload = resp.json()
        except ValueError as exc:
            raise AdvisorySyncError("NVD API returned invalid JSON.", status_code=502) from exc

        vulns = payload.get("vulnerabilities")
        if not isinstance(vulns, list):
            raise AdvisorySyncError("Unexpected NVD API response structure.", status_code=502)
        return vulns


class GithubAdvisoryClient:
    """Async client for GitHub Security Advisories public REST API."""

    def __init__(self, settings: Settings, http_client: httpx.AsyncClient | None = None) -> None:
        self.settings = settings
        self._http_client = http_client

    async def fetch_advisories(self, req: GithubAdvisorySyncRequest) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"per_page": req.per_page}
        if req.ghsa_id:
            params["ghsa_id"] = req.ghsa_id.strip()
        if req.cve_id:
            params["cve_id"] = req.cve_id.strip().upper()
        if req.ecosystem:
            params["ecosystem"] = req.ecosystem.strip().lower()
        if req.severity:
            params["severity"] = req.severity.strip().lower()

        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.settings.github_token.strip():
            headers["Authorization"] = f"Bearer {self.settings.github_token.strip()}"

        try:
            if self._http_client is not None:
                resp = await self._http_client.get(
                    self.settings.github_advisory_api_url, params=params, headers=headers
                )
            else:
                async with httpx.AsyncClient(timeout=self.settings.external_sync_timeout_seconds) as client:
                    resp = await client.get(
                        self.settings.github_advisory_api_url, params=params, headers=headers
                    )
        except httpx.TimeoutException as exc:
            raise AdvisorySyncError("GitHub Advisory API request timed out.", status_code=504) from exc
        except httpx.HTTPError as exc:
            raise AdvisorySyncError("Failed to connect to GitHub Advisory API.", status_code=502) from exc

        if resp.status_code in (403, 429):
            raise AdvisorySyncError("GitHub Advisory API rate limit exceeded.", status_code=429)
        if resp.status_code == 404:
            return []
        if resp.status_code >= 400:
            raise AdvisorySyncError(
                f"GitHub Advisory API returned HTTP {resp.status_code}.", status_code=502
            )

        try:
            payload = resp.json()
        except ValueError as exc:
            raise AdvisorySyncError("GitHub Advisory API returned invalid JSON.", status_code=502) from exc

        if not isinstance(payload, list):
            raise AdvisorySyncError("Unexpected GitHub Advisory API response structure.", status_code=502)
        return payload


def _parse_nvd_item(item: dict[str, Any]) -> tuple[str, str, SecurityMetadata] | None:
    cve = item.get("cve")
    if not isinstance(cve, dict) or not cve.get("id"):
        return None

    cve_id = str(cve["id"]).strip()
    descriptions = cve.get("descriptions") or []
    desc_text = ""
    for d in descriptions:
        if isinstance(d, dict) and d.get("lang") == "en" and d.get("value"):
            desc_text = str(d["value"]).strip()
            break
    if not desc_text and descriptions:
        desc_text = str((descriptions[0] or {}).get("value") or "").strip()
    if not desc_text:
        return None

    # Extract CVSS score/version/severity if present
    cvss_score: float | None = None
    cvss_version: str | None = None
    severity: str | None = None
    metrics = cve.get("metrics") or {}
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        metric_list = metrics.get(key)
        if isinstance(metric_list, list) and metric_list:
            cvss_data = (metric_list[0] or {}).get("cvssData") or {}
            if cvss_data.get("baseScore") is not None:
                cvss_score = float(cvss_data["baseScore"])
                cvss_version = ver
            sev_val = cvss_data.get("baseSeverity") or (metric_list[0] or {}).get("baseSeverity")
            if sev_val:
                severity = str(sev_val).upper()
            break

    # Extract CWE
    cwe_id: str | None = None
    for w in cve.get("weaknesses") or []:
        for wd in (w or {}).get("description") or []:
            val = str((wd or {}).get("value") or "")
            if val.upper().startswith("CWE-"):
                cwe_id = val.upper()
                break
        if cwe_id:
            break

    published = str(cve.get("published") or "") or None
    source_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"

    title = f"{cve_id} — NIST NVD Advisory"
    content = "\n".join(
        [
            f"# {title}",
            f"- CVE ID: {cve_id}",
            f"- CWE ID: {cwe_id or 'N/A'}",
            f"- Severity: {severity or 'N/A'} (CVSS {cvss_version or 'N/A'}: {cvss_score if cvss_score is not None else 'N/A'})",
            f"- Published: {published or 'N/A'}",
            f"- Source URL: {source_url}",
            "",
            "## Description",
            desc_text,
        ]
    )

    meta = SecurityMetadata(
        cve_id=cve_id,
        cwe_id=cwe_id,
        cvss_score=cvss_score,
        cvss_version=cvss_version,
        severity=severity,
        published_at=published,
        source_url=source_url,
        document_type="nvd_advisory",
    )
    return title, content, meta


def _parse_github_item(item: dict[str, Any]) -> tuple[str, str, SecurityMetadata] | None:
    if not isinstance(item, dict) or not item.get("ghsa_id"):
        return None

    ghsa_id = str(item["ghsa_id"]).strip()
    cve_id = str(item["cve_id"]).strip() if item.get("cve_id") else None
    summary = str(item.get("summary") or ghsa_id).strip()
    description = str(item.get("description") or summary).strip()
    severity = str(item.get("severity") or "").upper() or None
    published_at = str(item.get("published_at") or "") or None
    source_url = str(item.get("html_url") or f"https://github.com/advisories/{ghsa_id}")

    cvss = item.get("cvss") or {}
    cvss_score = float(cvss["score"]) if cvss.get("score") is not None else None
    cwes = item.get("cwes") or []
    cwe_id = str((cwes[0] or {}).get("cwe_id")).upper() if cwes and (cwes[0] or {}).get("cwe_id") else None

    affected_pkg: str | None = None
    vuln_range: str | None = None
    patched_ver: str | None = None
    vulns = item.get("vulnerabilities") or []
    if isinstance(vulns, list) and vulns:
        v0 = vulns[0] or {}
        pkg = v0.get("package") or {}
        if pkg.get("name"):
            eco = pkg.get("ecosystem")
            affected_pkg = f"{eco}:{pkg['name']}" if eco else str(pkg["name"])
        if v0.get("vulnerable_version_range"):
            vuln_range = str(v0["vulnerable_version_range"])
        if v0.get("first_patched_version"):
            patched_ver = str(v0["first_patched_version"])

    title = f"{ghsa_id}{f' ({cve_id})' if cve_id else ''} — {summary}"
    content = "\n".join(
        [
            f"# {title}",
            f"- GHSA ID: {ghsa_id}",
            f"- CVE ID: {cve_id or 'N/A'}",
            f"- CWE ID: {cwe_id or 'N/A'}",
            f"- Severity: {severity or 'N/A'} (CVSS: {cvss_score if cvss_score is not None else 'N/A'})",
            f"- Affected Package: {affected_pkg or 'N/A'}",
            f"- Vulnerable Versions: {vuln_range or 'N/A'}",
            f"- Patched Version: {patched_ver or 'N/A'}",
            f"- Published: {published_at or 'N/A'}",
            f"- Source URL: {source_url}",
            "",
            "## Advisory Details",
            description,
        ]
    )

    meta = SecurityMetadata(
        cve_id=cve_id,
        ghsa_id=ghsa_id,
        cwe_id=cwe_id,
        cvss_score=cvss_score,
        severity=severity,
        affected_package=affected_pkg,
        vulnerable_version_range=vuln_range,
        patched_version=patched_ver,
        published_at=published_at,
        source_url=source_url,
        document_type="github_advisory",
    )
    return title, content, meta


class AdvisorySyncService:
    """Idempotent ingestion pipeline for NVD and GitHub Security Advisories."""

    def __init__(
        self,
        processor: DocumentProcessor,
        embedder: EmbeddingProvider,
        store: ChromaVectorStore,
        registry: DocumentRegistry,
        nvd_client: NvdAdvisoryClient,
        github_client: GithubAdvisoryClient,
    ) -> None:
        self.processor = processor
        self.embedder = embedder
        self.store = store
        self.registry = registry
        self.nvd_client = nvd_client
        self.github_client = github_client

    def _ingest_advisory(
        self,
        *,
        owner_id: str,
        title: str,
        source: str,
        content: str,
        meta: SecurityMetadata,
        doc_id_hint: str,
    ) -> DocumentRecord:
        content_hash = compute_content_hash(content)
        existing = self.registry.find_by_hash(owner_id, content_hash)
        if existing is not None:
            return existing.model_copy(update={"duplicate_skipped": True})

        now_iso = datetime.now(timezone.utc).isoformat()
        pending = DocumentRecord(
            document_id=doc_id_hint,
            title=title,
            source=source,
            format=DocumentFormat.MARKDOWN,
            owner_id=owner_id,
            status=DocumentStatus.PENDING,
            content_hash=content_hash,
            chunk_count=0,
            ingested_at=now_iso,
            metadata=meta,
        )
        self.registry.save(pending)

        try:
            doc_id, created_at, chunks = self.processor.process(
                title=title,
                source=source,
                content=content,
                owner_id=owner_id,
                doc_format=DocumentFormat.MARKDOWN,
                document_id=doc_id_hint,
                security_metadata=meta,
            )
            vectors = self.embedder.embed_texts([c.content for c in chunks])
            chunk_count = self.store.upsert_document(doc_id, owner_id, chunks, vectors)
            indexed = pending.model_copy(
                update={
                    "status": DocumentStatus.INDEXED,
                    "chunk_count": chunk_count,
                    "ingested_at": created_at,
                }
            )
            return self.registry.save(indexed)
        except Exception as exc:
            failed = pending.model_copy(
                update={"status": DocumentStatus.FAILED, "error": str(exc)[:300]}
            )
            return self.registry.save(failed)

    async def sync_nvd(self, req: NvdSyncRequest) -> AdvisorySyncResponse:
        raw_items = await self.nvd_client.fetch_cves(req)
        records: list[DocumentRecord] = []
        indexed = 0
        skipped = 0
        failed = 0

        for item in raw_items:
            parsed = _parse_nvd_item(item)
            if not parsed:
                continue
            title, content, meta = parsed
            doc_id = generate_stable_document_id(req.owner_id, meta.cve_id or title, "NIST NVD")
            rec = self._ingest_advisory(
                owner_id=req.owner_id,
                title=title,
                source=meta.source_url or "NIST NVD",
                content=content,
                meta=meta,
                doc_id_hint=doc_id,
            )
            records.append(rec)
            if rec.duplicate_skipped:
                skipped += 1
            elif rec.status == DocumentStatus.INDEXED:
                indexed += 1
            else:
                failed += 1

        return AdvisorySyncResponse(
            source="NVD",
            fetched_count=len(raw_items),
            indexed_count=indexed,
            skipped_duplicates=skipped,
            failed_count=failed,
            documents=records,
        )

    async def sync_github(self, req: GithubAdvisorySyncRequest) -> AdvisorySyncResponse:
        raw_items = await self.github_client.fetch_advisories(req)
        records: list[DocumentRecord] = []
        indexed = 0
        skipped = 0
        failed = 0

        for item in raw_items:
            parsed = _parse_github_item(item)
            if not parsed:
                continue
            title, content, meta = parsed
            doc_id = generate_stable_document_id(req.owner_id, meta.ghsa_id or title, "GitHub Advisory")
            rec = self._ingest_advisory(
                owner_id=req.owner_id,
                title=title,
                source=meta.source_url or "GitHub Security Advisory",
                content=content,
                meta=meta,
                doc_id_hint=doc_id,
            )
            records.append(rec)
            if rec.duplicate_skipped:
                skipped += 1
            elif rec.status == DocumentStatus.INDEXED:
                indexed += 1
            else:
                failed += 1

        return AdvisorySyncResponse(
            source="GitHub Advisory",
            fetched_count=len(raw_items),
            indexed_count=indexed,
            skipped_duplicates=skipped,
            failed_count=failed,
            documents=records,
        )
