from datetime import datetime, timezone
import logging
import re
import threading
import time

import httpx

from app.config import Settings
from app.schemas.risk import EpssResult

logger = logging.getLogger(__name__)

_CVE_REGEX = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


class EpssClient:
    """Async client for the official FIRST EPSS API with TTL caching."""

    def __init__(self, settings: Settings, http_client: httpx.AsyncClient | None = None) -> None:
        self.settings = settings
        self._http_client = http_client
        self._cache: dict[str, tuple[float, EpssResult]] = {}
        self._lock = threading.Lock()

    def _get_cached(self, cve_id: str) -> EpssResult | None:
        now = time.monotonic()
        with self._lock:
            entry = self._cache.get(cve_id)
            if not entry:
                return None
            expires_at, result = entry
            if now >= expires_at:
                del self._cache[cve_id]
                return None
            return result.model_copy(update={"cached": True})

    def _set_cached(self, cve_id: str, result: EpssResult) -> None:
        ttl = max(0, int(self.settings.epss_cache_ttl_seconds))
        if ttl == 0:
            return
        with self._lock:
            self._cache[cve_id] = (time.monotonic() + ttl, result)

    async def get_epss(self, cve_id: str | None) -> EpssResult:
        """Retrieve EPSS probability and percentile for `cve_id`.

        Distinguishes missing EPSS records (`available=False`) from an actual 0.0 probability.
        """
        if not cve_id or not cve_id.strip():
            return EpssResult(available=False, error="No CVE ID provided for EPSS lookup.")

        normalized_cve = cve_id.strip().upper()
        if not _CVE_REGEX.match(normalized_cve):
            return EpssResult(
                available=False,
                cve_id=normalized_cve,
                error="Invalid CVE ID format.",
            )

        cached = self._get_cached(normalized_cve)
        if cached is not None:
            return cached

        try:
            if self._http_client is not None:
                resp = await self._http_client.get(
                    self.settings.epss_api_url, params={"cve": normalized_cve}
                )
            else:
                async with httpx.AsyncClient(timeout=self.settings.epss_timeout_seconds) as client:
                    resp = await client.get(
                        self.settings.epss_api_url, params={"cve": normalized_cve}
                    )
        except httpx.TimeoutException:
            return EpssResult(
                available=False,
                cve_id=normalized_cve,
                error="FIRST EPSS API request timed out.",
            )
        except httpx.HTTPError:
            return EpssResult(
                available=False,
                cve_id=normalized_cve,
                error="Unable to reach FIRST EPSS API.",
            )

        if resp.status_code == 429:
            return EpssResult(
                available=False,
                cve_id=normalized_cve,
                error="FIRST EPSS API rate limit exceeded.",
            )
        if resp.status_code >= 400:
            return EpssResult(
                available=False,
                cve_id=normalized_cve,
                error=f"FIRST EPSS API returned HTTP {resp.status_code}.",
            )

        try:
            payload = resp.json()
        except ValueError:
            return EpssResult(
                available=False,
                cve_id=normalized_cve,
                error="FIRST EPSS API returned invalid JSON.",
            )

        data_list = payload.get("data")
        if not isinstance(data_list, list) or len(data_list) == 0:
            return EpssResult(
                available=False,
                cve_id=normalized_cve,
                retrieved_at=datetime.now(timezone.utc).isoformat(),
                error=f"No EPSS record found for {normalized_cve}.",
            )

        record = data_list[0] or {}
        if record.get("epss") is None:
            return EpssResult(
                available=False,
                cve_id=normalized_cve,
                retrieved_at=datetime.now(timezone.utc).isoformat(),
                error=f"EPSS probability missing in response for {normalized_cve}.",
            )

        result = EpssResult(
            available=True,
            cve_id=normalized_cve,
            epss_probability=round(float(record["epss"]), 6),
            percentile=round(float(record["percentile"]), 6)
            if record.get("percentile") is not None
            else None,
            retrieved_at=datetime.now(timezone.utc).isoformat(),
            source="FIRST EPSS API",
            cached=False,
        )
        self._set_cached(normalized_cve, result)
        return result

