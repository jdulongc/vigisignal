"""Client HTTP asynchrone résilient : HTTP/2, ETag/304, TTL, retry backoff, circuit breaker."""

from __future__ import annotations

import asyncio
import hashlib
import random
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

from app.config import Settings
from app.storage.repositories import Repository


@dataclass
class FetchResult:
    ok: bool
    status_code: int | None
    text: str | None
    cached_ttl: bool = False
    cached_304: bool = False
    skipped_circuit_open: bool = False
    etag: str | None = None
    last_modified: str | None = None
    error: str | None = None
    duration_ms: int = 0


DOMAIN_LIMITS: dict[str, int] = {
    "services.nvd.nist.gov": 1,
    "cveawg.mitre.org": 4,
    "www.cert.ssi.gouv.fr": 3,
    "api.first.org": 2,
    "api.osv.dev": 5,
    "euvdservices.enisa.europa.eu": 2,
    "vulnerability.circl.lu": 2,
}


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


class ResilientAsyncHttpClient:
    """Wrapper httpx.AsyncClient avec sémaphores par domaine, cache conditionnel et circuit breaker."""

    def __init__(self, settings: Settings, repo: Repository) -> None:
        self.settings = settings
        self.repo = repo
        self._global_sem = asyncio.Semaphore(settings.global_concurrency)
        self._domain_sems: dict[str, asyncio.Semaphore] = {}
        self._client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> "ResilientAsyncHttpClient":
        limits = httpx.Limits(max_connections=40, max_keepalive_connections=20)
        headers = {"User-Agent": self.settings.user_agent}
        self._client = httpx.AsyncClient(
            http2=True,
            follow_redirects=True,
            limits=limits,
            headers=headers,
            timeout=httpx.Timeout(self.settings.default_timeout),
        )
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _get_domain_sem(self, url: str) -> asyncio.Semaphore:
        host = urlparse(url).netloc.lower()
        if host not in self._domain_sems:
            limit = DOMAIN_LIMITS.get(host, self.settings.default_domain_concurrency)
            self._domain_sems[host] = asyncio.Semaphore(limit)
        return self._domain_sems[host]

    def _is_circuit_open(self, source_id: str) -> bool:
        cb = self.repo.get_circuit_breaker(source_id)
        if cb.get("state") != "open":
            return False
        cooldown = _parse_iso(cb.get("cooldown_until"))
        if cooldown and datetime.now(timezone.utc) >= cooldown:
            # half_open : on laisse passer une tentative
            return False
        return True

    async def fetch(
        self,
        *,
        source_id: str,
        url: str,
        cache_key: str | None = None,
        ttl_seconds: int = 900,
        timeout_seconds: float | None = None,
        headers: dict[str, str] | None = None,
        force_refresh: bool = False,
        respect_circuit_breaker: bool = True,
        store_payload: bool = True,
    ) -> FetchResult:
        """Exécute un GET asynchrone résilient avec cache TTL + conditionnel (ETag / If-Modified-Since)."""
        assert self._client is not None, "Client HTTP non initialisé (utiliser async with)."
        started = asyncio.get_running_loop().time()
        ck = cache_key or f"url:{url}"

        if respect_circuit_breaker and self._is_circuit_open(source_id):
            return FetchResult(
                ok=False,
                status_code=None,
                text=None,
                skipped_circuit_open=True,
                error="Circuit breaker ouvert (source temporairement suspendue)",
                duration_ms=0,
            )

        cached = self.repo.get_http_cache(ck)
        now = datetime.now(timezone.utc)

        if not force_refresh and cached:
            expires_at = _parse_iso(cached.get("expires_at"))
            if expires_at and now < expires_at and cached.get("payload_text"):
                dur = int((asyncio.get_running_loop().time() - started) * 1000)
                return FetchResult(
                    ok=True,
                    status_code=200,
                    text=cached["payload_text"],
                    cached_ttl=True,
                    etag=cached.get("etag"),
                    last_modified=cached.get("last_modified"),
                    duration_ms=dur,
                )

        req_headers = dict(headers or {})
        if cached and not force_refresh:
            if cached.get("etag"):
                req_headers["If-None-Match"] = cached["etag"]
            if cached.get("last_modified"):
                req_headers["If-Modified-Since"] = cached["last_modified"]

        timeout = float(timeout_seconds or self.settings.default_timeout)
        domain_sem = self._get_domain_sem(url)
        last_error: str | None = None
        last_status: int | None = None

        async with self._global_sem, domain_sem:
            for attempt in range(self.settings.max_retries):
                try:
                    resp = await self._client.get(url, headers=req_headers, timeout=timeout)
                    last_status = resp.status_code

                    if resp.status_code == 304 and cached and cached.get("payload_text"):
                        self.repo.touch_http_cache(ck, ttl_seconds)
                        if respect_circuit_breaker:
                            self.repo.record_cb_success(source_id)
                        dur = int((asyncio.get_running_loop().time() - started) * 1000)
                        return FetchResult(
                            ok=True,
                            status_code=304,
                            text=cached["payload_text"],
                            cached_304=True,
                            etag=cached.get("etag"),
                            last_modified=cached.get("last_modified"),
                            duration_ms=dur,
                        )

                    if 200 <= resp.status_code < 300:
                        text = resp.text
                        etag = resp.headers.get("ETag")
                        last_mod = resp.headers.get("Last-Modified")
                        chash = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:24]
                        self.repo.set_http_cache(
                            cache_key=ck,
                            url=url,
                            payload_text=text if (store_payload and len(text) <= 10_000_000) else None,
                            ttl_seconds=ttl_seconds,
                            etag=etag,
                            last_modified=last_mod,
                            content_hash=chash,
                        )
                        if respect_circuit_breaker:
                            self.repo.record_cb_success(source_id)
                        dur = int((asyncio.get_running_loop().time() - started) * 1000)
                        return FetchResult(
                            ok=True,
                            status_code=resp.status_code,
                            text=text,
                            etag=etag,
                            last_modified=last_mod,
                            duration_ms=dur,
                        )

                    if resp.status_code in (429, 500, 502, 503, 504) and attempt < self.settings.max_retries - 1:
                        retry_after = resp.headers.get("Retry-After")
                        if retry_after and retry_after.isdigit():
                            wait = min(10.0, float(retry_after))
                        else:
                            wait = min(6.0, (0.6 * (2**attempt)) + random.uniform(0.05, 0.35))
                        await asyncio.sleep(wait)
                        last_error = f"HTTP {resp.status_code}"
                        continue

                    last_error = f"HTTP {resp.status_code}"
                    break
                except (httpx.TimeoutException, httpx.TransportError) as exc:
                    last_error = f"{type(exc).__name__}: {str(exc)[:180]}"
                    if attempt < self.settings.max_retries - 1:
                        await asyncio.sleep(min(5.0, (0.5 * (2**attempt)) + random.uniform(0.05, 0.3)))
                        continue
                    break
                except Exception as exc:
                    last_error = f"{type(exc).__name__}: {str(exc)[:180]}"
                    break

        if respect_circuit_breaker and last_error:
            self.repo.record_cb_failure(
                source_id,
                last_error,
                threshold=self.settings.circuit_breaker_threshold,
                cooldown_seconds=self.settings.circuit_breaker_cooldown_seconds,
            )
        dur = int((asyncio.get_running_loop().time() - started) * 1000)
        return FetchResult(
            ok=False,
            status_code=last_status,
            text=None,
            error=last_error,
            duration_ms=dur,
        )
