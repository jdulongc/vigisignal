"""Client HTTP asynchrone durci (VigiSignal v3) : anti-SSRF, redirections contrôlées,
Retry-After (secondes & HTTP-date), cooldowns par domaine, ETag/304, TTL, circuit breaker."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import random
import socket
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from app.config import Settings
from app.storage.repositories import Repository


class SSRFBlockedError(ValueError):
    """Levée lorsqu'une URL cible viole la politique anti-SSRF ou la liste blanche d'hôtes."""


@dataclass
class FetchResult:
    ok: bool
    status_code: int | None
    text: str | None
    content_bytes: bytes | None = None
    cached_ttl: bool = False
    cached_304: bool = False
    skipped_circuit_open: bool = False
    rate_limited: bool = False
    etag: str | None = None
    last_modified: str | None = None
    content_hash: str | None = None
    error: str | None = None
    duration_ms: int = 0
    retry_after_seconds: float | None = None


DOMAIN_LIMITS: dict[str, int] = {
    "services.nvd.nist.gov": 1,
    "cveawg.mitre.org": 4,
    "www.cert.ssi.gouv.fr": 3,
    "api.first.org": 2,
    "epss.empiricalsecurity.com": 1,
    "api.osv.dev": 5,
    "euvdservices.enisa.europa.eu": 2,
    "vulnerability.circl.lu": 2,
}

MAX_REDIRECTS = 3
MAX_CACHE_BYTES = 10_000_000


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


def parse_retry_after(header_val: str | None, now: datetime | None = None) -> float | None:
    """Parse Retry-After en secondes entières OU en date HTTP RFC 2822."""
    if not header_val:
        return None
    val = header_val.strip()
    if not val:
        return None
    if val.isdigit():
        return max(0.0, float(int(val)))
    try:
        dt = parsedate_to_datetime(val)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ref = now or datetime.now(timezone.utc)
        return max(0.0, (dt.astimezone(timezone.utc) - ref).total_seconds())
    except Exception:
        return None


def _is_blocked_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_url_safe(
    url: str,
    allowed_hosts: list[str] | None = None,
    *,
    allow_http: bool = False,
    resolve_dns: bool = True,
) -> str:
    """Valide qu'une URL est sûre (schéma HTTPS, hôte autorisé exact, aucune IP privée/link-local)."""
    if not url or not isinstance(url, str):
        raise SSRFBlockedError("URL vide ou invalide")
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme != "https" and not (allow_http and scheme == "http"):
        raise SSRFBlockedError(f"Schéma interdit : {scheme!r} (HTTPS requis)")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("Identifiants intégrés dans l'URL interdits")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise SSRFBlockedError("Nom d'hôte manquant")
    if host in ("localhost", "localhost.localdomain") or host.endswith(".local") or host.endswith(".internal"):
        raise SSRFBlockedError(f"Hôte interne interdit : {host}")

    if allowed_hosts is not None:
        normalized_allow = {h.lower().rstrip(".") for h in allowed_hosts if h}
        if host not in normalized_allow:
            raise SSRFBlockedError(f"Hôte non autorisé : {host} (attendu : {sorted(normalized_allow)})")

    # Si l'hôte est une IP littérale
    try:
        ipaddress.ip_address(host)
        if _is_blocked_ip(host):
            raise SSRFBlockedError(f"Adresse IP interne/réservée interdite : {host}")
        return url.strip()
    except ValueError:
        pass

    if resolve_dns:
        import os as _os
        proxy_hosts_env = _os.environ.get("VIGISIGNAL_TRUSTED_PROXY_HOSTS", "")
        trusted_proxy_hosts = {h.strip().lower().rstrip(".") for h in proxy_hosts_env.split(",") if h.strip()}
        allow_proxy_for_host = (
            allowed_hosts is not None
            and host in trusted_proxy_hosts
            and host in {h.lower().rstrip(".") for h in allowed_hosts if h}
        )
        port = parsed.port or (443 if scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise SSRFBlockedError(f"Résolution DNS impossible pour {host}: {exc}") from exc
        if not infos:
            raise SSRFBlockedError(f"Aucune adresse IP trouvée pour {host}")
        if not allow_proxy_for_host:
            for info in infos:
                sockaddr = info[4]
                if sockaddr and _is_blocked_ip(str(sockaddr[0])):
                    raise SSRFBlockedError(f"Hôte {host} résout vers une IP interdite ({sockaddr[0]})")
    return url.strip()


class ResilientAsyncHttpClient:
    """Wrapper httpx.AsyncClient durci avec validation anti-SSRF et cooldowns 429."""

    def __init__(self, settings: Settings, repo: Repository, *, resolve_dns: bool = True) -> None:
        self.settings = settings
        self.repo = repo
        self._resolve_dns = resolve_dns
        self._global_sem = asyncio.Semaphore(settings.global_concurrency)
        self._domain_sems: dict[str, asyncio.Semaphore] = {}
        self._client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> "ResilientAsyncHttpClient":
        limits = httpx.Limits(max_connections=40, max_keepalive_connections=20)
        headers = {"User-Agent": self.settings.user_agent}
        # follow_redirects=False : chaque redirection est revalidée contre la politique anti-SSRF.
        self._client = httpx.AsyncClient(
            http2=True,
            follow_redirects=False,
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
        host = (urlparse(url).hostname or "").lower()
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
            return False
        return True

    def _get_domain_cooldown(self, host: str) -> datetime | None:
        getter = getattr(self.repo, "get_domain_cooldown", None)
        if not getter:
            return None
        row = getter(host)
        if not row:
            return None
        cd = _parse_iso(row.get("cooldown_until"))
        if cd and datetime.now(timezone.utc) < cd:
            return cd
        return None

    def _set_domain_cooldown(self, host: str, seconds: float, reason: str) -> None:
        setter = getattr(self.repo, "set_domain_cooldown", None)
        if not setter:
            return
        until = (datetime.now(timezone.utc) + timedelta(seconds=max(1.0, min(86400.0, seconds)))).replace(microsecond=0)
        setter(host, until.isoformat(), reason)

    async def _get_with_safe_redirects(
        self,
        url: str,
        *,
        headers: dict[str, str],
        timeout: float,
        allowed_hosts: list[str] | None,
    ) -> httpx.Response:
        assert self._client is not None
        current_url = validate_url_safe(url, allowed_hosts=allowed_hosts, resolve_dns=self._resolve_dns)
        origin_host = (urlparse(current_url).hostname or "").lower().rstrip(".")
        allowed_set = {h.lower().rstrip(".") for h in (allowed_hosts or [origin_host]) if h}
        allowed_set.add(origin_host)

        for _ in range(MAX_REDIRECTS + 1):
            resp = await self._client.get(current_url, headers=headers, timeout=timeout)
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location")
                if not loc:
                    return resp
                next_url = urljoin(current_url, loc)
                validate_url_safe(next_url, allowed_hosts=sorted(allowed_set), resolve_dns=self._resolve_dns)
                current_url = next_url
                continue
            return resp
        raise SSRFBlockedError(f"Trop de redirections (> {MAX_REDIRECTS}) pour {url}")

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
        allowed_hosts: list[str] | None = None,
        binary: bool = False,
    ) -> FetchResult:
        """Exécute un GET asynchrone durci (SSRF, 429 Retry-After, TTL/ETag, circuit breaker)."""
        assert self._client is not None, "Client HTTP non initialisé (utiliser async with)."
        started = asyncio.get_running_loop().time()
        ck = cache_key or f"url:{url}"

        try:
            validated_url = validate_url_safe(url, allowed_hosts=allowed_hosts, resolve_dns=self._resolve_dns)
        except SSRFBlockedError as exc:
            return FetchResult(ok=False, status_code=None, text=None, error=f"SSRFBlocked: {exc}", duration_ms=0)

        host = (urlparse(validated_url).hostname or "").lower()

        if respect_circuit_breaker and self._is_circuit_open(source_id):
            return FetchResult(
                ok=False,
                status_code=None,
                text=None,
                skipped_circuit_open=True,
                error="Circuit breaker ouvert (source temporairement suspendue)",
                duration_ms=0,
            )

        cd_until = self._get_domain_cooldown(host)
        if cd_until is not None and not force_refresh:
            return FetchResult(
                ok=False,
                status_code=429,
                text=None,
                rate_limited=True,
                error=f"Quota domaine {host} reporté jusqu'à {cd_until.isoformat()}",
                duration_ms=0,
            )

        cached = self.repo.get_http_cache(ck)
        now = datetime.now(timezone.utc)

        if not force_refresh and cached and not binary:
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
                    content_hash=cached.get("content_hash"),
                    duration_ms=dur,
                )

        req_headers = dict(headers or {})
        if cached and not force_refresh and not binary:
            if cached.get("etag"):
                req_headers["If-None-Match"] = cached["etag"]
            if cached.get("last_modified"):
                req_headers["If-Modified-Since"] = cached["last_modified"]

        timeout = float(timeout_seconds or self.settings.default_timeout)
        domain_sem = self._get_domain_sem(validated_url)
        last_error: str | None = None
        last_status: int | None = None
        rate_limited = False
        retry_after_val: float | None = None

        async with self._global_sem, domain_sem:
            for attempt in range(self.settings.max_retries):
                try:
                    resp = await self._get_with_safe_redirects(
                        validated_url,
                        headers=req_headers,
                        timeout=timeout,
                        allowed_hosts=allowed_hosts,
                    )
                    last_status = resp.status_code

                    if resp.status_code == 304 and cached and cached.get("payload_text") and not binary:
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
                            content_hash=cached.get("content_hash"),
                            duration_ms=dur,
                        )

                    if 200 <= resp.status_code < 300:
                        raw_bytes = resp.content
                        chash = hashlib.sha256(raw_bytes).hexdigest()[:24]
                        etag = resp.headers.get("ETag")
                        last_mod = resp.headers.get("Last-Modified")
                        text = None if binary else resp.text
                        if not binary:
                            self.repo.set_http_cache(
                                cache_key=ck,
                                url=validated_url,
                                payload_text=text if (store_payload and text is not None and len(text) <= MAX_CACHE_BYTES) else None,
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
                            content_bytes=raw_bytes if binary else None,
                            etag=etag,
                            last_modified=last_mod,
                            content_hash=chash,
                            duration_ms=dur,
                        )

                    if resp.status_code == 429:
                        rate_limited = True
                        retry_after_val = parse_retry_after(resp.headers.get("Retry-After"))
                        if retry_after_val is not None and retry_after_val > self.settings.retry_sleep_cap_seconds:
                            # Reporter au run suivant au lieu de dormir ou d'être banni.
                            self._set_domain_cooldown(host, retry_after_val, f"HTTP 429 Retry-After={int(retry_after_val)}s")
                            last_error = f"HTTP 429 (reporté {int(retry_after_val)}s)"
                            break
                        if attempt < self.settings.max_retries - 1:
                            wait = retry_after_val if retry_after_val is not None else min(
                                self.settings.retry_sleep_cap_seconds, (1.2 * (2**attempt)) + random.uniform(0.1, 0.4)
                            )
                            await asyncio.sleep(max(0.2, wait))
                            last_error = "HTTP 429"
                            continue
                        self._set_domain_cooldown(host, 600.0, "HTTP 429 répété")
                        last_error = "HTTP 429 (quota épuisé, reporté 600s)"
                        break

                    if resp.status_code in (500, 502, 503, 504) and attempt < self.settings.max_retries - 1:
                        wait = min(6.0, (0.6 * (2**attempt)) + random.uniform(0.05, 0.35))
                        await asyncio.sleep(wait)
                        last_error = f"HTTP {resp.status_code}"
                        continue

                    last_error = f"HTTP {resp.status_code}"
                    break
                except SSRFBlockedError as exc:
                    last_error = f"SSRFBlocked: {exc}"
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

        if respect_circuit_breaker and last_error and not rate_limited:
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
            rate_limited=rate_limited,
            error=last_error,
            duration_ms=dur,
            retry_after_seconds=retry_after_val,
        )

    async def fetch_bytes(
        self,
        *,
        source_id: str,
        url: str,
        timeout_seconds: float | None = None,
        allowed_hosts: list[str] | None = None,
        respect_circuit_breaker: bool = True,
    ) -> FetchResult:
        """Télécharge un flux binaire (ex. CSV gzip EPSS) avec les mêmes garde-fous SSRF/429."""
        return await self.fetch(
            source_id=source_id,
            url=url,
            timeout_seconds=timeout_seconds,
            allowed_hosts=allowed_hosts,
            respect_circuit_breaker=respect_circuit_breaker,
            store_payload=False,
            binary=True,
        )
