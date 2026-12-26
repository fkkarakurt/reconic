"""The shared stealth HTTP transport.

Every module that speaks HTTP goes through a single :class:`Transport` instance
instead of calling ``httpx``/``requests`` directly. Centralising requests here
is what makes Reconic's stealth posture uniform: identity rotation, global rate
limiting, jittered pacing, transparent retries with backoff and WAF-adaptive
throttling all live in one place and apply everywhere automatically.
"""

from __future__ import annotations

import asyncio
import itertools
import random
from dataclasses import dataclass

import httpx

from reconic.config import TOR_PROXY, Settings
from reconic.console import err_console
from reconic.core import waf
from reconic.core.ratelimit import RateLimiter

# A small pool of believable desktop browser agents. Rotating these breaks the
# naive "same UA on every request" signal that simple WAF rules key on.
_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:126.0) Gecko/20100101 Firefox/126.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Safari/605.1.15",
]


@dataclass
class Response:
    """A trimmed, module-friendly view of an HTTP response."""

    url: str
    status: int
    headers: dict[str, str]
    text: str
    elapsed: float
    waf: waf.WafVerdict


class Transport:
    def __init__(self, settings: Settings):
        self.settings = settings
        self._limiter = RateLimiter(rate=settings.rate, jitter=settings.jitter)
        self._sem = asyncio.Semaphore(max(1, settings.concurrency))
        self._ua_cycle = itertools.cycle(_USER_AGENTS)
        self._waf_detected = False
        self._waf_vendor: str | None = None
        # One client per egress path (direct + each proxy), rotated round-robin.
        # httpx binds a proxy at client construction, so a pool is how we get
        # per-request proxy rotation without rebuilding connections each time.
        self._clients: list[httpx.AsyncClient] = []
        self._client_cycle: itertools.cycle | None = None

    # ---- lifecycle (async context manager) ------------------------------
    def _make_client(self, proxy: str | None) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=self.settings.timeout,
            verify=self.settings.verify_tls,
            follow_redirects=self.settings.follow_redirects,
            limits=httpx.Limits(
                max_connections=self.settings.concurrency,
                max_keepalive_connections=self.settings.concurrency,
            ),
            http2=True,
            proxy=proxy,
        )

    async def __aenter__(self) -> Transport:
        egress: list[str | None] = list(self.settings.proxies)
        if self.settings.tor and not egress:
            # Tor is the egress unless the operator supplied their own proxies.
            egress = [TOR_PROXY]
        egress = egress or [None]
        self._clients = [self._make_client(p) for p in egress]
        self._client_cycle = itertools.cycle(self._clients)
        return self

    async def __aexit__(self, *exc) -> None:
        for client in self._clients:
            await client.aclose()

    # ---- identity -------------------------------------------------------
    def _headers(self, extra: dict[str, str] | None = None,
                 authless: bool = False) -> dict[str, str]:
        headers = {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        }
        if self.settings.rotate_user_agent:
            headers["User-Agent"] = next(self._ua_cycle)
        else:
            headers["User-Agent"] = _USER_AGENTS[0]
        extra_headers = self.settings.extra_headers
        if authless:
            # Drop session credentials so access control can be tested with and
            # without authentication.
            extra_headers = {k: v for k, v in extra_headers.items()
                             if k.lower() not in ("cookie", "authorization")}
        headers.update(extra_headers)
        if extra:
            headers.update(extra)
        return headers

    @property
    def waf_vendor(self) -> str | None:
        return self._waf_vendor

    # ---- WAF adaptation -------------------------------------------------
    def _on_waf(self, verdict: waf.WafVerdict) -> None:
        if not self.settings.waf_adaptive or not verdict.detected:
            return
        first_time = not self._waf_detected
        self._waf_detected = True
        if verdict.vendor and not self._waf_vendor:
            self._waf_vendor = verdict.vendor
        if first_time:
            err_console.print(
                f"[warn]WAF detected"
                f"{f' ({verdict.vendor})' if verdict.vendor else ''}"
                f" via {verdict.reason} — throttling and rotating identity.[/warn]"
            )
        # Back off: slow the shared limiter and force identity rotation on.
        self._limiter.throttle(0.5)
        self.settings.rotate_user_agent = True

    # ---- request --------------------------------------------------------
    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        read_body: bool = True,
        authless: bool = False,
        **kwargs,
    ) -> Response | None:
        """Perform one rate-limited, retrying, WAF-aware request.

        Returns ``None`` only when every retry failed at the network level.
        """
        assert self._client_cycle is not None, (
            "Transport must be used as an async context manager"
        )
        attempts = self.settings.retries + 1
        backoff = 0.5

        for attempt in range(attempts):
            await self._limiter.acquire()
            client = next(self._client_cycle)
            async with self._sem:
                try:
                    resp = await client.request(
                        method, url,
                        headers=self._headers(headers, authless=authless), **kwargs
                    )
                except (httpx.TransportError, httpx.TimeoutException):
                    if attempt + 1 >= attempts:
                        return None
                    await asyncio.sleep(backoff + random.uniform(0, 0.25))
                    backoff *= 2
                    continue

            body = ""
            if read_body:
                try:
                    body = resp.text
                except Exception:
                    body = ""

            verdict = waf.fingerprint(
                resp.status_code,
                dict(resp.headers),
                {c.name: c.value for c in resp.cookies.jar},
                body,
            )
            if verdict.detected:
                self._on_waf(verdict)

            # Honour explicit rate-limiting so we retry politely rather than hammer.
            if resp.status_code == 429 and attempt + 1 < attempts:
                retry_after = _parse_retry_after(resp.headers.get("retry-after"))
                await asyncio.sleep(retry_after if retry_after else backoff)
                backoff *= 2
                continue

            return Response(
                url=str(resp.url),
                status=resp.status_code,
                headers=dict(resp.headers),
                text=body,
                elapsed=resp.elapsed.total_seconds(),
                waf=verdict,
            )
        return None

    async def get(self, url: str, **kwargs) -> Response | None:
        return await self.request("GET", url, **kwargs)

    async def head(self, url: str, **kwargs) -> Response | None:
        return await self.request("HEAD", url, read_body=False, **kwargs)

    async def egress_ip(self) -> str | None:
        """Return the public IP a target would see, for anonymity verification.

        Goes through the same egress (Tor/proxy) as every other request, so the
        operator can confirm their real address is not what reaches the target.
        """
        for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
            resp = await self.get(url, follow_redirects=True)
            if resp is not None and resp.status == 200:
                ip = (resp.text or "").strip()
                if ip and len(ip) <= 45:
                    return ip
        return None


def _parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        return None
