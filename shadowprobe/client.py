"""Cliente HTTP con barandas: alcance, métodos seguros y rate limit."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpx

from . import __version__
from .scope import Scope

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


class UnsafeMethodError(Exception):
    """Se intentó usar un método que podría modificar estado en el objetivo."""


class RateLimiter:
    """Espaciado mínimo entre requests (token bucket de 1)."""

    def __init__(self, rate_per_second: float, clock=time.monotonic, sleep=time.sleep):
        if rate_per_second <= 0:
            raise ValueError("El rate limit tiene que ser mayor a 0.")
        self.interval = 1.0 / rate_per_second
        self._clock = clock
        self._sleep = sleep
        self._next = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            now = self._clock()
            if now < self._next:
                self._sleep(self._next - now)
                now = self._next
            self._next = now + self.interval


@dataclass
class Hop:
    url: str
    status: int
    location: str | None = None


@dataclass
class FetchResult:
    response: httpx.Response
    chain: list[Hop] = field(default_factory=list)
    stopped_out_of_scope: str | None = None


def build_user_agent(handle: str | None) -> str:
    ua = f"ShadowProbe/{__version__} (bug bounty, no destructivo)"
    if handle:
        ua += f" bugcrowd:{handle}"
    return ua


class SafeClient:
    def __init__(
        self,
        scope: Scope,
        rate: float = 2.0,
        timeout: float = 15.0,
        handle: str | None = None,
        extra_headers: dict[str, str] | None = None,
        transport: httpx.BaseTransport | None = None,
        limiter: RateLimiter | None = None,
        max_redirects: int = 5,
    ):
        self.scope = scope
        self.limiter = limiter or RateLimiter(rate)
        self.max_redirects = max_redirects
        self.request_count = 0
        self.blocked: list[str] = []
        headers = {"User-Agent": build_user_agent(handle)}
        if extra_headers:
            headers.update(extra_headers)
        self._http = httpx.Client(
            headers=headers,
            timeout=timeout,
            follow_redirects=False,
            transport=transport,
        )

    def close(self) -> None:
        self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def request(self, method: str, url: str, **kwargs) -> httpx.Response:
        method = method.upper()
        if method not in SAFE_METHODS:
            raise UnsafeMethodError(f"Método no permitido: {method}")
        self.scope.require_url(url)
        self.limiter.wait()
        self.request_count += 1
        return self._http.request(method, url, **kwargs)

    def fetch(self, url: str, method: str = "GET", **kwargs) -> FetchResult:
        """Sigue redirecciones a mano, sin salir nunca del alcance."""
        chain: list[Hop] = []
        current = url
        for _ in range(self.max_redirects + 1):
            response = self.request(method, current, **kwargs)
            location = response.headers.get("location")
            chain.append(Hop(current, response.status_code, location))
            if not (response.is_redirect and location):
                return FetchResult(response, chain)
            nxt = urljoin(current, location)
            if not self.scope.allows_url(nxt):
                self.blocked.append(nxt)
                return FetchResult(response, chain, stopped_out_of_scope=nxt)
            current = nxt
        return FetchResult(response, chain)
