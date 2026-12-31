"""Signed HTTP client for calls between AALAI services."""
from __future__ import annotations

import os

import httpx

from .config import ServiceDirectory
from .errors import AalaiError, ServiceUnavailable
from .service_auth import ServiceSigner

_RETRY_STATUS = {502, 503, 504}
_IDEMPOTENT = {"GET", "PUT", "DELETE"}


def traceparent(trace_id: str) -> str:
    return f"00-{trace_id}-{os.urandom(8).hex()}-01"


class ServiceClient:
    def __init__(self, target: str, signer: ServiceSigner, directory: ServiceDirectory,
                 timeout_s: float = 3.0, retries: int = 2, transport: httpx.BaseTransport | None = None):
        self.target = target
        self.signer = signer
        self.retries = retries
        self._http = httpx.Client(base_url=directory.url(target), timeout=timeout_s,
                                  transport=transport)

    def request(self, method: str, path: str, json: dict | None = None, ctx=None) -> dict | None:
        method = method.upper()
        attempts = 1 + (self.retries if method in _IDEMPOTENT else 0)
        last: Exception | None = None
        for _ in range(attempts):
            headers = {"Authorization": "Bearer " + self.signer.token(self.target)}
            if ctx is not None:
                headers["X-Request-ID"] = ctx.request_id
                headers["traceparent"] = traceparent(ctx.trace_id)
            try:
                resp = self._http.request(method, path, json=json, headers=headers)
            except httpx.TransportError as e:
                last = ServiceUnavailable("upstream_unavailable", f"{self.target} unreachable",
                                          details={"service": self.target, "reason": type(e).__name__})
                continue
            if resp.status_code in _RETRY_STATUS:
                last = self._error(resp)
                continue
            if resp.status_code >= 400:
                raise self._error(resp)
            return resp.json() if resp.content else None
        raise last  # type: ignore[misc]

    def _error(self, resp: httpx.Response) -> AalaiError:
        try:
            err = resp.json()["error"]
            return AalaiError(err.get("code", "upstream_error"), err.get("message", "Upstream error"),
                              status=resp.status_code, details=err.get("details") or {})
        except Exception:
            return AalaiError("upstream_error", f"{self.target} returned {resp.status_code}",
                              status=resp.status_code)

    def get(self, path, ctx=None):
        return self.request("GET", path, ctx=ctx)

    def post(self, path, json=None, ctx=None):
        return self.request("POST", path, json=json, ctx=ctx)

    def put(self, path, json=None, ctx=None):
        return self.request("PUT", path, json=json, ctx=ctx)

    def delete(self, path, ctx=None):
        return self.request("DELETE", path, ctx=ctx)

    def close(self):
        self._http.close()
