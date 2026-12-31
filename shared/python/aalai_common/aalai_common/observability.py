"""Logging, request context, body limit and metrics middleware."""
from __future__ import annotations

import json
import logging
import os
import re
import sys
import time

from fastapi import APIRouter, Response
from prometheus_client import CONTENT_TYPE_LATEST, Histogram, generate_latest

from .context import RequestContext
from .errors import error_body
from .ids import new_ulid

MAX_BODY_BYTES = 10 * 1024 * 1024
_REQ_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$")

REQUEST_DURATION = Histogram("aalai_http_request_duration_seconds", "HTTP request duration",
                             ["service", "method", "route", "status"])


class _JsonFormatter(logging.Formatter):
    def __init__(self, service: str):
        super().__init__()
        self.service = service

    def format(self, record):
        out = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)),
               "level": record.levelname, "service": self.service,
               "request_id": getattr(record, "request_id", None), "msg": record.getMessage()}
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        return json.dumps(out)


def configure_logging(service_name: str, level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(_JsonFormatter(service_name))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    for name in ("httpx", "httpcore"):  # they log every outbound URL, and paths carry AALAI IDs
        logging.getLogger(name).setLevel(logging.WARNING)


def _header(scope, name: bytes) -> str | None:
    for k, v in scope.get("headers", []):
        if k == name:
            return v.decode("latin-1")
    return None


async def _send_json(send, status: int, body: dict) -> None:
    raw = json.dumps(body).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(raw)).encode())]})
    await send({"type": "http.response.body", "body": raw})


class RequestContextMiddleware:
    """Builds the RequestContext, echoes X-Request-ID, enforces the body limit, records metrics."""

    def __init__(self, app, service_name: str, trust_forwarded_for: bool = True):
        self.app = app
        self.service = service_name
        # Services sit behind the gateway and take the client IP from its X-Forwarded-For;
        # the gateway is the edge and must use the socket peer (a client can send any XFF).
        self.trust_forwarded_for = trust_forwarded_for

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        rid = _header(scope, b"x-request-id")
        rid = rid if rid and _REQ_ID_RE.match(rid) else new_ulid()
        tp = _TRACEPARENT_RE.match(_header(scope, b"traceparent") or "")
        trace_id = tp.group(1) if tp else os.urandom(16).hex()
        xff = _header(scope, b"x-forwarded-for") if self.trust_forwarded_for else None
        ip = xff.split(",")[0].strip() if xff else (scope.get("client") or (None,))[0]
        ctx = RequestContext(request_id=rid, trace_id=trace_id, service=self.service, ip=ip,
                             user_agent=(_header(scope, b"user-agent") or "")[:300] or None)
        scope.setdefault("state", {})["ctx"] = ctx

        length = _header(scope, b"content-length")
        if length and length.isdigit() and int(length) > MAX_BODY_BYTES:
            return await _send_json(send, 413, error_body("payload_too_large", "Request body too large", None, rid))

        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > MAX_BODY_BYTES:
                    raise _BodyTooLarge()
            return message

        status = {"code": 500}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
                message.setdefault("headers", [])
                message["headers"] = list(message["headers"]) + [(b"x-request-id", rid.encode())]
            await send(message)

        start = time.perf_counter()
        try:
            await self.app(scope, limited_receive, send_wrapper)
        except _BodyTooLarge:
            status["code"] = 413
            await _send_json(send, 413, error_body("payload_too_large", "Request body too large", None, rid))
        finally:
            route = scope.get("route")
            REQUEST_DURATION.labels(self.service, scope.get("method", "-"),
                                    getattr(route, "path", "unmatched"),
                                    str(status["code"])).observe(time.perf_counter() - start)


class _BodyTooLarge(Exception):
    pass


def metrics_router() -> APIRouter:
    r = APIRouter()

    @r.get("/metrics", include_in_schema=False)
    def metrics():
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    return r
