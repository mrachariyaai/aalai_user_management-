"""Request-level audit: no mutation, auth call or denial goes unrecorded."""
from __future__ import annotations

import json
import logging

from .db import Database
from .outbox import write_event
from .audit import audit_event
from .uow import build_audit_record

log = logging.getLogger("aalai.audit")
MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
AUTH_PREFIXES = ("/v1/auth", "/v1/oauth")


def _should_audit(method: str, path: str, status: int) -> bool:
    if path.startswith("/internal/"):
        return False  # service-to-service; handlers audit domain actions explicitly
    return method in MUTATING or path.startswith(AUTH_PREFIXES) or status in (401, 403)


class RequestAuditMiddleware:
    def __init__(self, app, service_name: str, get_db):
        self.app = app
        self.service = service_name
        self.get_db = get_db  # callable -> Database (late-bound so tests can swap it)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        captured = {"status": 500, "body": b""}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                captured["status"] = message["status"]
            elif message["type"] == "http.response.body" and captured["status"] >= 400:
                if len(captured["body"]) < 4096:
                    captured["body"] += message.get("body", b"")
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception:
            captured["status"] = 500
            self._record(scope, captured)
            raise
        self._record(scope, captured)

    def _record(self, scope, captured) -> None:
        ctx = scope.get("state", {}).get("ctx")
        method, path, status = scope.get("method", ""), scope.get("path", ""), captured["status"]
        if ctx is None or ctx.audited or not _should_audit(method, path, status):
            return
        reason = None
        if status >= 400:
            try:
                reason = json.loads(captured["body"])["error"]["code"]
            except Exception:
                reason = f"http_{status}"
        result = "success" if status < 400 else ("denied" if status in (401, 403) else "error")
        route = scope.get("route")
        template = getattr(route, "path", path)
        try:
            record = build_audit_record(ctx, f"http.{method} {template}", result=result, reason=reason,
                                        details={"status": status})
            db: Database = self.get_db()
            with db.transaction() as conn:
                write_event(conn, audit_event(record))
            ctx.audited = True
        except Exception:
            log.exception("request audit write failed", extra={"request_id": ctx.request_id})
