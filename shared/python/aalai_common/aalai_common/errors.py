"""Error family and the platform-wide JSON error envelope."""
from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DataError
from starlette.exceptions import HTTPException as StarletteHTTPException

log = logging.getLogger("aalai.errors")


class AalaiError(Exception):
    default_code = "bad_request"
    default_status = 400

    def __init__(self, code: str | None = None, message: str | None = None,
                 status: int | None = None, details: dict | None = None):
        self.code = code or self.default_code
        self.message = message or self.code.replace("_", " ")
        self.status = status or self.default_status
        self.details = details or {}
        super().__init__(f"{self.code}: {self.message}")


class ValidationFailed(AalaiError):
    default_code, default_status = "validation_failed", 422


class Unauthorized(AalaiError):
    default_code, default_status = "unauthenticated", 401


class Forbidden(AalaiError):
    default_code, default_status = "forbidden", 403


class NotFound(AalaiError):
    default_code, default_status = "not_found", 404


class Conflict(AalaiError):
    default_code, default_status = "conflict", 409


class PayloadTooLarge(AalaiError):
    default_code, default_status = "payload_too_large", 413


class RateLimited(AalaiError):
    default_code, default_status = "rate_limited", 429


class ServiceUnavailable(AalaiError):
    default_code, default_status = "service_unavailable", 503


def _request_id(request: Request) -> str:
    ctx = getattr(request.state, "ctx", None)
    return getattr(ctx, "request_id", None) or "-"


def error_body(code: str, message: str, details: dict | None, request_id: str) -> dict:
    return {"error": {"code": code, "message": message, "details": details or {},
                      "request_id": request_id}}


def error_response(request: Request, err: AalaiError) -> JSONResponse:
    headers = {}
    if isinstance(err, RateLimited) and "retry_after" in err.details:
        headers["Retry-After"] = str(err.details["retry_after"])
    return JSONResponse(error_body(err.code, err.message, err.details, _request_id(request)),
                        status_code=err.status, headers=headers)


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AalaiError)
    async def _aalai(request: Request, exc: AalaiError):
        return error_response(request, exc)

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError):
        details = {"errors": [{"loc": list(e.get("loc", ())), "msg": e.get("msg", "")}
                              for e in exc.errors()]}
        return JSONResponse(error_body("validation_failed", "Request validation failed",
                                       details, _request_id(request)), status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException):
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        return JSONResponse(error_body(code, str(exc.detail), None, _request_id(request)),
                            status_code=exc.status_code)

    @app.exception_handler(DataError)
    async def _data(request: Request, exc: DataError):
        # e.g. a NUL character, which PostgreSQL text and jsonb cannot hold: the client's input,
        # not a server fault. The transaction has rolled back, so nothing was written.
        log.warning("database rejected request data: %s", type(exc.orig).__name__,
                    extra={"request_id": _request_id(request)})
        return JSONResponse(error_body("invalid_input", "The request contains values that cannot be stored",
                                       None, _request_id(request)), status_code=422)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        log.exception("unhandled error", extra={"request_id": _request_id(request)})
        return JSONResponse(error_body("internal_error", "Internal error", None,
                                       _request_id(request)), status_code=500)
