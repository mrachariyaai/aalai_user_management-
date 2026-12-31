"""Forward one public request to its upstream service and stream the answer back."""
from __future__ import annotations

import httpx
from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.responses import StreamingResponse

from aalai_common.errors import AalaiError, ServiceUnavailable
from aalai_common.http import traceparent

HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
              "trailer", "trailers", "transfer-encoding", "upgrade"}
# Set by the gateway itself; a client's own values are never passed on.
GATEWAY_SET = {"host", "content-length", "x-request-id", "traceparent", "x-forwarded-for",
               "x-forwarded-host", "x-forwarded-proto", "forwarded", "x-real-ip"}
SPOOFABLE_PREFIXES = ("x-aalai-service", "x-aalai-internal")
RESPONSE_DROP = HOP_BY_HOP | {"x-request-id"}  # the context middleware sets the gateway's own


def _connection_tokens(headers: list[tuple[str, str]]) -> set[str]:
    return {t.strip().lower() for k, v in headers if k == "connection" for t in v.split(",") if t.strip()}


def upstream_request_headers(raw: list[tuple[bytes, bytes]], *, request_id: str, trace_id: str,
                             client_ip: str | None) -> list[tuple[str, str]]:
    headers = [(k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in raw]
    named = _connection_tokens(headers)
    out = [(k, v) for k, v in headers
           if k not in HOP_BY_HOP and k not in GATEWAY_SET and k not in named
           and not k.startswith(SPOOFABLE_PREFIXES)]
    out += [("x-request-id", request_id), ("traceparent", traceparent(trace_id))]
    if client_ip:
        out.append(("x-forwarded-for", client_ip))
    return out


async def _body(resp: httpx.Response):
    if resp.is_stream_consumed:  # a transport that hands back an already-read response
        yield resp.content
        return
    async for chunk in resp.aiter_raw():
        yield chunk


async def forward(request: Request, service: str, base_url: str, http: httpx.AsyncClient):
    ctx = request.state.ctx
    url = base_url + (request.scope.get("raw_path") or request.url.path.encode()).decode("latin-1")
    query = request.scope.get("query_string") or b""
    if query:
        url += "?" + query.decode("latin-1")
    body = await request.body()
    upstream = http.build_request(
        request.method, url, content=body,
        headers=upstream_request_headers(request.scope["headers"], request_id=ctx.request_id,
                                         trace_id=ctx.trace_id, client_ip=ctx.ip))
    try:
        resp = await http.send(upstream, stream=True)
    except (httpx.ConnectError, httpx.ConnectTimeout) as e:
        raise ServiceUnavailable("service_unavailable", f"{service} is unavailable",
                                 details={"service": service}) from e
    except httpx.TimeoutException as e:
        raise AalaiError("upstream_timeout", f"{service} did not answer in time", status=504,
                         details={"service": service}) from e
    except httpx.TransportError as e:
        raise ServiceUnavailable("service_unavailable", f"{service} is unavailable",
                                 details={"service": service}) from e
    headers = [(k, v) for k, v in resp.headers.multi_items() if k.lower() not in RESPONSE_DROP]
    named = _connection_tokens([(k.lower(), v) for k, v in resp.headers.multi_items()])
    out = StreamingResponse(_body(resp), status_code=resp.status_code, background=BackgroundTask(resp.aclose))
    out.raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers
                       if k.lower() not in named]
    return out
