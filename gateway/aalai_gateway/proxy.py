"""Forward one public request to its upstream service and stream the answer back."""
from __future__ import annotations

import httpx
from starlette.background import BackgroundTask
from starlette.requests import Request
from starlette.responses import StreamingResponse

from aalai_common.errors import AalaiError, ServiceUnavailable
from aalai_common.http import traceparent

# Header names and values are handled as raw bytes end to end: decoding them as text would
# turn a client's (or an upstream's) non-ASCII byte into a 500.
HOP_BY_HOP = {b"connection", b"keep-alive", b"proxy-authenticate", b"proxy-authorization", b"te",
              b"trailer", b"trailers", b"transfer-encoding", b"upgrade"}
# Set by the gateway itself; a client's own values are never passed on.
GATEWAY_SET = {b"host", b"content-length", b"x-request-id", b"traceparent", b"x-forwarded-for",
               b"x-forwarded-host", b"x-forwarded-proto", b"forwarded", b"x-real-ip"}
SPOOFABLE_PREFIXES = (b"x-aalai-service", b"x-aalai-internal")
RESPONSE_DROP = HOP_BY_HOP | {b"x-request-id"}  # the context middleware sets the gateway's own


def _connection_tokens(headers: list[tuple[bytes, bytes]]) -> set[bytes]:
    return {t.strip().lower() for k, v in headers if k == b"connection" for t in v.split(b",") if t.strip()}


def upstream_request_headers(raw: list[tuple[bytes, bytes]], *, request_id: str, trace_id: str,
                             client_ip: str | None) -> list[tuple[bytes, bytes]]:
    headers = [(k.lower(), v) for k, v in raw]
    named = _connection_tokens(headers)
    out = [(k, v) for k, v in headers
           if k not in HOP_BY_HOP and k not in GATEWAY_SET and k not in named
           and not k.startswith(SPOOFABLE_PREFIXES)]
    out += [(b"x-request-id", request_id.encode()), (b"traceparent", traceparent(trace_id).encode())]
    if client_ip:
        out.append((b"x-forwarded-for", client_ip.encode()))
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
    raw = [(k.lower(), v) for k, v in resp.headers.raw]
    named = _connection_tokens(raw)
    out = StreamingResponse(_body(resp), status_code=resp.status_code, background=BackgroundTask(resp.aclose))
    out.raw_headers = [(k, v) for k, v in raw if k not in RESPONSE_DROP and k not in named]
    return out
