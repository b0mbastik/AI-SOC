"""HTTP API.

Error contract: every error body is {"detail": ...} with a generic message. Exception text, model
output and submitted input are never returned to the client.
"""

import json
import logging
import re
import time
import traceback
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import aclosing, asynccontextmanager
from typing import Annotated
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Path, Request, Response
from fastapi.exception_handlers import http_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.background import BackgroundTask
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.analysis import AnalysisError, analyse_alert
from app.config import settings
from app.llm.anthropic import AnthropicLLM
from app.llm.base import (
    LLMClient,
    LLMError,
    LLMOutputTruncatedError,
    LLMRateLimitError,
    LLMRefusalError,
    LLMTimeoutError,
)
from app.logging_utils import format_fields, pseudonymise
from app.logging_utils import logger as request_logger
from app.request_context import log_context, set_log_field, start_log_context
from app.schemas import AnalyseResponse, ChatRequest, ChatResponse, SecurityAlert
from app.store import (
    IncidentBusyError,
    IncidentNotFoundError,
    IncidentStore,
    InMemoryIncidentStore,
)
from app.turn import TurnDelta, complete_turn, run_turn

ANALYST_ID_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,64}")
LLM_TIMEOUT_DETAIL = "The analysis model timed out"
LLM_RATE_LIMIT_DETAIL = "The analysis model is busy, retry later"
LLM_ERROR_DETAIL = "The analysis model failed"
LLM_REFUSAL_DETAIL = "The analysis model declined to answer"
INVALID_ANALYSIS_DETAIL = "The analysis model returned an invalid response"
INCIDENT_NOT_FOUND_DETAIL = "Incident not found"
INTERNAL_ERROR_DETAIL = "Internal server error"
STREAM_ERROR_DETAILS = {
    LLMTimeoutError: LLM_TIMEOUT_DETAIL,
    LLMRateLimitError: LLM_RATE_LIMIT_DETAIL,
    LLMRefusalError: LLM_REFUSAL_DETAIL,
    LLMOutputTruncatedError: INVALID_ANALYSIS_DETAIL,
    LLMError: LLM_ERROR_DETAIL,
    AnalysisError: INVALID_ANALYSIS_DETAIL,
    IncidentNotFoundError: INCIDENT_NOT_FOUND_DETAIL,
}
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.llm = None
    try:
        app.state.llm = AnthropicLLM.from_settings()
    except Exception as exc:
        logger.warning("%s", type(exc).__name__)
    try:
        yield
    finally:
        try:
            if app.state.llm is not None:
                await app.state.llm.aclose()
        finally:
            app.state.llm = None


app = FastAPI(title="AI-SOC", lifespan=lifespan)
_store = InMemoryIncidentStore()


# ---------- Request size limit ----------


@app.middleware("http")
async def limit_request_size(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    """Reject oversized bodies before they are read and parsed.

    Relies on Content-Length; bodies sent with chunked encoding are not checked here and should be
    capped by the reverse proxy in front of the app.
    """
    content_length = request.headers.get("content-length")
    if content_length is not None:
        if not content_length.isdigit():
            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})
        if int(content_length) > settings.max_request_bytes:
            return JSONResponse(status_code=413, content={"detail": "Request body too large"})
    return await call_next(request)


@app.middleware("http")
async def log_request(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    enclosing_context = log_context.get()
    token = log_context.set(enclosing_context)
    context = start_log_context()
    request.state.request_id = uuid4().hex
    started = time.perf_counter()
    try:
        try:
            response = await call_next(request)
        except Exception as exc:
            # ServerErrorMiddleware is outside user middleware, so handle failures here too.
            response = await unexpected_error_handler(request, exc)
        response.headers["X-Request-ID"] = request.state.request_id
        analyst_id = request.headers.get("X-Analyst-ID", "")
        route = request.scope.get("route")
        request_logger.info(
            "%s",
            format_fields(
                request_id=request.state.request_id,
                method=request.method,
                endpoint=getattr(route, "path", request.url.path),
                status=response.status_code,
                latency_ms=round((time.perf_counter() - started) * 1000, 2),
                analyst=pseudonymise(analyst_id)
                if ANALYST_ID_PATTERN.fullmatch(analyst_id)
                else None,
                incident_id=context.get("incident_id"),
                error_class=context.get("error_class"),
                provider_request_id=context.get("provider_request_id"),
            ),
        )
        return response
    finally:
        # Preserve metadata for callers that explicitly supply an enclosing log context.
        if enclosing_context is not None:
            enclosing_context.update(context)
        log_context.reset(token)


# ---------- Error mapping ----------


@app.exception_handler(RequestValidationError)
async def validation_error_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    """Like FastAPI's default 422, but without echoing the submitted input back."""
    set_log_field("error_class", type(exc).__name__)
    errors = [
        {"loc": list(error["loc"]), "msg": error["msg"], "type": error["type"]}
        for error in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": errors})


@app.exception_handler(LLMTimeoutError)
async def llm_timeout_handler(_: Request, __: LLMTimeoutError) -> JSONResponse:
    set_log_field("error_class", type(__).__name__)
    return JSONResponse(status_code=504, content={"detail": LLM_TIMEOUT_DETAIL})


@app.exception_handler(LLMRateLimitError)
async def llm_rate_limit_handler(_: Request, __: LLMRateLimitError) -> JSONResponse:
    set_log_field("error_class", type(__).__name__)
    return JSONResponse(
        status_code=503,
        content={"detail": LLM_RATE_LIMIT_DETAIL},
        headers={"Retry-After": str(settings.retry_after_seconds)},
    )


@app.exception_handler(LLMError)
async def llm_error_handler(_: Request, __: LLMError) -> JSONResponse:
    set_log_field("error_class", type(__).__name__)
    return JSONResponse(status_code=502, content={"detail": LLM_ERROR_DETAIL})


@app.exception_handler(AnalysisError)
async def analysis_error_handler(_: Request, __: AnalysisError) -> JSONResponse:
    set_log_field("error_class", type(__).__name__)
    return JSONResponse(status_code=502, content={"detail": INVALID_ANALYSIS_DETAIL})


@app.exception_handler(LLMRefusalError)
async def llm_refusal_handler(_: Request, __: LLMRefusalError) -> JSONResponse:
    set_log_field("error_class", type(__).__name__)
    return JSONResponse(status_code=502, content={"detail": LLM_REFUSAL_DETAIL})


@app.exception_handler(LLMOutputTruncatedError)
async def llm_output_truncated_handler(_: Request, __: LLMOutputTruncatedError) -> JSONResponse:
    set_log_field("error_class", type(__).__name__)
    return JSONResponse(status_code=502, content={"detail": INVALID_ANALYSIS_DETAIL})


@app.exception_handler(IncidentNotFoundError)
async def incident_not_found_handler(_: Request, __: IncidentNotFoundError) -> JSONResponse:
    set_log_field("error_class", type(__).__name__)
    return JSONResponse(status_code=404, content={"detail": INCIDENT_NOT_FOUND_DETAIL})


@app.exception_handler(IncidentBusyError)
async def incident_busy_handler(_: Request, __: IncidentBusyError) -> JSONResponse:
    set_log_field("error_class", type(__).__name__)
    return JSONResponse(
        status_code=409,
        content={"detail": "A turn is already in progress for this incident"},
    )


@app.exception_handler(StarletteHTTPException)
async def http_error_handler(request: Request, exc: StarletteHTTPException) -> Response:
    set_log_field("error_class", type(exc).__name__)
    return await http_exception_handler(request, exc)


@app.exception_handler(Exception)
async def unexpected_error_handler(_: Request, exc: Exception) -> JSONResponse:
    set_log_field("error_class", type(exc).__name__)
    # Source lines can contain literal secrets; retain only the frame locations.
    frames = "".join(
        frame.splitlines(keepends=True)[0] for frame in traceback.format_tb(exc.__traceback__)
    )
    request_logger.error("%s frames=%s", format_fields(error_class=type(exc).__name__), frames)
    return JSONResponse(status_code=500, content={"detail": INTERNAL_ERROR_DETAIL})


# ---------- Dependencies ----------


def get_llm(request: Request) -> LLMClient:
    """Provide the LLM client. Tests replace this through app.dependency_overrides."""
    llm = getattr(request.app.state, "llm", None)
    if llm is None:
        raise HTTPException(status_code=503, detail="The analysis model is not configured")
    return llm


def get_store() -> IncidentStore:
    """Provide the shared incident store; tests override it with a fresh store."""
    return _store


def get_analyst_id(x_analyst_id: Annotated[str | None, Header()] = None) -> str:
    """Identify the calling analyst from the X-Analyst-ID header.

    This is a stand-in for real authentication: in production, identity must come from a
    verified token, not a client-supplied header.
    """
    if x_analyst_id is None or not ANALYST_ID_PATTERN.fullmatch(x_analyst_id):
        raise HTTPException(status_code=401, detail="Missing or invalid X-Analyst-ID header")
    return x_analyst_id


AnalystId = Annotated[str, Depends(get_analyst_id)]
LLM = Annotated[LLMClient, Depends(get_llm)]
Store = Annotated[IncidentStore, Depends(get_store)]


# ---------- Endpoints ----------


@app.post("/analyse", response_model=AnalyseResponse)
async def analyse(
    analyst_id: AnalystId, alert: SecurityAlert, llm: LLM, store: Store
) -> AnalyseResponse:
    """Analyse a security alert and open a new incident."""
    analysis = await analyse_alert(llm, alert)
    incident_id = await store.create(analyst_id, alert, analysis)
    set_log_field("incident_id", incident_id)
    return AnalyseResponse(incident_id=incident_id, analysis=analysis)


@app.post("/chat", response_model=ChatResponse)
async def chat(analyst_id: AnalystId, body: ChatRequest, llm: LLM, store: Store) -> ChatResponse:
    set_log_field("incident_id", body.incident_id)
    lease = await store.begin_turn(analyst_id, body.incident_id)
    return await complete_turn(llm, store, lease, body.message)


def _sse_event(event: str, data: dict) -> str:
    return f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"


@app.post("/stream")
async def stream(
    analyst_id: AnalystId, body: ChatRequest, llm: LLM, store: Store, request: Request = None
) -> StreamingResponse:
    set_log_field("incident_id", body.incident_id)
    lease = await store.begin_turn(analyst_id, body.incident_id)
    context = log_context.get() or {}

    async def gen() -> AsyncIterator[str]:
        try:
            async with aclosing(run_turn(llm, store, lease, body.message)) as turn:
                async for item in turn:
                    if isinstance(item, TurnDelta):
                        yield _sse_event("delta", {"text": item.text})
                    else:
                        yield _sse_event("analysis", item.model_dump(mode="json"))
            yield _sse_event("done", {})
        except Exception as exc:
            set_log_field("error_class", type(exc).__name__)
            detail = next(
                (
                    detail
                    for error, detail in STREAM_ERROR_DETAILS.items()
                    if isinstance(exc, error)
                ),
                INTERNAL_ERROR_DETAIL,
            )
            yield _sse_event("error", {"detail": detail})
            return
        finally:
            request_logger.info(
                "%s",
                format_fields(
                    event="stream_end",
                    request_id=request.state.request_id if request is not None else None,
                    incident_id=context.get("incident_id"),
                    error_class=context.get("error_class"),
                    provider_request_id=context.get("provider_request_id"),
                ),
            )

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        background=BackgroundTask(lease.release),
    )


@app.delete("/history", status_code=204)
async def delete_history(analyst_id: AnalystId, store: Store) -> Response:
    await store.delete_all(analyst_id)
    return Response(status_code=204)


@app.delete("/history/{incident_id}", status_code=204)
async def delete_incident(
    analyst_id: AnalystId,
    incident_id: Annotated[
        str,
        Path(min_length=1, max_length=settings.max_incident_id_chars, pattern=r"^[A-Za-z0-9_-]+$"),
    ],
    store: Store,
) -> Response:
    set_log_field("incident_id", incident_id)
    await store.delete(analyst_id, incident_id)
    return Response(status_code=204)
