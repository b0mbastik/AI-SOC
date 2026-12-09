"""HTTP API.

Error contract: every error body is {"detail": ...} with a generic message. Exception text, model
output and submitted input are never returned to the client.
"""

import re
import uuid
from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.analysis import AnalysisError, analyse_alert
from app.config import settings
from app.llm.base import (
    LLMClient,
    LLMError,
    LLMOutputTruncatedError,
    LLMRateLimitError,
    LLMRefusalError,
    LLMTimeoutError,
)
from app.schemas import AnalyseResponse, SecurityAlert

ANALYST_ID_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,64}")

app = FastAPI(title="AI-SOC")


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


# ---------- Error mapping ----------


@app.exception_handler(RequestValidationError)
async def validation_error_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    """Like FastAPI's default 422, but without echoing the submitted input back."""
    errors = [
        {"loc": list(error["loc"]), "msg": error["msg"], "type": error["type"]}
        for error in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": errors})


@app.exception_handler(LLMTimeoutError)
async def llm_timeout_handler(_: Request, __: LLMTimeoutError) -> JSONResponse:
    return JSONResponse(status_code=504, content={"detail": "The analysis model timed out"})


@app.exception_handler(LLMRateLimitError)
async def llm_rate_limit_handler(_: Request, __: LLMRateLimitError) -> JSONResponse:
    return JSONResponse(
        status_code=503,
        content={"detail": "The analysis model is busy, retry later"},
        headers={"Retry-After": str(settings.retry_after_seconds)},
    )


@app.exception_handler(LLMError)
async def llm_error_handler(_: Request, __: LLMError) -> JSONResponse:
    return JSONResponse(status_code=502, content={"detail": "The analysis model failed"})


@app.exception_handler(AnalysisError)
async def analysis_error_handler(_: Request, __: AnalysisError) -> JSONResponse:
    return JSONResponse(
        status_code=502, content={"detail": "The analysis model returned an invalid response"}
    )


@app.exception_handler(LLMRefusalError)
async def llm_refusal_handler(_: Request, __: LLMRefusalError) -> JSONResponse:
    return JSONResponse(
        status_code=502, content={"detail": "The analysis model declined to answer"}
    )


@app.exception_handler(LLMOutputTruncatedError)
async def llm_output_truncated_handler(_: Request, __: LLMOutputTruncatedError) -> JSONResponse:
    return JSONResponse(
        status_code=502, content={"detail": "The analysis model returned an invalid response"}
    )


# ---------- Dependencies ----------


def get_llm() -> LLMClient:
    """Provide the LLM client. Tests replace this through app.dependency_overrides."""
    raise NotImplementedError("No LLM provider is configured")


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


# ---------- Endpoints ----------


@app.post("/analyse", response_model=AnalyseResponse)
async def analyse(analyst_id: AnalystId, alert: SecurityAlert, llm: LLM) -> AnalyseResponse:
    """Analyse a security alert and open a new incident."""
    analysis = await analyse_alert(llm, alert)
    return AnalyseResponse(incident_id=uuid.uuid4().hex, analysis=analysis)
