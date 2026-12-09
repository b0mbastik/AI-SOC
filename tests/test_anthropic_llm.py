"""Offline adapter checks through the real SDK, including its retry and SSE handling."""

import asyncio
import json
import logging
import traceback

import httpx2 as httpx
import pytest
from anthropic import AsyncAnthropic

from app.config import Settings
from app.llm import anthropic as adapter
from app.llm.anthropic import AnthropicLLM
from app.llm.base import (
    LLMError,
    LLMOutputTruncatedError,
    LLMRateLimitError,
    LLMRefusalError,
    LLMTimeoutError,
)
from app.request_context import log_context

MESSAGES = [{"role": "user", "content": "private prompt"}]
MODEL = "claude-haiku-5-5"
SECRET = "test-key private prompt private output provider error details"


def message(stop_reason="end_turn", content=None):
    return {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": MODEL,
        "content": content if content is not None else [{"type": "text", "text": "hello"}],
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": 3, "output_tokens": 2},
    }


def sse(stop_reason="end_turn"):
    events = [
        {"type": "message_start", "message": message(None, [])},
        {
            "type": "content_block_start",
            "index": 0,
            "content_block": {"type": "text", "text": ""},
        },
        *[
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": text},
            }
            for text in ["hel", "lo", "!"]
        ],
        {"type": "content_block_stop", "index": 0},
        {
            "type": "message_delta",
            "delta": {"stop_reason": stop_reason, "stop_sequence": None},
            "usage": {"output_tokens": 3},
        },
        {"type": "message_stop"},
    ]
    return "".join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events)


def success_response(mode, stop_reason="end_turn"):
    headers = {"request-id": "req_success"}
    if mode == "stream":
        return httpx.Response(
            200,
            text=sse(stop_reason),
            headers={**headers, "content-type": "text/event-stream"},
        )
    return httpx.Response(200, json=message(stop_reason), headers=headers)


def error_response(status):
    return httpx.Response(
        status,
        json={"type": "error", "error": {"type": "api_error", "message": SECRET}},
        headers={"retry-after-ms": "1", "request-id": "req_error"},
    )


async def invoke(llm, mode):
    if mode == "stream":
        return "".join([chunk async for chunk in llm.stream("private system", MESSAGES)])
    return await llm.complete("private system", MESSAGES)


@pytest.fixture(params=["complete", "stream"])
def mode(request):
    return request.param


@pytest.fixture
async def make_llm():
    clients = []

    def make(handler, *, max_retries=0, deadline_seconds=1):
        client = AsyncAnthropic(
            api_key="test-key",
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
            max_retries=max_retries,
            timeout=0.2,
        )
        llm = AnthropicLLM(
            client,
            model=MODEL,
            max_tokens=123,
            effort="low",
            deadline_seconds=deadline_seconds,
        )
        clients.append(llm)
        return llm

    yield make
    for llm in clients:
        await llm.aclose()


@pytest.fixture(autouse=True)
def request_context():
    context = {}
    token = log_context.set(context)
    yield context
    log_context.reset(token)


async def test_request_and_success(make_llm, mode, request_context):
    bodies = []

    def handler(request):
        bodies.append(json.loads(request.content))
        assert request.headers["authorization"] == "Bearer test-key"
        assert request.extensions["timeout"] == {
            "connect": 0.2,
            "read": 0.2,
            "write": 0.2,
            "pool": 0.2,
        }
        return success_response(mode)

    llm = make_llm(handler)
    assert await invoke(llm, mode) == ("hello!" if mode == "stream" else "hello")
    assert len(bodies) == 1
    body = bodies[0]
    assert body["model"] == MODEL
    assert body["max_tokens"] == 123
    assert body["system"] == "private system"
    assert body["messages"] == MESSAGES
    assert body["output_config"] == {"effort": "low"}
    assert not {"temperature", "top_p", "top_k", "thinking", "budget_tokens"} & body.keys()
    assert all(item["role"] != "assistant" for item in body["messages"])
    assert request_context == {"provider_request_id": "req_success"}


async def test_complete_joins_only_text_blocks(make_llm):
    content = [
        {"type": "text", "text": "first"},
        {"type": "tool_use", "id": "tool_1", "name": "unused", "input": {}},
        {"type": "text", "text": " second"},
    ]
    llm = make_llm(lambda request: httpx.Response(200, json=message(content=content)))
    assert await llm.complete("sys", MESSAGES) == "first second"


@pytest.mark.parametrize("status", [429, 500])
async def test_sdk_retries_once_then_succeeds(make_llm, mode, status, request_context):
    requests = []

    def handler(request):
        requests.append(request)
        return error_response(status) if len(requests) == 1 else success_response(mode)

    llm = make_llm(handler, max_retries=1)
    assert await invoke(llm, mode) == ("hello!" if mode == "stream" else "hello")
    assert len(requests) == 2
    assert requests[1].headers["x-stainless-retry-count"] == "1"
    assert request_context == {"provider_request_id": "req_success"}


@pytest.mark.parametrize("status,expected", [(429, LLMRateLimitError), (500, LLMError)])
async def test_persistent_status_error(make_llm, mode, status, expected, request_context):
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        return error_response(status)

    llm = make_llm(handler, max_retries=1)
    with pytest.raises(expected) as caught:
        await invoke(llm, mode)
    assert type(caught.value) is expected
    assert calls == 2
    assert request_context == {"provider_request_id": "req_error"}
    assert SECRET not in "".join(traceback.format_exception(caught.value))
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__


@pytest.mark.parametrize("status", [400, 404])
async def test_other_status_errors(make_llm, mode, status, request_context):
    llm = make_llm(lambda request: error_response(status))
    with pytest.raises(LLMError) as caught:
        await invoke(llm, mode)
    assert type(caught.value) is LLMError
    assert caught.value.__suppress_context__
    assert SECRET not in str(caught.value)
    assert request_context == {"provider_request_id": "req_error"}


@pytest.mark.parametrize(
    "transport_error,expected",
    [(httpx.ReadTimeout, LLMTimeoutError), (httpx.ConnectError, LLMError)],
)
async def test_transport_errors(make_llm, mode, transport_error, expected):
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        raise transport_error(SECRET, request=request)

    llm = make_llm(handler, max_retries=0)
    with pytest.raises(expected) as caught:
        await invoke(llm, mode)
    assert type(caught.value) is expected
    assert calls == 1
    assert caught.value.__suppress_context__
    assert SECRET not in "".join(traceback.format_exception(caught.value))


@pytest.mark.parametrize(
    "status,name", [(401, "AuthenticationError"), (403, "PermissionDeniedError")]
)
async def test_misconfiguration_log_is_safe(make_llm, mode, status, name, caplog, request_context):
    llm = make_llm(lambda request: error_response(status))
    with caplog.at_level(logging.ERROR), pytest.raises(LLMError) as caught:
        await invoke(llm, mode)
    assert type(caught.value) is LLMError
    records = [record for record in caplog.records if record.name == adapter.__name__]
    assert len(records) == 1
    assert records[0].levelno == logging.ERROR
    assert records[0].getMessage() == f"Anthropic server misconfiguration: {name} status={status}"
    assert records[0].exc_info is None
    for secret in ["test-key", "private prompt", "private output", "provider error details"]:
        assert secret not in caplog.text
        assert secret not in "".join(traceback.format_exception(caught.value))
    assert request_context == {"provider_request_id": "req_error"}
    assert caught.value.__suppress_context__


@pytest.mark.parametrize(
    "stop_reason,expected", [("refusal", LLMRefusalError), ("max_tokens", LLMOutputTruncatedError)]
)
async def test_stop_reasons(make_llm, mode, stop_reason, expected, request_context):
    llm = make_llm(lambda request: success_response(mode, stop_reason))
    chunks = []
    with pytest.raises(expected) as caught:
        if mode == "stream":
            async for chunk in llm.stream("sys", MESSAGES):
                chunks.append(chunk)
        else:
            await llm.complete("sys", MESSAGES)
    assert chunks == (["hel", "lo", "!"] if mode == "stream" else [])
    assert caught.value.__suppress_context__
    assert request_context == {"provider_request_id": "req_success"}


async def test_deadline(make_llm, mode):
    cancelled = asyncio.Event()

    async def handler(request):
        try:
            await asyncio.sleep(1)
        finally:
            cancelled.set()
        return success_response(mode)

    llm = make_llm(handler, max_retries=3, deadline_seconds=0.05)
    with pytest.raises(LLMTimeoutError) as caught:
        await invoke(llm, mode)
    assert cancelled.is_set()
    assert caught.value.__suppress_context__


async def test_deadline_includes_sdk_retry_wait(make_llm, mode):
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        response = error_response(429)
        response.headers["retry-after-ms"] = "1000"
        return response

    llm = make_llm(handler, max_retries=3, deadline_seconds=0.05)
    with pytest.raises(LLMTimeoutError):
        await invoke(llm, mode)
    assert calls == 1


async def test_stream_chunks_in_order(make_llm):
    llm = make_llm(lambda request: success_response("stream"))
    assert [chunk async for chunk in llm.stream("sys", MESSAGES)] == ["hel", "lo", "!"]


async def test_deadline_includes_stream_body_and_closes_response(make_llm):
    class SlowBody(httpx.AsyncByteStream):
        closed = False

        async def __aiter__(self):
            # Send a text chunk before stalling, so the deadline must cover iteration.
            yield sse().split("event: content_block_stop")[0].encode()
            await asyncio.sleep(1)

        async def aclose(self):
            self.closed = True

    body = SlowBody()
    llm = make_llm(
        lambda request: httpx.Response(
            200, stream=body, headers={"content-type": "text/event-stream"}
        ),
        deadline_seconds=0.05,
    )
    chunks = []
    with pytest.raises(LLMTimeoutError):
        async for chunk in llm.stream("sys", MESSAGES):
            chunks.append(chunk)
    assert chunks == ["hel", "lo", "!"]
    assert body.closed


async def test_external_cancellation_propagates(make_llm, mode):
    started = asyncio.Event()
    cancelled = asyncio.Event()

    async def handler(request):
        started.set()
        try:
            await asyncio.sleep(10)
        finally:
            cancelled.set()

    llm = make_llm(handler)
    task = asyncio.create_task(invoke(llm, mode))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert cancelled.is_set()


@pytest.mark.parametrize("api_key", ["configured-key", ""])
async def test_from_settings_and_close(monkeypatch, api_key):
    config = Settings(
        _env_file=None,
        anthropic_api_key=api_key,
        model=MODEL,
        max_output_tokens=77,
        llm_effort="medium",
        llm_timeout_seconds=0.4,
        llm_max_retries=2,
        llm_deadline_seconds=0.8,
    )
    monkeypatch.setattr(adapter, "settings", config)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "environment-key")
    requests = []

    def handler(request):
        requests.append(request)
        return success_response("complete")

    http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    llm = AnthropicLLM.from_settings(http_client)
    try:
        assert llm.client.max_retries == 2
        assert llm.client.timeout == 0.4
        assert llm.deadline_seconds == 0.8
        assert await llm.complete("sys", MESSAGES) == "hello"
        assert len(requests) == 1
        assert requests[0].headers["authorization"] == f"Bearer {api_key or 'environment-key'}"
        body = json.loads(requests[0].content)
        assert body["model"] == config.model
        assert body["max_tokens"] == 77
        assert body["output_config"] == {"effort": "medium"}
    finally:
        await llm.aclose()
    assert http_client.is_closed
