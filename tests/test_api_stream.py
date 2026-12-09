"""SSE event framing, assessment privacy, errors and disconnect cleanup."""

import asyncio
import json

import httpx
import pytest

from app.analysis import AnalysisError
from app.config import settings
from app.llm.base import (
    LLMError,
    LLMOutputTruncatedError,
    LLMRateLimitError,
    LLMRefusalError,
    LLMTimeoutError,
)
from app.llm.fake import FakeLLM
from app.main import app, get_llm, get_store, stream
from app.request_context import log_context
from app.schemas import ChatRequest, IncidentAnalysis, SecurityAlert
from app.store import IncidentNotFoundError
from tests.conftest import ANALYST_HEADERS
from tests.test_api_chat import ANSWER, GOOD_JSON, REASONING, chat_reply, create_incident
from tests.test_schemas import ENTRA_ALERT, GOOD_ANALYSIS

ANALYST_ID = ANALYST_HEADERS["X-Analyst-ID"]
MESSAGE = "MFA was verified."


def parse_sse(text):
    assert text.endswith("\n\n")
    events = []
    for block in text.removesuffix("\n\n").split("\n\n"):
        event, data = block.split("\n")
        assert event.startswith("event: ")
        assert data.startswith("data: ")
        payload = json.loads(data.removeprefix("data: "))
        assert data == f"data: {json.dumps(payload, separators=(',', ':'))}"
        events.append((event.removeprefix("event: "), payload))
    return events


@pytest.mark.parametrize("prefix", ["x" * length for length in range(8)])
def test_stream_order_privacy_and_chat_equivalence(client_with, prefix):
    answer = f'{prefix}Review "MFA" evidence.\nThen check travel — again.'
    reply = chat_reply().replace(ANSWER, answer, 1)
    fake = FakeLLM([GOOD_JSON, reply, GOOD_JSON, reply])
    client = client_with(fake)
    stream_id = create_incident(client)
    response = client.post(
        "/stream",
        json={"incident_id": stream_id, "message": MESSAGE},
        headers=ANALYST_HEADERS,
    )
    assert response.status_code == 200
    assert response.headers["content-type"] == "text/event-stream; charset=utf-8"
    assert response.headers["cache-control"] == "no-cache"
    assert response.headers["x-accel-buffering"] == "no"
    events = parse_sse(response.text)
    assert len(events) > 2
    assert all(event == "delta" for event, _ in events[:-2])
    assert events[-2][0] == "analysis"
    assert events[-1] == ("done", {})
    analysis = events[-2][1]
    assert analysis["incident_id"] == stream_id
    deltas = [payload["text"] for _, payload in events[:-2]]
    assert "".join(deltas) == analysis["answer"] == answer
    for delta in [*deltas, "".join(deltas)]:
        for private in ("<assessment", "assessment>", "{", REASONING, '"analysis"'):
            assert private not in delta

    chat_id = create_incident(client)
    chat = client.post(
        "/chat",
        json={"incident_id": chat_id, "message": MESSAGE},
        headers=ANALYST_HEADERS,
    )
    assert chat.status_code == 200
    assert {key: value for key, value in analysis.items() if key != "incident_id"} == {
        key: value for key, value in chat.json().items() if key != "incident_id"
    }


class FailingLLM(FakeLLM):
    def __init__(self, error):
        super().__init__([GOOD_JSON, *[error] * settings.max_repair_attempts])
        self.error = error
        self.closed = False

    async def stream(self, system, messages):
        try:
            yield "Partial prose"
            yield "<assessment>{"
            raise self.error
        finally:
            self.closed = True


@pytest.mark.parametrize(
    "error, detail",
    [
        (LLMError, "The analysis model failed"),
        (LLMTimeoutError, "The analysis model timed out"),
        (LLMRateLimitError, "The analysis model is busy, retry later"),
        (LLMRefusalError, "The analysis model declined to answer"),
        (LLMOutputTruncatedError, "The analysis model returned an invalid response"),
        (AnalysisError, "The analysis model returned an invalid response"),
        (IncidentNotFoundError, "Incident not found"),
        (RuntimeError, "Internal server error"),
    ],
)
async def test_midstream_failure_is_generic_and_does_not_persist(client_with, store, error, detail):
    fake = FailingLLM(error("PRIVATE EXCEPTION TEXT"))
    client = client_with(fake)
    incident_id = create_incident(client)
    before = await store.get(ANALYST_ID, incident_id)
    response = client.post(
        "/stream",
        json={"incident_id": incident_id, "message": MESSAGE},
        headers=ANALYST_HEADERS,
    )
    assert response.status_code == 200
    assert parse_sse(response.text) == [
        ("delta", {"text": "Partial prose"}),
        ("error", {"detail": detail}),
    ]
    assert fake.closed
    assert await store.get(ANALYST_ID, incident_id) == before
    lease = await store.begin_turn(ANALYST_ID, incident_id)
    lease.release()


async def test_invalid_assessment_repaired_before_persistence(client_with, store):
    fake = FakeLLM([GOOD_JSON, chat_reply("INVALID"), chat_reply()])
    client = client_with(fake)
    incident_id = create_incident(client)
    response = client.post(
        "/stream",
        json={"incident_id": incident_id, "message": MESSAGE},
        headers=ANALYST_HEADERS,
    )
    assert response.status_code == 200
    events = parse_sse(response.text)
    assert events[-2][0] == "analysis"
    assert events[-1] == ("done", {})
    assert "".join(payload["text"] for _, payload in events[:-2]) == ANSWER
    assert events[-2][1]["analysis"]["severity"] == "MEDIUM"
    assert len(fake.calls) == 3
    stored = await store.get(ANALYST_ID, incident_id)
    assert stored.notes == (MESSAGE,)
    assert stored.latest.model_dump(mode="json") == events[-2][1]["analysis"]


def test_foreign_and_missing_incidents_are_http_404(client_with):
    fake = FakeLLM([GOOD_JSON])
    client = client_with(fake)
    incident_id = create_incident(client)
    for target in (incident_id, "missing-id"):
        response = client.post(
            "/stream",
            json={"incident_id": target, "message": MESSAGE},
            headers={"X-Analyst-ID": "another-analyst"},
        )
        assert response.status_code == 404
        assert response.headers["content-type"] == "application/json"
        assert response.json() == {"detail": "Incident not found"}
    assert len(fake.calls) == 1


async def test_busy_incident_is_http_409(client_with, store):
    fake = FakeLLM([GOOD_JSON])
    client = client_with(fake)
    incident_id = create_incident(client)
    lease = await store.begin_turn(ANALYST_ID, incident_id)
    try:
        response = client.post(
            "/stream",
            json={"incident_id": incident_id, "message": MESSAGE},
            headers=ANALYST_HEADERS,
        )
        assert response.status_code == 409
        assert response.json() == {"detail": "A turn is already in progress for this incident"}
        assert len(fake.calls) == 1
    finally:
        lease.release()


def test_missing_identity_is_http_401_before_other_dependencies(client_with):
    client = client_with(FakeLLM([]))

    def unexpected_dependency():
        raise AssertionError("Identity must be resolved first")

    app.dependency_overrides[get_llm] = unexpected_dependency
    app.dependency_overrides[get_store] = unexpected_dependency
    response = client.post("/stream", json={"incident_id": "valid-id", "message": MESSAGE})
    assert response.status_code == 401
    assert response.json() == {"detail": "Missing or invalid X-Analyst-ID header"}


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"incident_id": "bad.id", "message": MESSAGE},
        {"incident_id": "valid-id", "message": " "},
        {"incident_id": "valid-id", "message": "x" * (settings.max_chat_message_chars + 1)},
    ],
)
def test_invalid_body_is_http_422(client_with, body):
    fake = FakeLLM([])
    response = client_with(fake).post("/stream", json=body, headers=ANALYST_HEADERS)
    assert response.status_code == 422
    assert response.headers["content-type"] == "application/json"
    assert fake.calls == []


def test_oversized_body_is_http_413(client_with):
    fake = FakeLLM([])
    response = client_with(fake).post(
        "/stream",
        content="x" * (settings.max_request_bytes + 1),
        headers=ANALYST_HEADERS,
    )
    assert response.status_code == 413
    assert response.json() == {"detail": "Request body too large"}
    assert fake.calls == []


class WaitingLLM(FakeLLM):
    def __init__(self):
        super().__init__([GOOD_JSON])
        self.closed = False

    async def stream(self, system, messages):
        try:
            yield "Partial prose"
            await asyncio.Event().wait()
        finally:
            self.closed = True


async def test_disconnect_closes_upstream_without_persistence(client_with, store):
    """Use raw ASGI: httpx's transport buffers responses and cannot disconnect midstream."""
    fake = WaitingLLM()
    client = client_with(fake)
    incident_id = create_incident(client)
    before = await store.get(ANALYST_ID, incident_id)
    body = json.dumps({"incident_id": incident_id, "message": MESSAGE}).encode()
    first_delta = asyncio.Event()
    request_sent = False
    sent = []

    async def receive():
        nonlocal request_sent
        if not request_sent:
            request_sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        await first_delta.wait()
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)
        if message["type"] == "http.response.body" and b"event: delta\n" in message["body"]:
            first_delta.set()

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/stream",
        "raw_path": b"/stream",
        "query_string": b"",
        "headers": [(b"content-type", b"application/json"), (b"x-analyst-id", b"analyst-1")],
        "client": ("127.0.0.1", 12345),
        "server": ("test", 80),
    }
    await asyncio.wait_for(app(scope, receive, send), timeout=2)
    assert sent[0]["status"] == 200
    assert first_delta.is_set()
    text = b"".join(message.get("body", b"") for message in sent).decode()
    assert parse_sse(text) == [("delta", {"text": "Partial prose"})]
    assert fake.closed
    assert await store.get(ANALYST_ID, incident_id) == before
    lease = await store.begin_turn(ANALYST_ID, incident_id)
    lease.release()


async def test_closing_sse_generator_closes_suspended_upstream(store):
    """Closing while suspended at a delta also closes the nested turn iterator."""
    incident_id = await store.create(
        ANALYST_ID,
        SecurityAlert.model_validate(ENTRA_ALERT),
        IncidentAnalysis.model_validate(GOOD_ANALYSIS),
    )
    before = await store.get(ANALYST_ID, incident_id)
    fake = WaitingLLM()
    response = await stream(
        ANALYST_ID, ChatRequest(incident_id=incident_id, message=MESSAGE), fake, store
    )
    assert parse_sse(await anext(response.body_iterator)) == [("delta", {"text": "Partial prose"})]
    assert not fake.closed
    await response.body_iterator.aclose()
    assert fake.closed
    assert await store.get(ANALYST_ID, incident_id) == before
    lease = await store.begin_turn(ANALYST_ID, incident_id)
    lease.release()
    await response.background()


async def test_stream_sets_incident_log_field(client_with):
    client_with(FakeLLM([GOOD_JSON, chat_reply()]))
    context = {}
    token = log_context.set(context)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            created = await client.post("/analyse", json=ENTRA_ALERT, headers=ANALYST_HEADERS)
            incident_id = created.json()["incident_id"]
            context.clear()
            response = await client.post(
                "/stream",
                json={"incident_id": incident_id, "message": MESSAGE},
                headers=ANALYST_HEADERS,
            )
            assert response.status_code == 200
            assert context == {"incident_id": incident_id}
    finally:
        log_context.reset(token)
