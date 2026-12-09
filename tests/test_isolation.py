"""Analyst isolation across HTTP endpoints and overlapping conversation turns."""

import asyncio
import json

import httpx
import pytest

from app.llm.base import LLMError
from app.llm.fake import FakeLLM
from app.main import app, get_llm, get_store
from tests.test_api_stream import parse_sse
from tests.test_schemas import GOOD_ANALYSIS

ANALYSTS = ("analyst-alpha", "analyst-bravo")
MARKERS = ("ALPHA_PRIVATE", "BRAVO_PRIVATE")
TIMEOUT = 5


def headers(analyst):
    return {"X-Analyst-ID": analyst}


def alert(marker):
    return {"source": "Splunk", "event": f"{marker}_ALERT"}


def analysis(marker):
    return {**GOOD_ANALYSIS, "summary": f"{marker}_ASSESSMENT"}


def reply(marker):
    assessment = {"reasoning": f"{marker}_REASONING", "analysis": analysis(marker)}
    return f"{marker}_ANSWER<assessment>{json.dumps(assessment)}</assessment>"


@pytest.fixture
async def isolated_client(store):
    app.dependency_overrides[get_store] = lambda: store
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            yield client
    finally:
        app.dependency_overrides.clear()


class MarkerLLM(FakeLLM):
    """Route by prompt content instead of a response queue shared by concurrent requests."""

    def __init__(self, overlap=False):
        super().__init__([])
        self.barrier = asyncio.Event() if overlap else None
        self.in_flight = 0
        self.max_in_flight = 0

    async def complete(self, system, messages):
        self.calls.append((system, [message.copy() for message in messages]))
        prompt = "\n".join(message["content"] for message in messages)
        marker = next(marker for marker in MARKERS if marker in prompt)
        if "<analyst_message>" not in prompt:
            return json.dumps(analysis(marker))
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            if self.barrier is not None:
                if self.in_flight >= 2:
                    self.barrier.set()
                await asyncio.wait_for(self.barrier.wait(), timeout=TIMEOUT)
            return reply(marker)
        finally:
            self.in_flight -= 1


async def create_incident(client, analyst, marker):
    response = await asyncio.wait_for(
        client.post("/analyse", json=alert(marker), headers=headers(analyst)), timeout=TIMEOUT
    )
    assert response.status_code == 200
    assert response.json()["analysis"] == analysis(marker)
    return response.json()["incident_id"]


async def turn(client, endpoint, analyst, incident_id, message):
    # ASGITransport does not enforce httpx's network timeout.
    return await asyncio.wait_for(
        client.post(
            endpoint,
            json={"incident_id": incident_id, "message": message},
            headers=headers(analyst),
        ),
        timeout=TIMEOUT,
    )


def assert_turn(response, endpoint, incident_id, marker):
    assert response.status_code == 200
    if endpoint == "/stream":
        assert response.headers["content-type"].startswith("text/event-stream")
        events = parse_sse(response.text)
        assert events[-1] == ("done", {})
        assert events[-2][0] == "analysis"
        assert events[:-2]
        assert all(event == "delta" for event, _ in events[:-2])
        body = events[-2][1]
        assert "".join(data["text"] for _, data in events[:-2]) == body["answer"]
    else:
        body = response.json()
    assert body == {
        "incident_id": incident_id,
        "answer": f"{marker}_ANSWER",
        "reasoning": f"{marker}_REASONING",
        "previous_severity": "HIGH",
        "severity_changed": False,
        "analysis": analysis(marker),
    }
    assert all(other not in response.text for other in MARKERS if other != marker)


def assert_unmixed_prompts(llm):
    for system, messages in llm.calls:
        assert all(marker not in system for marker in MARKERS)
        prompt = "\n".join(message["content"] for message in messages)
        assert sum(marker in prompt for marker in MARKERS) == 1


@pytest.mark.parametrize("endpoint", ["/chat", "/stream", "/history"])
async def test_foreign_incident_is_indistinguishable_from_missing(isolated_client, store, endpoint):
    llm = FakeLLM([json.dumps(analysis(MARKERS[0])), reply(MARKERS[0]), reply(MARKERS[0])])
    app.dependency_overrides[get_llm] = lambda: llm
    owner, stranger = ANALYSTS
    incident_id = await create_incident(isolated_client, owner, MARKERS[0])
    response = await turn(isolated_client, "/chat", owner, incident_id, f"{MARKERS[0]}_NOTE")
    assert_turn(response, "/chat", incident_id, MARKERS[0])
    before = await store.get(owner, incident_id)
    responses = []
    for target in (incident_id, "never-existing-incident"):
        if endpoint == "/history":
            response = await asyncio.wait_for(
                isolated_client.delete(f"/history/{target}", headers=headers(stranger)),
                timeout=TIMEOUT,
            )
        else:
            response = await turn(isolated_client, endpoint, stranger, target, f"{MARKERS[1]}_NOTE")
        responses.append(response)
        assert await store.get(owner, incident_id) == before
    expected_status = 204 if endpoint == "/history" else 404
    assert [response.status_code for response in responses] == [expected_status, expected_status]
    assert responses[0].content == responses[1].content
    if endpoint == "/history":
        assert responses[0].content == b""
    else:
        assert responses[0].json() == {"detail": "Incident not found"}
        assert responses[0].headers["content-type"] == responses[1].headers["content-type"]
    assert len(llm.calls) == 2
    assert await store.get(stranger, incident_id) is None
    response = await turn(isolated_client, "/chat", owner, incident_id, f"{MARKERS[0]}_RETRY")
    assert_turn(response, "/chat", incident_id, MARKERS[0])


async def test_delete_all_only_removes_calling_analysts_history(isolated_client, store):
    llm = MarkerLLM()
    app.dependency_overrides[get_llm] = lambda: llm
    owner, stranger = ANALYSTS
    owned = [await create_incident(isolated_client, owner, MARKERS[0]) for _ in range(2)]
    foreign_id = await create_incident(isolated_client, stranger, MARKERS[1])
    for analyst, incident_id, marker in [
        *[(owner, incident_id, MARKERS[0]) for incident_id in owned],
        (stranger, foreign_id, MARKERS[1]),
    ]:
        response = await turn(isolated_client, "/chat", analyst, incident_id, f"{marker}_NOTE")
        assert_turn(response, "/chat", incident_id, marker)
    before = [await store.get(owner, incident_id) for incident_id in owned]
    response = await asyncio.wait_for(
        isolated_client.delete("/history", headers=headers(stranger)), timeout=TIMEOUT
    )
    assert response.status_code == 204
    assert response.content == b""
    assert await store.get(stranger, foreign_id) is None
    assert [await store.get(owner, incident_id) for incident_id in owned] == before
    for endpoint in ("/chat", "/stream"):
        missing = await turn(isolated_client, endpoint, stranger, foreign_id, "Deleted note")
        assert missing.status_code == 404
        assert missing.json() == {"detail": "Incident not found"}
    for incident_id, endpoint in zip(owned, ("/chat", "/stream"), strict=True):
        response = await turn(isolated_client, endpoint, owner, incident_id, f"{MARKERS[0]}_RETRY")
        assert_turn(response, endpoint, incident_id, MARKERS[0])
    assert_unmixed_prompts(llm)


async def test_stream_error_preserves_both_analysts_histories(isolated_client, store):
    llm = FakeLLM(
        [
            json.dumps(analysis(MARKERS[0])),
            reply(MARKERS[0]),
            json.dumps(analysis(MARKERS[1])),
            reply(MARKERS[1]),
            LLMError(f"{MARKERS[0]} and {MARKERS[1]} private provider error"),
            reply(MARKERS[0]),
        ]
    )
    app.dependency_overrides[get_llm] = lambda: llm
    incidents = []
    for analyst, marker in zip(ANALYSTS, MARKERS, strict=True):
        incident_id = await create_incident(isolated_client, analyst, marker)
        incidents.append(incident_id)
        response = await turn(isolated_client, "/chat", analyst, incident_id, f"{marker}_NOTE")
        assert_turn(response, "/chat", incident_id, marker)
    before = [
        await store.get(analyst, incident_id)
        for analyst, incident_id in zip(ANALYSTS, incidents, strict=True)
    ]
    response = await turn(
        isolated_client, "/stream", ANALYSTS[1], incidents[1], f"{MARKERS[1]}_FAILED_NOTE"
    )
    assert response.status_code == 200
    assert parse_sse(response.text) == [("error", {"detail": "The analysis model failed"})]
    assert [
        await store.get(analyst, incident_id)
        for analyst, incident_id in zip(ANALYSTS, incidents, strict=True)
    ] == before
    response = await turn(
        isolated_client, "/stream", ANALYSTS[0], incidents[0], f"{MARKERS[0]}_RETRY"
    )
    assert_turn(response, "/stream", incidents[0], MARKERS[0])
    assert_unmixed_prompts(llm)


@pytest.mark.parametrize("endpoint", ["/chat", "/stream"])
async def test_turn_prompt_contains_only_own_alert_notes_and_assessment(isolated_client, endpoint):
    llm = MarkerLLM()
    app.dependency_overrides[get_llm] = lambda: llm
    incidents = []
    for analyst, marker in zip(ANALYSTS, MARKERS, strict=True):
        incident_id = await create_incident(isolated_client, analyst, marker)
        incidents.append(incident_id)
        response = await turn(isolated_client, "/chat", analyst, incident_id, f"{marker}_OLD_NOTE")
        assert_turn(response, "/chat", incident_id, marker)
    response = await turn(
        isolated_client, endpoint, ANALYSTS[1], incidents[1], f"{MARKERS[1]}_NEW_NOTE"
    )
    assert_turn(response, endpoint, incidents[1], MARKERS[1])
    prompt = llm.calls[-1][1][0]["content"]
    for suffix in ("ALERT", "OLD_NOTE", "NEW_NOTE", "ASSESSMENT"):
        assert f"{MARKERS[1]}_{suffix}" in prompt
        assert f"{MARKERS[0]}_{suffix}" not in prompt
    assert_unmixed_prompts(llm)


async def test_concurrent_mixed_traffic_keeps_histories_and_prompts_isolated(
    isolated_client, store
):
    llm = MarkerLLM(overlap=True)
    app.dependency_overrides[get_llm] = lambda: llm

    async def conversation(analyst, marker):
        incident_id = await create_incident(isolated_client, analyst, marker)
        notes = tuple(f"{marker}_NOTE_{index}" for index in range(3))
        for endpoint, note in zip(("/chat", "/stream", "/chat"), notes, strict=True):
            response = await turn(isolated_client, endpoint, analyst, incident_id, note)
            assert_turn(response, endpoint, incident_id, marker)
        stored = await store.get(analyst, incident_id)
        assert stored.notes == notes
        assert stored.alert.model_dump(exclude_unset=True) == alert(marker)
        assert all(item.model_dump(mode="json") == analysis(marker) for item in stored.assessments)
        other = ANALYSTS[1] if analyst == ANALYSTS[0] else ANALYSTS[0]
        assert await store.get(other, incident_id) is None
        return incident_id

    incident_ids = await asyncio.wait_for(
        asyncio.gather(
            *(
                conversation(analyst, marker)
                for analyst, marker in zip(ANALYSTS, MARKERS, strict=True)
            )
        ),
        timeout=TIMEOUT,
    )
    assert len(set(incident_ids)) == 2
    assert llm.max_in_flight >= 2
    assert llm.in_flight == 0
    assert len(llm.calls) == 8
    assert_unmixed_prompts(llm)


class HeldTurnLLM(FakeLLM):
    def __init__(self):
        super().__init__([json.dumps(analysis(MARKERS[0])), reply(MARKERS[0])])
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self.stream_calls = 0

    async def stream(self, system, messages):
        self.stream_calls += 1
        self.entered.set()
        await asyncio.wait_for(self.release.wait(), timeout=TIMEOUT)
        async for chunk in super().stream(system, messages):
            yield chunk


async def test_same_incident_concurrent_chats_have_one_success_and_one_conflict(
    isolated_client, store
):
    llm = HeldTurnLLM()
    app.dependency_overrides[get_llm] = lambda: llm
    analyst = ANALYSTS[0]
    incident_id = await create_incident(isolated_client, analyst, MARKERS[0])
    first_note, second_note = (f"{MARKERS[0]}_FIRST", f"{MARKERS[0]}_SECOND")

    async def competing_turn():
        await asyncio.wait_for(llm.entered.wait(), timeout=TIMEOUT)
        try:
            return await turn(isolated_client, "/chat", analyst, incident_id, second_note)
        finally:
            llm.release.set()

    try:
        first, second = await asyncio.wait_for(
            asyncio.gather(
                turn(isolated_client, "/chat", analyst, incident_id, first_note), competing_turn()
            ),
            timeout=TIMEOUT,
        )
    finally:
        llm.release.set()
    assert sorted([first.status_code, second.status_code]) == [200, 409]
    assert_turn(first, "/chat", incident_id, MARKERS[0])
    assert second.json() == {"detail": "A turn is already in progress for this incident"}
    assert llm.stream_calls == 1
    assert len(llm.calls) == 2
    stored = await store.get(analyst, incident_id)
    assert stored.notes == (first_note,)
    assert len(stored.assessments) == 2
