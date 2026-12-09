"""HTTP chat state, isolation, error mapping and concurrency."""

import asyncio
import json

import httpx
import pytest

from app.config import settings
from app.llm.base import LLMTimeoutError
from app.llm.fake import FakeLLM
from app.main import app, get_llm, get_store
from app.request_context import log_context
from tests.conftest import ANALYST_HEADERS
from tests.test_schemas import ENTRA_ALERT, GOOD_ANALYSIS

GOOD_JSON = json.dumps(GOOD_ANALYSIS)
ANSWER = "Review the verified evidence."
REASONING = "The new evidence reduces concern."


def chat_reply(severity="MEDIUM", summary="First reassessment of the evidence."):
    assessment = {
        "reasoning": REASONING,
        "analysis": {**GOOD_ANALYSIS, "severity": severity, "summary": summary},
    }
    return f"{ANSWER}<assessment>{json.dumps(assessment)}</assessment>"


def create_incident(client, headers=ANALYST_HEADERS):
    response = client.post("/analyse", json=ENTRA_ALERT, headers=headers)
    assert response.status_code == 200
    return response.json()["incident_id"]


@pytest.mark.parametrize("severity, changed", [("MEDIUM", True), ("HIGH", False)])
async def test_analyse_persists_and_chat_returns_all_fields(client_with, store, severity, changed):
    client = client_with(FakeLLM([GOOD_JSON, chat_reply(severity)]))
    incident_id = create_incident(client)
    initial = await store.get(ANALYST_HEADERS["X-Analyst-ID"], incident_id)
    assert initial.alert.model_dump(exclude_unset=True) == ENTRA_ALERT
    assert initial.latest.model_dump(mode="json") == GOOD_ANALYSIS
    assert await store.get("another-analyst", incident_id) is None

    response = client.post(
        "/chat",
        json={"incident_id": incident_id, "message": "MFA was verified."},
        headers=ANALYST_HEADERS,
    )
    assert response.status_code == 200
    assert response.json() == {
        "incident_id": incident_id,
        "answer": ANSWER,
        "reasoning": REASONING,
        "previous_severity": "HIGH",
        "severity_changed": changed,
        "analysis": {
            **GOOD_ANALYSIS,
            "severity": severity,
            "summary": "First reassessment of the evidence.",
        },
    }
    stored = await store.get(ANALYST_HEADERS["X-Analyst-ID"], incident_id)
    assert stored.notes == ("MFA was verified.",)
    assert stored.latest.model_dump(mode="json") == response.json()["analysis"]


def test_second_turn_preserves_alert_assessment_and_note_without_assistant_messages(client_with):
    fake = FakeLLM([GOOD_JSON, chat_reply(), chat_reply("LOW")])
    client = client_with(fake)
    incident_id = create_incident(client)
    first = client.post(
        "/chat",
        json={"incident_id": incident_id, "message": "The employee confirmed travel."},
        headers=ANALYST_HEADERS,
    )
    assert first.status_code == 200
    second = client.post(
        "/chat",
        json={"incident_id": incident_id, "message": "The device is managed."},
        headers=ANALYST_HEADERS,
    )
    assert second.status_code == 200
    assert second.json()["previous_severity"] == "MEDIUM"
    _, messages = fake.calls[2]
    assert len(messages) == 1
    prompt = messages[0]["content"]
    for tag, expected in (
        ("alert_data", ENTRA_ALERT),
        ("current_assessment", first.json()["analysis"]),
        ("analyst_notes", ["The employee confirmed travel."]),
        ("analyst_message", "The device is managed."),
    ):
        payload = prompt.split(f"<{tag}>\n")[1].split(f"\n</{tag}>")[0]
        assert json.loads(payload) == expected
    assert all(message["role"] == "user" for _, messages in fake.calls for message in messages)


def test_foreign_and_missing_incidents_have_identical_404(client_with):
    fake = FakeLLM([GOOD_JSON])
    client = client_with(fake)
    foreign_id = create_incident(client)
    responses = [
        client.post(
            "/chat",
            json={"incident_id": incident_id, "message": "Investigate."},
            headers={"X-Analyst-ID": "analyst-2"},
        )
        for incident_id in (foreign_id, "random-missing-id")
    ]
    assert [response.status_code for response in responses] == [404, 404]
    assert responses[0].json() == responses[1].json() == {"detail": "Incident not found"}
    assert len(fake.calls) == 1


@pytest.mark.parametrize(
    "body",
    [
        {"incident_id": "bad.id", "message": "Investigate."},
        {"incident_id": "x" * (settings.max_incident_id_chars + 1), "message": "Investigate."},
        {"incident_id": "valid-id", "message": "x" * (settings.max_chat_message_chars + 1)},
    ],
)
def test_invalid_chat_request_is_422(client_with, body):
    fake = FakeLLM([])
    response = client_with(fake).post("/chat", json=body, headers=ANALYST_HEADERS)
    assert response.status_code == 422
    assert fake.calls == []


def test_missing_identity_is_401_before_other_dependencies(client_with):
    client = client_with(FakeLLM([]))

    def unexpected_dependency():
        raise AssertionError("Identity must be resolved first")

    app.dependency_overrides[get_llm] = unexpected_dependency
    app.dependency_overrides[get_store] = unexpected_dependency
    response = client.post("/chat", json={"incident_id": "valid-id", "message": "Investigate."})
    assert response.status_code == 401


@pytest.mark.parametrize(
    "replies, status, detail",
    [
        ([LLMTimeoutError("private timeout")], 504, "The analysis model timed out"),
        (
            [chat_reply("INVALID", summary="private invalid output")]
            * (settings.max_repair_attempts + 1),
            502,
            "The analysis model returned an invalid response",
        ),
    ],
    ids=["timeout", "invalid-after-repairs"],
)
async def test_failed_turn_is_generic_and_does_not_persist(
    client_with, store, replies, status, detail
):
    fake = FakeLLM([GOOD_JSON, *replies, chat_reply()])
    client = client_with(fake)
    incident_id = create_incident(client)
    analyst_id = ANALYST_HEADERS["X-Analyst-ID"]
    before = await store.get(analyst_id, incident_id)
    response = client.post(
        "/chat",
        json={"incident_id": incident_id, "message": "Do not persist this note."},
        headers=ANALYST_HEADERS,
    )
    assert response.status_code == status
    assert response.json() == {"detail": detail}
    assert await store.get(analyst_id, incident_id) == before
    assert len(fake.calls) == 1 + len(replies)
    retry = client.post(
        "/chat",
        json={"incident_id": incident_id, "message": "A successful retry."},
        headers=ANALYST_HEADERS,
    )
    assert retry.status_code == 200
    assert (await store.get(analyst_id, incident_id)).notes == ("A successful retry.",)
    assert all(message["role"] == "user" for _, messages in fake.calls for message in messages)


class GatedLLM(FakeLLM):
    def __init__(self, responses, expected_calls=1):
        super().__init__(responses)
        self.expected_calls = expected_calls
        self.stream_calls = 0
        self.arrived = asyncio.Event()
        self.release = asyncio.Event()

    async def stream(self, system, messages):
        self.stream_calls += 1
        if self.stream_calls == self.expected_calls:
            self.arrived.set()
        await asyncio.wait_for(self.arrived.wait(), timeout=2)
        await self.release.wait()
        async for chunk in super().stream(system, messages):
            yield chunk


async def test_busy_incident_returns_409(client_with):
    fake = GatedLLM([GOOD_JSON, chat_reply()])
    client_with(fake)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        created = await client.post("/analyse", json=ENTRA_ALERT, headers=ANALYST_HEADERS)
        assert created.status_code == 200
        body = {"incident_id": created.json()["incident_id"], "message": "Investigate."}
        first = asyncio.create_task(client.post("/chat", json=body, headers=ANALYST_HEADERS))
        try:
            await asyncio.wait_for(fake.arrived.wait(), timeout=2)
            busy = await asyncio.wait_for(
                client.post("/chat", json=body, headers=ANALYST_HEADERS), timeout=2
            )
            assert busy.status_code == 409
            assert busy.json() == {"detail": "A turn is already in progress for this incident"}
            assert fake.stream_calls == 1
        finally:
            fake.release.set()
            completed = await asyncio.wait_for(first, timeout=2)
        assert completed.status_code == 200


@pytest.mark.parametrize("other_analyst", ["analyst-1", "analyst-2"])
async def test_different_incidents_run_concurrently(client_with, other_analyst):
    fake = GatedLLM([GOOD_JSON, GOOD_JSON, chat_reply(), chat_reply()], expected_calls=2)
    client_with(fake)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        requests = []
        for analyst_id in (ANALYST_HEADERS["X-Analyst-ID"], other_analyst):
            headers = {"X-Analyst-ID": analyst_id}
            created = await client.post("/analyse", json=ENTRA_ALERT, headers=headers)
            assert created.status_code == 200
            requests.append((headers, created.json()["incident_id"]))
        tasks = [
            asyncio.create_task(
                client.post(
                    "/chat",
                    json={"incident_id": incident_id, "message": "Investigate."},
                    headers=headers,
                )
            )
            for headers, incident_id in requests
        ]
        try:
            await asyncio.wait_for(fake.arrived.wait(), timeout=2)
            assert fake.stream_calls == 2
        finally:
            fake.release.set()
            responses = await asyncio.wait_for(asyncio.gather(*tasks), timeout=2)
        assert [response.status_code for response in responses] == [200, 200]
        assert [response.json()["incident_id"] for response in responses] == [
            incident_id for _, incident_id in requests
        ]


def test_history_trimming_drops_oldest_note_from_prompt(client_with, monkeypatch):
    monkeypatch.setattr(settings, "max_history_messages", 2)
    fake = FakeLLM([GOOD_JSON, *[chat_reply()] * 4])
    client = client_with(fake)
    incident_id = create_incident(client)
    notes = ["Oldest note about travel.", "Second note about MFA.", "Third note about device."]
    for note in [*notes, "Current question."]:
        response = client.post(
            "/chat", json={"incident_id": incident_id, "message": note}, headers=ANALYST_HEADERS
        )
        assert response.status_code == 200
    prompt = fake.calls[-1][1][0]["content"]
    assert notes[0] not in prompt
    assert all(note in prompt for note in notes[1:])
    assert "Current question." in prompt


async def test_incident_log_field_is_set_for_analyse_chat_and_delete(client_with):
    client_with(FakeLLM([GOOD_JSON, chat_reply()]))
    context = {}
    token = log_context.set(context)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            response = await client.post("/analyse", json=ENTRA_ALERT, headers=ANALYST_HEADERS)
            assert response.status_code == 200
            incident_id = response.json()["incident_id"]
            assert context == {"incident_id": incident_id}
            context.clear()
            response = await client.post(
                "/chat",
                json={"incident_id": incident_id, "message": "Investigate."},
                headers=ANALYST_HEADERS,
            )
            assert response.status_code == 200
            assert context == {"incident_id": incident_id}
            context.clear()
            response = await client.delete(f"/history/{incident_id}", headers=ANALYST_HEADERS)
            assert response.status_code == 204
            assert context == {"incident_id": incident_id}
    finally:
        log_context.reset(token)
