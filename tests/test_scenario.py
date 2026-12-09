"""Scripted end-to-end triage: prove the plumbing, not model judgement."""

import json

from app.llm.fake import FakeLLM
from tests.conftest import ANALYST_HEADERS
from tests.test_api_chat import GOOD_JSON, chat_reply
from tests.test_api_stream import parse_sse
from tests.test_schemas import ENTRA_ALERT

SCENARIO_NOTE = "The employee is travelling, purchased a new laptop and successfully completed MFA."


def test_triage_scenario_preserves_context_and_clears_history(client_with):
    fake = FakeLLM([GOOD_JSON, chat_reply("MEDIUM"), chat_reply("MEDIUM")])
    client = client_with(fake)

    initial = client.post("/analyse", json=ENTRA_ALERT, headers=ANALYST_HEADERS)
    assert initial.status_code == 200
    assert initial.json()["analysis"]["severity"] == "HIGH"
    incident_id = initial.json()["incident_id"]

    chat = client.post(
        "/chat",
        json={"incident_id": incident_id, "message": SCENARIO_NOTE},
        headers=ANALYST_HEADERS,
    )
    assert chat.status_code == 200
    result = chat.json()
    assert result["incident_id"] == incident_id
    assert result["analysis"]["severity"] == "MEDIUM"
    assert result["reasoning"].strip()
    assert result["previous_severity"] == "HIGH"
    assert result["severity_changed"] is True

    stream = client.post(
        "/stream",
        json={"incident_id": incident_id, "message": "What should we investigate next?"},
        headers=ANALYST_HEADERS,
    )
    assert stream.status_code == 200
    events = parse_sse(stream.text)
    assert len(events) > 2
    assert all(event == "delta" for event, _ in events[:-2])
    assert events[-2][0] == "analysis"
    assert events[-1] == ("done", {})
    streamed = events[-2][1]
    assert streamed["incident_id"] == incident_id
    assert streamed["previous_severity"] == "MEDIUM"
    assert "".join(payload["text"] for _, payload in events[:-2]) == streamed["answer"]
    assert streamed["answer"].strip()

    assert len(fake.calls) == 3
    prompt = fake.calls[2][1][0]["content"]
    notes = prompt.split("<analyst_notes>\n")[1].split("\n</analyst_notes>")[0]
    assert json.loads(notes) == [SCENARIO_NOTE]

    deleted = client.delete("/history", headers=ANALYST_HEADERS)
    assert deleted.status_code == 204
    missing = client.post(
        "/chat",
        json={"incident_id": incident_id, "message": "Is this incident still available?"},
        headers=ANALYST_HEADERS,
    )
    assert missing.status_code == 404
    assert missing.json() == {"detail": "Incident not found"}
    assert len(fake.calls) == 3
