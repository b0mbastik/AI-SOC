"""Incident deletion is idempotent and scoped to the calling analyst."""

import pytest

from app.config import settings
from app.llm.fake import FakeLLM
from app.main import app, get_llm, get_store
from tests.conftest import ANALYST_HEADERS
from tests.test_api_chat import GOOD_JSON, chat_reply, create_incident


def test_delete_one_removes_only_that_incident(client_with):
    client = client_with(FakeLLM([GOOD_JSON, GOOD_JSON, chat_reply()]))
    incident_id = create_incident(client)
    other_id = create_incident(client)
    for _ in range(2):
        response = client.delete(f"/history/{incident_id}", headers=ANALYST_HEADERS)
        assert response.status_code == 204
        assert response.content == b""
    missing = client.post(
        "/chat",
        json={"incident_id": incident_id, "message": "Investigate."},
        headers=ANALYST_HEADERS,
    )
    assert missing.status_code == 404
    assert missing.json() == {"detail": "Incident not found"}
    remaining = client.post(
        "/chat",
        json={"incident_id": other_id, "message": "Investigate."},
        headers=ANALYST_HEADERS,
    )
    assert remaining.status_code == 200


def test_delete_all_removes_every_incident_and_is_idempotent(client_with):
    client = client_with(FakeLLM([GOOD_JSON, GOOD_JSON]))
    incident_ids = [create_incident(client), create_incident(client)]
    for _ in range(2):
        response = client.delete("/history", headers=ANALYST_HEADERS)
        assert response.status_code == 204
        assert response.content == b""
    for incident_id in incident_ids:
        response = client.post(
            "/chat",
            json={"incident_id": incident_id, "message": "Investigate."},
            headers=ANALYST_HEADERS,
        )
        assert response.status_code == 404
        assert response.json() == {"detail": "Incident not found"}


@pytest.mark.parametrize("delete_all", [False, True])
def test_another_analysts_deletes_leave_callers_incident_working(client_with, delete_all):
    client = client_with(FakeLLM([GOOD_JSON, GOOD_JSON, chat_reply()]))
    incident_id = create_incident(client)
    other_headers = {"X-Analyst-ID": "analyst-2"}
    other_id = create_incident(client, other_headers)
    path = "/history" if delete_all else f"/history/{incident_id}"
    response = client.delete(path, headers=other_headers)
    assert response.status_code == 204
    assert response.content == b""
    response = client.post(
        "/chat",
        json={"incident_id": incident_id, "message": "Investigate."},
        headers=ANALYST_HEADERS,
    )
    assert response.status_code == 200
    if delete_all:
        response = client.post(
            "/chat",
            json={"incident_id": other_id, "message": "Investigate."},
            headers=other_headers,
        )
        assert response.status_code == 404


def test_delete_missing_incident_is_204(client_with):
    response = client_with(FakeLLM([])).delete("/history/missing-id", headers=ANALYST_HEADERS)
    assert response.status_code == 204
    assert response.content == b""


@pytest.mark.parametrize("incident_id", ["bad.id", "x" * (settings.max_incident_id_chars + 1)])
def test_invalid_incident_id_is_422(client_with, incident_id):
    response = client_with(FakeLLM([])).delete(f"/history/{incident_id}", headers=ANALYST_HEADERS)
    assert response.status_code == 422


@pytest.mark.parametrize("path", ["/history", "/history/valid-id", "/history/bad.id"])
def test_missing_identity_is_401_before_other_dependencies(client_with, path):
    client = client_with(FakeLLM([]))

    def unexpected_dependency():
        raise AssertionError("Identity must be resolved first")

    app.dependency_overrides[get_store] = unexpected_dependency
    app.dependency_overrides[get_llm] = unexpected_dependency
    response = client.delete(path)
    assert response.status_code == 401
