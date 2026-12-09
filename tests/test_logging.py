"""Request metadata is useful without retaining submitted or generated content."""

import hashlib
import hmac
import json
import logging
import re
import shlex

import pytest

from app.config import settings
from app.llm.base import LLMError, LLMTimeoutError
from app.llm.fake import FakeLLM
from app.logging_utils import format_fields, pseudonymise
from app.main import app
from app.request_context import set_log_field
from tests.conftest import ANALYST_HEADERS
from tests.test_schemas import ENTRA_ALERT, GOOD_ANALYSIS

EMAIL = "victim@example.org"
API_KEY = "sk-ant-PLANTED"
ALERT = "PLANTED distinctive security alert"
MESSAGE = "PLANTED distinctive analyst message"
ANSWER = "PLANTED distinctive model answer"
PRIVATE = (EMAIL, API_KEY, ALERT, MESSAGE, ANSWER, "analyst-1")
ALERT_BODY = {**ENTRA_ALERT, "event": ALERT, "email": EMAIL}
ANALYSIS_JSON = json.dumps({**GOOD_ANALYSIS, "summary": ANSWER})
CHAT_REPLY = (
    f"{ANSWER}<assessment>"
    + json.dumps({"reasoning": ANSWER, "analysis": GOOD_ANALYSIS})
    + "</assessment>"
)


class ProviderLLM(FakeLLM):
    async def complete(self, system, messages):
        set_log_field("provider_request_id", "provider-123")
        return await super().complete(system, messages)


class BrokenStreamLLM(ProviderLLM):
    async def stream(self, system, messages):
        set_log_field("provider_request_id", "provider-stream-123")
        yield ANSWER
        raise LLMError(" ".join(PRIVATE))


@pytest.fixture
def private_logs(caplog, monkeypatch):
    monkeypatch.setattr(settings, "anthropic_api_key", API_KEY)
    caplog.set_level(logging.INFO, logger="app")
    return caplog


def assert_request_log(caplog, response, endpoint, status, error_class=None, incident_id=None):
    lines = [
        record
        for record in caplog.records
        if record.name == "app.request" and "method=" in record.getMessage()
    ]
    assert len(lines) == 1
    assert lines[0].levelno == logging.INFO
    fields = dict(pair.split("=", 1) for pair in shlex.split(lines[0].getMessage()))
    assert response.status_code == status
    assert re.fullmatch(r"[0-9a-f]{32}", response.headers["X-Request-ID"])
    assert fields["request_id"] == response.headers["X-Request-ID"]
    assert fields["method"] == response.request.method
    assert fields["endpoint"] == endpoint
    assert fields["status"] == str(status)
    assert float(fields["latency_ms"]) >= 0
    assert fields["analyst"] == pseudonymise("analyst-1")
    if error_class is not None:
        assert fields["error_class"] == error_class
    else:
        assert "error_class" not in fields
    if incident_id is not None:
        assert fields["incident_id"] == incident_id
    for value in PRIVATE:
        assert value not in caplog.text
    return fields


def test_analyse_success_logs_metadata_only(client_with, private_logs):
    response = client_with(ProviderLLM([ANALYSIS_JSON])).post(
        "/analyse", json=ALERT_BODY, headers=ANALYST_HEADERS
    )
    assert response.json()["analysis"]["summary"] == ANSWER
    fields = assert_request_log(
        private_logs, response, "/analyse", 200, incident_id=response.json()["incident_id"]
    )
    assert fields["provider_request_id"] == "provider-123"


def test_analyse_timeout_logs_type_without_message(client_with, private_logs):
    response = client_with(ProviderLLM([LLMTimeoutError(" ".join(PRIVATE))])).post(
        "/analyse", json=ALERT_BODY, headers=ANALYST_HEADERS
    )
    fields = assert_request_log(private_logs, response, "/analyse", 504, "LLMTimeoutError")
    assert fields["provider_request_id"] == "provider-123"


def test_validation_failure_logs_no_submitted_input(client_with, private_logs):
    response = client_with(FakeLLM([])).post(
        "/analyse", json={"event": ALERT, "email": EMAIL}, headers=ANALYST_HEADERS
    )
    fields = assert_request_log(private_logs, response, "/analyse", 422, "RequestValidationError")
    assert "provider_request_id" not in fields


def test_chat_success_logs_incident_without_conversation(client_with, private_logs):
    client = client_with(ProviderLLM([ANALYSIS_JSON, CHAT_REPLY]))
    created = client.post("/analyse", json=ALERT_BODY, headers=ANALYST_HEADERS)
    incident_id = created.json()["incident_id"]
    assert_request_log(private_logs, created, "/analyse", 200, incident_id=incident_id)
    private_logs.clear()
    response = client.post(
        "/chat", json={"incident_id": incident_id, "message": MESSAGE}, headers=ANALYST_HEADERS
    )
    assert response.json()["answer"] == ANSWER
    fields = assert_request_log(private_logs, response, "/chat", 200, incident_id=incident_id)
    assert fields["provider_request_id"] == "provider-123"


def test_chat_404_logs_incident_and_error(client_with, private_logs):
    response = client_with(FakeLLM([])).post(
        "/chat",
        json={"incident_id": "missing-incident", "message": MESSAGE},
        headers=ANALYST_HEADERS,
    )
    assert_request_log(
        private_logs, response, "/chat", 404, "IncidentNotFoundError", "missing-incident"
    )


def test_midstream_error_has_separate_end_log(client_with, private_logs):
    client = client_with(BrokenStreamLLM([ANALYSIS_JSON]))
    created = client.post("/analyse", json=ALERT_BODY, headers=ANALYST_HEADERS)
    incident_id = created.json()["incident_id"]
    assert_request_log(private_logs, created, "/analyse", 200, incident_id=incident_id)
    private_logs.clear()
    response = client.post(
        "/stream",
        json={"incident_id": incident_id, "message": MESSAGE},
        headers=ANALYST_HEADERS,
    )
    assert "event: error" in response.text
    assert ANSWER in response.text
    # Headers (and the request log) can precede the generator's failure.
    lines = [record for record in private_logs.records if "method=" in record.getMessage()]
    assert len(lines) == 1
    fields = dict(pair.split("=", 1) for pair in shlex.split(lines[0].getMessage()))
    assert_request_log(
        private_logs, response, "/stream", 200, fields.get("error_class"), incident_id
    )
    ends = [record for record in private_logs.records if "event=stream_end" in record.getMessage()]
    assert len(ends) == 1
    assert ends[0].levelno == logging.INFO
    assert f"request_id={response.headers['X-Request-ID']}" in ends[0].getMessage()
    assert "error_class=LLMError" in ends[0].getMessage()
    assert "provider_request_id=provider-stream-123" in ends[0].getMessage()


def test_unexpected_exception_logs_frames_without_literal_secret(
    client_with, private_logs, monkeypatch
):
    async def unexpected():
        raise RuntimeError("victim@example.org")

    monkeypatch.setattr(app.router, "routes", list(app.router.routes))
    app.add_api_route("/logging-unexpected", unexpected)
    response = client_with(FakeLLM([])).get("/logging-unexpected", headers=ANALYST_HEADERS)
    assert response.json() == {"detail": "Internal server error"}
    assert_request_log(private_logs, response, "/logging-unexpected", 500, "RuntimeError")
    failures = [record for record in private_logs.records if record.levelno == logging.ERROR]
    assert len(failures) == 1
    assert 'File "' in failures[0].getMessage()
    assert "in unexpected" in failures[0].getMessage()
    assert failures[0].exc_info is None


@pytest.mark.parametrize("header,status", [("", 401), (EMAIL, 401), ("analyst-1", 413)])
def test_rejections_are_logged_without_invalid_identity(client_with, private_logs, header, status):
    response = client_with(FakeLLM([])).post(
        "/analyse",
        json=ALERT_BODY,
        headers={"X-Analyst-ID": header, "Content-Length": str(settings.max_request_bytes + 1)}
        if status == 413
        else {"X-Analyst-ID": header},
    )
    assert response.status_code == status
    assert response.headers["X-Request-ID"]
    assert f"status={status}" in private_logs.text
    if status == 413:
        assert f"analyst={pseudonymise(header)}" in private_logs.text
    else:
        assert "analyst=" not in private_logs.text
        assert "error_class=HTTPException" in private_logs.text
    for value in PRIVATE:
        assert value not in private_logs.text


def test_endpoint_uses_route_template(client_with, private_logs):
    response = client_with(FakeLLM([])).delete("/history/incident-123", headers=ANALYST_HEADERS)
    assert_request_log(
        private_logs, response, "/history/{incident_id}", 204, incident_id="incident-123"
    )


def test_unmatched_path_uses_raw_path(client_with, private_logs):
    response = client_with(FakeLLM([])).get("/unknown-path", headers=ANALYST_HEADERS)
    assert_request_log(private_logs, response, "/unknown-path", 404, "HTTPException")


def test_pseudonym_is_stable_and_keyed(monkeypatch):
    monkeypatch.setattr(settings, "log_pseudonym_key", "first-key")
    first = pseudonymise("analyst-1")
    assert first == pseudonymise("analyst-1")
    assert first == hmac.new(b"first-key", b"analyst-1", hashlib.sha256).hexdigest()[:16]
    assert re.fullmatch(r"[0-9a-f]{16}", first)
    monkeypatch.setattr(settings, "log_pseudonym_key", "second-key")
    assert first != pseudonymise("analyst-1")
    monkeypatch.setattr(settings, "log_pseudonym_key", "")
    random_key_result = pseudonymise("analyst-1")
    assert random_key_result == pseudonymise("analyst-1")
    assert random_key_result != first
    assert random_key_result != pseudonymise("analyst-2")


def test_format_fields_skips_none_and_quotes_whitespace():
    assert format_fields(status=200, missing=None, endpoint="/chat") == "status=200 endpoint=/chat"
    assert format_fields(note="two words") == 'note="two words"'
    assert format_fields(note="a\nstatus=500") == 'note="a\\nstatus=500"'
    assert format_fields(note='a "quote"') == 'note="a \\"quote\\""'
