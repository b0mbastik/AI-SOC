"""Tests for POST /analyse."""

import asyncio
import json
import re
import time

import httpx
import pytest

from app.config import settings
from app.llm.base import (
    LLMError,
    LLMOutputTruncatedError,
    LLMRateLimitError,
    LLMRefusalError,
    LLMTimeoutError,
)
from app.llm.fake import FakeLLM
from app.main import app, get_llm
from app.prompts import render_alert
from app.schemas import SecurityAlert
from tests.conftest import ANALYST_HEADERS
from tests.test_schemas import ENTRA_ALERT, GOOD_ANALYSIS

GOOD_JSON = json.dumps(GOOD_ANALYSIS)
INCIDENT_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


# ---------- Happy path ----------


def test_analyse_returns_incident_id_and_analysis(client_with):
    client = client_with(FakeLLM([GOOD_JSON]))
    response = client.post("/analyse", json=ENTRA_ALERT, headers=ANALYST_HEADERS)

    assert response.status_code == 200
    body = response.json()
    assert INCIDENT_ID.match(body["incident_id"])
    assert body["analysis"] == GOOD_ANALYSIS


def test_each_analysis_gets_a_new_incident_id(client_with):
    client = client_with(FakeLLM([GOOD_JSON, GOOD_JSON]))
    first = client.post("/analyse", json=ENTRA_ALERT, headers=ANALYST_HEADERS).json()
    second = client.post("/analyse", json=ENTRA_ALERT, headers=ANALYST_HEADERS).json()
    assert first["incident_id"] != second["incident_id"]


def test_client_cannot_choose_the_incident_id(client_with):
    client = client_with(FakeLLM([GOOD_JSON]))
    payload = {**ENTRA_ALERT, "incident_id": "chosen-by-client"}
    response = client.post("/analyse", json=payload, headers=ANALYST_HEADERS)
    assert response.status_code == 200
    assert response.json()["incident_id"] != "chosen-by-client"


def test_model_receives_the_rendered_alert(client_with):
    fake = FakeLLM([GOOD_JSON])
    client_with(fake).post("/analyse", json=ENTRA_ALERT, headers=ANALYST_HEADERS)
    assert len(fake.calls) == 1
    _, messages = fake.calls[0]
    assert messages[0]["content"] == render_alert(SecurityAlert.model_validate(ENTRA_ALERT))


# ---------- Analyst identity ----------


@pytest.mark.parametrize(
    "headers",
    [{}, {"X-Analyst-ID": ""}, {"X-Analyst-ID": "../admin"}, {"X-Analyst-ID": "a" * 65}],
)
def test_missing_or_malformed_analyst_id_is_401(client_with, headers):
    fake = FakeLLM([GOOD_JSON])
    response = client_with(fake).post("/analyse", json=ENTRA_ALERT, headers=headers)
    assert response.status_code == 401
    assert fake.calls == []


# ---------- Input validation ----------


def test_invalid_alert_is_422_and_model_is_not_called(client_with):
    fake = FakeLLM([GOOD_JSON])
    payload = {k: v for k, v in ENTRA_ALERT.items() if k != "source"}
    response = client_with(fake).post("/analyse", json=payload, headers=ANALYST_HEADERS)
    assert response.status_code == 422
    assert fake.calls == []


def test_validation_error_does_not_echo_the_input(client_with):
    marker = "INJECTED-" + "A" * settings.max_field_chars
    payload = {**ENTRA_ALERT, "event": marker}
    response = client_with(FakeLLM([])).post("/analyse", json=payload, headers=ANALYST_HEADERS)
    assert response.status_code == 422
    assert "detail" in response.json()
    assert "INJECTED-" not in response.text


def test_oversized_body_is_413_before_parsing(client_with):
    fake = FakeLLM([GOOD_JSON])
    body = b'{"source": "x", "event": "' + b"A" * settings.max_request_bytes + b'"}'
    response = client_with(fake).post(
        "/analyse",
        content=body,
        headers={**ANALYST_HEADERS, "Content-Type": "application/json"},
    )
    assert response.status_code == 413
    assert fake.calls == []


# ---------- Upstream failures ----------


@pytest.mark.parametrize(
    ("scripted", "status"),
    [
        ([LLMTimeoutError("upstream timed out sk-secret-1")], 504),
        ([LLMRateLimitError("429 from provider sk-secret-1")], 503),
        ([LLMError("provider exploded sk-secret-1")], 502),
        (["not json sk-secret-1"] * (1 + settings.max_repair_attempts), 502),
    ],
    ids=["timeout", "rate-limit", "provider-error", "invalid-output"],
)
def test_upstream_failures_map_to_clean_errors(client_with, scripted, status):
    response = client_with(FakeLLM(scripted)).post(
        "/analyse", json=ENTRA_ALERT, headers=ANALYST_HEADERS
    )
    assert response.status_code == status
    assert isinstance(response.json()["detail"], str)
    assert "sk-secret-1" not in response.text


def test_rate_limit_tells_the_client_when_to_retry(client_with):
    response = client_with(FakeLLM([LLMRateLimitError("429")])).post(
        "/analyse", json=ENTRA_ALERT, headers=ANALYST_HEADERS
    )
    assert response.status_code == 503
    assert int(response.headers["Retry-After"]) > 0


def test_model_refusal_is_502_with_generic_detail(client_with):
    fake = FakeLLM([LLMRefusalError("private refusal details")])
    response = client_with(fake).post("/analyse", json=ENTRA_ALERT, headers=ANALYST_HEADERS)
    assert response.status_code == 502
    assert response.json() == {"detail": "The analysis model declined to answer"}
    assert len(fake.calls) == 1


def test_repeated_truncation_is_502_with_invalid_response_detail(client_with):
    attempts = 1 + settings.max_repair_attempts
    fake = FakeLLM([LLMOutputTruncatedError("private truncation details")] * attempts)
    response = client_with(fake).post("/analyse", json=ENTRA_ALERT, headers=ANALYST_HEADERS)
    assert response.status_code == 502
    assert response.json() == {"detail": "The analysis model returned an invalid response"}
    assert len(fake.calls) == attempts


def test_unhandled_truncation_maps_to_invalid_response(client_with, monkeypatch):
    async def truncated_analysis(llm, alert):
        raise LLMOutputTruncatedError("private truncation details")

    monkeypatch.setattr("app.main.analyse_alert", truncated_analysis)
    response = client_with(FakeLLM([])).post("/analyse", json=ENTRA_ALERT, headers=ANALYST_HEADERS)
    assert response.status_code == 502
    assert response.json() == {"detail": "The analysis model returned an invalid response"}


def test_unexpected_errors_are_500_without_internals(client_with):
    response = client_with(FakeLLM([RuntimeError("db password is hunter2")])).post(
        "/analyse", json=ENTRA_ALERT, headers=ANALYST_HEADERS
    )
    assert response.status_code == 500
    assert "hunter2" not in response.text


# ---------- Concurrency ----------


class SlowLLM(FakeLLM):
    """Each call takes DELAY seconds, like a real model round-trip."""

    DELAY = 0.2

    async def complete(self, system, messages):
        await asyncio.sleep(self.DELAY)
        return await super().complete(system, messages)


async def test_concurrent_requests_do_not_block_each_other():
    n = 10
    app.dependency_overrides[get_llm] = lambda: SlowLLM([GOOD_JSON] * n)
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            started = time.perf_counter()
            responses = await asyncio.gather(
                *[
                    client.post("/analyse", json=ENTRA_ALERT, headers=ANALYST_HEADERS)
                    for _ in range(n)
                ]
            )
            elapsed = time.perf_counter() - started
    finally:
        app.dependency_overrides.clear()

    assert all(r.status_code == 200 for r in responses)
    assert len({r.json()["incident_id"] for r in responses}) == n
    # Sequential would take n * DELAY = 2.0s.
    assert elapsed < SlowLLM.DELAY * n / 2
