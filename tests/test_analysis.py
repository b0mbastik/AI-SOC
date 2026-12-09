"""Tests for analyse_alert: structured output with repair."""

import json

import pytest

from app.analysis import AnalysisError, analyse_alert
from app.config import settings
from app.llm.base import (
    LLMError,
    LLMOutputTruncatedError,
    LLMRateLimitError,
    LLMRefusalError,
    LLMTimeoutError,
)
from app.llm.fake import FakeLLM
from app.prompts import SYSTEM_PROMPT, render_alert
from app.schemas import IncidentAnalysis, SecurityAlert, Severity
from tests.test_schemas import ENTRA_ALERT, GOOD_ANALYSIS

GOOD_JSON = json.dumps(GOOD_ANALYSIS)
ALERT = SecurityAlert.model_validate(ENTRA_ALERT)


async def test_valid_response_is_parsed():
    fake = FakeLLM([GOOD_JSON])
    result = await analyse_alert(fake, ALERT)
    assert isinstance(result, IncidentAnalysis)
    assert result.severity is Severity.HIGH
    assert len(fake.calls) == 1


async def test_uses_system_prompt_and_rendered_alert():
    fake = FakeLLM([GOOD_JSON])
    await analyse_alert(fake, ALERT)
    system, messages = fake.calls[0]
    assert system == SYSTEM_PROMPT
    assert messages == [{"role": "user", "content": render_alert(ALERT)}]


@pytest.mark.parametrize(
    "wrapped",
    [
        f"```json\n{GOOD_JSON}\n```",
        f"```\n{GOOD_JSON}\n```",
        f"\n\n  {GOOD_JSON}  \n",
    ],
)
async def test_markdown_fences_and_whitespace_are_tolerated(wrapped):
    fake = FakeLLM([wrapped])
    result = await analyse_alert(fake, ALERT)
    assert result.severity is Severity.HIGH
    assert len(fake.calls) == 1  # no repair round-trip needed


@pytest.mark.parametrize(
    "bad",
    [
        "Sure! Here is my analysis: it looks bad.",  # not JSON
        json.dumps({**GOOD_ANALYSIS, "severity": "SEVERE"}),  # JSON, wrong schema
        json.dumps({k: v for k, v in GOOD_ANALYSIS.items() if k != "summary"}),  # missing field
    ],
)
async def test_invalid_output_is_repaired(bad):
    fake = FakeLLM([bad, GOOD_JSON])
    result = await analyse_alert(fake, ALERT)
    assert result.severity is Severity.HIGH
    assert len(fake.calls) == 2

    _, repair_messages = fake.calls[1]
    assert [m["role"] for m in repair_messages] == ["user", "assistant", "user"]
    assert repair_messages[0]["content"] == render_alert(ALERT)
    assert repair_messages[1]["content"] == bad


async def test_repair_explains_invalid_severity_without_quoting_unknown_fields():
    bad = json.dumps({**GOOD_ANALYSIS, "severity": "SEVERE", "private_field_name": True})
    fake = FakeLLM([bad, GOOD_JSON])

    await analyse_alert(fake, ALERT)

    feedback = fake.calls[1][1][-1]["content"]
    assert "severity" in feedback
    assert all(severity.value in feedback for severity in Severity)
    assert "Remove fields" in feedback
    assert "SEVERE" not in feedback
    assert "private_field_name" not in feedback


async def test_gives_up_after_max_repair_attempts():
    attempts = 1 + settings.max_repair_attempts
    fake = FakeLLM(["not json"] * attempts)
    with pytest.raises(AnalysisError):
        await analyse_alert(fake, ALERT)
    assert len(fake.calls) == attempts


async def test_error_does_not_leak_model_output():
    secret_looking = "not json, but contains employee@example.org and a token sk-live-123"
    fake = FakeLLM([secret_looking] * (1 + settings.max_repair_attempts))
    with pytest.raises(AnalysisError) as exc_info:
        await analyse_alert(fake, ALERT)
    assert "employee@example.org" not in str(exc_info.value)
    assert "sk-live-123" not in str(exc_info.value)


async def test_truncated_output_is_repaired_without_an_assistant_message():
    fake = FakeLLM([LLMOutputTruncatedError("private provider details"), GOOD_JSON])
    result = await analyse_alert(fake, ALERT)
    assert result.severity is Severity.HIGH
    assert len(fake.calls) == 2
    messages = fake.calls[1][1]
    assert [message["role"] for message in messages] == ["user", "user"]
    assert messages[0]["content"] == render_alert(ALERT)
    feedback = messages[1]["content"]
    assert "cut off" in feedback
    assert "complete JSON" in feedback
    assert "concisely" in feedback
    assert "private provider details" not in feedback


async def test_repeated_truncation_exhausts_repair_attempts():
    attempts = 1 + settings.max_repair_attempts
    fake = FakeLLM([LLMOutputTruncatedError("private provider details")] * attempts)
    with pytest.raises(AnalysisError) as exc_info:
        await analyse_alert(fake, ALERT)
    assert len(fake.calls) == attempts
    assert all(message["role"] == "user" for _, messages in fake.calls for message in messages)
    assert "private provider details" not in str(exc_info.value)


@pytest.mark.parametrize(
    "error",
    [
        LLMTimeoutError("slow"),
        LLMRateLimitError("429"),
        LLMError("failure"),
        LLMRefusalError("refused"),
    ],
)
async def test_transport_errors_propagate_without_repair(error):
    fake = FakeLLM([error, GOOD_JSON])
    with pytest.raises(type(error)):
        await analyse_alert(fake, ALERT)
    assert len(fake.calls) == 1
