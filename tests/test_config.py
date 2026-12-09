"""Hermetic configuration defaults and environment overrides."""

import os

import pytest
from pydantic import ValidationError

from app.config import Settings


@pytest.fixture(autouse=True)
def clear_soc_environment(monkeypatch):
    for name in os.environ:
        if name.startswith("SOC_"):
            monkeypatch.delenv(name)


def test_settings_defaults():
    settings = Settings(_env_file=None)
    assert settings.model_dump() == {
        "anthropic_api_key": "",
        "model": "claude-haiku-5-5",
        "max_request_bytes": 64 * 1024,
        "max_field_chars": 500,
        "max_alert_fields": 50,
        "max_chat_message_chars": 4000,
        "max_incident_id_chars": 64,
        "max_output_tokens": 1024,
        "max_analysis_text_chars": 1000,
        "max_list_items": 10,
        "max_history_messages": 20,
        "max_incidents_per_analyst": 50,
        "history_prompt_budget_chars": 24000,
        "max_answer_chars": 4000,
        "max_assessment_chars": 8000,
        "llm_effort": "low",
        "llm_timeout_seconds": 30.0,
        "llm_max_retries": 3,
        "llm_deadline_seconds": 60.0,
        "max_repair_attempts": 1,
        "retry_after_seconds": 10,
        "log_pseudonym_key": "",
    }


def test_effort_environment_override(monkeypatch):
    monkeypatch.setenv("SOC_LLM_EFFORT", "high")
    assert Settings(_env_file=None).llm_effort == "high"


def test_invalid_effort_is_rejected(monkeypatch):
    monkeypatch.setenv("SOC_LLM_EFFORT", "invalid")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)
