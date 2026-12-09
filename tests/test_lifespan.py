"""Offline checks for the application's shared model client lifecycle."""

import logging

import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from app.config import settings
from app.llm.anthropic import AnthropicLLM
from app.main import app, get_llm
from tests.conftest import ANALYST_HEADERS
from tests.test_schemas import ENTRA_ALERT


@pytest.fixture(autouse=True)
def clean_app_state():
    app.dependency_overrides.clear()
    if hasattr(app.state, "llm"):
        del app.state.llm
    yield
    app.dependency_overrides.clear()
    if hasattr(app.state, "llm"):
        del app.state.llm


def test_lifespan_creates_one_client_and_closes_it(monkeypatch):
    monkeypatch.setattr(settings, "anthropic_api_key", "dummy-offline-value")
    created = []
    closed = []
    original_factory = AnthropicLLM.from_settings
    original_close = AnthropicLLM.aclose

    def from_settings(cls):
        llm = original_factory()
        created.append(llm)
        return llm

    async def aclose(self):
        closed.append(self)
        await original_close(self)

    monkeypatch.setattr(AnthropicLLM, "from_settings", classmethod(from_settings))
    monkeypatch.setattr(AnthropicLLM, "aclose", aclose)

    with TestClient(app):
        llm = app.state.llm
        assert isinstance(llm, AnthropicLLM)
        request = Request({"type": "http", "app": app})
        assert get_llm(request) is llm
        assert get_llm(request) is llm
        assert created == [llm]
        assert closed == []

    assert closed == [llm]
    assert llm.client.is_closed()
    assert getattr(app.state, "llm", None) is None


@pytest.mark.parametrize("state_is_none", [False, True], ids=["missing", "none"])
def test_without_lifespan_analyse_returns_generic_503(state_is_none):
    if state_is_none:
        app.state.llm = None
    client = TestClient(app, raise_server_exceptions=False)
    try:
        response = client.post("/analyse", headers=ANALYST_HEADERS, json=ENTRA_ALERT)
    finally:
        client.close()

    assert response.status_code == 503
    assert response.json() == {"detail": "The analysis model is not configured"}
    assert "key" not in response.json()["detail"].lower()


def test_client_construction_failure_still_allows_startup(monkeypatch, caplog):
    def from_settings(cls):
        raise ValueError("private key and credentials must never be logged")

    monkeypatch.setattr(AnthropicLLM, "from_settings", classmethod(from_settings))
    with caplog.at_level(logging.WARNING, logger="app.main"), TestClient(app) as client:
        assert app.state.llm is None
        response = client.post("/analyse", headers=ANALYST_HEADERS, json=ENTRA_ALERT)

    assert response.status_code == 503
    assert response.json() == {"detail": "The analysis model is not configured"}
    assert getattr(app.state, "llm", None) is None
    records = [record for record in caplog.records if record.name == "app.main"]
    assert len(records) == 1
    assert records[0].levelno == logging.WARNING
    assert records[0].getMessage() == "ValueError"
    assert records[0].exc_info is None
