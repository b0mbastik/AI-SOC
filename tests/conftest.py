"""Shared fixtures for API tests."""

from collections.abc import Callable, Iterator

import pytest
from fastapi.testclient import TestClient

from app.llm.base import LLMClient
from app.main import app, get_llm

ANALYST_HEADERS = {"X-Analyst-ID": "analyst-1"}


@pytest.fixture
def client_with() -> Iterator[Callable[[LLMClient], TestClient]]:
    """Build a TestClient whose LLM dependency is the given client."""

    def _make(llm: LLMClient) -> TestClient:
        app.dependency_overrides[get_llm] = lambda: llm
        return TestClient(app, raise_server_exceptions=False)

    yield _make
    app.dependency_overrides.clear()
