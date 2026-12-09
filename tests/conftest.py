"""Shared fixtures for API tests."""

import socket
from collections.abc import Callable, Iterator
from ipaddress import ip_address

import pytest
from fastapi.testclient import TestClient

from app.llm.base import LLMClient
from app.main import app, get_llm, get_store
from app.store import InMemoryIncidentStore

ANALYST_HEADERS = {"X-Analyst-ID": "analyst-1"}


@pytest.fixture(autouse=True)
def disable_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Allow only loopback and Unix socket connections in tests."""
    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex
    original_create_connection = socket.create_connection

    def check_address(address):
        host = address[0]
        if host == "localhost":
            return
        try:
            if ip_address(host).is_loopback:
                return
        except ValueError:
            pass
        raise RuntimeError("Network access is disabled in tests")

    def connect(sock, address):
        if sock.family != socket.AF_UNIX:
            check_address(address)
        return original_connect(sock, address)

    def connect_ex(sock, address):
        if sock.family != socket.AF_UNIX:
            check_address(address)
        return original_connect_ex(sock, address)

    def create_connection(address, *args, **kwargs):
        check_address(address)
        return original_create_connection(address, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket, "create_connection", create_connection)


@pytest.fixture
def store() -> InMemoryIncidentStore:
    return InMemoryIncidentStore()


@pytest.fixture
def client_with(store: InMemoryIncidentStore) -> Iterator[Callable[[LLMClient], TestClient]]:
    """Build a TestClient with the given LLM and this test's isolated store."""

    def _make(llm: LLMClient) -> TestClient:
        app.dependency_overrides[get_llm] = lambda: llm
        app.dependency_overrides[get_store] = lambda: store
        return TestClient(app, raise_server_exceptions=False)

    yield _make
    app.dependency_overrides.clear()
