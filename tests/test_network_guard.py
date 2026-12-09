"""The test suite must fail before opening external network connections."""

import socket

import httpx
import pytest


@pytest.mark.parametrize("method", ["connect", "connect_ex"])
@pytest.mark.parametrize(
    ("family", "host"),
    [(socket.AF_INET, "203.0.113.1"), (socket.AF_INET6, "2001:db8::1")],
)
def test_public_socket_connect_is_blocked(method, family, host):
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.1)
        with pytest.raises(RuntimeError, match="^Network access is disabled in tests$"):
            getattr(sock, method)((host, 443))


@pytest.mark.parametrize("host", ["example.com", "203.0.113.1"])
def test_create_connection_is_blocked_before_dns(monkeypatch, host):
    def unexpected_dns(*args, **kwargs):
        pytest.fail("The guard must reject external hosts before DNS resolution")

    monkeypatch.setattr(socket, "getaddrinfo", unexpected_dns)
    with pytest.raises(RuntimeError, match="^Network access is disabled in tests$"):
        socket.create_connection((host, 443))


def test_httpx_external_request_is_blocked():
    with httpx.Client(trust_env=False) as client:
        with pytest.raises(
            (RuntimeError, httpx.ConnectError), match="Network access is disabled in tests"
        ):
            client.get("https://api.anthropic.com")


@pytest.mark.parametrize("method", ["connect", "connect_ex", "create_connection"])
@pytest.mark.parametrize(
    ("family", "host"),
    [
        (socket.AF_INET, "127.0.0.1"),
        (socket.AF_INET, "127.0.0.2"),
        (socket.AF_INET, "localhost"),
        (socket.AF_INET6, "::1"),
    ],
)
def test_loopback_connect_is_allowed(method, family, host):
    """Port zero reaches the OS and fails there, rather than in the guard."""
    address = (host, 0)
    if method == "create_connection":
        with pytest.raises(OSError):
            socket.create_connection(address, timeout=0.1)
    else:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.1)
            if method == "connect_ex":
                assert sock.connect_ex(address) != 0
            else:
                with pytest.raises(OSError):
                    sock.connect(address)


@pytest.mark.parametrize("method", ["connect", "connect_ex"])
def test_unix_socket_connect_is_allowed(method, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        address = "missing.sock"
        if method == "connect_ex":
            assert sock.connect_ex(address) != 0
        else:
            with pytest.raises(OSError):
                sock.connect(address)
