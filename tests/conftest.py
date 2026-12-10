import ipaddress
import socket
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import httpx
import pytest

_real_connect = socket.socket.connect
_real_send = httpx.Client.send


def _refuse_connection(*args: Any, **kwargs: Any) -> None:
    raise AssertionError("Network access is disabled in tests")


@pytest.fixture(autouse=True)
def block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket.socket, "connect", _refuse_connection)
    monkeypatch.setattr(httpx.Client, "send", _refuse_connection)


@pytest.fixture
def loopback_only(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Named loopback-provider tests opt into exactly one local address family."""

    def guarded_connect(sock: socket.socket, address: Any) -> None:
        if not isinstance(address, tuple) or not ipaddress.ip_address(address[0]).is_loopback:
            raise AssertionError("Test traffic must use a numeric loopback address")
        _real_connect(sock, address)

    def guarded_send(client: httpx.Client, request: httpx.Request, **kwargs: Any) -> httpx.Response:
        if not request.url.host or not ipaddress.ip_address(request.url.host).is_loopback:
            raise AssertionError("Provider tests must use a numeric loopback address")
        return _real_send(client, request, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(httpx.Client, "send", guarded_send)
    yield
