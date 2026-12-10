import socket

import httpx
import pytest


def test_external_socket_is_rejected() -> None:
    with pytest.raises(AssertionError, match="Network access is disabled"):
        socket.socket().connect(("192.0.2.1", 443))


def test_httpx_send_is_rejected() -> None:
    with pytest.raises(AssertionError, match="Network access is disabled"):
        httpx.Client().send(httpx.Request("GET", "https://example.invalid"))
