"""Desktop handoff must not publish a vault key."""

from __future__ import annotations

from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from threading import Thread

from local_handoff import _Handler, clear_session, publish_session


def _serve() -> tuple[ThreadingHTTPServer, int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, int(server.server_address[1])


def test_handoff_never_returns_a_vault_key() -> None:
    server, port = _serve()
    publish_session(
        {
            "userId": "ada@example.com",
            "vaultKey": "dGVzdC12YXVsdC1rZXk=",
            "envelope": {"version": 1},
        }
    )
    try:
        connection = HTTPConnection("127.0.0.1", port, timeout=3)
        connection.request(
            "GET", "/session", headers={"Origin": "https://evil.example"}
        )
        response = connection.getresponse()
        body = response.read()
        connection.close()
    finally:
        clear_session()
        server.shutdown()
        server.server_close()

    assert response.status == 404
    assert b"dGVzdC12YXVsdC1rZXk=" not in body
    assert b"vaultKey" not in body
