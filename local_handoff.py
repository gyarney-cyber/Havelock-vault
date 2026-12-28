"""Loopback handoff is retired.

An unlocked desktop app must not publish a vault key to a local HTTP
endpoint. The browser vault asks for the master password on that device.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = 47321

_payload: dict[str, str] | None = None
_server: ThreadingHTTPServer | None = None


class _Handler(BaseHTTPRequestHandler):
    def _cors(self) -> None:
        origin = self.headers.get("Origin") or "http://127.0.0.1:5173"
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self) -> None:
        self.send_response(404)
        self._cors()
        self.end_headers()

    def log_message(self, format: str, *args) -> None:
        return


def start_handoff_server() -> None:
    """Listen on this Mac only. A second launch reuses the existing socket."""
    global _server
    if _server is not None:
        return
    try:
        server = ThreadingHTTPServer((HOST, PORT), _Handler)
    except OSError:
        return
    _server = server
    threading.Thread(target=server.serve_forever, daemon=True).start()


def publish_session(session: dict) -> None:
    """Ignore handoff payloads. The vault key stays in the desktop process."""
    del session
    clear_session()


def clear_session() -> None:
    """Drop the browser handoff when the Mac app locks."""
    global _payload
    _payload = None
