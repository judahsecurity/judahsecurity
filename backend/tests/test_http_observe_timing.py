"""observe_get times the server, not the TCP/TLS/proxy connection setup."""

import http.client
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.services.agent.scoped_assessment import http_observe


class _SlowHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        time.sleep(0.3)
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def server(monkeypatch):
    monkeypatch.delenv("AEGIS_ASSESSMENT_PROXY_URL", raising=False)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def test_elapsed_excludes_connection_setup(server, monkeypatch):
    original = http.client.HTTPConnection.connect

    def slow_connect(self):
        time.sleep(1.0)  # stands in for a slow TCP + proxy tunnel + TLS handshake
        original(self)

    monkeypatch.setattr(http.client.HTTPConnection, "connect", slow_connect)
    result = http_observe.observe_get(server + "/item?q=1", [server])
    assert result["status"] == 200
    assert 250 <= result["elapsed_ms"] < 900


def test_https_handler_keeps_its_tls_context():
    import ssl
    from urllib.request import HTTPSHandler, ProxyHandler

    context = ssl.create_default_context()
    timer = http_observe._ConnectTimer()
    handlers = http_observe._timed_handlers([ProxyHandler({}), HTTPSHandler(context=context)], timer)
    https = [h for h in handlers if isinstance(h, HTTPSHandler)]
    assert len(https) == 1 and https[0]._context is context
    assert any(isinstance(h, ProxyHandler) for h in handlers)
