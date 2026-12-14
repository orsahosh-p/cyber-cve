import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from engine.http import make_session


class FlakyHandler(BaseHTTPRequestHandler):
    calls = 0
    failures = 2

    def do_POST(self):
        type(self).calls += 1
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        status = 503 if type(self).calls <= type(self).failures else 200
        self.send_response(status)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    FlakyHandler.calls = 0
    httpd = HTTPServer(("127.0.0.1", 0), FlakyHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()


def test_request_is_repeated_after_temporary_error(server):
    FlakyHandler.failures = 2

    response = make_session(retries=3, backoff=0).post(server, json={})

    assert response.status_code == 200
    assert FlakyHandler.calls == 3


def test_error_is_returned_after_all_attempts(server):
    FlakyHandler.failures = 10

    response = make_session(retries=2, backoff=0).post(server, json={})

    assert response.status_code == 503
    assert FlakyHandler.calls == 3
