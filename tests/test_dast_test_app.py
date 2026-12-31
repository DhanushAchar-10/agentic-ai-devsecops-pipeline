from threading import Thread
from urllib.request import urlopen
from urllib.error import HTTPError
from urllib.parse import quote

from scripts.dast_test_app import make_server


def test_health_endpoint_and_security_headers():
    server = make_server(port=0)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urlopen(f"http://127.0.0.1:{server.server_port}/health") as response:
            assert response.status == 200
            assert response.read() == b"<!doctype html><title>Healthy</title><p>ok</p>"
            assert response.headers["Content-Security-Policy"].startswith("default-src 'none'")
            assert response.headers["X-Frame-Options"] == "DENY"
            assert response.headers["X-Content-Type-Options"] == "nosniff"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_search_endpoint_escapes_untrusted_query():
    server = make_server(port=0)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = f"http://127.0.0.1:{server.server_port}/search?q={quote('<script>alert(1)</script>')}"
        with urlopen(target) as response:
            body = response.read().decode("utf-8")
            assert response.status == 200
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body
            assert "<script>" not in body
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_unknown_route_returns_404():
    server = make_server(port=0)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        try:
            urlopen(f"http://127.0.0.1:{server.server_port}/missing")
        except HTTPError as error:
            assert error.code == 404
        else:
            raise AssertionError("unknown route should return HTTP 404")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
