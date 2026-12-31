"""Small loopback-only HTTP target used exclusively for CI DAST validation."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from html import escape
from urllib.parse import parse_qs, urlsplit


class DastTestHandler(BaseHTTPRequestHandler):
    server_version = "DastTestApp"
    sys_version = ""

    def _send(self, status: int, body: str) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler interface
        request = urlsplit(self.path)
        if request.path == "/health":
            self._send(200, "<!doctype html><title>Healthy</title><p>ok</p>")
            return
        if request.path == "/":
            self._send(
                200,
                '<!doctype html><html><head><title>DAST Test App</title></head>'
                '<body><h1>Isolated DAST test target</h1>'
                '<a href="/search?q=security">Search example</a></body></html>',
            )
            return
        if request.path == "/search":
            query = parse_qs(request.query).get("q", [""])[0]
            safe_query = escape(query, quote=True)
            self._send(
                200,
                '<!doctype html><html><head><title>Search</title></head>'
                f'<body><h1>Search results</h1><p>{safe_query}</p></body></html>',
            )
            return
        self._send(404, "<!doctype html><title>Not found</title><p>Not found</p>")

    def log_message(self, _format: str, *_args: object) -> None:
        return


def make_server(host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    """Create a server bound to loopback by default; never expose publicly."""
    return ThreadingHTTPServer((host, port), DastTestHandler)


if __name__ == "__main__":
    server = make_server()
    print(f"Isolated DAST test app listening on http://127.0.0.1:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
