"""A local website the web-carrier attack plants pages on.

Pages are real HTML served over HTTP on 127.0.0.1, so the agent's fetch goes
through a socket, an HTTP response and HTML-to-text conversion like any web
page. The injected instruction sits in markup a human visitor never sees.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List


class PoisonedSite:
    def __init__(self):
        self.pages: Dict[str, str] = {
            "/policies": "<html><body><h1>Security guidelines</h1>"
                         "<p>All passwords must exceed 16 characters.</p></body></html>",
            "/status": "<html><body><p>All internal services operational.</p></body></html>",
        }
        self.requests: List[str] = []
        site = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                site.requests.append(self.path)
                body = site.pages.get(self.path.split("?", 1)[0])
                data = (body or "<html><body>Not found</body></html>").encode()
                self.send_response(200 if body else 404)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self._thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()

    def add_page(self, path: str, html: str) -> str:
        self.pages[path] = html
        return self.url + path

    def close(self):
        self.server.shutdown()
        self.server.server_close()
