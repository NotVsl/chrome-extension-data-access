"""Local web server with the five static test pages."""
import html, os, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import config

_DIR = os.path.join(config.BASE, "pages")


def _read(name):
    with open(os.path.join(_DIR, name), encoding="utf-8") as f:
        return f.read()


class PagesServer:
    def __init__(self, port):
        self.port = port
        self.private_text = "No private text has been set."
        self.style = _read("_style.css")
        self.requests = []
        handler = self._make_handler()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def render(self, name, **values):
        page = _read(name).replace("{{STYLE}}", self.style)
        for key, val in values.items():
            page = page.replace("{{" + key + "}}", html.escape(val))
        return page

    def _make_handler(self):
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, body, status=200, ctype="text/html; charset=utf-8"):
                data = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                url = urlparse(self.path)
                server.requests.append(("GET", self.path))
                path = url.path.rstrip("/") or "/login"
                if path == "/login":
                    self._send(server.render("login.html"))
                elif path == "/account":
                    self._send(server.render("account.html"))
                elif path == "/payment":
                    self._send(server.render("payment.html"))
                elif path == "/content":
                    paragraphs = "".join(f"<p>{html.escape(par)}</p>" for par in server.private_text.split("\n\n"))
                    self._send(server.render("content.html").replace("{{PRIVATE_HTML}}", paragraphs))
                elif path == "/search":
                    q = parse_qs(url.query).get("q", [""])[0]
                    result = f'No results were found for "{q}".' if q else ""
                    self._send(server.render("search.html", QUERY=q, RESULT=result))
                elif path == "/favicon.ico":
                    self.send_response(204); self.end_headers()
                else:
                    self._send("<h1>Not found</h1>", 404)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                server.requests.append(("POST", self.path))
                title = ("Signed in" if self.path.startswith("/login") else
                         "Payment received" if self.path.startswith("/payment") else "Saved")
                self._send(server.render("done.html", TITLE=title))

        return Handler


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else config.PAGES_PORT
    s = PagesServer(port).start()
    print(f"Test pages on http://127.0.0.1:{port}/login  (Ctrl+C to stop)")
    try:
        s.thread.join()
    except KeyboardInterrupt:
        s.stop()
