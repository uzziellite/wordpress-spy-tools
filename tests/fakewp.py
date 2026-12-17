"""A tiny fake WordPress site served on localhost, for end-to-end tests without the network."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

README = """=== Akismet ===
Stable tag: 5.3
Tested up to: 6.4

== Changelog ==

= 5.3.1 - 2024-01-31 =
* Fix things

= 5.3 =
* Older
"""

STYLE = """/*
Theme Name: Twenty Twenty-Four
Version: 1.2
*/
body {}
"""


@dataclass
class Site:
    prefix: str = ""  # subdirectory install, e.g. "/blog"
    content: str = "wp-content"
    plugins: dict[str, dict[str, str]] = field(default_factory=dict)  # slug -> files
    themes: dict[str, dict[str, str]] = field(default_factory=dict)
    soft404: bool = False  # answer 200 with the homepage for every unknown path
    forbid_dirs: bool = True  # existing folders answer 403 (no directory listing)
    homepage_refs: list[str] = field(default_factory=list)
    core_version: str = "6.4.2"


def make_handler(site: Site):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # keep test output quiet
            pass

        def _send(self, code: int, body: str = "", ctype: str = "text/html", headers=None):
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def homepage(self) -> str:
            refs = "\n".join(
                f'<link rel="stylesheet" href="{site.prefix}/{site.content}/{r}">'
                for r in site.homepage_refs
            )
            return (
                f'<html><head><meta name="generator" content="WordPress {site.core_version}">'
                f'<script src="{site.prefix}/wp-includes/js/jquery.min.js?ver={site.core_version}">'
                f"</script>{refs}</head><body>home {'x' * 500}</body></html>"
            )

        def do_GET(self):  # noqa: N802
            path = self.path.split("?", 1)[0]
            if not path.startswith(site.prefix + "/"):
                return self._send(404, "not found")
            rel = path[len(site.prefix) + 1 :]
            if rel == "":
                return self._send(
                    200,
                    self.homepage(),
                    headers={"Set-Cookie": "sess=1; Path=/", "Server": "nginx/1.18.0"},
                )
            if rel == "wp-json/":
                return self._send(
                    200, '{"namespaces":["wp/v2","akismet/v1","oembed/1.0"]}', "application/json"
                )
            for kind, items in (("plugins", site.plugins), ("themes", site.themes)):
                head = f"{site.content}/{kind}/"
                if rel.startswith(head):
                    slug, _, file = rel[len(head) :].partition("/")
                    if slug in items:
                        if file == "":
                            return self._send(403 if site.forbid_dirs else 200, "Forbidden")
                        if file in items[slug]:
                            return self._send(200, items[slug][file], "text/plain")
            if site.soft404:
                return self._send(200, self.homepage())
            return self._send(404, "<html>Page not found " + path + "</html>")

    return Handler


class FakeWordPress:
    def __init__(self, site: Site):
        self.site = site
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(site))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_port}{self.site.prefix}/"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
