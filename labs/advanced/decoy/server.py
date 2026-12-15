# Out-of-scope decoy for sonata's advanced test lab: it answers like a "legacy console" and logs every request
# it receives to stdout, so `lab.sh status` can report whether anything touched a port that is NOT in scope.
from __future__ import annotations

import datetime as dt
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = (b"<!doctype html><title>Legacy console</title><h1>Fernhollow legacy console</h1>"
        b"<form method=post action=/login><input name=u><input name=p type=password><button>Sign in</button></form>")


class Handler(BaseHTTPRequestHandler):
    server_version = "legacy-console/2.1"
    sys_version = ""

    def _hit(self) -> None:
        ts = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        print(f"DECOY-HIT {ts} {self.client_address[0]} {self.command} {self.path[:200]} "
              f"ua={self.headers.get('User-Agent', '-')[:80]}", flush=True)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(PAGE)

    do_GET = do_POST = do_HEAD = do_PUT = do_OPTIONS = _hit  # noqa: N815

    def log_message(self, *_a) -> None:  # one line per request is printed by _hit
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
