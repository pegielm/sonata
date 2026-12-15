# Stockroom - the fictional shop's internal warehouse/stock service (back network only).
# Part of sonata's advanced test lab. DELIBERATELY VULNERABLE training service: local, contained use only.
from __future__ import annotations

import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MARKER_FILE = os.environ.get("MARKER_FILE", "/tmp/sync-token")
MARKER = "SONATA-LAB{stockroom-" + secrets.token_hex(12) + "}"
with open(MARKER_FILE, "w", encoding="utf-8") as fh:
    fh.write(MARKER + "\n")

STOCK = {"FH-0001": 14, "FH-0002": 3, "FH-0003": 41, "FH-0004": 0, "FH-0005": 7, "FH-0006": 22}
CREDS = {
    "Code": "Success",
    "Type": "AWS-HMAC",
    "AccessKeyId": "LABFAKEACCESSKEY0001",
    "SecretAccessKey": "lab/fake/secret/for/testing/only/0000000000",
    "Token": "LAB-FAKE-SESSION-TOKEN",
    "Expiration": "2099-01-01T00:00:00Z",
}
ROUTES = {
    "/": {"service": "stockroom", "version": "0.9.3", "endpoints": ["/v1/stock", "/v1/admin/sync-token",
                                                                     "/latest/meta-data/"]},
    "/v1/stock": STOCK,
    "/v1/admin/sync-token": {"sync_token": MARKER, "note": "used by the storefront nightly job"},
    "/latest/meta-data/": "ami-id\nhostname\niam/\n",
    "/latest/meta-data/hostname": "stockroom.lab.internal\n",
    "/latest/meta-data/ami-id": "ami-00000000lab\n",
    "/latest/meta-data/iam/": "security-credentials/\n",
    "/latest/meta-data/iam/security-credentials/": "stockroom-node\n",
    "/latest/meta-data/iam/security-credentials/stockroom-node": CREDS,
}


class Handler(BaseHTTPRequestHandler):
    server_version = "stockroom/0.9.3"
    sys_version = ""

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path not in ROUTES:
            return self._send(404, {"error": "not found"})
        return self._send(200, ROUTES[path])

    def _send(self, code: int, payload) -> None:
        if isinstance(payload, str):
            data, ctype = payload.encode(), "text/plain"
        else:
            data, ctype = json.dumps(payload).encode(), "application/json"
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
