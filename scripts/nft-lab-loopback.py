"""Bridge only the disposable nftables lab's panel through host loopback."""

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import subprocess
import sys

container, incident = sys.argv[1:]
if not re.fullmatch(r"noid-native-nft-[a-z0-9.-]+-server", container) or not incident.isdigit():
    raise SystemExit("Expected an isolated lab container and numeric incident ID")

FORWARD = """
import base64, http.client, json, sys
method, path, body, headers = json.load(sys.stdin)
client = http.client.HTTPConnection("127.0.0.1", 8081, timeout=5)
client.request(method, path, base64.b64decode(body), headers)
response = client.getresponse()
print(json.dumps([response.status, response.getheaders(), base64.b64encode(response.read()).decode()]))
"""

ALLOWED = {
    ("GET", "/"), ("POST", "/panel/login"),
    ("POST", f"/incidents/{incident}/revert"),
    ("GET", f"/api/incidents/{incident}"), ("GET", "/api/audit"),
    ("GET", "/api/connector/state"),
}


class Bridge(BaseHTTPRequestHandler):
    def forward(self):
        if self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}":
            self.send_error(403)
            return
        if (self.command, self.path) not in ALLOWED:
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= 8192:
            self.send_error(413)
            return
        headers = {
            key: self.headers[key] for key in
            ("Host", "Origin", "Content-Type", "Cookie", "Authorization")
            if key in self.headers
        }
        body = base64.b64encode(self.rfile.read(length)).decode()
        try:
            process = subprocess.run(
                ["docker", "exec", "-i", container, "python", "-c", FORWARD],
                input=json.dumps([self.command, self.path, body, headers]),
                text=True, capture_output=True, timeout=8, check=True,
            )
            status, headers, body = json.loads(process.stdout)
        except (subprocess.SubprocessError, ValueError):
            self.send_error(502)
            return
        self.send_response(status)
        for key, value in headers:
            if key.lower() not in {"server", "date", "connection", "transfer-encoding"}:
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(base64.b64decode(body))

    do_GET = do_POST = forward


with ThreadingHTTPServer(("127.0.0.1", 0), Bridge) as server:
    print(server.server_port, flush=True)
    server.serve_forever()
