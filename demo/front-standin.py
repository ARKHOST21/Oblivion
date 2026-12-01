#!/usr/bin/env python3
"""
Front-server stand-in for the oblivion dry run.

Implements the semantics of deploy/nginx.conf.example 1:1:
  - UA map: known robots.txt violators -> oblivion
  - cookie map: signed obv_trap (and no signed obv_pardon) -> oblivion
  - /t/* -> oblivion
  - everyone else -> origin, with the invisible honeypot injected
    into HTML (nginx sub_filter equivalent)

The real nginx does this in ~10 lines of config; this Python exists only
because nginx isn't installed on this machine. Differences from nginx:
GET/HEAD only, and chunked streaming is passed through as buffered
responses (the demo runs oblivion with --no-stream for this reason).
"""
import http.client
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OBLIVION = ("127.0.0.1", 8991)
ORIGIN = ("127.0.0.1", 8090)

# the exact div from the nginx sub_filter line
HONEYPOT = (
    '<div style="position:fixed;left:-9000px;top:-9000px" aria-hidden="true">'
    '<a tabindex="-1" href="/t/ab12cd34ef56">site index</a> '
    '<a tabindex="-1" href="/t/987654fedcba">data export</a></div></body>'
)
BAD_UA = re.compile(r"bytespider|omgilibot|dataforseo", re.I)
HOP = {"host", "connection", "accept-encoding", "transfer-encoding", "content-length"}


class Front(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass  # access_log off

    # --- nginx: map $http_user_agent + map "$cookie_obv_trap:$cookie_obv_pardon"
    def is_lost(self):
        if BAD_UA.search(self.headers.get("User-Agent", "")):
            return True
        trap = pardon = False
        for c in self.headers.get_all("Cookie", []):
            if re.search(r"(?:^|;\s*)obv_trap=v1\.", c):
                trap = True
            if re.search(r"(?:^|;\s*)obv_pardon=v1\.", c):
                pardon = True
        return trap and not pardon

    # --- nginx: proxy_pass
    def proxy(self, target, inject=False):
        try:
            conn = http.client.HTTPConnection(*target, timeout=30)
            headers = {
                k: v for k, v in self.headers.items() if k.lower() not in HOP
            }
            headers["Host"] = self.headers.get("Host", "localhost")
            headers["X-Forwarded-For"] = self.client_address[0]
            if inject:
                headers["Accept-Encoding"] = "identity"  # sub_filter needs plain bodies
            length = int(self.headers.get("Content-Length", 0) or 0)
            body = self.rfile.read(length) if length else None
            conn.request(self.command, self.path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            status = resp.status
            resp_headers = list(resp.getheaders())
            conn.close()
        except Exception as e:
            self.send_error(502, f"upstream unreachable: {e}")
            return

        # --- nginx: sub_filter '</body>' '<honeypot></body>'
        if inject:
            ctype = next((v for k, v in resp_headers if k.lower() == "content-type"), "")
            if "text/html" in ctype.lower() and len(data) < 8 << 20:
                low = data.lower()
                i = low.rfind(b"</body>")  # last </body>, as oblivion does
                honeypot = HONEYPOT.encode()
                data = data[:i] + honeypot + data[i + 7:] if i >= 0 else data + honeypot

        self.send_response_only(status)
        sent_ctype = False
        for k, v in resp_headers:
            if k.lower() in ("connection", "transfer-encoding", "content-length"):
                continue
            if k.lower() == "content-type":
                sent_ctype = True
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        if not sent_ctype and data:
            self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Connection", "close")
        self.close_connection = True
        self.end_headers()
        if data and self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith("/t/"):
            self.proxy(OBLIVION)
        elif self.is_lost():
            self.proxy(OBLIVION)
        else:
            self.proxy(ORIGIN, inject=True)

    do_HEAD = do_GET


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8081), Front).serve_forever()
