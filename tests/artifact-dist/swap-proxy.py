#!/usr/bin/env python3
"""A sequential HTTP forward proxy with one hook, for apt in the distribution e2e.

swap-proxy.py <port> <log> <arm file> <hook command>

Forward absolute-form GET and HEAD requests in sequence, one origin connection per
request. Preserve the path and query, set Host from the URL and forward the client's
Range, If-*, Accept and User-Agent headers. Log "<METHOD> <url> <status>".

When armed, the first 200 response for a path ending in /Release triggers the swap.
Remove the arm file, run the hook and log "SWAP" before relaying the response.
The next request sees the new publication.
"""

import http.client
import http.server
import os
import subprocess
import sys
import urllib.parse

PORT, LOG, ARM, HOOK = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
FORWARDED = ("range", "if-range", "if-modified-since", "if-unmodified-since",
             "if-none-match", "if-match", "accept", "user-agent")
DROPPED = ("connection", "keep-alive", "transfer-encoding")


def log(line):
    with open(LOG, "a") as f:
        f.write(line + "\n")


class Proxy(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def forward(self, head):
        url = urllib.parse.urlsplit(self.path)
        if url.scheme != "http" or not url.netloc:
            self.send_error(400, "absolute-form http:// only")
            return
        path = url.path + ("?" + url.query if url.query else "")
        origin = http.client.HTTPConnection(url.netloc, timeout=60)
        headers = {k: v for k, v in self.headers.items() if k.lower() in FORWARDED}
        headers["Host"] = url.netloc
        headers["Connection"] = "close"
        origin.request(self.command, path, headers=headers)
        resp = origin.getresponse()
        body = b"" if head else resp.read()
        status = resp.status
        log(f"{self.command} {self.path} {status}")
        if status == 200 and url.path.endswith("/Release") and os.path.exists(ARM):
            os.remove(ARM)
            subprocess.run(HOOK, shell=True, check=True)
            log("SWAP")
        self.send_response(status, resp.reason)
        for k, v in resp.getheaders():
            if k.lower() not in DROPPED:
                self.send_header(k, v)
        self.send_header("Connection", "close")
        self.end_headers()
        if not head:
            self.wfile.write(body)
        origin.close()
        self.close_connection = True

    def do_GET(self):
        self.forward(False)

    def do_HEAD(self):
        self.forward(True)

    def log_message(self, *args):
        pass


http.server.HTTPServer(("127.0.0.1", PORT), Proxy).serve_forever()
