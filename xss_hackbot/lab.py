"""Intentionally vulnerable local XSS lab for testing xss-hackbot itself.

Runs on 127.0.0.1 only. Mirrors our xsslab server and adds DOM (fragment,
postMessage), header and cookie reflection endpoints plus a WAF-sim endpoint.
"""
from __future__ import annotations

import html
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PAGE = """<!doctype html>
<html><head><title>xss-hackbot lab</title></head>
<body>
<h1>XSS lab — {mode}</h1>
<!-- comment context: {comment} -->
<p id="body">1. HTML body (unescaped): <b>{body}</b></p>
<p>2. Attribute double-quoted: <img alt="{attr_dq}" src=x></p>
<p>3. Attribute single-quoted: <img alt='{attr_sq}' src=x></p>
<p>4. JS string in inline script:
<script>var labName = "{js}"; console.log(labName);</script></p>
<p>5. URL context: <a href="{url}">link</a></p>
<p>6. Escaped body (control): <b>{escaped}</b></p>
<p>7. Event handler value: <div data-info="{evattr}">hover</div></p>
<p>8. Script block sink:
<script>if (window.__labRun) {{ window.__labRun(); }}</script>
<script>fetch("/api/lab?user=" + encodeURIComponent(labName || ""));</script></p>
<form action="/search" method="get">
  <input type="hidden" name="hidden_param_1" value="1">
  <input type="text" name="q" value="">
  <input type="submit" value="Search">
</form>
<a href="/page?x=1">page link</a>
<a href="/forms?y=2">forms link</a>
</body></html>"""

WAF_BLOCK_TOKENS = ("<script", "onerror", "onload", "alert(", "javascript:")

DOM_PAGE = """<!doctype html><html><body>
<h1>DOM fragment sink</h1><div id="out"></div>
<script>
window.addEventListener('load', function () {
  try {
    var h = decodeURIComponent(location.hash.slice(1));
    if (h) document.getElementById('out').innerHTML = h;
  } catch (e) {}
});
</script>
<!-- __COMMENT__ -->
</body></html>"""

PM_PAGE = """<!doctype html><html><body>
<h1>postMessage sink</h1><div id="pm"></div>
<script>
window.addEventListener('message', function (e) {
  try { document.getElementById('pm').innerHTML = String(e.data); } catch (err) {}
});
</script>
</body></html>"""

# URL-parser quirk redirect sink (cf. MushroomWasp's "toRelativeUrl" pattern):
#   new URL(value, origin).pathname.startsWith("//") ? undefined
#   : pathname + search
# With a non-special scheme ("lol:javascript:alert(1)") the pathname becomes
# "javascript:alert(1)" and ends up in location.href -> DOM XSS.
REDIRECT_PAGE = """<!doctype html><html><body>
<h1>Redirect sink - URL parser quirk lab</h1><div id="app">loading...</div>
<script>
var toRelativeUrl = function (value) {
  try {
    var parsed = new URL(value, window.location.origin);
    return parsed.pathname.startsWith("//") ? undefined : parsed.pathname + parsed.search;
  } catch (e) { return undefined; }
};
var next = new URLSearchParams(window.location.search).get("next_url");
if (next) {
  var target = toRelativeUrl(next) || "/";
  document.getElementById("app").textContent = "redirect target: " + target;
  window.location.href = target;
}
</script>
</body></html>"""

JSON_PAGE = """<!doctype html><html><body><pre id="out">{data}</pre>
<script>var apiData = {rawjson};</script></body></html>"""


class LabHandler(BaseHTTPRequestHandler):
    server_version = "xss-hackbot-lab/0.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # silence
        pass

    def _send(self, status: int, body: str, ctype: str = "text/html; charset=utf-8"):
        data = body.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Lab", "1")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query, keep_blank_values=True)
        mode = u.path.strip("/") or "index"
        payload = qs.get("q", qs.get("x", qs.get("name", [""])))[0]

        if mode == "waf":
            raw = self.path
            if any(tok in raw for tok in WAF_BLOCK_TOKENS):
                return self._send(403, "<html><body>Request blocked by WAF simulation</body></html>")
            mode = "waf"

        if mode == "json":
            data = json.dumps({"q": payload})
            raw = '{"q": "%s"}' % payload.replace("\\", "\\\\").replace('"', '\\"')
            return self._send(200, JSON_PAGE.format(data=html.escape(data), rawjson=raw))

        if mode == "dom":
            return self._send(200, DOM_PAGE.replace("__COMMENT__", payload))

        if mode == "pm":
            return self._send(200, PM_PAGE.replace("__COMMENT__", payload))

        if mode == "redirect":
            return self._send(200, REDIRECT_PAGE)

        if mode == "header":
            ref = self.headers.get("Referer", "")
            return self._send(200, "<html><body><p>referer: %s</p></body></html>" % ref)

        if mode == "cookie":
            cookie = self.headers.get("Cookie", "")
            val = ""
            for part in cookie.split(";"):
                if "=" in part:
                    k, v = part.strip().split("=", 1)
                    if k == "xsshb":
                        val = v
            return self._send(200, "<html><body><p>cookie: %s</p></body></html>" % val)

        if mode == "search":
            return self._send(200, "<html><body><h1>Search</h1><p>%s</p></body></html>" % payload)

        if mode == "forms":
            return self._send(200, PAGE.format(
                mode="forms", comment="", body="", attr_dq="", attr_sq="", js="",
                url="#", escaped="", evattr=""))

        # default contexts page: /?q=... and /?x=... and /?name=...
        body = PAGE.format(
            mode=mode, comment=payload, body=payload, attr_dq=payload,
            attr_sq=payload, js=payload.replace('"', '\\"'), url=payload,
            escaped=html.escape(payload), evattr=payload,
        )
        return self._send(200, body)


def create_server(port: int = 8927, host: str = "127.0.0.1") -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((host, port), LabHandler)
    return srv


def start_lab_in_thread(port: int = 8927) -> tuple[ThreadingHTTPServer, threading.Thread]:
    srv = create_server(port)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t


if __name__ == "__main__":
    print("xss-hackbot lab on http://127.0.0.1:8927  (contexts: /?q=... /dom /pm /json?q= /header /cookie /waf?q=)")
    create_server(8927).serve_forever()
