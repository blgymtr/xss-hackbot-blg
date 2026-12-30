"""Headless Chromium confirmation (XSS execution proof) and DOM sink tracking.

Optional: requires `playwright` + `playwright install chromium`.
The scanner opens the injected URL in a fresh context, listens for dialogs
(alert/prompt/confirm), and records DOM sink writes (innerHTML, outerHTML,
document.write, insertAdjacentHTML, eval, Function, setTimeout) that contain
alert-like payload strings.
"""
from __future__ import annotations

import hashlib
import os
import re
import time

try:  # optional dependency
    from playwright.sync_api import sync_playwright, Error as PlaywrightError
    PLAYWRIGHT_OK = True
except Exception:  # pragma: no cover - env without playwright
    sync_playwright = None  # type: ignore
    PlaywrightError = Exception  # type: ignore
    PLAYWRIGHT_OK = False


_INSTRUMENT_JS = r"""
(function () {
  if (window.__xsshb_hooked) return;
  window.__xsshb_hooked = true;
  window.__xsshb_sink_hits = [];
  var MARK = /alert\s*\(|confirm\s*\(|prompt\s*\(|onerror\s*=\s*|onload\s*=\s*|javascript:/i;
  function rec(sink, val) {
    try {
      var s = (val === undefined || val === null) ? '' : String(val);
      if (MARK.test(s)) window.__xsshb_sink_hits.push({ sink: sink, value: s.slice(0, 240) });
    } catch (e) {}
  }
  var proto = window.Element && window.Element.prototype;
  if (proto) {
    try {
      var d = Object.getOwnPropertyDescriptor(proto, 'innerHTML');
      if (d && d.set) Object.defineProperty(proto, 'innerHTML', { get: d.get, set: function (v) { rec('innerHTML', v); return d.set.call(this, v); }, configurable: true });
    } catch (e) {}
    try {
      var d2 = Object.getOwnPropertyDescriptor(proto, 'outerHTML');
      if (d2 && d2.set) Object.defineProperty(proto, 'outerHTML', { get: d2.get, set: function (v) { rec('outerHTML', v); return d2.set.call(this, v); }, configurable: true });
    } catch (e) {}
    try { var iah = proto.insertAdjacentHTML; if (iah) proto.insertAdjacentHTML = function (p, s) { rec('insertAdjacentHTML', s); return iah.call(this, p, s); }; } catch (e) {}
  }
  try { var dw = document.write; document.write = function (s) { rec('document.write', s); return dw.apply(document, arguments); }; } catch (e) {}
  try { var dwl = document.writeln; document.writeln = function (s) { rec('document.writeln', s); return dwl.apply(document, arguments); }; } catch (e) {}
  try { var ev = window.eval; window.eval = function (s) { rec('eval', s); return ev.call(window, s); }; } catch (e) {}
  try {
    var F = window.Function;
    window.Function = function () { try { rec('Function', Array.prototype.join.call(arguments, ',')); } catch (e) {} return F.apply(null, arguments); };
  } catch (e) {}
  try {
    var st = window.setTimeout;
    window.setTimeout = function (fn, ms) { try { if (typeof fn === 'string') rec('setTimeout', fn); } catch (e) {} return st.apply(window, arguments); };
  } catch (e) {}
})();
"""


def parse_cookie_header(header: str) -> dict[str, str]:
    """Parse a raw `Cookie` header value into a name -> value dict."""
    out: dict[str, str] = {}
    for part in str(header or "").split(";"):
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        if name:
            out[name] = value.strip()
    return out


_DIALOG_ID_RE = re.compile(r"(?:alert|prompt|confirm)\s*(?:\(\s*(\d+)\s*\)|`(\d+)`)")


def expected_dialog_ids(payload: str) -> set[str]:
    """Numeric alert ids embedded in a personalised payload, if any."""
    return {a or b for a, b in _DIALOG_ID_RE.findall(str(payload or "")) if (a or b)}


def normalize_engine(name: str) -> str:
    """Map common browser names to a Playwright browser type."""
    n = (name or "").strip().lower()
    if n in ("chrome", "chromium", "google-chrome", "edge", "msedge", "chromium-browser"):
        return "chromium"
    if n in ("firefox", "gecko"):
        return "firefox"
    if n in ("webkit", "safari"):
        return "webkit"
    return "chromium"


class BrowserVerifier:
    """One shared headless Chromium; call confirm() sequentially."""

    def __init__(self, timeout_ms: int = 7000, headless: bool = True, proof_dir: str = "",
                 proxy: str = "", engine: str = "chromium", wait_ms: int = 1800,
                 default_headers: dict | None = None, default_cookies: dict | None = None,
                 user_agent: str = ""):
        self.timeout_ms = int(timeout_ms)
        self.headless = headless
        self.proof_dir = proof_dir
        self.proxy = (proxy or "").strip()
        self.engine = normalize_engine(engine)
        self.wait_ms = int(wait_ms)
        self.default_headers = dict(default_headers or {})
        self.default_cookies = dict(default_cookies or {})
        self.user_agent = str(user_agent or "")
        self._pw = None
        self._browser = None

    @staticmethod
    def available() -> bool:
        return PLAYWRIGHT_OK

    def start(self) -> None:
        if not PLAYWRIGHT_OK:
            raise RuntimeError("playwright is not installed (pip install playwright && playwright install chromium)")
        if self._browser is not None:
            return
        self._pw = sync_playwright().start()
        launch_kwargs = {"headless": self.headless}
        if self.proxy:
            launch_kwargs["proxy"] = {"server": self.proxy}
        browser_type = getattr(self._pw, self.engine, None) or self._pw.chromium
        self._browser = browser_type.launch(**launch_kwargs)

    def close(self) -> None:
        try:
            if self._browser is not None:
                self._browser.close()
        finally:
            self._browser = None
            try:
                if self._pw is not None:
                    self._pw.stop()
            finally:
                self._pw = None

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.close()

    def _screenshot_path(self, url: str, payload: str) -> str:
        os.makedirs(self.proof_dir, exist_ok=True)
        digest = hashlib.sha1((url + "|" + payload).encode("utf-8", "replace")).hexdigest()[:12]
        return os.path.join(self.proof_dir, f"confirm-{digest}.png")

    def confirm(self, url: str, *, headers: dict | None = None, cookies: dict | None = None,
                postmessage_payload: str | None = None, payload_for_name: str = "",
                wait_ms: int | None = None) -> dict:
        """Open *url* in a fresh context and report whether a dialog fired."""
        from urllib.parse import urlsplit

        if self._browser is None:
            raise RuntimeError("browser not started")
        wait_ms = self.wait_ms if wait_ms is None else int(wait_ms)
        dialogs: list[str] = []
        t0 = time.time()
        merged_headers = dict(self.default_headers)
        merged_headers.update(headers or {})
        merged_cookies = dict(self.default_cookies)
        merged_cookies.update(cookies or {})
        context_kwargs = {"ignore_https_errors": True, "extra_http_headers": merged_headers}
        if self.user_agent:
            context_kwargs["user_agent"] = self.user_agent
        page = None
        ctx = None
        try:
            parts = urlsplit(url)
            origin = f"{parts.scheme}://{parts.netloc}"
            ctx = self._browser.new_context(**context_kwargs)
            if merged_cookies:
                jar = [{"name": str(k), "value": str(v), "url": origin} for k, v in merged_cookies.items()]
                try:
                    ctx.add_cookies(jar)
                except Exception:
                    pass

            page = ctx.new_page()
            page.set_default_timeout(self.timeout_ms)

            def _on_dialog(d):
                try:
                    dialogs.append(d.message)
                except Exception:
                    dialogs.append("")
                try:
                    d.dismiss()
                except Exception:
                    pass

            page.on("dialog", _on_dialog)
            try:
                page.add_init_script(_INSTRUMENT_JS)
            except Exception:
                pass
            resp_status = 0
            try:
                resp = page.goto(url, wait_until="domcontentloaded", timeout=self.timeout_ms)
                if resp is not None:
                    resp_status = int(resp.status)
            except Exception:
                # navigation timeout is common for pages with hanging subresources
                pass
            if postmessage_payload is not None:
                try:
                    page.evaluate("(p) => window.postMessage(p, '*')", postmessage_payload)
                except Exception:
                    pass
            try:
                page.wait_for_timeout(wait_ms)
            except Exception:
                pass
            hits = []
            try:
                hits = page.evaluate("() => window.__xsshb_sink_hits || []")
            except Exception:
                hits = []
            expected = expected_dialog_ids(payload_for_name)
            if expected:
                confirmed = any(
                    re.search(r"(?<!\d)" + re.escape(eid) + r"(?!\d)", str(d or ""))
                    for d in dialogs for eid in expected
                )
            else:
                confirmed = bool(dialogs)
            shot = ""
            if self.proof_dir and (confirmed or hits):
                try:
                    shot = self._screenshot_path(url, payload_for_name)
                    page.screenshot(path=shot, full_page=False)
                except Exception:
                    shot = ""
            return {
                "confirmed": confirmed,
                "dialogs": dialogs[:3],
                "sink_hits": (hits or [])[:6],
                "screenshot": shot,
                "elapsed": round(time.time() - t0, 2),
                "http": resp_status,
                "error": "",
            }
        except Exception as exc:
            return {"confirmed": False, "dialogs": [], "sink_hits": [], "screenshot": "",
                    "elapsed": round(time.time() - t0, 2), "http": 0, "error": str(exc)[:160]}
        finally:
            try:
                if page is not None:
                    page.close()
            except Exception:
                pass
            try:
                if ctx is not None:
                    ctx.close()
            except Exception:
                pass
