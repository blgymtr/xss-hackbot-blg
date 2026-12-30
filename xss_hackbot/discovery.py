"""Target discovery.

* active: a bounded, same-scope live crawler (HTML links, forms, scripts).
  We deliberately do NOT shell out to third-party harvesting tools; discovery
  only touches the live surface of the authorised targets.
* passive: import URLs from authorised browser observations (HAR export) or
  a plain text list saved by the researcher. Nothing is sent to the site.

All JavaScript analysis happens in memory; target JS/JSON is never written to
disk (only derived parameter names / URLs are kept in the target list).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import requests

from .config import ScanConfig
from .ratelimit import PerHostLimiter
from .scope import Scope
from .urls import is_static_url, normalize_url

_JS_PARAM_RE = re.compile(r"""[?&]([a-zA-Z_][a-zA-Z0-9_\-]{0,30})=|["']([a-zA-Z_][a-zA-Z0-9_\-]{0,30})["']\s*:\s*["'\\]""")
_ABS_URL_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.I)


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None
        self.script_srcs: list[str] = []
        self.inline_js: list[str] = []
        self._in_script = False
        self._script_buf: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("a", "area", "link"):
            href = a.get("href")
            if href:
                self.links.append(href)
        elif tag in ("script", "iframe", "img", "source"):
            src = a.get("src")
            if src:
                self.links.append(src)
                if tag == "script":
                    self.script_srcs.append(src)
            if tag == "script" and not src:
                self._in_script = True
                self._script_buf = []
        elif tag == "form":
            self._form = {"action": a.get("action") or "", "method": (a.get("method") or "get").lower(), "params": []}
        elif tag in ("input", "select", "textarea") and self._form is not None:
            name = a.get("name")
            if name:
                self._form["params"].append(name)

    def handle_endtag(self, tag):
        if tag == "script" and self._in_script:
            self.inline_js.append("".join(self._script_buf))
            self._in_script = False
            self._script_buf = []
        elif tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def handle_data(self, data):
        if self._in_script:
            self._script_buf.append(data)


@dataclass
class Discovered:
    urls: list[str] = field(default_factory=list)
    form_params: dict[str, list[str]] = field(default_factory=dict)
    js_params: list[str] = field(default_factory=list)
    pages_crawled: int = 0

    def to_dict(self) -> dict:
        return {
            "urls": self.urls,
            "form_params": self.form_params,
            "js_params": self.js_params,
            "pages_crawled": self.pages_crawled,
        }


def _extract_js_params(js: str) -> list[str]:
    out: list[str] = []
    for m in _JS_PARAM_RE.finditer(js or ""):
        name = m.group(1) or m.group(2)
        if name and 1 <= len(name) <= 30 and name.lower() not in ("true", "false", "null", "undefined"):
            out.append(name)
    return out


def parse_page(html: str, page_url: str) -> dict:
    """Parse one page: links (absolute), forms (action + param names), js params."""
    p = _LinkParser()
    try:
        p.feed(html or "")
        p.close()
    except Exception:
        pass
    links: list[str] = []
    for raw in p.links:
        if raw.startswith(("mailto:", "javascript:", "tel:", "data:")):
            continue
        absolute = urljoin(page_url, raw.strip())
        if absolute.startswith(("http://", "https://")):
            links.append(absolute)
    forms = []
    for f in p.forms:
        action = urljoin(page_url, f["action"]) if f["action"] else page_url
        forms.append({"action": action, "method": f["method"], "params": f["params"]})
    inline_js = "\n".join(p.inline_js)
    # same-origin external script contents are fetched & analysed in memory
    return {"links": links, "forms": forms, "scripts": p.script_srcs, "inline_js": inline_js}


class Crawler:
    def __init__(self, config: ScanConfig, scope: Scope | None = None, limiter: PerHostLimiter | None = None,
                 session: requests.Session | None = None):
        self.config = config
        self.scope = scope or Scope(config.scopes, config.exclusions)
        self.limiter = limiter or PerHostLimiter(config.rps_per_host)
        self.session = session or requests.Session()
        if getattr(config, "proxy", ""):
            self.session.proxies = {"http": config.proxy, "https": config.proxy}

    def _headers(self) -> dict:
        headers = {"User-Agent": self.config.user_agent, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
        if self.config.auth_header_name and self.config.auth_header_value:
            headers[self.config.auth_header_name] = self.config.auth_header_value
        if getattr(self.config, "cookie_header", ""):
            headers["Cookie"] = self.config.cookie_header
        for k, v in (getattr(self.config, "extra_headers", None) or {}).items():
            if k:
                headers[str(k)] = str(v)
        return headers

    def _get(self, url: str) -> str:
        """GET *url*, following redirects only while they stay inside scope."""
        current = url
        for _hop in range(4):
            host = urlsplit(current).hostname or ""
            self.limiter.acquire(host)
            r = self.session.get(
                current, headers=self._headers(), timeout=self.config.timeout,
                allow_redirects=False,
            )
            location = r.headers.get("Location") if getattr(r, "headers", None) else None
            if getattr(r, "status_code", 0) in (301, 302, 303, 307, 308) and location:
                nxt = urljoin(current, location)
                if self.scope.allows_url(nxt):
                    current = nxt
                    continue
                return ""
            if not (200 <= int(getattr(r, "status_code", 0) or 0) < 300):
                return ""
            ctype = (r.headers.get("Content-Type") or "").lower()
            if "html" not in ctype and "javascript" not in ctype and "json" not in ctype and "text" not in ctype:
                return ""
            return r.text[:800_000]
        return ""

    def active(self, targets: list[str], log=None) -> Discovered:
        """Bounded same-scope live crawl: links, forms, JS params (in memory)."""
        cfg = self.config
        seen_pages: set[str] = set()
        queue: list[tuple[str, int]] = []
        urls: dict[str, None] = {}
        form_params: dict[str, list[str]] = {}
        js_params: list[str] = []

        for t in targets:
            t = normalize_url(t)
            if t and self.scope.allows_url(t):
                queue.append((t, 0))
                urls.setdefault(t, None)

        per_host: dict[str, int] = {}
        pages = 0
        while queue and pages < cfg.max_targets:
            url, depth = queue.pop(0)
            if url in seen_pages:
                continue
            host = urlsplit(url).hostname or ""
            if per_host.get(host, 0) >= cfg.max_pages_per_host:
                continue
            if cfg.skip_static and is_static_url(url):
                continue
            seen_pages.add(url)
            per_host[host] = per_host.get(host, 0) + 1
            pages += 1
            try:
                html = self._get(url)
            except Exception as exc:  # network error -> log and continue
                if log:
                    log("WARN", f"discovery GET failed: {url[:100]} — {str(exc)[:80]}")
                continue
            if not html:
                continue
            page = parse_page(html, url)
            for f in page["forms"]:
                if self.scope.allows_url(f["action"]):
                    form_params.setdefault(f["action"], [])
                    for p in f["params"]:
                        if p not in form_params[f["action"]]:
                            form_params[f["action"]].append(p)
            js_params += _extract_js_params(page["inline_js"])
            for src in page["scripts"][:6]:
                absolute = urljoin(url, src)
                if not self.scope.allows_url(absolute):
                    continue
                try:
                    text = self._get(absolute)
                except Exception:
                    text = ""
                if text:
                    js_params += _extract_js_params(text)
                if absolute in urls:
                    continue
                if depth + 1 <= cfg.crawl_depth:
                    queue.append((absolute, depth + 1))
            for link in page["links"]:
                if not self.scope.allows_url(link):
                    continue
                if cfg.skip_static and is_static_url(link):
                    continue
                clean = normalize_url(link)
                if not clean or clean in urls:
                    continue
                urls[clean] = None
                if depth + 1 <= cfg.crawl_depth:
                    queue.append((clean, depth + 1))
            if len(urls) >= cfg.max_targets:
                break

        if log:
            log("DONE", f"active discovery: {pages} page(s) crawled, {len(urls)} URL(s) held")
        return Discovered(urls=list(urls.keys()), form_params=form_params,
                          js_params=list(dict.fromkeys(js_params)), pages_crawled=pages)


def load_har_urls(path: str) -> list[str]:
    """Pull request URLs from a HAR export (authorised browser observation)."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        data = json.load(f)
    entries = data.get("log", {}).get("entries", []) if isinstance(data, dict) else []
    out: list[str] = []
    for e in entries:
        try:
            url = e["request"]["url"]
        except Exception:
            continue
        if isinstance(url, str) and url.startswith(("http://", "https://")):
            out.append(url)
    return out


def _urls_in_line(line: str) -> list[str]:
    line = line.strip()
    if not line or line.startswith("#"):
        return []
    return [m.group(0).rstrip(".,)\"'") for m in _ABS_URL_RE.finditer(line)]


def load_text_urls(path: str) -> list[str]:
    out: list[str] = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            out.extend(_urls_in_line(line))
    return out


def extract_urls_from_text(text: str) -> list[str]:
    """Extract absolute http(s) URLs from pasted text / stdin (same rules as files)."""
    out: list[str] = []
    for line in (text or "").splitlines():
        out.extend(_urls_in_line(line))
    return out


# ---------------------------------------------------------------------------
# Parameter-name mining (--mine / --mine-list): pure text analysis, in memory
# ---------------------------------------------------------------------------
_MINE_PARAM_RE = re.compile(r"[?&]([A-Za-z_][A-Za-z0-9_\-\[\]\.]{0,38})=")
_MINE_RESERVED = {
    "true", "false", "null", "undefined", "function", "return", "var", "let",
    "const", "new", "this", "typeof", "void", "delete", "class", "import",
}


def mine_params_from_text(text: str, limit: int = 200) -> list[str]:
    """Mine parameter names from URL query strings and JS-like key/value text."""
    out: list[str] = []
    seen: set[str] = set()
    text = text or ""
    for m in _MINE_PARAM_RE.finditer(text):
        name = m.group(1)
        low = name.lower()
        if not name or low in _MINE_RESERVED or low in seen:
            continue
        seen.add(low)
        out.append(name)
        if len(out) >= limit:
            return out
    for m in _JS_PARAM_RE.finditer(text):
        name = m.group(1) or m.group(2)
        if not name:
            continue
        low = name.lower()
        if low in _MINE_RESERVED or low in seen:
            continue
        seen.add(low)
        out.append(name)
        if len(out) >= limit:
            return out
    return out


def mine_params_from_urls(urls: list[str], limit: int = 200) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for u in urls or []:
        for name in mine_params_from_text(str(u), limit=limit):
            low = name.lower()
            if low in seen:
                continue
            seen.add(low)
            out.append(name)
            if len(out) >= limit:
                return out
    return out


def mine_params_from_file(path: str, limit: int = 200) -> list[str]:
    """Mine parameter names from a URL list / JS text file (bounded read)."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read(2_000_000)
    except Exception:
        return []
    return mine_params_from_text(text, limit=limit)


def load_burp_xml_urls(path: str) -> list[str]:
    """Extract request URLs from a Burp Suite XML export (sitemap / saved items)."""
    import xml.etree.ElementTree as ET

    out: list[str] = []
    try:
        root = ET.parse(path).getroot()
    except Exception:
        return out
    for item in root.iter("item"):
        url = (item.findtext("url") or "").strip()
        if url.startswith(("http://", "https://")):
            out.append(url)
    return out


def passive_from_files(paths: list[str], scope: Scope | None = None, skip_static: bool = True,
                       log=None) -> list[str]:
    """Import authorised-observation URLs from HAR / text files."""
    urls: list[str] = []
    for path in paths or []:
        if not os.path.isfile(path):
            if log:
                log("WARN", f"passive import: file not found: {path[:120]}")
            continue
        try:
            if path.lower().endswith(".har"):
                got = load_har_urls(path)
            elif path.lower().endswith(".xml"):
                got = load_burp_xml_urls(path)
            else:
                got = load_text_urls(path)
        except Exception as exc:
            if log:
                log("WARN", f"passive import failed for {os.path.basename(path)}: {str(exc)[:80]}")
            continue
        for u in got:
            c = normalize_url(u)
            if not c:
                continue
            if scope and not scope.allows_url(c):
                continue
            if skip_static and is_static_url(c):
                continue
            urls.append(c)
    urls = list(dict.fromkeys(urls))
    if log:
        log("DONE", f"passive import: {len(urls)} URL(s) from {len(paths or [])} file(s)")
    return urls
