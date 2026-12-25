"""Injection point model + target preparation.

An injection point is one (target, position) pair: a query parameter, a hidden
parameter candidate, a path segment, a file extension, a URL fragment, a
request header, a cookie, or a postMessage payload (browser only).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .config import ScanConfig
from .scope import Scope
from .urls import (
    has_query_params, inject_extension, inject_fragment, inject_path_segment,
    inject_query, is_static_url, normalize_url, query_names,
)
from .wordlists import CORE_HIDDEN_PARAMS, hidden_params

_PARAM_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-\[\]\.]{0,39}$")


@dataclass
class InjectionPoint:
    kind: str          # query | hidden | path | extension | fragment | header | cookie | postmessage
    url: str
    param: str | None = None
    label: str = ""
    detail: str = ""

    def apply(self, payload: str, config: ScanConfig | None = None) -> dict:
        """Return the request shape for *payload* at this injection point."""
        method = "GET"
        headers: dict[str, str] = {}
        cookies: dict[str, str] = {}
        target_url = self.url

        if self.kind in ("query", "hidden", "form"):
            target_url = inject_query(self.url, self.param or "", payload)
        elif self.kind == "path":
            target_url = inject_path_segment(self.url, payload)
        elif self.kind == "extension":
            target_url = inject_extension(self.url, payload)
        elif self.kind == "fragment":
            target_url = inject_fragment(self.url, payload)
        elif self.kind == "header":
            headers[self.param or "Referer"] = payload
        elif self.kind == "cookie":
            name = (config.cookie_inject_name if config else None) or "xsshb"
            cookies[name] = payload
        elif self.kind == "postmessage":
            target_url = self.url
        return {
            "method": method,
            "url": target_url,
            "headers": headers,
            "cookies": cookies,
            "label": self.label,
            "kind": self.kind,
        }

    def to_dict(self) -> dict:
        return {"kind": self.kind, "url": self.url, "param": self.param, "label": self.label, "detail": self.detail}


def _valid_name(name: str) -> bool:
    return bool(name) and bool(_PARAM_NAME_RE.match(name))


def prepare_targets(raw_urls: list[str], config: ScanConfig, scope: Scope | None = None) -> list[str]:
    """Normalise, dedupe and filter the target list per the scope toggles."""
    sc = scope or Scope(config.scopes, config.exclusions)
    out: list[str] = []
    seen: set[str] = set()
    for raw in raw_urls or []:
        for line in str(raw).split():
            url = normalize_url(line)
            if not url or url in seen:
                continue
            if not sc.allows_url(url):
                continue
            if config.skip_static and is_static_url(url):
                continue
            if config.only_with_params and not has_query_params(url):
                continue
            seen.add(url)
            out.append(url)
            if len(out) >= config.max_targets:
                return out
    return out


def build_injection_points(targets: list[str], config: ScanConfig,
                           discovered: dict | None = None) -> list[InjectionPoint]:
    """Expand targets into all enabled injection points.

    *discovered* is a dict from discovery.Discovered.to_dict():
      {"form_params": {url: [names]}, "js_params": [names]}
    """
    flags = config.injection
    discovered = discovered or {}
    form_map: dict[str, list[str]] = discovered.get("form_params") or {}
    js_names: list[str] = list(discovered.get("js_params") or [])
    extra_names = [n for n in (config.extra_params or []) if _valid_name(n)]
    word = hidden_params()
    core = [n for n in CORE_HIDDEN_PARAMS if n in word]

    points: list[InjectionPoint] = []
    for url in targets:
        parts = urlsplit(url)
        existing = query_names(url)
        existing_lower = {e.lower() for e in existing}

        # 1) query parameters present in the URL
        if flags.query:
            for name in existing:
                if not _valid_name(name):
                    continue
                points.append(InjectionPoint("query", url, name, label=f"query:{name}"))

        # 2) hidden parameter candidates: extra_params -> js_params -> form params -> core -> wordlist
        if flags.hidden_params or flags.forms:
            candidates: list[str] = []
            if flags.hidden_params:
                candidates += extra_names
                candidates += [n for n in js_names if _valid_name(n)]
            if flags.forms:
                for furl, names in form_map.items():
                    if furl == url or furl.rstrip("/") == url.rstrip("/"):
                        candidates += [n for n in names if _valid_name(n)]
            if flags.hidden_params:
                candidates += core
                candidates += [w for w in word if _valid_name(w)]
            seen_names: set[str] = set()
            added = 0
            limit = max(1, int(config.hidden_param_limit))
            for name in candidates:
                low = name.lower()
                if low in existing_lower or low in seen_names:
                    continue
                seen_names.add(low)
                kind = "form" if (flags.forms and name in (form_map.get(url) or [])) else "hidden"
                points.append(InjectionPoint(kind, url, name, label=f"{kind}:{name}"))
                added += 1
                if added >= limit:
                    break

        # 3) path segment append
        if flags.path:
            points.append(InjectionPoint("path", url, None, label="path"))

        # 4) file extension
        if flags.extension and "." in (parts.path.rsplit("/", 1)[-1] if "/" in parts.path else parts.path):
            points.append(InjectionPoint("extension", url, None, label="extension"))

        # 5) fragment (DOM — browser confirmation only)
        if flags.fragment:
            points.append(InjectionPoint("fragment", url, None, label="fragment"))

        # 6) request headers
        if flags.headers:
            for hname in config.header_inject_names or []:
                if hname:
                    points.append(InjectionPoint("header", url, hname, label=f"header:{hname}"))

        # 7) cookie values
        if flags.cookies:
            points.append(InjectionPoint("cookie", url, config.cookie_inject_name, label=f"cookie:{config.cookie_inject_name}"))

        # 8) postMessage (DOM — browser confirmation only)
        if flags.postmessage:
            points.append(InjectionPoint("postmessage", url, None, label="postMessage"))

    return points
