"""Scope allow/deny matching (glob patterns like *.target.tld / !out.target.tld)."""
from __future__ import annotations

import re
from urllib.parse import urlparse

_ALLOW_ALL = re.compile(r".*")


def _host_from_pattern(pattern: str) -> str:
    p = pattern.strip().lower()
    if "://" in p:
        p = urlparse(p).hostname or p
    return p.strip("/")


def _compile(pattern: str) -> re.Pattern[str]:
    p = _host_from_pattern(pattern)
    if p.startswith("*."):
        # "*.example.com" => subdomains AND the apex example.com
        return re.compile("^(?:.+\\.)?" + re.escape(p[2:]) + "$", re.IGNORECASE)
    rx = re.escape(p).replace(r"\*", ".*")
    return re.compile("^" + rx + "$", re.IGNORECASE)


class Scope:
    """Host allow/deny matcher.

    No allow patterns == "explicit targets only" mode: every host you pass as a
    target is treated as in scope (matching the UI where the URL box IS the
    target list). Deny patterns always win.
    """

    def __init__(self, allow: list[str] | None = None, deny: list[str] | None = None):
        raw_allow = [a for a in (allow or []) if a and not a.strip().startswith("!")]
        inline_deny = [a.strip()[1:] for a in (allow or []) if a and a.strip().startswith("!")]
        self.allow = [_compile(a) for a in raw_allow]
        self.deny = [_compile(d) for d in list(deny or []) + inline_deny if d]

    def allows_host(self, host: str) -> bool:
        host = (host or "").lower()
        if not host:
            return False
        if any(rx.match(host) for rx in self.deny):
            return False
        if not self.allow:
            return True
        return any(rx.match(host) for rx in self.allow)

    def allows_url(self, url: str) -> bool:
        try:
            host = urlparse(url).hostname or ""
        except ValueError:
            return False
        return self.allows_host(host)
