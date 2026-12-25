"""Optional AI assist — "where nothing runs, parts of the page's code go to a
model" (host name, cookies and headers are stripped before the call).

Enabled only with --ai when XSS_HACKBOT_AI_MODEL (or --ai-model) and
ANTHROPIC_API_KEY are present. Returns a small list of candidate payloads.
"""
from __future__ import annotations

import json
import os
import re
from urllib.parse import urlsplit

import requests

API_URL = "https://api.anthropic.com/v1/messages"
API_VERSION = "2023-06-01"

_SYSTEM = (
    "You help with authorised web security testing. You receive the context around "
    "a reflection (HTML/JS snippet, redacted) and payloads already tried. "
    "Reply with ONLY a JSON array of up to {n} short XSS payload strings that could "
    "execute in that exact context. No markdown, no explanation. Use alert(1) style canaries."
)


def redact_snippet(snippet: str, url: str = "", max_chars: int = 900) -> str:
    """Remove host names, URLs, cookie and header values before any AI call."""
    s = snippet or ""
    host = urlsplit(url).hostname if url else None
    if host:
        s = s.replace(host, "<HOST>")
    s = re.sub(r"https?://[^\s\"'<>]+", "<URL>", s)
    s = re.sub(r"(?i)\b(cookie|set-cookie|authorization|x-api-key|token|session)\s*[:=]\s*[^;,\s]+", r"\1: <REDACTED>", s)
    s = re.sub(r"(?i)\b[Bb]earer\s+[A-Za-z0-9._\-]+", "Bearer <REDACTED>", s)
    s = s.replace("\r", " ")
    return s[:max_chars]


def _extract_array(text: str) -> list[str]:
    try:
        m = re.search(r"\[[\s\S]*\]", text or "")
        if not m:
            return []
        data = json.loads(m.group(0))
        if not isinstance(data, list):
            return []
        out = []
        for item in data:
            if isinstance(item, str) and 2 <= len(item) <= 400:
                out.append(item)
        return out
    except Exception:
        return []


def ask_for_payloads(snippet: str, context: str, tried: list[str], n: int = 6,
                     model: str = "", api_key: str | None = None,
                     url: str = "", timeout: float = 30.0) -> tuple[list[str], str]:
    """Return (candidate payloads, note). Never raises."""
    key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
    model = model or os.environ.get("XSS_HACKBOT_AI_MODEL", "")
    if not key:
        return [], "AI skipped: ANTHROPIC_API_KEY not set"
    if not model:
        return [], "AI skipped: --ai-model / XSS_HACKBOT_AI_MODEL not set"

    safe_snippet = redact_snippet(snippet, url)
    tried_short = [t[:120] for t in tried[-12:]]
    user_msg = (
        f"Context: {context}\n"
        f"Reflected snippet (redacted):\n{safe_snippet}\n\n"
        f"Payloads already tried:\n" + "\n".join("- " + p for p in tried_short) + "\n\n"
        f"Give up to {n} new payload strings as a JSON array."
    )
    body = {
        "model": model,
        "max_tokens": 500,
        "system": _SYSTEM.replace("{n}", str(n)),
        "messages": [{"role": "user", "content": user_msg}],
    }
    try:
        r = requests.post(API_URL, json=body, timeout=timeout, headers={
            "x-api-key": key,
            "anthropic-version": API_VERSION,
            "content-type": "application/json",
        })
        if r.status_code >= 400:
            return [], f"AI HTTP {r.status_code}: {r.text[:120]}"
        data = r.json()
        text = "".join(b.get("text", "") for b in data.get("content", []) if isinstance(b, dict))
        candidates = _extract_array(text)[:n]
        seen = set(tried)
        candidates = [c for c in candidates if c not in seen]
        return candidates, f"AI proposed {len(candidates)} candidate payload(s)"
    except Exception as exc:  # network errors must never abort the scan
        return [], f"AI error: {str(exc)[:120]}"
