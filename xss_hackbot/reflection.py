"""Reflection detection and context classification.

Given a response body and the payload injected, answer:
  * was the payload reflected at all (raw or HTML/URL encoded)?
  * in which context: html | script | comment | attr-dq | attr-sq | attr | url
  * a small snippet for the finding note
"""
from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from urllib.parse import quote

URL_ATTRS = {
    "href", "src", "action", "data", "formaction", "xlink:href", "poster",
    "background", "cite", "longdesc", "usemap", "codebase", "profile",
}
_TAG_NAME = re.compile(r"<\s*[a-zA-Z][^\s>/]*")
_ATTR_BEFORE_EQ = re.compile(r"([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*$")


@dataclass
class Reflection:
    reflected: bool = False
    raw: bool = False
    encoded: bool = False
    context: str = "html"
    snippet: str = ""
    index: int = -1
    occurrences: list[int] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "reflected": self.reflected,
            "raw": self.raw,
            "encoded": self.encoded,
            "context": self.context,
            "snippet": self.snippet,
            "index": self.index,
        }


def classify_context(body: str, index: int) -> str:
    """Classify the position *index* inside *body* (HTML/JS/attribution)."""
    head = body[:index]

    # inside a script block?
    if head.rfind("<script") > head.rfind("</script"):
        return "script"
    # inside an HTML comment?
    if head.rfind("<!--") > head.rfind("-->"):
        return "comment"

    lt = head.rfind("<")
    gt = head.rfind(">")
    if lt > gt:
        seg = head[lt:]
        m = _TAG_NAME.match(seg)
        rest = seg[m.end():] if m else seg
        eq = rest.rfind("=")
        if eq != -1:
            after = rest[eq + 1:]
            # odd number of double quotes = still inside a double-quoted value
            if after.count('"') % 2 == 1:
                ctx = "attr-dq"
            elif "'" in after and after.count("'") % 2 == 1:
                ctx = "attr-sq"
            elif '"' in after:
                ctx = "attr-dq"
            elif "'" in after:
                ctx = "attr-sq"
            else:
                ctx = "attr"
            m2 = _ATTR_BEFORE_EQ.search(rest[:eq + 1])
            attr = m2.group(1).lower() if m2 else ""
            if attr in URL_ATTRS:
                return "url"
            return ctx
    return "html"


def encoded_forms(payload: str) -> list[str]:
    """Strings that mean the payload was reflected but encoded."""
    forms = {
        html.escape(payload, quote=True),
        payload.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#x27;"),
        payload.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#39;"),
        payload.replace("<", "&lt;").replace(">", "&gt;"),
        quote(payload, safe=""),
        quote(payload, safe=""),
    }
    return [f for f in forms if f and f != payload]


def _snippet(body: str, index: int, radius: int = 70) -> str:
    start = max(0, index - radius)
    end = min(len(body), index + len(str(radius)) + radius + 60)
    return re.sub(r"\s+", " ", body[start:end]).strip()[:220]


def find_reflection(body: str, payload: str) -> Reflection:
    """Locate raw or encoded reflections of *payload* in *body*."""
    if not payload:
        return Reflection()
    hay = body or ""
    occ: list[int] = []
    start = 0
    while len(occ) < 5:
        i = hay.find(payload, start)
        if i == -1:
            break
        occ.append(i)
        start = i + max(1, len(payload))
    if occ:
        first = occ[0]
        return Reflection(
            reflected=True, raw=True, context=classify_context(hay, first),
            snippet=_snippet(hay, first), index=first, occurrences=occ,
        )
    for form in encoded_forms(payload):
        i = hay.find(form)
        if i != -1:
            return Reflection(
                reflected=True, raw=False, encoded=True,
                context=classify_context(hay, i), snippet=_snippet(hay, i),
                index=i, occurrences=[i],
            )
    return Reflection()


def raw_payload_in_body(body: str, payload: str) -> bool:
    return bool(payload) and payload in (body or "")
