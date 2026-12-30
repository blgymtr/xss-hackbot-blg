"""URL helpers: normalisation, static-file detection, parameter handling and
payload injection for query / path / extension / fragment positions."""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

STATIC_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".jpe", ".gif", ".webp", ".bmp", ".ico", ".svg", ".avif",
    ".tif", ".tiff", ".psd", ".mp4", ".m4v", ".mov", ".webm", ".avi", ".mkv", ".mp3",
    ".wav", ".ogg", ".flac", ".css", ".js", ".mjs", ".map", ".woff", ".woff2", ".ttf",
    ".eot", ".otf", ".pdf", ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".exe", ".dmg",
    ".iso", ".apk", ".ipa", ".swf", ".json", ".xml", ".rss", ".atom", ".txt", ".csv",
}

LOOKALIKE_HOSTS = ("google", "facebook", "twitter", "cloudflare", "amazonaws")


def is_static_url(url: str) -> bool:
    """True for static files and look-alike URLs (the 'Skip static files' toggle)."""
    lower = url.lower()
    if lower.startswith(("mailto:", "javascript:", "data:", "tel:", "ftp:")):
        return True
    host = urlsplit(lower).hostname or ""
    if any(x in host for x in LOOKALIKE_HOSTS):
        return True
    path = urlsplit(lower).path
    if "." in path.rsplit("/", 1)[-1]:
        ext = "." + path.rsplit(".", 1)[-1]
        if ext in STATIC_EXTENSIONS:
            return True
    return False


def has_query_params(url: str) -> bool:
    return bool(urlsplit(url).query)


def query_names(url: str) -> list[str]:
    names: list[str] = []
    for key, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        if key and key not in names:
            names.append(key)
    return names


def normalize_url(url: str) -> str:
    url = (url or "").strip()
    if not url:
        return ""
    if any(ch.isspace() for ch in url):
        return ""
    if "://" not in url:
        # "example.com:8080/path" / "localhost:3000" are host:port pairs, not schemes.
        host_port = re.match(r"^[^/:]+:\d+(?:[/?#]|$)", url)
        scheme = urlsplit(url).scheme.lower()
        if not host_port and scheme and scheme not in ("http", "https"):
            return ""
        url = "https://" + url
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return ""
    if not parts.netloc or not parts.hostname:
        return ""
    try:
        _ = parts.port  # invalid ports raise ValueError
    except ValueError:
        return ""
    # drop fragments; they are handled by fragment injection
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def _split(url: str):
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    return parts, pairs


def inject_query(url: str, param: str, payload: str) -> str:
    """Set ?param=<payload> (replace existing value or append)."""
    parts, pairs = _split(url)
    found = False
    new_pairs: list[tuple[str, str]] = []
    for k, v in pairs:
        if k == param:
            new_pairs.append((k, payload))
            found = True
        else:
            new_pairs.append((k, v))
    if not found:
        new_pairs.append((param, payload))
    query = urlencode(new_pairs, quote_via=quote, safe="")
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", query, ""))


def inject_fragment(url: str, payload: str) -> str:
    base = url.split("#", 1)[0]
    return base + "#" + payload


def inject_path_segment(url: str, payload: str) -> str:
    """Path segments + append: /a/b -> /a/b/<payload> (query preserved)."""
    parts = urlsplit(url)
    path = parts.path or "/"
    seg = quote(payload, safe="")
    if path.endswith("/"):
        new_path = path + seg
    else:
        new_path = path + "/" + seg
    return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, ""))


def inject_extension(url: str, payload: str) -> str:
    """File extension position: /page.php -> /page.php<payload>."""
    parts = urlsplit(url)
    path = parts.path or "/"
    new_path = path + quote(payload, safe="")
    return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, ""))


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


def looks_like_host(value: str) -> bool:
    v = value.strip().lower()
    return bool(v) and bool(_HOST_RE.match(v)) and "." in v
