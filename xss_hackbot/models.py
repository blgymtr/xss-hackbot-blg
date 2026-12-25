"""Data models for the scanner: findings and scan statistics."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Finding:
    """One finding row as shown in the Findings table.

    Columns match the scanner UI: Severity | Type | Parameter | Payload |
    HTTP | Context | URL.
    """

    id: int
    severity: str            # critical | high | medium | low | info
    type: str                # Confirmed | Reflected | DOM
    parameter: str           # e.g. "query:q", "header:Referer", "fragment"
    payload: str
    http: int
    context: str             # html | script | attr-dq | attr-sq | comment | url | dom
    url: str
    method: str = "GET"
    note: str = ""
    proof: str = ""
    created_at: str = field(default_factory=_utcnow)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanStats:
    requests: int = 0
    reflected: int = 0
    confirmed: int = 0
    waf_blocked: int = 0
    rate_limited: int = 0
    errors: int = 0
    skipped_payloads: int = 0
    targets: int = 0
    injection_points: int = 0
    points_done: int = 0
    started_at: float = 0.0
    finished_at: float = 0.0

    @property
    def elapsed(self) -> float:
        if not self.started_at:
            return 0.0
        end = self.finished_at or datetime.now(timezone.utc).timestamp()
        return max(0.0, end - self.started_at)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["elapsed"] = round(self.elapsed, 1)
        return d


LEVELS = ("INFO", "DONE", "VULN", "WARN", "ERR")
