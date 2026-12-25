"""Scan session state for the flat CLI (--state FILE / --resume).

The state document is small JSON:

    {
      "version": 1,
      "updated_at": "2026-...Z",
      "runs": 1,
      "targets": {"https://example.test/?q=1": {"status": "done", ...}},
      "findings": [...]
    }

Only normalised target URLs and saved report findings are stored; no secrets
and no raw request/response bodies. Re-running with --resume skips targets
whose status is already "done".
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

STATE_VERSION = 1
DEFAULT_STATE_FILE = "xss_hackbot_state.json"


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_state() -> dict:
    return {"version": STATE_VERSION, "updated_at": "", "runs": 0, "targets": {}, "findings": []}


def load_state(path: str) -> dict:
    """Load state JSON; missing/corrupt files yield a fresh state (never raises)."""
    state = new_state()
    if not path or not os.path.isfile(path):
        return state
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return state
    if not isinstance(data, dict):
        return state
    if isinstance(data.get("targets"), dict):
        state["targets"] = {str(k): v for k, v in data["targets"].items() if isinstance(v, dict)}
    if isinstance(data.get("findings"), list):
        state["findings"] = list(data["findings"])
    try:
        state["runs"] = int(data.get("runs", 0) or 0)
    except Exception:
        state["runs"] = 0
    state["updated_at"] = str(data.get("updated_at", "") or "")
    return state


def save_state(path: str, state: dict) -> str:
    """Persist *state* to *path* (creating parent dirs). Returns the path."""
    data = dict(state or {})
    data["version"] = STATE_VERSION
    data["updated_at"] = _utcnow()
    data.setdefault("targets", {})
    data.setdefault("findings", [])
    dirname = os.path.dirname(path)
    if dirname:
        os.makedirs(dirname, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, ensure_ascii=False)
    return path


def target_done(state: dict, url: str) -> bool:
    entry = ((state or {}).get("targets") or {}).get(str(url))
    return isinstance(entry, dict) and entry.get("status") == "done"


def pending_urls(urls: list[str], state: dict) -> list[str]:
    """Return the URLs from *urls* that are not marked done in *state*."""
    return [u for u in (urls or []) if not target_done(state, u)]


def mark_targets(state: dict, targets: list[str], *, status: str = "done",
                 findings: int = 0, requests: int = 0, error: str = "") -> dict:
    if not isinstance(state, dict):
        state = new_state()
    bucket = state.setdefault("targets", {})
    now = _utcnow()
    for url in targets or []:
        entry = bucket.setdefault(str(url), {})
        entry["status"] = status
        entry["updated_at"] = now
        if findings:
            entry["findings"] = int(findings)
        if requests:
            entry["requests"] = int(requests)
        if error:
            entry["error"] = str(error)[:200]
    return state


def merge_report(state: dict, report: dict) -> dict:
    """Merge a finished scanner report into *state* (marks its targets done)."""
    if not isinstance(state, dict):
        state = new_state()
    report = report or {}
    stats = report.get("stats") or {}
    findings = list(report.get("findings") or [])
    mark_targets(
        state, list(report.get("targets") or []), status="done",
        findings=len(findings), requests=int(stats.get("requests", 0) or 0),
    )
    state.setdefault("findings", []).extend(findings)
    state["runs"] = int(state.get("runs", 0) or 0) + 1
    return state
