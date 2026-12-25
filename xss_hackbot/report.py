"""Result persistence: JSON auto-save + markdown summary."""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any


def save_results(report: dict, results_dir: str, name: str | None = None) -> str:
    """Write the scan report JSON (auto-saved at the end of every scan)."""
    os.makedirs(results_dir, exist_ok=True)
    if not name:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        name = f"scan_{stamp}.json"
    path = os.path.join(results_dir, name)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1, ensure_ascii=False)
    return path


def summary_line(stats: dict) -> str:
    """The DONE line from the live log."""
    return (
        "finished in {elapsed:.1f}s | {requests} requests | {reflected} reflected | "
        "{confirmed} confirmed | {skipped_payloads} skipped payloads | {waf_blocked} blocked | "
        "{rate_limited} rate-limited | {errors} errors"
    ).format(
        elapsed=float(stats.get("elapsed", 0.0)),
        requests=stats.get("requests", 0),
        reflected=stats.get("reflected", 0),
        confirmed=stats.get("confirmed", 0),
        skipped_payloads=stats.get("skipped_payloads", 0),
        waf_blocked=stats.get("waf_blocked", 0),
        rate_limited=stats.get("rate_limited", 0),
        errors=stats.get("errors", 0),
    )


def to_markdown(report: dict[str, Any]) -> str:
    """Human-readable markdown summary of a saved report."""
    stats = report.get("stats", {})
    lines = [
        "# xss-hackbot scan report",
        "",
        f"- started: {report.get('started_at', '')}",
        f"- finished: {report.get('finished_at', '')}",
        f"- targets: {stats.get('targets', 0)} | injection points: {stats.get('injection_points', 0)}",
        f"- requests: {stats.get('requests', 0)} | reflected: {stats.get('reflected', 0)} | confirmed: {stats.get('confirmed', 0)}",
        f"- waf blocked: {stats.get('waf_blocked', 0)} | rate limited: {stats.get('rate_limited', 0)} | errors: {stats.get('errors', 0)}",
        "",
        "## Findings",
        "",
        "| Severity | Type | Parameter | Payload | HTTP | Context | URL |",
        "|---|---|---|---|---|---|---|",
    ]
    for f in report.get("findings", []):
        payload = str(f.get("payload", "")).replace("|", "\\|").replace("\n", " ")[:90]
        url = str(f.get("url", "")).replace("|", "\\|")
        lines.append(
            f"| {f.get('severity','')} | {f.get('type','')} | {f.get('parameter','')} | `{payload}` | "
            f"{f.get('http','')} | {f.get('context','')} | {url} |"
        )
    if not report.get("findings"):
        lines.append("| - | - | - | - | - | - | - |")
    lines.append("")
    return "\n".join(lines)
