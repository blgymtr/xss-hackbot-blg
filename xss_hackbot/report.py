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
    def _cell(value, limit: int = 0) -> str:
        text = str(value if value is not None else "").replace("|", "\\|").replace("\r", " ").replace("\n", " ")
        return text[:limit] if limit else text

    for f in report.get("findings", []):
        payload = _cell(f.get("payload", ""), 90)
        lines.append(
            f"| {_cell(f.get('severity',''))} | {_cell(f.get('type',''))} | {_cell(f.get('parameter',''))} | `{payload}` | "
            f"{_cell(f.get('http',''))} | {_cell(f.get('context',''))} | {_cell(f.get('url',''))} |"
        )
    if not report.get("findings"):
        lines.append("| - | - | - | - | - | - | - |")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Auto bug-bounty report drafts (one markdown file per confirmed finding)
# ---------------------------------------------------------------------------
def _slug(value: str, n: int = 36) -> str:
    s = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in str(value or "")).strip("-")
    return (s or "finding")[:n]


def build_finding_report(finding: dict) -> str:
    """Markdown draft for one confirmed finding (human-reviewable, no secrets)."""
    f = finding or {}
    kind = str(f.get("type", "Confirmed"))
    param = str(f.get("parameter", ""))
    payload = str(f.get("payload", ""))
    url = str(f.get("url", ""))
    context = str(f.get("context", ""))
    http = str(f.get("http", ""))
    note = str(f.get("note", ""))
    created = str(f.get("created_at", ""))
    proof_line = note if note else "(see saved scan results JSON)"

    return "\n".join([
        f"# XSS ({kind}) in `{param}` — {context} context",
        "",
        "## Summary",
        f"User-controlled input in parameter `{param}` is reflected in a `{context}` context and",
        f"executes JavaScript in the vulnerable page (proof: headless Chromium dialog — {proof_line}).",
        "",
        "## Affected",
        f"- URL: {url}",
        f"- Parameter: `{param}`",
        f"- Context: `{context}`",
        f"- HTTP status: {http}",
        f"- Method: {f.get('method', 'GET')}",
        f"- Found at: {created}",
        "",
        "## Proof of concept",
        "Payload:",
        "",
        "```",
        payload.replace("```", "'''"),
        "```",
        "",
        "Evidence: " + proof_line,
        "",
        "## Steps to reproduce",
        "1. Open the URL above (the parameter already contains the payload).",
        "2. Observe the JavaScript dialog carrying the same numeric id as the payload.",
        "",
        "## Impact",
        "Arbitrary JavaScript execution in the origin of the affected page. An attacker can read",
        "same-origin data / act with the victim's session depending on the page's cookies and CSP.",
        "",
        "## Remediation",
        "- Apply context-aware output encoding (HTML-escape body/attribute contexts; JS/URL encode in",
        "  script and URL contexts).",
        "- Prefer not to reflect raw request input; use a strict CSP as defence in depth.",
        "",
        f"<!-- xss-hackbot finding #{f.get('id', 0)} -->",
        "",
    ])


def write_finding_drafts(report: dict, reports_dir: str = "reports") -> list[str]:
    """Write one markdown draft per Confirmed/Dom finding. Returns file paths."""
    os.makedirs(reports_dir, exist_ok=True)
    paths: list[str] = []
    confirmed = [f for f in report.get("findings", []) if f.get("type") in ("Confirmed", "Dom")]
    for f in confirmed:
        name = f"{int(f.get('id', 0)):03d}-{_slug(f.get('parameter', ''))}-{_slug(f.get('context', ''))}.md"
        path = os.path.join(reports_dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(build_finding_report(f))
        paths.append(path)
    return paths

