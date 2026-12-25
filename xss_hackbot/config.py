"""Scan configuration (maps to the Engine / Injection points tabs)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class InjectionFlags:
    """Which injection points to build for every target."""

    query: bool = True              # Query parameters
    path: bool = True               # Path segments + append
    extension: bool = True          # File extension
    fragment: bool = True           # #Fragment (DOM)
    headers: bool = True            # Request headers
    postmessage: bool = True        # postMessage (DOM) — browser only
    cookies: bool = True            # Cookie values
    forms: bool = True              # Discover params from page forms
    hidden_params: bool = True      # Find hidden params (wordlist + site's JavaScript)

    def to_dict(self) -> dict[str, bool]:
        return asdict(self)


@dataclass
class ScanConfig:
    # Engine
    threads: int = 10
    rps_per_host: float = 5.0          # default respects <=5 req/s canon; lower per program
    timeout: float = 15.0
    browser: bool = False              # headless Chromium proof
    browser_pages: int = 1             # number of browser pages available
    browser_timeout_ms: int = 7000
    dom_redirect_probe: bool = True    # DOM redirect-sink probe with URL-parser-quirk payloads
    dom_redirect_max_params: int = 8   # candidate redirect params per target
    dom_redirect_max_checks: int = 24  # total browser opens for the DOM redirect probe
    waf_bypass: bool = True            # payload mutations + alternate events
    ai: bool = False                   # "where nothing runs, ask the model"
    ai_model: str = ""                 # provider model id, e.g. from XSS_HACKBOT_AI_MODEL
    ai_max_payloads: int = 6
    ai_context_chars: int = 900
    empty_alert: bool = False          # use alert(1) style (kept default)

    # Payloads
    payload_limit: int = 0             # 0 = all in phase-2 sets
    max_payloads_per_point: int = 22   # hard cap per reflected point in phase 2
    waf_variants_per_payload: int = 6

    # Targets / scopes
    scopes: list[str] = field(default_factory=list)   # allow globs, e.g. "*.target.tld"
    exclusions: list[str] = field(default_factory=list)  # "out-of-scope.target.tld"
    skip_static: bool = True           # Skip static files and look-alike URLs
    only_with_params: bool = False     # Only URLs with parameters
    max_targets: int = 500
    crawl_depth: int = 2
    max_pages_per_host: int = 40

    # Injection knobs
    injection: InjectionFlags = field(default_factory=InjectionFlags)
    extra_params: list[str] = field(default_factory=list)  # "extra params to inject, e.g. q, s, search, redirect, callback"
    hidden_param_limit: int = 25       # hidden params probed per target
    header_inject_names: list[str] = field(default_factory=lambda: ["Referer"])
    cookie_inject_name: str = "xsshb"

    # Transport
    user_agent: str = "Mozilla/5.0 (compatible; xss-hackbot/0.1; authorised-testing)"
    auth_header_name: str = ""         # e.g. "X-Bug-Bounty"
    auth_header_value: str = ""        # e.g. "HackerOne-researcher"

    # Integrations (Burp / Telegram / report drafts)
    proxy: str = ""                    # route HTTP(S) via Burp or any proxy, e.g. http://127.0.0.1:8080
    telegram_bot_token: str = ""       # or env TELEGRAM_BOT_TOKEN
    telegram_chat_id: str = ""         # or env TELEGRAM_CHAT_ID
    telegram_on_confirmed: bool = False  # send a Telegram alert when a finding is confirmed
    auto_reports: bool = False         # write a report draft per confirmed finding
    reports_dir: str = "reports"

    # Output
    results_dir: str = "results"
    save_results: bool = True
    proof_dir: str = ""                # optional: save confirmation screenshots here
    max_browser_checks: int = 30       # cap total browser confirmations per scan
    log_events: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScanConfig":
        cfg = cls()
        for key, value in (data or {}).items():
            if key == "injection" and isinstance(value, dict):
                flags = InjectionFlags()
                for k, v in value.items():
                    if hasattr(flags, k):
                        setattr(flags, k, bool(v))
                cfg.injection = flags
            elif hasattr(cfg, key):
                setattr(cfg, key, value)
        return cfg

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["rps_per_host"] = float(self.rps_per_host)
        return d
