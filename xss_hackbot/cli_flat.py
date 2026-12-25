"""Lostsec-style flat CLI mode for xss-hackbot.

Invoked either explicitly:

    python -m xss_hackbot cli -u https://target.example/search?q=1 --scope '*.target.example' --no-browser

or as bare flags without a subcommand:

    python -m xss_hackbot -u https://target.example/search?q=1 --scope '*.target.example' --no-browser

The flag surface mirrors the `lostsec-xss` `xss_engine.py -h` reference and is
mapped onto the existing ScanConfig / Scanner engine. Existing subcommands
(`scan`, `ui`, `lab`, `payloads`, `self-test`) keep their own parsers unchanged.

Flat-mode defaults (when no `--config` is passed):
  * headless browser proof ON unless `--no-browser` (the reference defaults to
    a headless browser; Playwright is optional and skipped with a warning if
    unavailable);
  * query/path/extension/hidden/form points ON; request headers, cookies,
    fragment (`--dom`) and postMessage injection are opt-in via their flags;
  * `--dom` also enables the DOM redirect-sink probe;
  * Telegram/Discord alerts are enabled automatically when credentials exist
    (flags or env) unless `--no-telegram` / `--no-discord` is passed.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from urllib.parse import urlsplit

from . import __version__
from .config import ScanConfig
from .discovery import (
    Crawler, extract_urls_from_text, mine_params_from_file, mine_params_from_urls,
    passive_from_files,
)
from .injection import prepare_targets
from .notify import discord_config_from_env, telegram_config_from_env
from .ratelimit import PerHostLimiter
from .scanner import Scanner
from .scope import Scope
from .session import (
    DEFAULT_STATE_FILE, load_state, merge_report, new_state, pending_urls,
    save_state,
)
from .urls import normalize_url


def _flat_log_printer(quiet: bool = False, verbose: bool = False):
    def _log(level: str, msg: str) -> None:
        if quiet and level == "INFO":
            return
        ts = time.strftime("%H:%M:%S")
        print(f"{ts} {level:4} {msg}", flush=True)
    return _log


def _dedupe(items) -> list:
    return list(dict.fromkeys(x for x in items if x))


def _csv_tokens(values) -> list[str]:
    """Flatten a string / list of comma-separated strings into tokens."""
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    out: list[str] = []
    for value in values:
        for part in str(value or "").split(","):
            part = part.strip()
            if part:
                out.append(part)
    return out


def _norm_engine(name: str) -> str:
    n = str(name or "").strip().lower()
    if n in ("chrome", "chromium", "google-chrome", "edge", "msedge", "chromium-browser"):
        return "chromium"
    if n in ("firefox", "gecko"):
        return "firefox"
    if n in ("webkit", "safari"):
        return "webkit"
    return n or "chromium"


def _domain_pattern(value: str) -> str:
    """Convert --passive DOMAIN (or URL) to a Scope allow glob."""
    v = str(value or "").strip()
    if not v:
        return ""
    if "://" in v:
        host = urlsplit(v).hostname or ""
    else:
        host = v.split("/", 1)[0]
    host = host.strip().lower().strip(".")
    if not host:
        return ""
    if host.startswith("*."):
        return host
    return "*." + host


def _parse_header_args(groups) -> list[tuple[str, str]]:
    """Parse -H/--header values: 'Name: Value', 'Name Value' or [Name, Value]."""
    out: list[tuple[str, str]] = []
    for group in groups or []:
        parts = list(group) if isinstance(group, (list, tuple)) else [str(group)]
        parts = [str(p).strip() for p in parts if str(p).strip()]
        if not parts:
            continue
        if len(parts) == 1:
            token = parts[0]
            if ":" in token:
                name, value = token.split(":", 1)
            else:
                bits = token.split(None, 1)
                if len(bits) != 2:
                    continue
                name, value = bits
        else:
            name = parts[0].rstrip(":")
            value = " ".join(parts[1:])
        name, value = name.strip(), value.strip()
        if name:
            out.append((name, value))
    return out


def add_flat_arguments(p: argparse.ArgumentParser) -> argparse.ArgumentParser:
    """Register the lostsec-style flat flag surface on *p*."""
    p.add_argument("--version", action="version", version=f"xss-hackbot {__version__}")

    # --- targets / discovery ------------------------------------------------
    p.add_argument("-u", "--url", dest="urls", action="append", metavar="URL",
                   help="target URL (repeatable)")
    p.add_argument("-l", "--list", "--file", dest="file", action="append", metavar="LIST",
                   help="URL list file: txt, HAR or Burp XML export (repeatable)")
    p.add_argument("--har", dest="har", action="append", metavar="FILE",
                   help="HAR export with authorised browser observations (repeatable)")
    p.add_argument("--burp-xml", dest="burp_xml", action="append", metavar="FILE",
                   help="Burp Suite XML export to import URLs from (repeatable)")
    p.add_argument("--active", dest="active", nargs="?", const="", action="append", metavar="TARGET",
                   help="bounded same-scope active discovery before scanning; optional TARGET seed URL")
    p.add_argument("--passive", dest="passive", action="append", metavar="DOMAIN",
                   help="allow-domain (scope glob) for passive list import, e.g. example.com")
    p.add_argument("--scope", dest="scope", action="append", metavar="GLOB",
                   help="allow host glob, e.g. '*.target.tld' (repeatable)")
    p.add_argument("--exclude", dest="exclude", action="append", metavar="GLOB",
                   help="deny host glob, e.g. out-of-scope.target.tld (repeatable)")
    p.add_argument("--discover", dest="discover", action="store_true",
                   help="enable bounded same-scope active discovery before scanning")
    p.add_argument("--params", dest="params", action="append", metavar="PARAMS",
                   help="extra parameter names to inject, comma-separated (repeatable)")
    p.add_argument("--extra-param", dest="extra_param", action="append", metavar="NAME",
                   help="extra parameter name to inject (repeatable)")
    p.add_argument("--mine", dest="mine", action="store_true",
                   help="mine extra parameter names from the given URLs and list files")
    p.add_argument("--mine-list", dest="mine_list", action="append", metavar="FILE",
                   help="mine parameter names from URL/JS text in FILE (repeatable)")

    # --- URL / injection filters -------------------------------------------
    p.add_argument("--no-filter", dest="no_filter", action="store_true",
                   help="disable URL clean-up filters (keep static-looking URLs; no filter drops)")
    p.add_argument("--only-params", dest="only_params", action="store_true", default=None,
                   help="only scan URLs that already have query parameters")
    p.add_argument("--no-query", dest="no_query", action="store_true",
                   help="do not build injection points on query parameters")
    p.add_argument("--no-path", dest="no_path", action="store_true",
                   help="do not inject into path segments")
    p.add_argument("--no-ext", dest="no_ext", action="store_true",
                   help="do not inject into the file extension position")
    p.add_argument("--headers", dest="headers", action="store_true", default=None,
                   help="enable request-header injection points (flat default: off)")
    p.add_argument("--inject-header", "--inject-headers", dest="inject_header", action="append",
                   metavar="NAME[,NAME]", help="header name(s) to use as injection points (implies --headers)")
    p.add_argument("--cookies", dest="cookies", action="store_true", default=None,
                   help="enable cookie-value injection points (flat default: off)")
    p.add_argument("--dom", dest="dom", action="store_true", default=None,
                   help="enable DOM points: #fragment injection and the DOM redirect probe")
    p.add_argument("--postmessage", dest="postmessage", action="store_true", default=None,
                   help="enable the postMessage DOM injection point")
    p.add_argument("-p", "--payloads", dest="payloads", action="append", metavar="PAYLOADS",
                   help="payload filter: set names (all,base,waf_bypass,alt_events,context,html,...), "
                        "1-based ids, or literal payloads; comma-separated (repeatable)")
    p.add_argument("--all-payloads", dest="all_payloads", action="store_true",
                   help="test every payload in every battery (ignores the per-point cap)")
    p.add_argument("--max-per-point", dest="max_per_point", type=int,
                   help="max payloads per reflected injection point")
    p.add_argument("--payload-limit", dest="payload_limit", type=int,
                   help="overall payload limit per point (0 = no limit)")

    # --- engine -------------------------------------------------------------
    p.add_argument("-t", "--threads", dest="threads", type=int, help="worker threads")
    p.add_argument("-b", "--browsers", dest="browsers", action="append", metavar="BROWSERS",
                   help="browser engine(s): chromium, firefox, webkit (comma-separated, repeatable)")
    p.add_argument("--rps", dest="rps", type=float, help="requests per second per host (default 5)")
    p.add_argument("--timeout", dest="timeout", type=float, help="HTTP timeout in seconds")
    p.add_argument("--delay", dest="delay", type=float,
                   help="extra seconds to sleep before each request")
    p.add_argument("--wait", dest="wait", type=float,
                   help="seconds to wait after browser page load before checking dialogs/sinks")
    p.add_argument("--browser", dest="browser", action="store_true", default=None,
                   help="enable headless browser confirmation")
    p.add_argument("--no-browser", dest="browser", action="store_false",
                   help="disable browser confirmation (HTTP-only scan)")
    p.add_argument("--show-browser", dest="show_browser", action="store_true",
                   help="launch the browser visibly (headless off; implies browser on)")
    p.add_argument("--browser-pages", dest="browser_pages", type=int,
                   help="browser page budget shown in the engine log")
    p.add_argument("--no-adapt", dest="no_adapt", action="store_true",
                   help="disable adaptive WAF-variant retries on blocked payloads")
    p.add_argument("--waf-bypass", dest="waf_bypass", action="store_true", default=None,
                   help="enable payload mutations + alternate events (default on)")
    p.add_argument("--no-waf-bypass", dest="waf_bypass", action="store_false",
                   help="disable WAF-bypass payload mutations")
    p.add_argument("--waf-max", dest="waf_max", type=int,
                   help="max WAF-bypass mutations tried per blocked payload")
    p.add_argument("--ai", dest="ai", action="store_true", default=None,
                   help="ask the configured AI model for payloads where nothing runs")
    p.add_argument("--ai-points", dest="ai_points", type=int,
                   help="max injection points sent to AI per scan (0 = unlimited)")
    p.add_argument("--ai-rounds", dest="ai_rounds", type=int,
                   help="AI follow-up rounds per point (default 1)")
    p.add_argument("--ai-model", dest="ai_model", metavar="MODEL",
                   help="AI model id (or env XSS_HACKBOT_AI_MODEL)")
    p.add_argument("--max-checks", "--max-browser-checks", dest="max_checks", type=int,
                   help="max browser confirmation checks per scan")
    p.add_argument("--keep-going", dest="keep_going", action="store_true",
                   help="continue past target/request errors and keep partial state")
    p.add_argument("--no-skip-blocked", dest="no_skip_blocked", action="store_true",
                   help="also analyse WAF-blocked responses for raw reflection")
    p.add_argument("--no-screenshots", dest="no_screenshots", action="store_true",
                   help="never save browser proof screenshots")
    p.add_argument("--screens-dir", dest="screens_dir", metavar="DIR",
                   help="directory for browser proof screenshots (enables screenshots)")

    # --- session / output ---------------------------------------------------
    p.add_argument("--state", dest="state", metavar="FILE",
                   help="scan state JSON for --resume (default: %s)" % DEFAULT_STATE_FILE)
    p.add_argument("--resume", dest="resume", action="store_true",
                   help="skip targets already marked done in the state file")
    p.add_argument("-o", "--output", dest="output", metavar="FILE",
                   help="write the full report (JSON; markdown if FILE ends with .md)")
    p.add_argument("--json-out", dest="json_out", metavar="FILE",
                   help="write an extra copy of the report JSON")
    p.add_argument("-v", "--verbose", dest="verbose", action="store_true",
                   help="verbose logging (effective config and resolved targets)")
    p.add_argument("--quiet", dest="quiet", action="store_true", help="hide INFO lines")
    p.add_argument("--config", dest="config", metavar="FILE",
                   help="JSON ScanConfig base file (flags override it)")
    p.add_argument("--out-dir", dest="out_dir", metavar="DIR",
                   help="results directory for auto-saved scan JSON")
    p.add_argument("--proof-dir", dest="proof_dir", metavar="DIR",
                   help="directory for browser proof screenshots")
    p.add_argument("--no-save", dest="no_save", action="store_true",
                   help="do not auto-save results to the results directory")
    p.add_argument("--reports", dest="reports", action="store_true",
                   help="write a bug-bounty report draft per confirmed finding")
    p.add_argument("--reports-dir", dest="reports_dir", metavar="DIR",
                   help="folder for report drafts (default reports/)")
    p.add_argument("--max-targets", dest="max_targets", type=int)
    p.add_argument("--crawl-depth", dest="crawl_depth", type=int)
    p.add_argument("--hidden-limit", dest="hidden_limit", type=int)

    # --- transport ----------------------------------------------------------
    p.add_argument("-c", "--cookie", dest="cookie", metavar="COOKIE",
                   help="raw Cookie header value sent with requests")
    p.add_argument("-H", "--header", dest="header", action="append", nargs="+", metavar="HEADER",
                   help="extra header, e.g. -H 'X-Bug-Bounty: researcher' (repeatable)")
    p.add_argument("--proxy", dest="proxy", metavar="URL",
                   help="route HTTP(S) and browser traffic through a proxy, e.g. http://127.0.0.1:8080")

    # --- notifications ------------------------------------------------------
    p.add_argument("--telegram", dest="telegram", action="store_true", default=None,
                   help="send a Telegram alert on confirmed findings")
    p.add_argument("--no-telegram", dest="no_telegram", action="store_true",
                   help="disable Telegram alerts (even if credentials exist)")
    p.add_argument("--tg-token", "--telegram-token", dest="tg_token", metavar="TOKEN",
                   help="Telegram bot token (or env TELEGRAM_BOT_TOKEN)")
    p.add_argument("--tg-chat", "--telegram-chat", dest="tg_chat", metavar="CHAT",
                   help="Telegram chat id (or env TELEGRAM_CHAT_ID)")
    p.add_argument("--setup-telegram", dest="setup_telegram", action="store_true",
                   help="print Telegram setup instructions and validate env vars (sends nothing)")
    p.add_argument("--discord-webhook", dest="discord_webhook", metavar="URL",
                   help="Discord webhook URL (or env DISCORD_WEBHOOK_URL)")
    p.add_argument("--no-discord", dest="no_discord", action="store_true",
                   help="disable Discord alerts (even if a webhook exists)")
    p.add_argument("--setup-discord", dest="setup_discord", action="store_true",
                   help="print Discord setup instructions and validate env vars (sends nothing)")

    # --- compatibility / conservative flags ---------------------------------
    p.add_argument("--fixed-u", dest="fixed_u", action="store_true",
                   help="keep URLs as given / do not synthesise URL variants "
                        "(accepted and stored in config; injection behaviour stays conservative)")
    return p


def build_flat_parser(prog: str = "xss-hackbot cli") -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=prog,
        description="Lostsec-style flat CLI mode for xss-hackbot (authorised targets only). "
                    "Also available as bare flags without a subcommand: "
                    "python -m xss_hackbot -u URL --scope '*.tld' --no-browser",
        epilog="Examples:  python -m xss_hackbot -u https://t.example/search?q=1 --scope '*.t.example' --no-browser  |  "
               "python -m xss_hackbot cli -l urls.txt --passive t.example --headers --cookies --dom --postmessage  |  "
               "python -m xss_hackbot -u https://t.example/ --scope '*.t.example' --discover --state state.json --resume",
    )
    add_flat_arguments(p)
    p.set_defaults(func=cmd_cli)
    return p


# ---------------------------------------------------------------------------
# Flag -> ScanConfig mapping
# ---------------------------------------------------------------------------
def _load_config_file(path: str) -> ScanConfig:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return ScanConfig.from_dict(json.load(fh))
    except Exception as exc:
        print(f"WARN could not read config {path}: {exc}", file=sys.stderr)
        return ScanConfig()


def flat_config_from_args(args, log=None) -> ScanConfig:
    """Map flat CLI flags onto an existing `ScanConfig` (no network)."""
    g = lambda name, default=None: getattr(args, name, default)
    base_from_file = bool(g("config"))
    cfg = _load_config_file(g("config")) if base_from_file else ScanConfig()

    # Flat-mode reference defaults (only when no --config base was supplied).
    if not base_from_file:
        cfg.browser = True                       # --no-browser turns it off
        cfg.injection.headers = False            # --headers
        cfg.injection.cookies = False            # --cookies
        cfg.injection.fragment = False           # --dom
        cfg.injection.postmessage = False        # --postmessage
        cfg.dom_redirect_probe = False           # --dom

    # Engine
    if g("threads") is not None:
        cfg.threads = max(1, int(g("threads")))
    if g("rps") is not None:
        cfg.rps_per_host = float(g("rps"))
    if g("timeout") is not None:
        cfg.timeout = float(g("timeout"))
    if g("delay") is not None:
        cfg.delay = max(0.0, float(g("delay")))
    if g("wait") is not None:
        cfg.browser_wait_ms = max(0, int(float(g("wait")) * 1000))
    if g("browser") is not None:
        cfg.browser = bool(g("browser"))
    if g("show_browser"):
        cfg.browser = True
        cfg.browser_headless = False
    if g("browser_pages") is not None:
        cfg.browser_pages = max(1, int(g("browser_pages")))
    browsers = _csv_tokens(g("browsers"))
    if browsers:
        cfg.browsers = _dedupe(_norm_engine(b) for b in browsers)
    if g("waf_bypass") is not None:
        cfg.waf_bypass = bool(g("waf_bypass"))
    if g("waf_max") is not None:
        cfg.waf_variants_per_payload = max(1, int(g("waf_max")))
    if g("no_adapt"):
        cfg.adaptive = False
    if g("ai") is not None:
        cfg.ai = bool(g("ai"))
    if g("ai_model"):
        cfg.ai_model = str(g("ai_model"))
    if g("ai_points") is not None:
        cfg.ai_max_points = max(0, int(g("ai_points")))
    if g("ai_rounds") is not None:
        cfg.ai_rounds = max(1, int(g("ai_rounds")))
    if g("max_checks") is not None:
        cfg.max_browser_checks = max(0, int(g("max_checks")))
    if g("max_per_point") is not None:
        cfg.max_payloads_per_point = max(1, int(g("max_per_point")))
    if g("payload_limit") is not None:
        cfg.payload_limit = max(0, int(g("payload_limit")))
    if g("all_payloads"):
        cfg.all_payloads = True
    payload_filter = _csv_tokens(g("payloads"))
    if payload_filter:
        cfg.payload_filter = payload_filter
    if g("keep_going"):
        cfg.keep_going = True
    if g("no_skip_blocked"):
        cfg.skip_blocked = False
    if g("max_targets") is not None:
        cfg.max_targets = max(1, int(g("max_targets")))
    if g("hidden_limit") is not None:
        cfg.hidden_param_limit = max(1, int(g("hidden_limit")))
    if g("crawl_depth") is not None:
        cfg.crawl_depth = max(0, int(g("crawl_depth")))

    # Injection toggles / URL position filters
    if g("headers") is not None:
        cfg.injection.headers = bool(g("headers"))
    if g("cookies") is not None:
        cfg.injection.cookies = bool(g("cookies"))
    if g("dom") is not None:
        cfg.injection.fragment = bool(g("dom"))
        cfg.dom_redirect_probe = bool(g("dom"))
    if g("postmessage") is not None:
        cfg.injection.postmessage = bool(g("postmessage"))
    inject_headers = _csv_tokens(g("inject_header"))
    if inject_headers:
        cfg.header_inject_names = inject_headers
        cfg.injection.headers = True
    if g("no_query"):
        cfg.injection.query = False
    if g("no_path"):
        cfg.injection.path = False
    if g("no_ext"):
        cfg.injection.extension = False
    if g("no_filter"):
        cfg.no_filter = True
        cfg.skip_static = False
        if not g("only_params"):
            cfg.only_with_params = False
    if g("only_params") is not None:
        cfg.only_with_params = bool(g("only_params"))

    # Scope / params / passive domains
    if g("scope") is not None:
        cfg.scopes = [s for s in g("scope") if s]
    if g("exclude") is not None:
        cfg.exclusions = [s for s in g("exclude") if s]
    passive = [p for p in (g("passive") or []) if p and str(p).strip()]
    if passive:
        cfg.passive_domains = _dedupe(list(cfg.passive_domains) + passive)
        for dom in passive:
            pat = _domain_pattern(dom)
            if pat and pat not in cfg.scopes:
                cfg.scopes.append(pat)
    params = _csv_tokens(g("params"))
    params += [p.strip() for p in (g("extra_param") or []) if p and p.strip()]
    if params:
        cfg.extra_params = _dedupe(list(cfg.extra_params) + params)

    # Transport / headers / cookie
    headers = _parse_header_args(g("header"))
    for name, value in headers:
        low = name.lower()
        if low == "user-agent":
            cfg.user_agent = value
        elif low == "cookie":
            cfg.cookie_header = value
        else:
            cfg.extra_headers[name] = value
            cfg.auth_header_name, cfg.auth_header_value = name, value
    if g("cookie") is not None:
        cfg.cookie_header = str(g("cookie"))
    if g("proxy"):
        cfg.proxy = str(g("proxy"))

    # Output / reports
    if g("out_dir"):
        cfg.results_dir = str(g("out_dir"))
    if g("no_save"):
        cfg.save_results = False
    if g("reports"):
        cfg.auto_reports = True
    if g("reports_dir"):
        cfg.reports_dir = str(g("reports_dir"))
    if g("screens_dir") or g("proof_dir"):
        cfg.proof_dir = str(g("screens_dir") or g("proof_dir"))
        cfg.screenshots = True
    if g("no_screenshots"):
        cfg.screenshots = False

    # Notifications (helpers below never send anything; they only print/validate)
    tg_token = g("tg_token") or g("telegram_token")
    tg_chat = g("tg_chat") or g("telegram_chat")
    if tg_token:
        cfg.telegram_bot_token = str(tg_token)
    if tg_chat:
        cfg.telegram_chat_id = str(tg_chat)
    explicit_tg = bool(g("telegram") or tg_token or tg_chat)
    if g("no_telegram"):
        cfg.telegram_on_confirmed = False
    elif explicit_tg:
        cfg.telegram_on_confirmed = True
    elif not base_from_file:
        tok, chat = telegram_config_from_env(cfg.telegram_bot_token, cfg.telegram_chat_id)
        if tok and chat:
            cfg.telegram_on_confirmed = True
    discord_webhook = g("discord_webhook")
    if discord_webhook:
        cfg.discord_webhook_url = str(discord_webhook)
    if g("no_discord"):
        cfg.discord_on_confirmed = False
    elif discord_webhook:
        cfg.discord_on_confirmed = True
    elif not base_from_file:
        if discord_config_from_env(cfg.discord_webhook_url):
            cfg.discord_on_confirmed = True

    # Accepted / conservative flags
    if g("fixed_u"):
        cfg.fixed_url = True
    if g("discover"):
        cfg.discover = True
    if g("verbose"):
        cfg.verbose = True
    return cfg


# ---------------------------------------------------------------------------
# Setup helpers (print instructions / validate env vars; never send)
# ---------------------------------------------------------------------------
def setup_telegram(args=None) -> bool:
    """Print Telegram setup instructions and report env/flag status. No network."""
    token, chat = telegram_config_from_env(
        getattr(args, "tg_token", None) or getattr(args, "telegram_token", None) or "",
        getattr(args, "tg_chat", None) or getattr(args, "telegram_chat", None) or "",
    )
    print("Telegram setup (nothing is sent by this helper):")
    print("  1. Create a bot with @BotFather and copy the bot token.")
    print("  2. Send /start to the bot, then read the chat id (e.g. via @userinfobot).")
    print("  3. Provide credentials via environment or flags:")
    print("       TELEGRAM_BOT_TOKEN=<bot token>   (or --tg-token TOKEN)")
    print("       TELEGRAM_CHAT_ID=<chat id>       (or --tg-chat CHAT)")
    print("  4. Alerts are sent only for confirmed findings; disable with --no-telegram.")
    print(f"  status: TELEGRAM_BOT_TOKEN={'set' if token else 'missing'}, "
          f"TELEGRAM_CHAT_ID={'set' if chat else 'missing'}")
    return bool(token and chat)


def setup_discord(args=None) -> bool:
    """Print Discord setup instructions and report env/flag status. No network."""
    webhook = discord_config_from_env(getattr(args, "discord_webhook", None) or "")
    print("Discord setup (nothing is sent by this helper):")
    print("  1. In Discord: Edit Channel -> Integrations -> Webhooks -> New Webhook.")
    print("  2. Copy the webhook URL and set DISCORD_WEBHOOK_URL=<url> (or --discord-webhook URL).")
    print("  3. Alerts are posted only for confirmed findings; disable with --no-discord.")
    print(f"  status: DISCORD_WEBHOOK_URL={'set' if webhook else 'missing'}")
    return bool(webhook)


# ---------------------------------------------------------------------------
# Input resolution
# ---------------------------------------------------------------------------
def _has_any_target_input(args) -> bool:
    g = lambda name, default=None: getattr(args, name, default)
    return bool(
        g("urls") or g("file") or g("har") or g("burp_xml")
        or g("active") is not None or g("mine_list")
    )


def collect_input_urls(args, cfg: ScanConfig, scope: Scope, log=None, stdin=None) -> list[str]:
    """Resolve -u / -l / --har / --burp-xml / --active seeds / stdin into URLs."""
    g = lambda name, default=None: getattr(args, name, default)
    urls: list[str] = []

    for raw in g("urls") or []:
        clean = normalize_url(str(raw).strip())
        if clean:
            urls.append(clean)
        elif str(raw).strip() and log:
            log("WARN", f"ignoring invalid URL: {str(raw).strip()[:100]}")

    files = list(g("file") or []) + list(g("har") or []) + list(g("burp_xml") or [])
    if files:
        urls += passive_from_files(files, scope, cfg.skip_static, log=log)

    active_targets = [v for v in (g("active") or []) if v and str(v).strip()]
    for target in active_targets:
        clean = normalize_url(str(target).strip())
        if clean:
            urls.append(clean)
        elif log:
            log("WARN", f"ignoring invalid active target: {str(target).strip()[:100]}")

    # Stdin fallback only when no target was supplied and stdin is not a tty.
    if not urls and not active_targets:
        stream = stdin if stdin is not None else sys.stdin
        text = ""
        try:
            if stream is not None and not stream.isatty():
                text = stream.read()
        except Exception:
            text = ""
        from_stdin: list[str] = []
        for raw in extract_urls_from_text(text):
            clean = normalize_url(raw)
            if clean:
                from_stdin.append(clean)
        if from_stdin:
            urls += from_stdin
            if log:
                log("INFO", f"stdin: {len(from_stdin)} URL(s) read")
    return _dedupe(urls)


def mine_extra_params(args, urls: list[str], log=None) -> list[str]:
    """Resolve --mine and --mine-list into extra parameter names (pure local text)."""
    g = lambda name, default=None: getattr(args, name, default)
    names: list[str] = []
    if g("mine"):
        names += mine_params_from_urls(urls or [])
        for path in g("file") or []:
            if path and os.path.isfile(path):
                names += mine_params_from_file(path)
    for path in g("mine_list") or []:
        if not path:
            continue
        if not os.path.isfile(path):
            if log:
                log("WARN", f"mine-list file not found: {str(path)[:120]}")
            continue
        names += mine_params_from_file(path)
    return _dedupe(names)


def write_report_output(path: str, report: dict, force_json: bool = False) -> str:
    """Write the report to *path*: markdown when .md and not force_json, else JSON."""
    dirname = os.path.dirname(path)
    if dirname:
        os.makedirs(dirname, exist_ok=True)
    if not force_json and str(path).lower().endswith(".md"):
        from .report import to_markdown
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(report))
    else:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1, ensure_ascii=False)
    return path


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------
def cmd_cli(args) -> int:
    """Run the lostsec-style flat mode."""
    quiet = bool(getattr(args, "quiet", False))
    verbose = bool(getattr(args, "verbose", False))
    log = _flat_log_printer(quiet, verbose)

    setup_ran = False
    if getattr(args, "setup_telegram", False):
        setup_telegram(args)
        setup_ran = True
    if getattr(args, "setup_discord", False):
        setup_discord(args)
        setup_ran = True
    if setup_ran and not _has_any_target_input(args):
        return 0

    cfg = flat_config_from_args(args, log=log)
    scope = Scope(cfg.scopes, cfg.exclusions)
    urls = collect_input_urls(args, cfg, scope, log=log)

    active_values = [v for v in (getattr(args, "active", None) or []) if v and str(v).strip()]
    active_seeds = [u for u in (normalize_url(str(v).strip()) for v in active_values) if u]
    discover = bool(getattr(args, "discover", False)) or getattr(args, "active", None) is not None

    discovered = None
    if discover and (urls or active_seeds):
        log("INFO", "active discovery: bounded same-scope crawl (links, forms, JS in memory)")
        crawler = Crawler(cfg, scope, PerHostLimiter(cfg.rps_per_host))
        got = crawler.active(_dedupe(active_seeds + urls), log=log)
        urls = _dedupe(urls + active_seeds + got.urls)
        discovered = got.to_dict()
        log("INFO", f"active discovery: {len(got.urls)} URL(s), "
                    f"{len(discovered.get('js_params') or [])} JS param(s)")

    mined = mine_extra_params(args, urls, log=log)
    if mined:
        cfg.extra_params = _dedupe(list(cfg.extra_params) + mined)
        more = "..." if len(mined) > 15 else ""
        log("INFO", f"mined {len(mined)} extra parameter name(s): {', '.join(mined[:15])}{more}")

    if not urls:
        log("WARN", "no targets — pass -u URL, -l FILE, --active TARGET, or pipe URLs on stdin")
        return 2

    effective = prepare_targets(urls, cfg, scope)
    if not effective:
        log("WARN", "no targets in scope — nothing to scan")
        return 0

    state_path = getattr(args, "state", None) or ""
    resume = bool(getattr(args, "resume", False))
    if resume and not state_path:
        state_path = DEFAULT_STATE_FILE
    state = new_state()
    if state_path and resume:
        state = load_state(state_path)

    todo = effective
    if resume:
        todo = pending_urls(effective, state)
        skipped = len(effective) - len(todo)
        log("INFO", f"resume: {len(todo)} pending, {skipped} already done ({state_path})")
        if not todo:
            log("DONE", "resume: all targets already completed — nothing to scan")
            return 0

    if cfg.telegram_on_confirmed:
        tok, chat = telegram_config_from_env(cfg.telegram_bot_token, cfg.telegram_chat_id)
        if not (tok and chat):
            log("WARN", "telegram enabled but TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID missing — alerts will be skipped")
    if cfg.discord_on_confirmed and not discord_config_from_env(cfg.discord_webhook_url):
        log("WARN", "discord enabled but DISCORD_WEBHOOK_URL is missing — alerts will be skipped")

    if verbose:
        log("INFO", f"verbose: targets={len(todo)} threads={cfg.threads} rps={cfg.rps_per_host} "
                    f"delay={cfg.delay} timeout={cfg.timeout} browser={cfg.browser} "
                    f"headless={cfg.browser_headless} browsers={','.join(cfg.browsers)} "
                    f"waf_bypass={cfg.waf_bypass} adaptive={cfg.adaptive} ai={cfg.ai} "
                    f"all_payloads={cfg.all_payloads} payload_filter={cfg.payload_filter} "
                    f"query={cfg.injection.query} path={cfg.injection.path} ext={cfg.injection.extension} "
                    f"headers={cfg.injection.headers} cookies={cfg.injection.cookies} "
                    f"dom={cfg.injection.fragment} postmessage={cfg.injection.postmessage} "
                    f"fixed_url={cfg.fixed_url} keep_going={cfg.keep_going}")
        for u in todo[:20]:
            log("INFO", f"verbose target: {u}")

    scanner = Scanner(cfg, log=log)
    try:
        report = scanner.run(todo, discovered=discovered)
    except Exception as exc:
        log("ERR", f"scan failed: {str(exc)[:180]}")
        if cfg.keep_going and state_path:
            try:
                save_state(state_path, state)
            except Exception:
                pass
        return 1

    output = getattr(args, "output", None)
    if output:
        write_report_output(output, report)
        log("INFO", f"report written -> {output}")
    json_out = getattr(args, "json_out", None)
    if json_out and json_out != output:
        write_report_output(json_out, report, force_json=True)
        log("INFO", f"report written -> {json_out}")

    if state_path:
        try:
            merge_report(state, report)
            save_state(state_path, state)
            log("INFO", f"state saved -> {state_path} ({len(todo)} target(s) done)")
        except Exception as exc:
            log("WARN", f"could not save state: {str(exc)[:120]}")

    if verbose:
        log("INFO", f"verbose: findings={len(report.get('findings', []))} "
                    f"requests={report.get('stats', {}).get('requests', 0)}")
    return 0
