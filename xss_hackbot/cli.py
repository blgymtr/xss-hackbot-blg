"""Command line interface.

  python -m xss_hackbot scan <url>... [options]
  python -m xss_hackbot ui  [--port 8777]
  python -m xss_hackbot lab [--port 8927]
  python -m xss_hackbot payloads [--context html|script|attr-dq|...]
  python -m xss_hackbot self-test
  python -m xss_hackbot cli -u URL [lostsec-style flat flags]
  python -m xss_hackbot -u URL [lostsec-style flat flags]   (no subcommand)
"""
from __future__ import annotations

import argparse
import json
import sys
import time

from . import __version__
from .config import ScanConfig
from .discovery import Crawler, passive_from_files
from .payloads import all_base_payloads, context_payloads, payload_counts
from .ratelimit import PerHostLimiter
from .scanner import Scanner
from .scope import Scope
from .urls import normalize_url


def _log_printer(quiet: bool = False):
    def _log(level: str, msg: str) -> None:
        if quiet and level == "INFO":
            return
        ts = time.strftime("%H:%M:%S")
        print(f"{ts} {level:4} {msg}", flush=True)
    return _log


def _merge_config(args, base: ScanConfig | None = None) -> ScanConfig:
    cfg = base or ScanConfig()
    if getattr(args, "config", None):
        try:
            with open(args.config, "r", encoding="utf-8") as f:
                data = json.load(f)
            cfg = ScanConfig.from_dict(data)
        except Exception as exc:
            print(f"WARN could not read config {args.config}: {exc}", file=sys.stderr)
    for attr, key in (
        ("threads", "threads"), ("rps", "rps_per_host"), ("timeout", "timeout"),
        ("browser", "browser"), ("browser_pages", "browser_pages"),
        ("waf_bypass", "waf_bypass"), ("ai", "ai"), ("ai_model", "ai_model"),
        ("out_dir", "results_dir"), ("proof_dir", "proof_dir"),
        ("max_targets", "max_targets"), ("hidden_limit", "hidden_param_limit"),
        ("payload_limit", "payload_limit"), ("max_per_point", "max_payloads_per_point"),
        ("max_browser_checks", "max_browser_checks"), ("crawl_depth", "crawl_depth"),
    ):
        val = getattr(args, attr, None)
        if val is not None:
            setattr(cfg, key, val)
    if getattr(args, "scope", None):
        cfg.scopes = list(args.scope)
    if getattr(args, "exclude", None):
        cfg.exclusions = list(args.exclude)
    if getattr(args, "skip_static", None) is not None:
        cfg.skip_static = args.skip_static
    if getattr(args, "only_params", None) is not None:
        cfg.only_with_params = args.only_params
    if getattr(args, "extra_param", None):
        cfg.extra_params = list(dict.fromkeys(cfg.extra_params + list(args.extra_param)))
    if getattr(args, "inject_header", None):
        cfg.header_inject_names = list(args.inject_header)
    if getattr(args, "proxy", None):
        cfg.proxy = args.proxy
    if getattr(args, "telegram_token", None):
        cfg.telegram_bot_token = args.telegram_token
    if getattr(args, "telegram_chat", None):
        cfg.telegram_chat_id = args.telegram_chat
    if getattr(args, "telegram", False):
        cfg.telegram_on_confirmed = True
    if getattr(args, "reports", False):
        cfg.auto_reports = True
    if getattr(args, "reports_dir", None):
        cfg.reports_dir = args.reports_dir
    for k, v in (getattr(args, "header", None) or []):
        if k.lower() == "user-agent":
            cfg.user_agent = v
        else:
            cfg.auth_header_name, cfg.auth_header_value = k, v
    if getattr(args, "no_save", False):
        cfg.save_results = False
    return cfg


def cmd_scan(args) -> int:
    log = _log_printer(getattr(args, "quiet", False))
    cfg = _merge_config(args)
    urls = list(args.urls or [])
    scope = Scope(cfg.scopes, cfg.exclusions)

    if args.active:
        log("INFO", "active discovery: bounded same-scope crawl (links, forms, JS in memory)")
        crawler = Crawler(cfg, scope, PerHostLimiter(cfg.rps_per_host))
        got = crawler.active(urls, log=log)
        urls = list(dict.fromkeys(urls + got.urls))
        args.discovered = got.to_dict()
    discovered = getattr(args, "discovered", None) or {}
    if args.file:
        more = passive_from_files(args.file, scope, cfg.skip_static, log=log)
        urls = list(dict.fromkeys(urls + more))
    if args.har:
        more = passive_from_files(args.har, scope, cfg.skip_static, log=log)
        urls = list(dict.fromkeys(urls + more))
    if args.burp_xml:
        more = passive_from_files(args.burp_xml, scope, cfg.skip_static, log=log)
        urls = list(dict.fromkeys(urls + more))

    if not urls:
        log("WARN", "no targets — pass URLs, --file/--har, or --active")
        return 2

    scanner = Scanner(cfg, log=log)
    report = scanner.run(urls, discovered=discovered)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=1, ensure_ascii=False)
        log("INFO", f"report written -> {args.json_out}")
    return 0 if report.get("findings") is None else 0


def cmd_lab(args) -> int:
    from .lab import create_server

    srv = create_server(args.port)
    print(f"xss-hackbot lab on http://127.0.0.1:{args.port} (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def cmd_ui(args) -> int:
    from .webui import BotState, create_ui_server

    cfg = ScanConfig()
    if args.config:
        try:
            with open(args.config, "r", encoding="utf-8") as f:
                cfg = ScanConfig.from_dict(json.load(f))
        except Exception as exc:
            print(f"WARN could not read config: {exc}", file=sys.stderr)
    state = BotState(cfg)
    if args.url:
        state.add_targets(args.url)
    srv, _ = create_ui_server(args.host, args.port, state)
    print(f"xss-hackbot dashboard on http://{args.host}:{args.port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def cmd_payloads(args) -> int:
    counts = payload_counts()
    print("counts:", json.dumps(counts))
    if args.context:
        for p in context_payloads(args.context):
            print(p)
    else:
        for p in all_base_payloads():
            print(p)
    return 0


def cmd_self_test(args) -> int:
    """Start the local lab and run a scan against it end-to-end."""
    from .lab import create_server

    log = _log_printer(False)
    srv = create_server(0)
    port = srv.server_address[1]
    import threading
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    urls = [base + "/search?q=1", base + "/?x=2", base + "/json?q=3"]
    cfg = ScanConfig(
        threads=4, rps_per_host=40.0, browser=False, save_results=False,
        max_targets=20, hidden_param_limit=2, max_payloads_per_point=6,
        scopes=["127.0.0.1"], skip_static=False,
    )
    scanner = Scanner(cfg, log=log)
    report = scanner.run(urls)
    n = len(report.get("findings", []))
    print(f"self-test: {n} finding(s), {report['stats'].get('requests', 0)} request(s)")
    try:
        srv.shutdown()
    except Exception:
        pass
    return 0 if n > 0 else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="xss-hackbot",
        description="context-aware XSS reflection scanner (authorised targets only)",
        epilog="Lostsec-style flat CLI mode: 'python -m xss_hackbot cli -h' "
               "(or pass flat flags directly without a subcommand, e.g. "
               "python -m xss_hackbot -u https://target.example/?q=1 --scope '*.target.example' --no-browser)",
    )
    p.add_argument("--version", action="version", version=f"xss-hackbot {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan URLs")
    s.add_argument("urls", nargs="*")
    s.add_argument("--config", help="JSON config file")
    s.add_argument("--scope", action="append", help="allow glob, e.g. *.target.tld (repeatable)")
    s.add_argument("--exclude", action="append", help="deny glob, e.g. out.target.tld (repeatable)")
    s.add_argument("--threads", type=int)
    s.add_argument("--rps", type=float, help="requests per second per host (default 5)")
    s.add_argument("--timeout", type=float)
    s.add_argument("--browser", dest="browser", action="store_true", default=None)
    s.add_argument("--no-browser", dest="browser", action="store_false")
    s.add_argument("--browser-pages", type=int)
    s.add_argument("--waf-bypass", dest="waf_bypass", action="store_true", default=None)
    s.add_argument("--no-waf-bypass", dest="waf_bypass", action="store_false")
    s.add_argument("--ai", action="store_true", default=None)
    s.add_argument("--ai-model")
    s.add_argument("--header", nargs=2, action="append", metavar=("NAME", "VALUE"), help="e.g. --header X-Bug-Bounty researcher")
    s.add_argument("--inject-header", action="append", help="header name to use as injection point (default Referer)")
    s.add_argument("--extra-param", action="append", help="extra parameter name to inject (repeatable)")
    s.add_argument("--active", action="store_true", help="run bounded active discovery before scanning")
    s.add_argument("--file", action="append", help="URL list text file (authorised observations)")
    s.add_argument("--har", action="append", help="HAR export file (authorised browser observations)")
    s.add_argument("--burp-xml", action="append", help="Burp Suite XML export (sitemap items) to import URLs from")
    s.add_argument("--proxy", default=None, help="route HTTP(S) via a proxy, e.g. Burp: http://127.0.0.1:8080")
    s.add_argument("--telegram", action="store_true", help="Telegram alert on confirmed findings")
    s.add_argument("--telegram-token", default=None, help="Telegram bot token (or env TELEGRAM_BOT_TOKEN)")
    s.add_argument("--telegram-chat", default=None, help="Telegram chat id (or env TELEGRAM_CHAT_ID)")
    s.add_argument("--reports", action="store_true", help="write a bug-bounty report draft per confirmed finding")
    s.add_argument("--reports-dir", default=None, help="folder for report drafts (default reports/)")
    s.add_argument("--skip-static", dest="skip_static", action="store_true", default=None)
    s.add_argument("--no-skip-static", dest="skip_static", action="store_false")
    s.add_argument("--only-params", dest="only_params", action="store_true", default=None)
    s.add_argument("--out-dir", default=None)
    s.add_argument("--proof-dir", default=None)
    s.add_argument("--json-out", default=None)
    s.add_argument("--max-targets", type=int)
    s.add_argument("--hidden-limit", type=int)
    s.add_argument("--payload-limit", type=int)
    s.add_argument("--max-per-point", type=int)
    s.add_argument("--max-browser-checks", type=int)
    s.add_argument("--crawl-depth", type=int)
    s.add_argument("--no-save", action="store_true")
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(func=cmd_scan)

    u = sub.add_parser("ui", help="open local dashboard")
    u.add_argument("--host", default="127.0.0.1")
    u.add_argument("--port", type=int, default=8777)
    u.add_argument("--config")
    u.add_argument("--url", action="append")
    u.set_defaults(func=cmd_ui)

    lab = sub.add_parser("lab", help="run local vulnerable lab")
    lab.add_argument("--port", type=int, default=8927)
    lab.set_defaults(func=cmd_lab)

    pl = sub.add_parser("payloads", help="list payload sets")
    pl.add_argument("--context")
    pl.set_defaults(func=cmd_payloads)

    st = sub.add_parser("self-test", help="end-to-end scan against the local lab")
    st.set_defaults(func=cmd_self_test)

    from .cli_flat import add_flat_arguments, cmd_cli

    c = sub.add_parser("cli", help="lostsec-style flat CLI mode (also usable as bare flags without a subcommand)")
    add_flat_arguments(c)
    c.set_defaults(func=cmd_cli)
    return p


_COMMANDS = {"scan", "ui", "lab", "payloads", "self-test", "cli"}


def _is_flat_invocation(argv: list[str]) -> bool:
    """True when argv starts with flat-mode flags instead of a known subcommand."""
    if not argv:
        return False
    first = argv[0]
    if first in _COMMANDS:
        return False
    if first in ("-h", "--help", "--version"):
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if _is_flat_invocation(args_list):
        from .cli_flat import build_flat_parser

        parser = build_flat_parser(prog="xss-hackbot")
        args = parser.parse_args(args_list)
        return args.func(args)
    parser = build_parser()
    args = parser.parse_args(args_list)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
