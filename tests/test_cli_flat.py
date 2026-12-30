import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from unittest import mock

from xss_hackbot import cli
from xss_hackbot.cli_flat import (
    build_flat_parser, collect_input_urls, flat_config_from_args, mine_extra_params,
    setup_discord, setup_telegram, write_report_output,
)
from xss_hackbot.config import ScanConfig
from xss_hackbot.discovery import mine_params_from_text, mine_params_from_urls
from xss_hackbot.injection import build_injection_points, prepare_targets
from xss_hackbot.lab import create_server
from xss_hackbot.notify import (
    DiscordNotifier, discord_config_from_env, send_discord_webhook,
)
from xss_hackbot.payloads import BASE_PAYLOADS, WAF_BYPASS_PAYLOADS, all_base_payloads, resolve_payload_filter
from xss_hackbot.scanner import Scanner
from xss_hackbot.scope import Scope
from xss_hackbot.session import (
    load_state, mark_targets, merge_report, new_state, pending_urls, save_state,
    target_done,
)

FULL_FLAGS = [
    "-u", "https://t.example/search?q=1",
    "-u", "https://t.example/page?x=2",
    "-l", "urls.txt",
    "--har", "obs.har",
    "--burp-xml", "burp.xml",
    "--active", "https://t.example/",
    "--passive", "t.example",
    "--scope", "*.t.example",
    "--exclude", "admin.t.example",
    "--no-filter", "--only-params", "--no-query", "--no-path", "--no-ext",
    "--discover", "--params", "a,b", "--mine", "--mine-list", "extra.txt",
    "--headers", "--inject-headers", "Referer,X-Forwarded-For", "--cookies", "--dom", "--postmessage",
    "-p", "base,waf_bypass,5,<svg onload=alert(1)>",
    "-t", "8", "-b", "chromium,firefox", "--rps", "2.5", "--timeout", "12",
    "--delay", "0.1", "--wait", "1.5",
    "--browser", "--no-browser", "--show-browser", "--browser-pages", "2",
    "--no-adapt", "--waf-bypass", "--waf-max", "4",
    "--ai", "--ai-points", "3", "--ai-rounds", "2", "--ai-model", "claude-x",
    "--max-checks", "15", "--all-payloads", "--keep-going", "--no-skip-blocked",
    "--no-screenshots", "--screens-dir", "shots",
    "-c", "sid=1", "-H", "X-Bug-Bounty: researcher", "--proxy", "http://127.0.0.1:8080",
    "--setup-telegram", "--no-telegram", "--tg-token", "tok", "--tg-chat", "123",
    "--setup-discord", "--no-discord", "--discord-webhook", "https://discord.example/api/webhooks/1/x",
    "-o", "out.json", "--json-out", "copy.json", "--state", "state.json", "--resume", "-v",
    "--fixed-u",
]

CLEAN_ENV = {k: v for k, v in os.environ.items()
             if k not in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID", "DISCORD_WEBHOOK_URL")}


class FlatParserTests(unittest.TestCase):
    def test_full_lostsec_flag_surface_accepted(self):
        args = build_flat_parser().parse_args(FULL_FLAGS)
        self.assertEqual(args.urls, ["https://t.example/search?q=1", "https://t.example/page?x=2"])
        self.assertEqual(args.file, ["urls.txt"])
        self.assertEqual(args.har, ["obs.har"])
        self.assertEqual(args.burp_xml, ["burp.xml"])
        self.assertEqual(args.active, ["https://t.example/"])
        self.assertEqual(args.passive, ["t.example"])
        self.assertEqual(args.scope, ["*.t.example"])
        self.assertEqual(args.exclude, ["admin.t.example"])
        self.assertTrue(args.no_filter and args.only_params)
        self.assertTrue(args.no_query and args.no_path and args.no_ext)
        self.assertTrue(args.discover and args.mine)
        self.assertEqual(args.params, ["a,b"])
        self.assertEqual(args.mine_list, ["extra.txt"])
        self.assertTrue(args.headers and args.cookies and args.dom and args.postmessage)
        self.assertEqual(args.inject_header, ["Referer,X-Forwarded-For"])
        self.assertEqual(args.payloads, ["base,waf_bypass,5,<svg onload=alert(1)>"])
        self.assertEqual(args.threads, 8)
        self.assertEqual(args.browsers, ["chromium,firefox"])
        self.assertEqual(args.rps, 2.5)
        self.assertEqual(args.timeout, 12.0)
        self.assertEqual(args.delay, 0.1)
        self.assertEqual(args.wait, 1.5)
        self.assertTrue(args.show_browser)
        self.assertEqual(args.browser_pages, 2)
        self.assertTrue(args.no_adapt and args.waf_bypass and args.no_skip_blocked and args.no_screenshots)
        self.assertEqual(args.waf_max, 4)
        self.assertTrue(args.ai and args.all_payloads and args.keep_going and args.resume and args.verbose)
        self.assertEqual((args.ai_points, args.ai_rounds, args.ai_model), (3, 2, "claude-x"))
        self.assertEqual(args.max_checks, 15)
        self.assertEqual(args.screens_dir, "shots")
        self.assertEqual(args.cookie, "sid=1")
        self.assertEqual(args.header, [["X-Bug-Bounty: researcher"]])
        self.assertEqual(args.proxy, "http://127.0.0.1:8080")
        self.assertTrue(args.setup_telegram and args.no_telegram)
        self.assertEqual((args.tg_token, args.tg_chat), ("tok", "123"))
        self.assertTrue(args.setup_discord and args.no_discord)
        self.assertEqual(args.discord_webhook, "https://discord.example/api/webhooks/1/x")
        self.assertEqual(args.output, "out.json")
        self.assertEqual(args.json_out, "copy.json")
        self.assertEqual(args.state, "state.json")
        self.assertTrue(args.fixed_u)

    def test_existing_subcommands_and_flat_dispatch(self):
        parser = cli.build_parser()
        for cmd in ("scan", "ui", "lab", "payloads", "self-test", "cli"):
            self.assertIn(cmd, parser._subparsers._group_actions[0].choices)
        scan_args = parser.parse_args(["scan", "https://t.example/?q=1", "--threads", "3"])
        self.assertEqual(scan_args.threads, 3)
        cli_args = parser.parse_args(["cli", "-u", "https://t.example/?q=1"])
        self.assertEqual(cli_args.urls, ["https://t.example/?q=1"])
        self.assertEqual(cli_args.func.__name__, "cmd_cli")
        self.assertTrue(cli._is_flat_invocation(["-u", "https://t.example/"]))
        self.assertTrue(cli._is_flat_invocation(["--scope", "*.t.example", "--no-browser"]))
        self.assertFalse(cli._is_flat_invocation(["scan", "https://t.example/"]))
        self.assertFalse(cli._is_flat_invocation(["-h"]))
        # Bare flags without a subcommand go through the flat parser + cmd_cli.
        with mock.patch("xss_hackbot.cli_flat.cmd_cli", return_value=7) as cmd:
            args = build_flat_parser().parse_args(["-u", "https://t.example/?q=1"])
            self.assertEqual(args.func(args), 7)
            cmd.assert_called_once()


class FlatConfigTests(unittest.TestCase):
    def _cfg(self, argv):
        return flat_config_from_args(build_flat_parser().parse_args(argv))

    def test_flat_defaults(self):
        with mock.patch.dict(os.environ, CLEAN_ENV, clear=True):
            cfg = self._cfg(["-u", "https://t.example/?q=1"])
        self.assertTrue(cfg.browser)
        self.assertTrue(cfg.browser_headless)
        self.assertFalse(cfg.injection.headers)
        self.assertFalse(cfg.injection.cookies)
        self.assertFalse(cfg.injection.fragment)
        self.assertFalse(cfg.injection.postmessage)
        self.assertFalse(cfg.dom_redirect_probe)
        self.assertTrue(cfg.injection.query and cfg.injection.path and cfg.injection.extension)
        self.assertTrue(cfg.injection.hidden_params and cfg.injection.forms)
        self.assertEqual(cfg.rps_per_host, 5.0)
        self.assertFalse(cfg.fixed_url)
        self.assertFalse(cfg.telegram_on_confirmed and cfg.discord_on_confirmed)

    def test_url_filter_toggles(self):
        cfg_zero = self._cfg(["--wait", "0", "--scope", "*.t.example"])
        self.assertEqual(cfg_zero.browser_wait_ms, 0)

        cfg = self._cfg(["--no-query", "--no-path", "--no-ext", "--no-browser"])
        self.assertFalse(cfg.browser)
        self.assertFalse(cfg.injection.query)
        self.assertFalse(cfg.injection.path)
        self.assertFalse(cfg.injection.extension)
        points = build_injection_points(["https://t.example/page.php?q=1"], cfg, {})
        kinds = {p.kind for p in points}
        self.assertNotIn("query", kinds)
        self.assertNotIn("path", kinds)
        self.assertNotIn("extension", kinds)

        # default flat mode has query/path/extension but no opt-in kinds
        default = self._cfg(["--no-browser"])
        kinds0 = {p.kind for p in build_injection_points(["https://t.example/page.php?q=1"], default, {})}
        for k in ("query", "path", "extension"):
            self.assertIn(k, kinds0)
        for k in ("header", "cookie", "fragment", "postmessage"):
            self.assertNotIn(k, kinds0)

    def test_injection_toggles_enable_points(self):
        cfg = self._cfg([
            "--headers", "--inject-headers", "Referer,X-Forwarded-For",
            "--cookies", "--dom", "--postmessage",
        ])
        self.assertTrue(cfg.injection.headers)
        self.assertEqual(cfg.header_inject_names, ["Referer", "X-Forwarded-For"])
        self.assertTrue(cfg.injection.cookies)
        self.assertTrue(cfg.injection.fragment)
        self.assertTrue(cfg.dom_redirect_probe)
        self.assertTrue(cfg.injection.postmessage)
        kinds = {p.kind for p in build_injection_points(["https://t.example/?q=1"], cfg, {})}
        for k in ("header", "cookie", "fragment", "postmessage"):
            self.assertIn(k, kinds)
        headers = [p for p in build_injection_points(["https://t.example/?q=1"], cfg, {}) if p.kind == "header"]
        self.assertEqual([p.param for p in headers], ["Referer", "X-Forwarded-For"])

    def test_no_filter_and_only_params(self):
        cfg = self._cfg(["--no-filter"])
        self.assertTrue(cfg.no_filter)
        self.assertFalse(cfg.skip_static)
        self.assertFalse(cfg.only_with_params)
        self.assertEqual(prepare_targets(["https://t.example/logo.png"], cfg, Scope([])),
                         ["https://t.example/logo.png"])
        cfg2 = self._cfg(["--no-filter", "--only-params"])
        self.assertFalse(cfg2.skip_static)
        self.assertTrue(cfg2.only_with_params)
        self.assertEqual(prepare_targets(["https://t.example/a", "https://t.example/s?x=1"], cfg2, Scope([])),
                         ["https://t.example/s?x=1"])
        cfg3 = self._cfg([])
        self.assertTrue(cfg3.skip_static)
        self.assertEqual(prepare_targets(["https://t.example/logo.png"], cfg3, Scope([])), [])

    def test_engine_flags_mapping(self):
        cfg = self._cfg([
            "-t", "12", "-b", "chrome,firefox", "--rps", "3.5", "--timeout", "9",
            "--delay", "0.25", "--wait", "2.5", "--show-browser", "--browser-pages", "3",
            "--no-adapt", "--waf-max", "2", "--ai", "--ai-points", "4", "--ai-rounds", "3",
            "--ai-model", "model-x", "--max-checks", "18", "--all-payloads",
            "--keep-going", "--no-skip-blocked", "--screens-dir", "shots",
            "--max-targets", "50", "--crawl-depth", "3", "--hidden-limit", "7",
            "--max-per-point", "5", "--payload-limit", "11",
        ])
        self.assertEqual(cfg.threads, 12)
        self.assertEqual(cfg.browsers, ["chromium", "firefox"])
        self.assertEqual(cfg.rps_per_host, 3.5)
        self.assertEqual(cfg.timeout, 9.0)
        self.assertEqual(cfg.delay, 0.25)
        self.assertEqual(cfg.browser_wait_ms, 2500)
        self.assertTrue(cfg.browser)
        self.assertFalse(cfg.browser_headless)
        self.assertEqual(cfg.browser_pages, 3)
        self.assertFalse(cfg.adaptive)
        self.assertEqual(cfg.waf_variants_per_payload, 2)
        self.assertTrue(cfg.ai)
        self.assertEqual((cfg.ai_max_points, cfg.ai_rounds, cfg.ai_model), (4, 3, "model-x"))
        self.assertEqual(cfg.max_browser_checks, 18)
        self.assertTrue(cfg.all_payloads)
        self.assertTrue(cfg.keep_going)
        self.assertFalse(cfg.skip_blocked)
        self.assertEqual(cfg.proof_dir, "shots")
        self.assertTrue(cfg.screenshots)
        self.assertEqual((cfg.max_targets, cfg.crawl_depth, cfg.hidden_param_limit), (50, 3, 7))
        self.assertEqual((cfg.max_payloads_per_point, cfg.payload_limit), (5, 11))

        cfg_ns = self._cfg(["--screens-dir", "shots", "--no-screenshots", "--no-browser"])
        self.assertFalse(cfg_ns.screenshots)
        self.assertFalse(cfg_ns.browser)

    def test_payload_filter_and_all_payloads(self):
        cfg = self._cfg(["-p", "base,2"])
        self.assertEqual(cfg.payload_filter, ["base", "2"])
        base_only = self._cfg(["-p", "base"])
        self.assertEqual(Scanner(base_only)._phase2_payloads("html"), BASE_PAYLOADS)
        waf_only = self._cfg(["-p", "waf_bypass"])
        self.assertEqual(Scanner(waf_only)._phase2_payloads("html"), WAF_BYPASS_PAYLOADS)
        all_cfg = self._cfg(["--all-payloads"])
        all_payloads = Scanner(all_cfg)._phase2_payloads("html")
        self.assertGreater(len(all_payloads), len(BASE_PAYLOADS) + 10)
        self.assertEqual(resolve_payload_filter("1"), [all_base_payloads()[0]])
        self.assertIn("<b>x</b>", resolve_payload_filter("base,<b>x</b>"))

    def test_headers_cookie_params_and_fixed_u(self):
        cfg = self._cfg([
            "-c", "sid=1", "-H", "X-Bug-Bounty: researcher", "-H", "User-Agent: UA/1",
            "--params", "q, search", "--extra-param", "callback", "--fixed-u",
        ])
        self.assertEqual(cfg.cookie_header, "sid=1")
        self.assertEqual(cfg.extra_headers["X-Bug-Bounty"], "researcher")
        self.assertEqual(cfg.auth_header_name, "X-Bug-Bounty")
        self.assertEqual(cfg.auth_header_value, "researcher")
        self.assertEqual(cfg.user_agent, "UA/1")
        self.assertEqual(cfg.extra_params, ["q", "search", "callback"])
        self.assertTrue(cfg.fixed_url)
        cfg2 = self._cfg(["-H", "Cookie: a=b", "-H", "X-Two", "value two"])
        self.assertEqual(cfg2.cookie_header, "a=b")
        self.assertEqual(cfg2.extra_headers["X-Two"], "value two")

    def test_passive_domain_and_scope(self):
        cfg = self._cfg(["--passive", "t.example", "--scope", "*.other.example"])
        self.assertIn("*.t.example", cfg.scopes)
        self.assertIn("*.other.example", cfg.scopes)
        scope = Scope(cfg.scopes, cfg.exclusions)
        self.assertTrue(scope.allows_url("https://a.t.example/x"))
        self.assertTrue(scope.allows_url("https://t.example/x"))
        self.assertTrue(scope.allows_url("https://a.other.example/x"))
        self.assertFalse(scope.allows_url("https://evil.example/x"))
        cfg_url = self._cfg(["--passive", "https://Sub.T.Example/path"])
        self.assertIn("*.sub.t.example", cfg_url.scopes)

    def test_notification_flags_and_env(self):
        with mock.patch.dict(os.environ, CLEAN_ENV, clear=True):
            cfg = self._cfg(["--tg-token", "tok", "--tg-chat", "42"])
            self.assertEqual((cfg.telegram_bot_token, cfg.telegram_chat_id), ("tok", "42"))
            self.assertTrue(cfg.telegram_on_confirmed)
            cfg_off = self._cfg(["--tg-token", "tok", "--tg-chat", "42", "--no-telegram"])
            self.assertFalse(cfg_off.telegram_on_confirmed)
            cfg_d = self._cfg(["--discord-webhook", "https://discord.example/api/webhooks/1/x"])
            self.assertEqual(cfg_d.discord_webhook_url, "https://discord.example/api/webhooks/1/x")
            self.assertTrue(cfg_d.discord_on_confirmed)
            cfg_d_off = self._cfg([
                "--discord-webhook", "https://discord.example/api/webhooks/1/x", "--no-discord",
            ])
            self.assertFalse(cfg_d_off.discord_on_confirmed)
        env = dict(CLEAN_ENV)
        env.update({
            "TELEGRAM_BOT_TOKEN": "envtok", "TELEGRAM_CHAT_ID": "99",
            "DISCORD_WEBHOOK_URL": "https://discord.example/api/webhooks/2/y",
        })
        with mock.patch.dict(os.environ, env, clear=True):
            cfg_env = self._cfg(["-u", "https://t.example/"])
            self.assertTrue(cfg_env.telegram_on_confirmed)
            self.assertTrue(cfg_env.discord_on_confirmed)
            cfg_env_off = self._cfg(["--no-telegram", "--no-discord"])
            self.assertFalse(cfg_env_off.telegram_on_confirmed)
            self.assertFalse(cfg_env_off.discord_on_confirmed)


class FlatInputTests(unittest.TestCase):
    def test_collect_urls_from_u_l_scope_and_passive(self):
        with tempfile.TemporaryDirectory() as tmp:
            lst = os.path.join(tmp, "urls.txt")
            with open(lst, "w", encoding="utf-8") as fh:
                fh.write(
                    "# captured list\n"
                    "https://t.example/a?x=1\n"
                    "https://other.example/b?y=2\n"
                    "https://t.example/logo.png\n"
                )
            args = build_flat_parser().parse_args([
                "-u", "https://t.example/search?q=1", "-u", "t.example/no-scheme?z=3",
                "-l", lst, "--passive", "t.example",
            ])
            cfg = flat_config_from_args(args)
            scope = Scope(cfg.scopes, cfg.exclusions)
            stream = io.StringIO("https://pipe.example/?p=1\n")
            urls = collect_input_urls(args, cfg, scope, stdin=stream)
            self.assertEqual(urls, [
                "https://t.example/search?q=1",
                "https://t.example/no-scheme?z=3",
                "https://t.example/a?x=1",
            ])
            # stdin was not read because explicit targets were provided
            self.assertEqual(stream.read(), "https://pipe.example/?p=1\n")
            # scope + static filtering happens in prepare_targets
            self.assertEqual(prepare_targets(urls + ["https://other.example/b?y=2"], cfg, scope),
                             ["https://t.example/search?q=1", "https://t.example/no-scheme?z=3",
                              "https://t.example/a?x=1"])

    def test_explicit_input_flag_suppresses_stdin_fallback(self):
        args = build_flat_parser().parse_args(["-l", "does-not-exist.txt", "--scope", "*.t.example"])
        cfg = flat_config_from_args(args)
        scope = Scope(cfg.scopes, cfg.exclusions)
        stream = io.StringIO("https://t.example/from-stdin?q=1\n")
        urls = collect_input_urls(args, cfg, scope, stdin=stream, log=lambda *a: None)
        self.assertEqual(urls, [])
        self.assertEqual(stream.read(), "https://t.example/from-stdin?q=1\n")

    def test_stdin_when_no_target_and_not_a_tty(self):
        args = build_flat_parser().parse_args(["--scope", "*.t.example"])
        cfg = flat_config_from_args(args)
        scope = Scope(cfg.scopes, cfg.exclusions)
        stream = io.StringIO(
            "# piped urls\nhttps://t.example/s?q=1\nhttps://other.example/x?y=2\n"
            "https://t.example/s?q=1\n"
        )
        urls = collect_input_urls(args, cfg, scope, stdin=stream)
        self.assertEqual(urls, ["https://t.example/s?q=1", "https://other.example/x?y=2"])
        self.assertEqual(prepare_targets(urls, cfg, scope), ["https://t.example/s?q=1"])
        # A tty stdin yields no URLs (and is never read)
        class Tty(io.StringIO):
            def isatty(self):
                return True
        urls_tty = collect_input_urls(args, cfg, scope, stdin=Tty("https://t.example/a\n"))
        self.assertEqual(urls_tty, [])

    def test_active_target_is_collected(self):
        args = build_flat_parser().parse_args([
            "--active", "https://t.example/", "--scope", "*.t.example",
        ])
        cfg = flat_config_from_args(args)
        urls = collect_input_urls(args, cfg, Scope(cfg.scopes, cfg.exclusions))
        self.assertEqual(urls, ["https://t.example/"])
        self.assertEqual(args.active, ["https://t.example/"])
        # bare --active is accepted too (no seed value)
        bare = build_flat_parser().parse_args(["--active", "-u", "https://t.example/?q=1"])
        self.assertEqual(bare.active, [""])
        self.assertEqual(bare.urls, ["https://t.example/?q=1"])

    def test_mining_params_from_urls_files_and_mine_list(self):
        text = 'https://t.example/?foo=1&bar=2 var cfg = {"baz": "1"}; {notjson: 1}'
        names = mine_params_from_text(text)
        for n in ("foo", "bar", "baz"):
            self.assertIn(n, names)
        self.assertNotIn("notjson", names)
        self.assertEqual(mine_params_from_urls(["https://a/?q=1&x=2", "https://b/?q=3&z=4"]),
                         ["q", "x", "z"])
        with tempfile.TemporaryDirectory() as tmp:
            list_file = os.path.join(tmp, "urls.txt")
            with open(list_file, "w", encoding="utf-8") as fh:
                fh.write("https://t.example/?delta=1\n")
            js_file = os.path.join(tmp, "mine.txt")
            with open(js_file, "w", encoding="utf-8") as fh:
                fh.write('const o = {"gamma": "2"};\nfetch("/api/x?epsilon=3")\n')
            args = build_flat_parser().parse_args([
                "-u", "https://t.example/?alpha=1", "-l", list_file,
                "--mine", "--mine-list", js_file,
            ])
            names = mine_extra_params(args, ["https://t.example/?alpha=1"], log=None)
            self.assertCountEqual(names, ["alpha", "delta", "gamma", "epsilon"])
            args_missing = build_flat_parser().parse_args(["--mine-list", os.path.join(tmp, "nope.txt")])
            self.assertEqual(mine_extra_params(args_missing, [], log=None), [])

    def test_write_report_output_json_and_markdown(self):
        report = {"targets": ["https://t.example/"], "stats": {"requests": 1},
                  "findings": [{"id": 1, "type": "Reflected", "parameter": "query:q", "payload": "<b>",
                                "http": 200, "context": "html", "url": "https://t.example/?q=1"}]}
        with tempfile.TemporaryDirectory() as tmp:
            json_path = os.path.join(tmp, "sub", "out.json")
            write_report_output(json_path, report)
            with open(json_path, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["stats"]["requests"], 1)
            md_path = os.path.join(tmp, "out.md")
            write_report_output(md_path, report)
            with open(md_path, encoding="utf-8") as fh:
                body = fh.read()
            self.assertIn("# xss-hackbot scan report", body)
            self.assertIn("query:q", body)
            forced_json = os.path.join(tmp, "forced.md")
            write_report_output(forced_json, report, force_json=True)
            with open(forced_json, encoding="utf-8") as fh:
                self.assertIn("findings", json.load(fh))


class FlatStateTests(unittest.TestCase):
    def test_state_roundtrip_and_resume_partition(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sub", "state.json")
            report = {
                "targets": ["https://t.example/a?x=1", "https://t.example/b?y=2"],
                "findings": [{"id": 1, "type": "Reflected"}],
                "stats": {"requests": 12},
            }
            state = merge_report(new_state(), report)
            save_state(path, state)
            loaded = load_state(path)
            self.assertTrue(target_done(loaded, "https://t.example/a?x=1"))
            self.assertTrue(target_done(loaded, "https://t.example/b?y=2"))
            self.assertEqual(loaded["runs"], 1)
            self.assertEqual(len(loaded["findings"]), 1)
            self.assertEqual(pending_urls([
                "https://t.example/a?x=1", "https://t.example/c?z=3",
            ], loaded), ["https://t.example/c?z=3"])
            # corrupt / missing state files reset cleanly
            self.assertEqual(load_state(os.path.join(tmp, "missing.json"))["runs"], 0)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            self.assertEqual(load_state(path)["targets"], {})
            # mark_targets update
            st = mark_targets(new_state(), ["https://t.example/x"], status="done", findings=2, requests=5)
            self.assertEqual(st["targets"]["https://t.example/x"]["findings"], 2)


class FlatEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = create_server(0)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.port

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_bare_and_explicit_cli_scan_state_output_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_path = os.path.join(tmp, "state.json")
            out_path = os.path.join(tmp, "out", "report.json")
            base_flags = [
                "-u", self.base + "/search?q=1",
                "-u", self.base + "/?x=2",
                "--scope", "127.0.0.1",
                "-t", "4", "--rps", "80", "--timeout", "10",
                "--no-browser", "--no-save",
                "--hidden-limit", "1", "--max-per-point", "2",
                "--state", state_path, "-o", out_path, "--screens-dir", os.path.join(tmp, "shots"),
            ]
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(base_flags)  # bare flat flags (no subcommand)
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.isfile(out_path))
            with open(out_path, encoding="utf-8") as fh:
                report = json.load(fh)
            self.assertEqual(len(report["targets"]), 2)
            self.assertGreater(report["stats"]["requests"], 0)
            loaded = load_state(state_path)
            self.assertTrue(target_done(loaded, self.base + "/search?q=1"))
            self.assertTrue(target_done(loaded, self.base + "/?x=2"))
            self.assertEqual(loaded["runs"], 1)

            # explicit `cli` subcommand + --resume skips completed targets (no output rewrite)
            resume_flags = ["cli"] + base_flags[: base_flags.index("-o")] + [
                "--resume", "-v",
            ]
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = cli.main(resume_flags)
            self.assertEqual(rc2, 0)
            text2 = buf2.getvalue()
            self.assertIn("resume: 0 pending, 2 already done", text2)
            self.assertIn("already completed", text2)
            self.assertNotIn("phase 1", text2)

    def test_resume_scans_only_pending_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_path = os.path.join(tmp, "state.json")
            out_path = os.path.join(tmp, "report.json")
            done_url = self.base + "/search?q=1"
            mark_targets(new_state(), [done_url])
            save_state(state_path, mark_targets(new_state(), [done_url]))
            flags = [
                "cli", "-u", done_url, "-u", self.base + "/?x=2",
                "--scope", "127.0.0.1", "-t", "4", "--rps", "80", "--timeout", "10",
                "--no-browser", "--no-save", "--hidden-limit", "1", "--max-per-point", "1",
                "--state", state_path, "--resume", "-o", out_path,
            ]
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(flags)
            self.assertEqual(rc, 0)
            self.assertIn("resume: 1 pending, 1 already done", buf.getvalue())
            with open(out_path, encoding="utf-8") as fh:
                report = json.load(fh)
            self.assertEqual(report["targets"], [self.base + "/?x=2"])

    def test_flat_active_discovery_and_params_mine(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "report.json")
            flags = [
                "-u", self.base + "/?q=1", "--discover",
                "--scope", "127.0.0.1", "--crawl-depth", "1", "--max-targets", "12",
                "-t", "4", "--rps", "80", "--timeout", "10",
                "--no-browser", "--no-save", "--hidden-limit", "1", "--max-per-point", "1",
                "--params", "mined_param", "--mine", "-o", out_path,
            ]
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(flags)
            self.assertEqual(rc, 0)
            log = buf.getvalue()
            self.assertIn("active discovery:", log)
            self.assertIn("mined ", log)
            with open(out_path, encoding="utf-8") as fh:
                report = json.load(fh)
            self.assertGreaterEqual(len(report["targets"]), 2)
            self.assertIn(self.base + "/?q=1", report["targets"])

    def test_flat_inject_headers_use_custom_header_point(self):
        cfg = flat_config_from_args(build_flat_parser().parse_args([
            "--headers", "--inject-headers", "Referer", "--no-browser", "--no-save",
            "--hidden-limit", "1", "--max-per-point", "1",
            "-t", "4", "--rps", "80", "--scope", "127.0.0.1",
        ]))
        self.assertEqual(cfg.header_inject_names, ["Referer"])
        points = build_injection_points([self.base + "/header?q=1"], cfg, {})
        self.assertIn("header:Referer", [p.label for p in points])
        scanner = Scanner(cfg)
        report = scanner.run([self.base + "/header?q=1"])
        params = [f["parameter"] for f in report["findings"]]
        self.assertTrue(any(p == "header:Referer" for p in params), params)

    def test_setup_helpers_print_only(self):
        with mock.patch.dict(os.environ, CLEAN_ENV, clear=True):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["--setup-telegram"])
            self.assertEqual(rc, 0)
            text = buf.getvalue()
            self.assertIn("Telegram setup", text)
            self.assertIn("TELEGRAM_BOT_TOKEN=missing", text)
            self.assertIn("TELEGRAM_CHAT_ID=missing", text)
            args = build_flat_parser().parse_args(["--setup-telegram"])
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(setup_telegram(args))

            env = dict(CLEAN_ENV)
            env["DISCORD_WEBHOOK_URL"] = "https://discord.example/api/webhooks/1/x"
            with mock.patch.dict(os.environ, env, clear=True):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli.main(["cli", "--setup-discord"])
                self.assertEqual(rc, 0)
                text = buf.getvalue()
                self.assertIn("Discord setup", text)
                self.assertIn("DISCORD_WEBHOOK_URL=set", text)
                # secret value is never printed
                self.assertNotIn("api/webhooks/1/x", text)
                args_d = build_flat_parser().parse_args(["--setup-discord"])
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertTrue(setup_discord(args_d))


class DiscordNotifyTests(unittest.TestCase):
    def test_discord_webhook_sender_stdlib_monkeypatched(self):
        calls = []

        class Resp:
            status = 204

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def fake_urlopen(req, timeout=0):
            calls.append((req, timeout))
            return Resp()

        with mock.patch("xss_hackbot.notify.urllib.request.urlopen", side_effect=fake_urlopen):
            ok = send_discord_webhook("https://discord.example/api/webhooks/1/tok", "confirmed xss")
        self.assertTrue(ok)
        self.assertEqual(len(calls), 1)
        req, timeout = calls[0]
        self.assertEqual(req.full_url, "https://discord.example/api/webhooks/1/tok")
        self.assertEqual(req.get_method(), "POST")
        self.assertIn(b"confirmed xss", req.data)
        self.assertEqual(req.get_header("Content-type"), "application/json")
        self.assertEqual(timeout, 10.0)

        with mock.patch("xss_hackbot.notify.urllib.request.urlopen", side_effect=RuntimeError("boom")):
            self.assertFalse(send_discord_webhook("https://discord.example/api/webhooks/1/tok", "x"))
        self.assertFalse(send_discord_webhook("", "x"))

    def test_discord_notifier_sender_and_config(self):
        with mock.patch.dict(os.environ, {"DISCORD_WEBHOOK_URL": ""}, clear=False):
            self.assertFalse(DiscordNotifier("").enabled)
            self.assertFalse(DiscordNotifier("").send("x"))
        sender = mock.Mock(return_value=True)
        n = DiscordNotifier("https://discord.example/api/webhooks/1/tok", sender=sender)
        self.assertTrue(n.enabled)
        self.assertTrue(n.send("alert text"))
        sender.assert_called_once()
        self.assertEqual(sender.call_args[0][0], "https://discord.example/api/webhooks/1/tok")
        self.assertIn("alert text", sender.call_args[0][1])
        self.assertEqual(discord_config_from_env("explicit"), "explicit")
        with mock.patch.dict(os.environ, {"DISCORD_WEBHOOK_URL": "https://env.example/hook"}, clear=False):
            self.assertEqual(discord_config_from_env(""), "https://env.example/hook")

    def test_scanner_initializes_discord_notifier_when_enabled(self):
        cfg = ScanConfig(
            discord_on_confirmed=True,
            discord_webhook_url="https://discord.example/api/webhooks/1/tok",
            save_results=False,
        )
        scanner = Scanner(cfg, log=lambda *a: None)
        self.assertIsNotNone(scanner._discord_notifier)
        cfg_off = ScanConfig(save_results=False)
        self.assertIsNone(Scanner(cfg_off, log=lambda *a: None)._discord_notifier)
        with mock.patch.object(scanner._discord_notifier, "webhook_url", "https://discord.example/api/webhooks/1/tok"):
            with mock.patch("xss_hackbot.notify.send_discord_webhook", return_value=True) as send:
                scanner._notify(type("F", (), {"to_dict": lambda self: {
                    "type": "Confirmed", "parameter": "query:q", "context": "html",
                    "http": 200, "url": "https://t.example/?q=1", "payload": "x", "note": "dialog: 1",
                }})())
                send.assert_called_once()


if __name__ == "__main__":
    unittest.main()
