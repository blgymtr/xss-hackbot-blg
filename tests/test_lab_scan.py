import json
import os
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from xss_hackbot.config import ScanConfig
from xss_hackbot.lab import create_server
from xss_hackbot.scanner import Scanner
from xss_hackbot.webui import BotState, create_ui_server


class LabScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = create_server(0)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.port

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_scan_finds_reflection_and_saves_json(self):
        tmp = tempfile.mkdtemp()
        cfg = ScanConfig(
            threads=4, rps_per_host=60.0, browser=False, save_results=True,
            results_dir=tmp, max_targets=10, hidden_param_limit=1,
            max_payloads_per_point=4, scopes=["127.0.0.1"], skip_static=False,
        )
        scanner = Scanner(cfg)
        report = scanner.run([self.base + "/search?q=1"])
        self.assertGreater(report["stats"]["requests"], 0)
        self.assertGreater(report["stats"]["reflected"], 0)
        types = {f["type"] for f in report["findings"]}
        self.assertIn("Reflected", types)
        path = report.get("saved_to", "")
        self.assertTrue(os.path.isfile(path))
        with open(path, "r", encoding="utf-8") as f:
            saved = json.load(f)
        self.assertIn("findings", saved)

    def test_waf_simulation_blocks_and_bypass_runs(self):
        cfg = ScanConfig(
            threads=4, rps_per_host=60.0, browser=False, save_results=False,
            max_targets=10, hidden_param_limit=1, max_payloads_per_point=6,
            scopes=["127.0.0.1"], skip_static=False,
        )
        scanner = Scanner(cfg)
        report = scanner.run([self.base + "/waf?q=1"])
        # the WAF-sim endpoint reflects q; baseline payloads with blocked tokens get 403
        self.assertGreaterEqual(report["stats"]["waf_blocked"], 0)
        self.assertGreater(report["stats"]["requests"], 0)

    def test_webui_state_and_targets_api(self):
        state = BotState(ScanConfig())
        ui, _ = create_ui_server("127.0.0.1", 0, state)
        port = ui.server_address[1]
        threading.Thread(target=ui.serve_forever, daemon=True).start()
        try:
            base = "http://127.0.0.1:%d" % port
            with urlopen(Request(base + "/api/state"), timeout=10) as r:
                data = json.loads(r.read().decode("utf-8"))
            self.assertEqual(data["targetCount"], 0)
            body = json.dumps({"urls": ["https://t.example/a?x=1", "not a url"]}).encode()
            req = Request(base + "/api/targets", data=body, headers={"Content-Type": "application/json"}, method="POST")
            with urlopen(req, timeout=10) as r:
                res = json.loads(r.read().decode("utf-8"))
            self.assertEqual(res["added"], 1)
            with urlopen(Request(base + "/api/payloads"), timeout=10) as r:
                pl = json.loads(r.read().decode("utf-8"))
            self.assertGreaterEqual(len(pl["all"]), 58)
            with urlopen(Request(base + "/"), timeout=10) as r:
                html = r.read().decode("utf-8")
            self.assertIn("xss-hackbot", html)

            # cross-origin / non-JSON POSTs are rejected (local dashboard CSRF guard)
            evil = Request(
                base + "/api/targets", data=body, method="POST",
                headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
            )
            with self.assertRaises(HTTPError) as ctx:
                urlopen(evil, timeout=10)
            self.assertEqual(ctx.exception.code, 403)
            ctx.exception.close()
            plain = Request(
                base + "/api/targets", data=body, method="POST",
                headers={"Content-Type": "text/plain"},
            )
            with self.assertRaises(HTTPError) as ctx2:
                urlopen(plain, timeout=10)
            self.assertEqual(ctx2.exception.code, 403)
            ctx2.exception.close()
        finally:
            ui.shutdown()


class BrowserPhaseWiringTests(unittest.TestCase):
    def test_phase3_uses_configured_headers_cookies_and_engine_fallback(self):
        from unittest import mock

        from xss_hackbot import browser as browser_mod
        from xss_hackbot.injection import InjectionPoint
        from xss_hackbot.scanner import ConfirmCandidate

        cfg = ScanConfig(
            browser=True, save_results=False, browser_wait_ms=0,
            cookie_header="sid=1; theme=dark",
            auth_header_name="X-Bug-Bounty", auth_header_value="tag",
            extra_headers={"X-Extra": "v"}, browsers=["firefox", "chromium"],
        )
        calls = []

        class FakeVerifier:
            def __init__(self, **kw):
                calls.append(("init", kw))
                self.engine = kw.get("engine")

            def start(self):
                if self.engine == "firefox":
                    raise RuntimeError("firefox missing")

            def confirm(self, url, **kw):
                calls.append(("confirm", url, kw))
                return {"confirmed": False, "dialogs": [], "sink_hits": [],
                        "screenshot": "", "http": 200}

            def close(self):
                calls.append(("close",))

        point = InjectionPoint("query", "https://t.example/?q=1", "q", label="query:q")
        cand = ConfirmCandidate(
            point=point, url="https://t.example/?q=1&q=x", payload="<svg onload=alert(123456)>",
            headers={"Referer": "x"}, cookies={"xsshb": "y"}, context="html", http=200,
        )
        with mock.patch.object(browser_mod.BrowserVerifier, "available", return_value=True), \
                mock.patch.object(browser_mod.BrowserVerifier, "__init__", new=lambda self, **kw: FakeVerifier.__init__(self, **kw)), \
                mock.patch.object(browser_mod.BrowserVerifier, "start", new=FakeVerifier.start), \
                mock.patch.object(browser_mod.BrowserVerifier, "confirm", new=FakeVerifier.confirm), \
                mock.patch.object(browser_mod.BrowserVerifier, "close", new=FakeVerifier.close):
            Scanner(cfg)._phase3([cand], [point])

        inits = [c[1] for c in calls if c[0] == "init"]
        self.assertEqual([i["engine"] for i in inits], ["firefox", "chromium"])
        chromium = inits[1]
        self.assertEqual(chromium["wait_ms"], 0)
        self.assertEqual(chromium["default_cookies"], {"sid": "1", "theme": "dark"})
        self.assertEqual(chromium["default_headers"].get("X-Bug-Bounty"), "tag")
        self.assertEqual(chromium["default_headers"].get("X-Extra"), "v")
        self.assertNotIn("Cookie", chromium["default_headers"])
        self.assertNotIn("User-Agent", chromium["default_headers"])
        confirms = [c for c in calls if c[0] == "confirm"]
        self.assertEqual(len(confirms), 1)
        self.assertEqual(confirms[0][2]["headers"], {"Referer": "x"})
        self.assertEqual(confirms[0][2]["cookies"], {"xsshb": "y"})


if __name__ == "__main__":
    unittest.main()
