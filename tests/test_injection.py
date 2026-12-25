import time
import unittest

from xss_hackbot.config import ScanConfig
from xss_hackbot.injection import build_injection_points, prepare_targets
from xss_hackbot.ratelimit import PerHostLimiter
from xss_hackbot.scope import Scope


class InjectionTests(unittest.TestCase):
    def test_prepare_targets_filters(self):
        cfg = ScanConfig(skip_static=True)
        scope = Scope(["*.t.example"])
        raw = [
            "https://t.example/search?q=1",
            "https://t.example/search?q=1#dup",
            "https://t.example/logo.png",
            "https://other.example/x",
        ]
        self.assertEqual(prepare_targets(raw, cfg, scope), ["https://t.example/search?q=1"])

    def test_only_with_params(self):
        cfg = ScanConfig(skip_static=False, only_with_params=True)
        out = prepare_targets(["https://t.example/page", "https://t.example/s?x=1"], cfg, Scope([]))
        self.assertEqual(out, ["https://t.example/s?x=1"])

    def test_build_points_and_apply(self):
        cfg = ScanConfig(hidden_param_limit=2, header_inject_names=["Referer"])
        discovered = {"js_params": ["foo", "bar"], "form_params": {}}
        points = build_injection_points(["https://t.example/search?q=1"], cfg, discovered)
        kinds = {p.kind for p in points}
        for k in ("query", "hidden", "path", "fragment", "header", "cookie", "postmessage"):
            self.assertIn(k, kinds)
        labels = [p.label for p in points]
        self.assertIn("query:q", labels)
        self.assertIn("header:Referer", labels)
        hidden = [p for p in points if p.kind == "hidden"]
        self.assertEqual(len(hidden), 2)
        self.assertEqual([h.param for h in hidden], ["foo", "bar"])

        qpoint = next(p for p in points if p.label == "query:q")
        spec = qpoint.apply("PAY", cfg)
        self.assertIn("q=PAY", spec["url"])

        hpoint = next(p for p in points if p.kind == "header")
        hspec = hpoint.apply("PAY", cfg)
        self.assertEqual(hspec["headers"], {"Referer": "PAY"})

        cpoint = next(p for p in points if p.kind == "cookie")
        cspec = cpoint.apply("PAY", cfg)
        self.assertEqual(cspec["cookies"], {"xsshb": "PAY"})

    def test_extension_point(self):
        cfg = ScanConfig(hidden_param_limit=1)
        points = build_injection_points(["https://t.example/page.php?x=1"], cfg, {})
        self.assertTrue(any(p.kind == "extension" for p in points))

    def test_rate_limiter_paces(self):
        lim = PerHostLimiter(20.0)  # 50 ms interval
        t0 = time.monotonic()
        for _ in range(4):
            lim.acquire("t.example")
        elapsed = time.monotonic() - t0
        self.assertGreaterEqual(elapsed, 0.12)


if __name__ == "__main__":
    unittest.main()
