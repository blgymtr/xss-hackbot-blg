import unittest

from xss_hackbot.payloads import (
    ALT_EVENT_PAYLOADS, BASE_PAYLOADS, WAF_BYPASS_PAYLOADS, all_base_payloads,
    context_payloads, payload_counts, personalize, waf_variants,
)
from xss_hackbot.wordlists import HIDDEN_PARAMS_COUNT, hidden_params


class PayloadTests(unittest.TestCase):
    def test_wordlist_is_376(self):
        names = hidden_params()
        self.assertEqual(len(names), HIDDEN_PARAMS_COUNT)
        self.assertEqual(HIDDEN_PARAMS_COUNT, 376)
        self.assertEqual(len(names), len(set(names)))
        self.assertIn("q", names)

    def test_base_payload_count(self):
        self.assertGreaterEqual(len(BASE_PAYLOADS), 58)
        self.assertEqual(len(BASE_PAYLOADS), len(set(BASE_PAYLOADS)))

    def test_all_sets(self):
        counts = payload_counts()
        self.assertGreaterEqual(counts["waf_bypass"], 20)
        self.assertGreaterEqual(counts["alt_events"], 15)
        self.assertEqual(counts["all"], len(all_base_payloads()))

    def test_waf_variants_mutate(self):
        base = "<script>alert(1)</script>"
        variants = waf_variants(base, limit=6)
        self.assertTrue(variants)
        self.assertNotIn(base, variants)
        self.assertLessEqual(len(variants), 6)
        joined = " ".join(variants)
        self.assertTrue("ScRiPt" in joined or "sCrIpT" in joined or "prompt" in joined)

    def test_alt_events_cover_new_names(self):
        joined = "\n".join(ALT_EVENT_PAYLOADS)
        self.assertIn("oncontentvisibilityautostatechange", joined)
        self.assertIn("oninterest", joined)

    def test_context_payloads(self):
        for ctx in ("html", "attr-dq", "attr-sq", "script", "comment", "url", "dom"):
            self.assertTrue(context_payloads(ctx), ctx)

    def test_personalize(self):
        out = personalize("<img src=x onerror=alert(1)>", 123456)
        self.assertIn("alert(123456)", out)
        out2 = personalize("<svg onload=alert`1`>", 99)
        self.assertIn("alert(99)", out2)

    def test_redirect_payloads(self):
        import base64
        import re

        from xss_hackbot.payloads import (
            REDIRECT_PARAMS, redirect_payloads, redirect_waf_bypass_payloads,
        )
        self.assertIn("next_url", REDIRECT_PARAMS)
        ps = redirect_payloads(424242)
        self.assertIn("lol:javascript:alert(424242)", ps)
        self.assertIn("javascript:alert(424242)", ps)

        ev = redirect_waf_bypass_payloads(424242)
        self.assertTrue(ev)
        for p in ev:
            self.assertNotIn("alert", p)
            self.assertNotIn("data:", p)
            self.assertNotIn("(", p)
            self.assertNotIn(")", p)
            self.assertIn("\\x3c", p)
            self.assertIn("'dat'", p)
            m = re.search(r"base64,([A-Za-z0-9+/=]+)", p)
            self.assertIsNotNone(m, p)
            self.assertEqual(base64.b64decode(m.group(1)).decode(), "alert(424242)")


if __name__ == "__main__":
    unittest.main()
