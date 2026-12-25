import unittest

from xss_hackbot.scope import Scope


class ScopeTests(unittest.TestCase):
    def test_wildcard_allows_subdomains_and_apex(self):
        s = Scope(["*.example.com"])
        self.assertTrue(s.allows_host("api.example.com"))
        self.assertTrue(s.allows_host("a.b.example.com"))
        self.assertTrue(s.allows_host("example.com"))
        self.assertTrue(s.allows_url("https://api.example.com/x"))

    def test_other_host_rejected(self):
        s = Scope(["*.example.com"])
        self.assertFalse(s.allows_host("example.org"))
        self.assertFalse(s.allows_host("example.com.evil.tld"))
        self.assertFalse(s.allows_url("https://evil.tld/?u=example.com"))

    def test_exclusion_wins(self):
        s = Scope(["*.example.com"], ["admin.example.com"])
        self.assertTrue(s.allows_host("api.example.com"))
        self.assertFalse(s.allows_host("admin.example.com"))
        s2 = Scope(["*.example.com", "!admin.example.com"])
        self.assertFalse(s2.allows_host("admin.example.com"))

    def test_empty_scope_allows_explicit_targets(self):
        s = Scope([], [])
        self.assertTrue(s.allows_host("anything.tld"))

    def test_url_pattern_input(self):
        s = Scope(["https://*.example.com"])
        self.assertTrue(s.allows_host("x.example.com"))


if __name__ == "__main__":
    unittest.main()
