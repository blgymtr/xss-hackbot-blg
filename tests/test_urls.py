import unittest
from urllib.parse import parse_qs, urlsplit

from xss_hackbot.urls import (
    has_query_params, inject_extension, inject_fragment, inject_path_segment,
    inject_query, is_static_url, normalize_url, query_names,
)


class UrlTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_url("example.com"), "https://example.com/")
        self.assertEqual(normalize_url("https://ex.com/a?b=1#frag"), "https://ex.com/a?b=1")
        self.assertEqual(normalize_url("javascript:alert(1)"), "")
        self.assertEqual(normalize_url("example.com:8080/path?q=1"), "https://example.com:8080/path?q=1")
        self.assertEqual(normalize_url("localhost:3000"), "https://localhost:3000/")

    def test_static_detection(self):
        self.assertTrue(is_static_url("https://ex.com/a.png"))
        self.assertTrue(is_static_url("https://ex.com/a.js?v=1"))
        self.assertTrue(is_static_url("mailto:a@b.c"))
        self.assertFalse(is_static_url("https://ex.com/search?q=1"))
        # query/path text mentioning a look-alike host must not mark the URL static
        self.assertFalse(is_static_url("https://ex.com/search?next=https://google.com"))
        self.assertFalse(is_static_url("https://ex.com/amazonaws/docs"))

    def test_inject_query_adds_and_replaces(self):
        u = inject_query("https://ex.com/s?q=old&x=1", "q", "A B")
        qs = parse_qs(urlsplit(u).query)
        self.assertEqual(qs["q"], ["A B"])
        self.assertEqual(qs["x"], ["1"])
        u2 = inject_query("https://ex.com/s", "q", "<script>")
        self.assertEqual(parse_qs(urlsplit(u2).query)["q"], ["<script>"])
        self.assertIn("%3Cscript%3E", u2)

    def test_query_names(self):
        self.assertEqual(query_names("https://ex.com/?a=1&b=2&a=3"), ["a", "b"])
        self.assertTrue(has_query_params("https://ex.com/?a=1"))
        self.assertFalse(has_query_params("https://ex.com/"))

    def test_path_and_extension(self):
        self.assertEqual(inject_path_segment("https://ex.com/a/b?q=1", "P"), "https://ex.com/a/b/P?q=1")
        self.assertEqual(inject_extension("https://ex.com/page.php?x=1", "P"), "https://ex.com/page.phpP?x=1")

    def test_fragment(self):
        self.assertEqual(inject_fragment("https://ex.com/a?x=1", "PAY"), "https://ex.com/a?x=1#PAY")


if __name__ == "__main__":
    unittest.main()
