import json
import os
import tempfile
import unittest

from xss_hackbot.discovery import Crawler, extract_urls_from_text, parse_page, passive_from_files
from xss_hackbot.config import ScanConfig
from xss_hackbot.scope import Scope


class DiscoveryTests(unittest.TestCase):
    def test_parse_page(self):
        html = """
        <html><body>
          <a href="/next?x=1">next</a>
          <a href="mailto:a@b.c">mail</a>
          <form action="/search" method="get">
            <input name="q"><input type="hidden" name="token" value="1">
          </form>
          <script src="/static/app.js"></script>
          <script>fetch("/api/data?user=1"); var opts = {"debug": "1"};</script>
        </body></html>
        """
        page = parse_page(html, "https://t.example/home")
        self.assertIn("https://t.example/next?x=1", page["links"])
        self.assertNotIn("mailto:a@b.c", page["links"])
        self.assertEqual(page["forms"][0]["action"], "https://t.example/search")
        self.assertEqual(page["forms"][0]["params"], ["q", "token"])
        self.assertIn("https://t.example/static/app.js", page["links"])

    def test_passive_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            txt = os.path.join(tmp, "urls.txt")
            with open(txt, "w", encoding="utf-8") as f:
                f.write("https://t.example/a?x=1\n# comment\nhttps://other.example/b\nhttps://t.example/i.png\n")
            har = os.path.join(tmp, "b.har")
            with open(har, "w", encoding="utf-8") as f:
                json.dump({"log": {"entries": [
                    {"request": {"url": "https://t.example/c?y=2"}},
                    {"request": {"url": "https://other.example/d"}},
                ]}}, f)
            scope = Scope(["*.t.example"])
            urls = passive_from_files([txt, har], scope, skip_static=True)
            self.assertEqual(sorted(urls), ["https://t.example/a?x=1", "https://t.example/c?y=2"])

    def test_extract_urls_multiple_per_line(self):
        text = "see https://t.example/a?x=1 and https://t.example/b?y=2.\n# https://t.example/skip\n"
        self.assertEqual(extract_urls_from_text(text), [
            "https://t.example/a?x=1", "https://t.example/b?y=2",
        ])

    def test_crawler_get_follows_only_in_scope_redirects(self):
        class Resp:
            def __init__(self, status, headers=None, text=""):
                self.status_code = status
                self.headers = headers or {}
                self.text = text

        class FakeSession:
            def __init__(self):
                self.calls = []

            def get(self, url, **kwargs):
                self.calls.append((url, kwargs.get("allow_redirects")))
                if url.endswith("/start"):
                    return Resp(302, {"Location": "https://evil.example/x"})
                if url.endswith("/hop"):
                    return Resp(302, {"Location": "/final"})
                if url.endswith("/final"):
                    return Resp(200, {"Content-Type": "text/html"}, "<a href='/next'>n</a>")
                return Resp(404, {}, "")

        cfg = ScanConfig(rps_per_host=100.0)
        scope = Scope(["t.example"])
        sess = FakeSession()
        crawler = Crawler(cfg, scope, session=sess)
        self.assertEqual(crawler._get("https://t.example/start"), "")
        self.assertEqual(len(sess.calls), 1)
        self.assertFalse(sess.calls[0][1])  # allow_redirects=False

        sess2 = FakeSession()
        crawler2 = Crawler(cfg, scope, session=sess2)
        html = crawler2._get("https://t.example/hop")
        self.assertIn("/next", html)
        self.assertEqual([c[0] for c in sess2.calls], [
            "https://t.example/hop", "https://t.example/final",
        ])

    def test_active_crawl_lab(self):
        import threading
        from xss_hackbot.lab import create_server

        srv = create_server(0)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            base = "http://127.0.0.1:%d" % port
            cfg = ScanConfig(rps_per_host=60.0, max_pages_per_host=10, skip_static=False)
            crawler = Crawler(cfg, Scope(["127.0.0.1"]))
            got = crawler.active([base + "/"])
            self.assertGreaterEqual(got.pages_crawled, 1)
            self.assertTrue(any("forms" in u for u in got.urls))
            self.assertTrue(got.js_params)
            actions = list(got.form_params.keys())
            self.assertTrue(any(a.endswith("/search") for a in actions))
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()
