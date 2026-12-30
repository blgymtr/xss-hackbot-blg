import os
import tempfile
import unittest
from unittest import mock

from xss_hackbot.browser import expected_dialog_ids, parse_cookie_header
from xss_hackbot.discovery import load_burp_xml_urls, passive_from_files
from xss_hackbot.notify import TelegramNotifier, format_finding_alert
from xss_hackbot.report import build_finding_report, write_finding_drafts
from xss_hackbot.scope import Scope


class IntegrationTests(unittest.TestCase):
    def test_alert_text_has_no_secret_fields(self):
        f = {
            "type": "Confirmed", "parameter": "query:q", "context": "html", "http": 200,
            "url": "https://t.example/search?q=PAY", "payload": "<img src=x onerror=alert(1)>",
            "note": "dialog: 123456",
        }
        text = format_finding_alert(f)
        self.assertIn("query:q", text)
        self.assertIn("dialog: 123456", text)
        self.assertNotIn("cookie", text.lower())

    def test_telegram_disabled_by_default(self):
        n = TelegramNotifier("", "")
        self.assertFalse(n.enabled)
        self.assertFalse(n.send("hello"))

    def test_telegram_send_called(self):
        n = TelegramNotifier("tok", "123")
        with mock.patch("xss_hackbot.notify.requests.post") as post:
            post.return_value = mock.Mock(ok=True)
            ok = n.send("hello world")
        self.assertTrue(ok)
        url = post.call_args[0][0]
        self.assertIn("tok", url)
        self.assertEqual(post.call_args[1]["json"]["chat_id"], "123")

    def test_report_drafts(self):
        report = {
            "findings": [
                {"id": 1, "type": "Reflected", "parameter": "query:q", "context": "html",
                 "payload": "<b>", "http": 200, "url": "https://t.example/?q=1", "note": ""},
                {"id": 2, "type": "Confirmed", "parameter": "query:q", "context": "html",
                 "payload": "<img src=x onerror=alert(7)>", "http": 200,
                 "url": "https://t.example/?q=1", "note": "dialog: 7"},
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            paths = write_finding_drafts(report, tmp)
            self.assertEqual(len(paths), 1)
            with open(paths[0], encoding="utf-8") as fh:
                body = fh.read()
            self.assertIn("dialog: 7", body)
            self.assertIn("Proof of concept", body)
        md = build_finding_report(report["findings"][1])
        self.assertIn("<img src=x onerror=alert(7)>", md)

    def test_browser_cookie_and_dialog_helpers(self):
        self.assertEqual(
            parse_cookie_header("sid=1; theme=dark; malformed; empty="),
            {"sid": "1", "theme": "dark", "empty": ""},
        )
        self.assertEqual(expected_dialog_ids("<img src=x onerror=alert(424242)>"), {"424242"})
        self.assertEqual(expected_dialog_ids("<svg onload=alert`77`>"), {"77"})
        self.assertEqual(expected_dialog_ids("<svg onload=alert(document.domain)>"), set())

    def test_burp_xml_import(self):
        xml = """<?xml version="1.0"?>
<items>
  <item><url>https://t.example/a?x=1</url><method>GET</method></item>
  <item><url>https://other.example/b</url></item>
  <item><url>http://t.example/logo.png</url></item>
</items>"""
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "burp.xml")
            with open(path, "w", encoding="utf-8") as f:
                f.write(xml)
            urls = load_burp_xml_urls(path)
            self.assertEqual(len(urls), 3)
            got = passive_from_files([path], Scope(["*.t.example"]), skip_static=True)
            self.assertEqual(got, ["https://t.example/a?x=1"])


if __name__ == "__main__":
    unittest.main()
