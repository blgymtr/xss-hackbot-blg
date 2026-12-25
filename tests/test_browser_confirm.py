import threading
import unittest

from xss_hackbot.browser import BrowserVerifier
from xss_hackbot.lab import create_server


def _chromium_ok() -> bool:
    if not BrowserVerifier.available():
        return False
    v = BrowserVerifier(timeout_ms=5000)
    try:
        v.start()
        v.close()
        return True
    except Exception:
        return False


@unittest.skipUnless(_chromium_ok(), "playwright/chromium not available")
class BrowserConfirmTests(unittest.TestCase):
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

    def test_alert_is_confirmed(self):
        v = BrowserVerifier(timeout_ms=6000)
        v.start()
        try:
            res = v.confirm(self.base + "/search?q=<img src=x onerror=alert(424242)>")
            self.assertTrue(res["confirmed"])
            self.assertIn("424242", res["dialogs"][0])
        finally:
            v.close()

    def test_dom_fragment_sink(self):
        v = BrowserVerifier(timeout_ms=6000)
        v.start()
        try:
            res = v.confirm(self.base + "/dom?x=1#<img src=x onerror=alert(737373)>")
            self.assertTrue(res["confirmed"])
            self.assertIn("737373", res["dialogs"][0])
        finally:
            v.close()


if __name__ == "__main__":
    unittest.main()
