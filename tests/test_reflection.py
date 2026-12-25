import unittest

from xss_hackbot.reflection import classify_context, find_reflection

P = "<svg onload=alert(1)>"


class ReflectionTests(unittest.TestCase):
    def test_html_body(self):
        body = "<html><body><h1>Hi</h1><p>%s</p></body></html>" % P
        r = find_reflection(body, P)
        self.assertTrue(r.reflected and r.raw)
        self.assertEqual(r.context, "html")

    def test_attr_dq(self):
        body = '<img alt="%s" src=x>' % P
        self.assertEqual(classify_context(body, body.index(P)), "attr-dq")

    def test_attr_sq(self):
        body = "<img alt='%s' src=x>" % P
        self.assertEqual(classify_context(body, body.index(P)), "attr-sq")

    def test_script(self):
        body = '<script>var a = "%s";</script>' % P
        self.assertEqual(classify_context(body, body.index(P)), "script")

    def test_comment(self):
        body = "<!-- comment: %s --><p>x</p>" % P
        self.assertEqual(classify_context(body, body.index(P)), "comment")

    def test_url_attr(self):
        body = '<a href="%s">x</a>' % P
        self.assertEqual(classify_context(body, body.index(P)), "url")

    def test_encoded_reflection(self):
        body = "<p>&lt;svg onload=alert(1)&gt;</p>"
        r = find_reflection(body, P)
        self.assertTrue(r.reflected)
        self.assertFalse(r.raw)
        self.assertTrue(r.encoded)

    def test_not_reflected(self):
        r = find_reflection("<html>nothing here</html>", P)
        self.assertFalse(r.reflected)
        self.assertEqual(r.context, "html")


if __name__ == "__main__":
    unittest.main()
