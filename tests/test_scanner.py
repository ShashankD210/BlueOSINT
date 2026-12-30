import unittest

from blueosint.scanner import parse_target


class ParseTargetTests(unittest.TestCase):
    def test_domain_is_normalized(self):
        self.assertEqual(parse_target("Example.COM."), ("domain", "example.com"))

    def test_http_url_returns_hostname(self):
        self.assertEqual(parse_target("https://example.com/path?q=1"), ("domain", "example.com"))

    def test_ipv4_and_ipv6(self):
        self.assertEqual(parse_target("93.184.216.34"), ("ip", "93.184.216.34"))
        self.assertEqual(parse_target("2001:db8::1"), ("ip", "2001:db8::1"))

    def test_unicode_domain_is_idna_encoded(self):
        self.assertEqual(parse_target("bücher.de"), ("domain", "xn--bcher-kva.de"))

    def test_rejects_unsafe_or_malformed_inputs(self):
        invalid = ("", "example", "https://user:pass@example.com", "ftp://example.com",
                   "https://example.com:99999", "bad domain.com", "-bad.example.com")
        for target in invalid:
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    parse_target(target)


if __name__ == "__main__":
    unittest.main()
