import unittest

from blueosint.scanner import _hostname_matches_san, parse_target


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



class TLSHostnameMatchTests(unittest.TestCase):
    def test_exact_san_matches(self):
        self.assertTrue(_hostname_matches_san("example.com", ["example.com"]))

    def test_wildcard_matches_exactly_one_subdomain_label(self):
        self.assertTrue(_hostname_matches_san("www.example.com", ["*.example.com"]))

    def test_wildcard_does_not_match_apex_domain(self):
        self.assertFalse(_hostname_matches_san("example.com", ["*.example.com"]))

    def test_wildcard_does_not_match_multiple_labels(self):
        self.assertFalse(_hostname_matches_san("a.b.example.com", ["*.example.com"]))

    def test_wildcard_does_not_match_unrelated_suffix(self):
        self.assertFalse(_hostname_matches_san("example.com", ["*.com"]))

    def test_wildcard_does_not_match_common_multilabel_public_suffix(self):
        self.assertFalse(_hostname_matches_san("example.co.uk", ["*.co.uk"]))

    def test_wildcard_matches_domain_below_multilabel_suffix(self):
        self.assertTrue(_hostname_matches_san("www.example.co.uk", ["*.example.co.uk"]))

    def test_matching_is_case_and_trailing_dot_insensitive(self):
        self.assertTrue(_hostname_matches_san("WWW.Example.COM.", ["*.example.com"]))


if __name__ == "__main__":
    unittest.main()
