import os
import sys
import types
import unittest
from unittest.mock import Mock, patch

from blueosint import scanner


class ScannerCoverageTests(unittest.TestCase):
    @patch("dns.resolver.Resolver")
    def test_dns_exposure_collects_records_and_security_flags(self, resolver_cls):
        resolver = resolver_cls.return_value
        def resolve(name, record_type):
            if name.startswith("_dmarc"):
                return ['"v=DMARC1; p=reject"']
            values = {
                "A": ["203.0.113.10"],
                "AAAA": ["2001:db8::10"],
                "MX": ["10 mail.example.com."],
                "NS": ["ns1.example.com."],
                "TXT": ['"v=spf1 -all"'],
            }
            return values[record_type]
        resolver.resolve.side_effect = resolve
        result = scanner.check_dns_exposure("example.com")
        self.assertEqual(result["A"], ["203.0.113.10"])
        self.assertTrue(result["SPF_present"])
        self.assertTrue(result["DMARC_present"])

    @patch.dict("sys.modules", {"whois": types.SimpleNamespace(whois=Mock(return_value={
        "registrar": "Example Registrar", "creation_date": "2020-01-01",
        "expiration_date": "2030-01-01", "name_servers": ["ns1.example.com"]
    }))})
    def test_whois_normalizes_provider_result(self):
        result = scanner.check_whois("example.com")
        self.assertEqual(result["registrar"], "Example Registrar")
        self.assertEqual(result["name_servers"], ["ns1.example.com"])

    def test_typosquat_generation_is_unique_and_keeps_original_tld(self):
        candidates = scanner.generate_typosquats("example.com")
        self.assertEqual(len(candidates), len(set(candidates)))
        self.assertIn("exampel.com", candidates)
        self.assertIn("example.net", candidates)
        self.assertNotIn("example.com", candidates)

    @patch("dns.resolver.Resolver")
    def test_typosquat_check_is_bounded_by_limit(self, resolver_cls):
        resolver = resolver_cls.return_value
        resolver.resolve.return_value = ["203.0.113.2"]
        result = scanner.check_typosquats("example.com", limit=3)
        self.assertEqual(len(result), 3)
        self.assertEqual(resolver.resolve.call_count, 3)

    def test_wayback_uses_https(self):
        source = __import__("inspect").getsource(scanner.check_wayback_history)
        self.assertIn("https://web.archive.org/cdx/search/cdx", source)
        self.assertNotIn("http://web.archive.org/cdx/search/cdx", source)


if __name__ == "__main__":
    unittest.main()
