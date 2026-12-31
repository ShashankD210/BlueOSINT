import unittest
from unittest.mock import Mock, patch

from blueosint import scanner


class Response:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = payload or {}
        self.url = "https://provider.example/api"
        self.headers = {}

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError(f"status {self.status_code}")


class ScannerModuleTests(unittest.TestCase):
    @patch("blueosint.scanner.request_get")
    def test_ct_enumeration_keeps_only_exact_domain_suffix(self, get):
        get.return_value = Response(payload=[
            {"name_value": "www.example.com\nexample.com\nexample.com.attacker.test\n*.example.com"}
        ])
        self.assertEqual(scanner.enumerate_subdomains("example.com"),
                         ["example.com", "www.example.com"])

    @patch("blueosint.scanner.request_get")
    def test_hibp_404_means_no_breaches(self, get):
        get.return_value = Response(status=404)
        self.assertEqual(scanner.check_breach_exposure("a@example.com", "key"), [])

    @patch("blueosint.scanner.request_get")
    def test_shodan_domain_search_normalizes_matches(self, get):
        get.return_value = Response(payload={"matches": [
            {"ip_str": "203.0.113.4", "port": 443, "product": "nginx",
             "hostnames": ["www.example.com"]}
        ]})
        result = scanner.check_shodan_exposure("example.com", "key")
        self.assertEqual(result[0]["ip"], "203.0.113.4")
        self.assertEqual(result[0]["port"], 443)

    @patch("blueosint.scanner.time.sleep")
    @patch("blueosint.scanner.request_get")
    def test_github_search_collects_hits(self, get, sleep):
        get.return_value = Response(payload={"items": [
            {"repository": {"full_name": "org/repo"}, "path": "settings.py",
             "html_url": "https://github.com/org/repo/blob/main/settings.py"}
        ]})
        result = scanner.check_github_leaks("example.com", "token")
        self.assertEqual(len(result), 4)
        self.assertEqual(result[0]["repo"], "org/repo")

    @patch("blueosint.scanner.time.sleep")
    @patch("blueosint.scanner.request_get")
    def test_github_search_does_not_return_partial_results_on_later_failure(self, get, sleep):
        import requests
        get.side_effect = [
            Response(payload={"items": [{"repository": {"full_name": "org/repo"},
                                         "path": "settings.py", "html_url": "https://example.test"}]}),
            requests.HTTPError("provider unavailable"),
        ]
        self.assertIsNone(scanner.check_github_leaks("example.com", "token"))

    @patch("blueosint.scanner.request_get")
    def test_wayback_empty_result(self, get):
        get.return_value = Response(payload=[["timestamp", "original", "statuscode"]])
        self.assertEqual(scanner.check_wayback_history("example.com"),
                         {"snapshot_count": 0, "sample_urls": []})

    @patch("blueosint.scanner.time.sleep")
    @patch("blueosint.scanner.request_get")
    def test_abuseipdb_maps_response(self, get, sleep):
        get.return_value = Response(payload={"data": {
            "abuseConfidenceScore": 42, "totalReports": 7, "countryCode": "IN", "isp": "Example ISP"
        }})
        result = scanner.check_ip_reputation(["203.0.113.4"], "key")
        self.assertEqual(result[0]["abuse_score"], 42)
        self.assertEqual(result[0]["total_reports"], 7)

    @patch("blueosint.scanner.request_get")
    def test_abuseipdb_rate_limit_is_preserved_per_ip(self, get):
        get.return_value = Response(status=429)
        result = scanner.check_ip_reputation(["203.0.113.4"], "key")
        self.assertEqual(result[0]["ip"], "203.0.113.4")
        self.assertEqual(result[0]["status"], "rate_limited")

    @patch("blueosint.scanner.request_get")
    def test_virustotal_maps_response(self, get):
        get.return_value = Response(payload={"data": {"attributes": {
            "reputation": -3, "last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 8},
            "categories": {"provider": "category"}
        }}})
        result = scanner.check_virustotal("example.com", "key")
        self.assertTrue(result["found"])
        self.assertEqual(result["malicious_votes"], 2)


    @patch("dns.resolver.Resolver")
    def test_dns_failure_is_unknown_not_missing_spf_or_dmarc(self, resolver_cls):
        import dns.resolver
        resolver = resolver_cls.return_value
        resolver.resolve.side_effect = dns.resolver.LifetimeTimeout(timeout=5, errors=[])
        result = scanner.check_dns_exposure("example.com")
        self.assertIsNone(result["SPF_present"])
        self.assertIsNone(result["DMARC_present"])
        self.assertEqual(result["record_status"]["A"], "timeout")
        self.assertEqual(result["record_status"]["DMARC"], "timeout")

    @patch("socket.create_connection")
    def test_tls_timeout_is_not_reported_as_hostname_mismatch(self, connect):
        import socket
        connect.side_effect = socket.timeout("timed out")
        result = scanner.check_tls_certificate("example.com")
        self.assertEqual(result["status"], "connection_timeout")
        self.assertIsNone(result["hostname_covered"])

    @patch("ssl.create_default_context")
    @patch("socket.create_connection")
    def test_tls_certificate_validation_failure_is_distinct(self, connect, create_context):
        import ssl
        context = Mock()
        context.wrap_socket.side_effect = ssl.SSLCertVerificationError(
            10, "certificate has expired")
        create_context.return_value = context
        connect.return_value.__enter__.return_value = Mock()
        result = scanner.check_tls_certificate("example.com")
        self.assertEqual(result["status"], "certificate_invalid")
        self.assertIsNone(result["hostname_covered"])

    @patch("dns.resolver.Resolver")
    def test_dns_no_txt_record_confirms_missing_spf_and_dmarc(self, resolver_cls):
        import dns.resolver
        resolver_cls.return_value.resolve.side_effect = dns.resolver.NoAnswer()
        result = scanner.check_dns_exposure("example.com")
        self.assertFalse(result["SPF_present"])
        self.assertFalse(result["DMARC_present"])
        self.assertEqual(result["record_status"]["TXT"], "no_record")

    @patch("blueosint.scanner.generate_typosquats",
           return_value=["bad.example", "good.example", "gone.example", "empty.example"])
    @patch("dns.resolver.Resolver")
    def test_typosquat_scan_distinguishes_registered_unregistered_and_unknown(
            self, resolver_cls, generate):
        import dns.resolver
        resolver = resolver_cls.return_value
        resolver.resolve.side_effect = [
            dns.resolver.LifetimeTimeout(timeout=3, errors=[]),
            dns.resolver.NoAnswer(), dns.resolver.NoAnswer(), dns.resolver.NoAnswer(),
            dns.resolver.NoAnswer(), ["203.0.113.5"],
            dns.resolver.NXDOMAIN(),
            dns.resolver.NoAnswer(), dns.resolver.NoAnswer(),
            dns.resolver.NoAnswer(), dns.resolver.NoAnswer(),
        ]
        result = scanner.check_typosquats_detailed("example.com")
        self.assertEqual(result["registered"], ["good.example"])
        self.assertEqual(result["unregistered"], ["gone.example"])
        self.assertEqual(result["unknown"], ["bad.example"])
        self.assertEqual(result["no_records"], ["empty.example"])

    def test_typosquat_generator_includes_hyphen_variants(self):
        candidates = scanner.generate_typosquats("example.com")
        self.assertIn("e-xample.com", candidates)

    def test_typosquat_generator_uses_registrable_domain_not_subdomain(self):
        candidates = scanner.generate_typosquats("www.example.com")
        self.assertIn("ex-ample.com", candidates)
        self.assertNotIn("w-ww.example.com", candidates)

    def test_typosquat_generator_handles_common_multilabel_suffix(self):
        candidates = scanner.generate_typosquats("portal.example.co.uk")
        self.assertIn("ex-ample.co.uk", candidates)
        self.assertNotIn("p-ortal.example.co.uk", candidates)

if __name__ == "__main__":
    unittest.main()
