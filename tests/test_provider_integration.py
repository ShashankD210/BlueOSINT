import unittest
from unittest.mock import patch

from blueosint import scanner


class MockProviderIntegrationTests(unittest.TestCase):
    class Response:
        def __init__(self, status_code=200, payload=None, headers=None):
            self.status_code = status_code
            self.payload = payload or {}
            self.headers = headers or {}
        def raise_for_status(self):
            if self.status_code >= 400:
                import requests
                raise requests.HTTPError("provider error")
        def json(self):
            return self.payload

    @patch("blueosint.scanner.request_get")
    def test_hibp_parses_mocked_breach_payload(self, get):
        get.return_value = self.Response(200, [{"Name": "ExampleLeak"}])
        result = scanner.check_breach_exposure("analyst@example.com", "test-key")
        self.assertEqual(result[0]["Name"], "ExampleLeak")

    @patch("blueosint.scanner.request_get")
    def test_shodan_parses_mocked_host_results(self, get):
        get.return_value = self.Response(200, {"matches": [
            {"ip_str": "192.0.2.8", "port": 443, "product": "nginx",
             "hostnames": ["www.example.com"]}
        ]})
        result = scanner.check_shodan_exposure("example.com", "test-key")
        self.assertEqual(result[0]["ip"], "192.0.2.8")
        self.assertEqual(result[0]["port"], 443)

    @patch("blueosint.scanner.request_get")
    def test_hibp_rate_limit_is_not_reported_as_no_breaches(self, get):
        get.return_value = self.Response(429, headers={"Retry-After": "60"})
        self.assertIsNone(scanner.check_breach_exposure("analyst@example.com", "test-key"))

    @patch("blueosint.scanner.request_get")
    def test_github_rate_limit_returns_incomplete_none_not_partial_results(self, get):
        get.side_effect = [
            self.Response(200, {"items": [{"repository": {"full_name": "org/repo"},
                                           "path": "config.py", "html_url": "https://example.test"}]}),
            self.Response(403, headers={"X-RateLimit-Remaining": "0"}),
        ]
        self.assertIsNone(scanner.check_github_leaks("example.com", "test-token"))

    @patch("blueosint.scanner.request_get")
    def test_shodan_rate_limit_returns_none(self, get):
        get.return_value = self.Response(429, headers={"Retry-After": "30"})
        self.assertIsNone(scanner.check_shodan_exposure("example.com", "test-key"))

    @patch("blueosint.scanner.request_get")
    def test_virustotal_parses_mocked_reputation(self, get):
        get.return_value = self.Response(200, {"data": {"attributes": {
            "reputation": -3, "last_analysis_stats": {"malicious": 2, "harmless": 7}
        }}})
        result = scanner.check_virustotal("example.com", "test-key")
        self.assertEqual(result["malicious_votes"], 2)
        self.assertEqual(result["reputation"], -3)


if __name__ == "__main__":
    unittest.main()
