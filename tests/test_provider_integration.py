import unittest
from unittest.mock import patch

from blueosint import scanner


class MockProviderIntegrationTests(unittest.TestCase):
    class Response:
        def __init__(self, status_code=200, payload=None):
            self.status_code = status_code
            self.payload = payload or {}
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
    def test_virustotal_parses_mocked_reputation(self, get):
        get.return_value = self.Response(200, {"data": {"attributes": {
            "reputation": -3, "last_analysis_stats": {"malicious": 2, "harmless": 7}
        }}})
        result = scanner.check_virustotal("example.com", "test-key")
        self.assertEqual(result["malicious_votes"], 2)
        self.assertEqual(result["reputation"], -3)


if __name__ == "__main__":
    unittest.main()
