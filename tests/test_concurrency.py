import unittest
from unittest.mock import patch

from blueosint.scanner import check_ip_reputation


class AbuseIPDBConcurrencyTests(unittest.TestCase):
    @patch("blueosint.scanner.request_get")
    def test_parallel_lookup_preserves_input_order(self, request_get):
        class Response:
            status_code = 200
            def raise_for_status(self):
                pass
            def json(self):
                return {"data": {"abuseConfidenceScore": 0, "countryCode": "US",
                                 "isp": "Example ISP", "totalReports": 0}}

        request_get.return_value = Response()
        ips = ["192.0.2.1", "192.0.2.2"]
        result = check_ip_reputation(ips, "test-key", max_workers=2)
        self.assertEqual([item["ip"] for item in result], ips)
        self.assertEqual(request_get.call_count, 2)

    def test_worker_limit_is_bounded(self):
        with self.assertRaises(ValueError):
            check_ip_reputation(["192.0.2.1"], "test-key", max_workers=9)


if __name__ == "__main__":
    unittest.main()
