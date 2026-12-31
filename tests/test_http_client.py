import unittest
from unittest.mock import Mock, patch

from blueosint import http_client

class HttpClientTests(unittest.TestCase):
    @patch.object(http_client._SESSION, "get")
    def test_get_uses_default_timeout(self, mocked):
        mocked.return_value = Mock(status_code=200, url="https://example.test")
        http_client.request_get("https://example.test")
        self.assertEqual(mocked.call_args.kwargs["timeout"], http_client._DEFAULT_TIMEOUT)

    @patch.object(http_client._SESSION, "post")
    def test_post_uses_timeout(self, mocked):
        mocked.return_value = Mock(status_code=200, url="https://example.test")
        http_client.request_post("https://example.test", timeout=4)
        self.assertEqual(mocked.call_args.kwargs["timeout"], 4)


    @patch.object(http_client._SESSION, "post")
    def test_post_uses_default_timeout_when_not_supplied(self, mocked):
        mocked.return_value = Mock(status_code=200, url="https://example.test")
        http_client.request_post("https://example.test")
        self.assertEqual(mocked.call_args.kwargs["timeout"], http_client._DEFAULT_TIMEOUT)


    @patch.object(http_client._SESSION, "get")
    def test_get_rate_limit_log_redacts_query_parameters(self, mocked):
        mocked.return_value = Mock(status_code=429,
                                   url="https://example.test/api?key=private",
                                   headers={"Retry-After": "20"})
        with self.assertLogs("blueosint.http_client", level="WARNING") as logs:
            http_client.request_get("https://example.test/api?key=private")
        self.assertIn("Retry-After=20", logs.output[0])
        self.assertNotIn("private", logs.output[0])

if __name__ == "__main__":
    unittest.main()
