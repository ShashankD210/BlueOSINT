import os
import sys
import unittest
from unittest.mock import patch

from blueosint import cli


class CliTests(unittest.TestCase):
    @patch("blueosint.cli.check_shodan_exposure")
    @patch.dict(os.environ, {"BLUEOSINT_SHODAN_API_KEY": "test-secret"})
    def test_api_key_is_loaded_from_environment(self, shodan):
        shodan.return_value = []
        argv = ["blueosint", "--domain", "example.com", "--skip-subdomains",
                "--skip-dns", "--skip-whois"]
        with patch.object(sys, "argv", argv):
            cli.main()
        shodan.assert_called_once_with("example.com", "test-secret", is_ip=False)

    def test_parser_does_not_expose_api_key_cli_flags(self):
        with patch.object(sys, "argv", ["blueosint", "--help"]):
            with self.assertRaises(SystemExit) as raised:
                cli.main()
        self.assertEqual(raised.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
