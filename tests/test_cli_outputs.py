import json
import logging
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import sys

from blueosint import cli


class CliOutputTests(unittest.TestCase):
    def test_json_log_formatter_emits_structured_record(self):
        record = logging.LogRecord("blueosint.test", logging.WARNING, __file__,
                                   12, "provider rate limited", (), None)
        payload = json.loads(cli.JsonLogFormatter().format(record))
        self.assertEqual(payload["level"], "WARNING")
        self.assertEqual(payload["logger"], "blueosint.test")
        self.assertEqual(payload["message"], "provider rate limited")

    @patch("blueosint.cli.check_typosquats_detailed")
    def test_cli_report_preserves_typosquat_scan_completeness(self, check):
        check.return_value = {
            "status": "ok", "checked": 3,
            "registered": ["lookalike.example"], "unregistered": ["gone.example"],
            "unknown": ["uncertain.example"], "no_records": [],
        }
        with tempfile.TemporaryDirectory() as folder:
            report = Path(folder) / "report.json"
            argv = ["blueosint", "--domain", "example.com", "--typosquat",
                    "--skip-subdomains", "--skip-dns", "--skip-whois",
                    "--output", str(report)]
            with patch.object(sys, "argv", argv):
                cli.main()
            data = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(data["typosquats"], ["lookalike.example"])
        self.assertEqual(data["typosquat_scan"]["unknown"], ["uncertain.example"])
        check.assert_called_once_with("example.com")

    def test_cli_writes_report_sarif_and_jsonl_history(self):
        with tempfile.TemporaryDirectory() as folder:
            report = Path(folder) / "report.json"
            sarif = Path(folder) / "report.sarif"
            history = Path(folder) / "history.jsonl"
            argv = ["blueosint", "--domain", "example.com",
                    "--skip-subdomains", "--skip-dns", "--skip-whois",
                    "--output", str(report), "--sarif-output", str(sarif),
                    "--history", str(history)]
            with patch.object(sys, "argv", argv):
                cli.main()
            data = json.loads(report.read_text(encoding="utf-8"))
            sarif_data = json.loads(sarif.read_text(encoding="utf-8"))
            entries = [json.loads(line) for line in history.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(data["risk_assessment"]["score"], 0)
            self.assertEqual(sarif_data["version"], "2.1.0")
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["target"], "example.com")


if __name__ == "__main__":
    unittest.main()
