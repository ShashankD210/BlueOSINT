import json
import tempfile
import unittest
from pathlib import Path

from blueosint.risk import assess_risk
from blueosint.sarif import build_sarif, write_sarif


class RiskAndSarifTests(unittest.TestCase):
    def test_risk_is_explainable_and_capped(self):
        result = assess_risk({"dns": {"SPF_present": False, "DMARC_present": False},
                              "breach_check": {"breaches": [{"Name": "one"}]}})
        self.assertEqual(result["score"], 28)
        self.assertEqual(result["severity"], "medium")
        self.assertEqual(sum(x["points"] for x in result["signals"]), 28)

    def test_empty_report_is_low_and_zero(self):
        self.assertEqual(assess_risk({})["score"], 0)
        self.assertEqual(assess_risk({})["severity"], "low")

    def test_sarif_schema_shape_and_findings(self):
        doc = build_sarif({"dns": {"DMARC_present": False}})
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(doc["runs"][0]["results"][0]["ruleId"], "BLUEOSINT002")
        self.assertEqual(doc["runs"][0]["results"][0]["level"], "warning")

    def test_sarif_file_is_valid_json(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.sarif"
            write_sarif({"tls": {"hostname_covered": False}}, path)
            self.assertEqual(json.loads(path.read_text())["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
