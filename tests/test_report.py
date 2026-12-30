import unittest
from blueosint.report import diff_reports

class ReportTests(unittest.TestCase):
    def test_diff_detects_new_subdomain_and_breach(self):
        old = {"subdomains": ["www.example.com"]}
        new = {"subdomains": ["www.example.com", "dev.example.com"],
               "breach_check": {"breaches": [{"Name": "Example"}]}}
        result = diff_reports(old, new)
        self.assertEqual(result["new_subdomains"], ["dev.example.com"])
        self.assertEqual(len(result["new_breaches"]), 1)
        self.assertTrue(result["has_new_findings"])

    def test_diff_empty_report_is_clean(self):
        result = diff_reports({}, {})
        self.assertFalse(result["has_new_findings"])

if __name__ == "__main__":
    unittest.main()
