import os
import tempfile
import unittest
from unittest.mock import patch
from blueosint.report import diff_reports, send_webhook_alert, generate_html_report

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

    def test_webhook_rejects_non_https_url(self):
        changes = {"new_subdomains": [], "new_breaches": [], "new_shodan_services": [],
                   "new_github_leaks": [], "new_typosquats": []}
        self.assertFalse(send_webhook_alert("http://insecure.example/hook", "example.com", changes))

    def test_webhook_rejects_embedded_credentials(self):
        changes = {"new_subdomains": [], "new_breaches": [], "new_shodan_services": [],
                   "new_github_leaks": [], "new_typosquats": []}
        self.assertFalse(send_webhook_alert("https://user:secret@hooks.example/test", "example.com", changes))

    @patch("blueosint.report.request_post")
    def test_webhook_posts_to_https_url(self, post):
        post.return_value.raise_for_status.return_value = None
        changes = {"new_subdomains": ["dev.example.com"], "new_breaches": [],
                   "new_shodan_services": [], "new_github_leaks": [], "new_typosquats": []}
        self.assertTrue(send_webhook_alert("https://hooks.example/test", "example.com", changes))
        post.assert_called_once()

    def test_html_report_is_generated_from_packaged_template(self):
        with tempfile.TemporaryDirectory() as directory:
            output = os.path.join(directory, "report.html")
            generate_html_report({"target": "example.com"}, output)
            with open(output, encoding="utf-8") as handle:
                html = handle.read()
            self.assertIn("example.com", html)
            self.assertIn("Risk score:", html)

if __name__ == "__main__":
    unittest.main()
