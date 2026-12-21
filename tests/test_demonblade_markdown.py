import unittest
from spoofguard.scanner import EmailSecurityReport, Finding
from spoofguard.report import render_report_md


class MarkdownIsolationTests(unittest.TestCase):
    def test_untrusted_values_cannot_create_table_rows_or_html(self):
        report = EmailSecurityReport("example.com\n# injected", (
            Finding("SPF", "FAIL", "bad | cell\r\n| fake | row | <script>x</script>",
                    "[fake](https://example.invalid)\n# injected"),
        ))
        md = render_report_md(report)
        self.assertNotIn("\n# injected", md)
        self.assertNotIn("\n| fake", md)
        self.assertNotIn("<script>", md)
        self.assertIn(r"bad \| cell", md)
        self.assertIn(r"\[fake\]", md)
        self.assertIn("&lt;script&gt;", md)

    def test_normal_domain_and_grade_still_render(self):
        md = render_report_md(EmailSecurityReport("example.com", (
            Finding("SPF", "PASS", "Valid SPF -all", ""),
        )))
        self.assertIn("# Email Security Report — example.com", md)
        self.assertIn("**Overall grade: A — strong**", md)
        self.assertIn("Valid SPF -all", md)
