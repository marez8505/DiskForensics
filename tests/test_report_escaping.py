"""
Regression tests: generated HTML reports must escape forensic metadata.

Report fields come from disk image contents (file names, recovery notes, the
image file name), so they must never be rendered as active HTML.
"""

import os
import sys
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from diskforensics.file_recovery import RecoveryResult, RecoveredFile
from diskforensics.report_generator import ForensicReport, ReportGenerator


def make_report(filename="normal.txt", notes="", image_path="evidence.dd"):
    report = ForensicReport(image_path, 1024)
    report.recovery_results = [
        RecoveryResult(
            filesystem="FAT32",
            recovered_files=[
                RecoveredFile(
                    filesystem="FAT32",
                    filename=filename,
                    filename_partial=False,
                    file_size=1024,
                    first_cluster=2,
                    created=datetime(2026, 1, 1, tzinfo=timezone.utc),
                    modified=datetime(2026, 1, 2, tzinfo=timezone.utc),
                    accessed=None,
                    is_directory=False,
                    likely_recoverable=True,
                    recovery_notes=notes,
                )
            ],
            scan_notes="scan",
        )
    ]
    return report


class TestReportHtmlEscaping(unittest.TestCase):
    def test_recovered_filename_is_escaped(self):
        html = ReportGenerator().render_html(make_report(filename="<script>alert(1)</script>"))
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)

    def test_recovery_notes_are_escaped_in_title_attribute(self):
        html = ReportGenerator().render_html(
            make_report(filename="normal.txt", notes='"><img src=x onerror=alert(1)>')
        )
        self.assertNotIn("<img src=x onerror=alert(1)>", html)
        self.assertNotIn('"><img', html)
        self.assertIn("&lt;img", html)

    def test_image_filename_is_escaped(self):
        html = ReportGenerator().render_html(
            make_report(image_path='<img src=x onerror=alert(1)>.dd')
        )
        self.assertNotIn("<img src=x onerror=alert(1)>", html)
        self.assertIn("&lt;img", html)

    def test_json_output_keeps_raw_values(self):
        """Escaping must apply to HTML only, not to the JSON data contract."""
        report = make_report(filename="<script>alert(1)</script>")
        js = ReportGenerator().render_json(report)
        self.assertIn("<script>alert(1)</script>", js)


if __name__ == "__main__":
    unittest.main()