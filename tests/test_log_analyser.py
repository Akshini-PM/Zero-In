
import unittest
from datetime import datetime

from modules.log_analyser import (
    parse_log_line,
    analyse_log_text
)


class TestLogAnalyser(unittest.TestCase):

    def test_parse_valid_log_line(self):
        line = "2026-12-06 10:15:00 ERROR Database unavailable"

        result = parse_log_line(line, 1)

        self.assertEqual(result["level"], "ERROR")
        self.assertEqual(result["message"], "Database unavailable")
        self.assertIsInstance(result["timestamp"], datetime)
        self.assertTrue(result["parsed"])

    def test_parse_unknown_log_format(self):
        result = parse_log_line("Something happened", 1)

        self.assertEqual(result["level"], "UNKNOWN")
        self.assertFalse(result["parsed"])

    def test_warn_level_normalisation(self):
        line = "2026-12-06 10:15:00 WARN Low disk space"

        result = parse_log_line(line, 1)

        self.assertEqual(result["level"], "WARNING")

    def test_total_entry_count(self):
        logs = (
            "2026-12-06 10:15:00 INFO Server started\n"
            "2026-12-06 10:16:00 ERROR Connection failed"
        )

        result = analyse_log_text(logs)

        self.assertEqual(result["total_entries"], 2)

    def test_severity_count(self):
        logs = (
            "2026-12-06 10:15:00 ERROR First error\n"
            "2026-12-06 10:16:00 ERROR Second error\n"
            "2026-12-06 10:17:00 INFO Server started"
        )

        result = analyse_log_text(logs)

        self.assertEqual(result["severity_counts"]["ERROR"], 2)
        self.assertEqual(result["severity_counts"]["INFO"], 1)

    def test_repeated_failed_logins(self):
        logs = (
            "2026-12-06 10:15:00 WARNING Login failed\n"
            "2026-12-06 10:16:00 WARNING Login failed\n"
            "2026-12-06 10:17:00 WARNING Login failed"
        )

        result = analyse_log_text(logs)

        self.assertEqual(result["failed_login_count"], 3)
        self.assertEqual(result["alert_count"], 3)

    def test_error_spike_detection(self):
        logs = "\n".join(
            f"2026-12-06 10:15:{second:02d} ERROR Service unavailable"
            for second in range(5)
        )

        result = analyse_log_text(logs)

        self.assertEqual(result["alert_count"], 5)

    def test_suspicious_keyword_detection(self):
        logs = (
            "2026-12-06 10:15:00 WARNING Unauthorized access detected"
        )

        result = analyse_log_text(logs)

        self.assertEqual(result["alert_count"], 1)
        self.assertIn("unauthorized", result["alerts"][0]["reason"])

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            analyse_log_text(None)

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            analyse_log_text("Test log", failed_login_threshold=0)


if __name__ == "__main__":
    unittest.main()
