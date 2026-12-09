
import unittest

from modules.url_analyser import analyze_url


class TestURLAnalyser(unittest.TestCase):

    def test_valid_https_url(self):
        result = analyze_url("https://example.com")
        self.assertEqual(result["protocol"], "https")
        self.assertEqual(result["domain"], "example.com")

    def test_url_path(self):
        result = analyze_url("https://example.com/about")
        self.assertEqual(result["path"], "/about")

    def test_query_extraction(self):
        result = analyze_url("https://example.com/search?q=python")
        self.assertEqual(result["query"]["q"], ["python"])

    def test_fragment_extraction(self):
        result = analyze_url("https://example.com/page#section")
        self.assertEqual(result["fragment"], "section")

    def test_http_warning(self):
        result = analyze_url("http://example.com")
        self.assertIn("URL does not use HTTPS.", result["indicators"])

    def test_ip_detection(self):
        result = analyze_url("https://192.168.1.1")
        self.assertTrue(result["is_ip_address"])

    def test_credentials_detection(self):
        result = analyze_url("https://user:pass@example.com")
        self.assertTrue(
            any("credentials" in item for item in result["indicators"])
        )

    def test_invalid_scheme(self):
        with self.assertRaises(ValueError):
            analyze_url("ftp://example.com")

    def test_missing_hostname(self):
        with self.assertRaises(ValueError):
            analyze_url("https:///page")

    def test_empty_input(self):
        with self.assertRaises(ValueError):
            analyze_url("")

    def test_invalid_port(self):
        with self.assertRaises(ValueError):
            analyze_url("https://example.com:99999")


if __name__ == "__main__":
    unittest.main()
