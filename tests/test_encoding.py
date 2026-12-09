
import unittest

from modules.encoding import encode_text, decode_text


class TestEncoding(unittest.TestCase):

    def test_base64(self):
        text = "Hello Zero In"
        encoded = encode_text(text, "Base64")
        self.assertEqual(decode_text(encoded, "Base64"), text)

    def test_hexadecimal(self):
        text = "Hello Zero In"
        encoded = encode_text(text, "Hexadecimal")
        self.assertEqual(decode_text(encoded, "Hexadecimal"), text)

    def test_binary(self):
        text = "Hello Zero In"
        encoded = encode_text(text, "Binary")
        self.assertEqual(decode_text(encoded, "Binary"), text)

    def test_unicode(self):
        text = "Zero In 🔐"
        encoded = encode_text(text, "Base64")
        self.assertEqual(decode_text(encoded, "Base64"), text)

    def test_invalid_binary(self):
        with self.assertRaises(ValueError):
            decode_text("12345678", "Binary")


if __name__ == "__main__":
    unittest.main()
