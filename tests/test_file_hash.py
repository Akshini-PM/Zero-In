
import unittest
import hashlib
from io import BytesIO

from modules.file_hash import generate_file_hash, compare_hashes


class TestFileHash(unittest.TestCase):

    def setUp(self):
        self.content = b"Zero In Cybersecurity Project"
        self.file = BytesIO(self.content)

    def test_sha256(self):
        result = generate_file_hash(self.file, "sha256")
        expected = hashlib.sha256(self.content).hexdigest()
        self.assertEqual(result, expected)

    def test_sha512(self):
        result = generate_file_hash(self.file, "sha512")
        expected = hashlib.sha512(self.content).hexdigest()
        self.assertEqual(result, expected)

    def test_md5(self):
        result = generate_file_hash(self.file, "md5")
        expected = hashlib.md5(self.content).hexdigest()
        self.assertEqual(result, expected)

    def test_hash_comparison(self):
        self.assertTrue(compare_hashes("abc123", "ABC123"))

    def test_different_hashes(self):
        self.assertFalse(compare_hashes("abc123", "xyz789"))

    def test_invalid_algorithm(self):
        with self.assertRaises(ValueError):
            generate_file_hash(self.file, "invalid")

    def test_invalid_chunk_size(self):
        with self.assertRaises(ValueError):
            generate_file_hash(self.file, "sha256", 0)

    def test_file_position_restored(self):
        self.file.seek(5)
        generate_file_hash(self.file)
        self.assertEqual(self.file.tell(), 5)


if __name__ == "__main__":
    unittest.main()
