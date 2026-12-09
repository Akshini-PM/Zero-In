
import unittest

from modules.password_checker import evaluate_password


class TestPasswordChecker(unittest.TestCase):

    def test_empty_password(self):
        with self.assertRaises(ValueError):
            evaluate_password("")

    def test_common_password(self):
        result = evaluate_password("password123")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["strength"], "Weak")

    def test_result_structure(self):
        result = evaluate_password("Example!Random987")
        self.assertIn("score", result)
        self.assertIn("strength", result)
        self.assertIn("feedback", result)

    def test_score_range(self):
        result = evaluate_password("Example!Random987")
        self.assertGreaterEqual(result["score"], 0)
        self.assertLessEqual(result["score"], 100)

    def test_character_checks(self):
        result = evaluate_password("Example123!")
        self.assertTrue(result["character_checks"]["Uppercase letters"])
        self.assertTrue(result["character_checks"]["Lowercase letters"])
        self.assertTrue(result["character_checks"]["Numbers"])
        self.assertTrue(result["character_checks"]["Special characters"])

    def test_repeated_characters(self):
        result = evaluate_password("AAAAexample123!")
        self.assertTrue(
            any("repeated" in item.lower() for item in result["feedback"])
        )

    def test_sequential_patterns(self):
        result = evaluate_password("Example1234!")
        self.assertTrue(
            any("sequences" in item.lower() for item in result["feedback"])
        )

    def test_invalid_input_type(self):
        with self.assertRaises(ValueError):
            evaluate_password(None)


if __name__ == "__main__":
    unittest.main()
