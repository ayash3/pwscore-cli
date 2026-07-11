import unittest

from pwscore import character_classes, estimate_entropy, score_password, verdict_for


class CharacterClassTest(unittest.TestCase):
    def test_detects_all_classes(self):
        classes = character_classes("Aa1!")
        self.assertEqual(
            classes,
            {"lower": True, "upper": True, "digit": True, "symbol": True},
        )

    def test_detects_missing_classes(self):
        classes = character_classes("abc")
        self.assertFalse(classes["upper"])
        self.assertFalse(classes["digit"])
        self.assertFalse(classes["symbol"])


class EntropyTest(unittest.TestCase):
    def test_empty_password_has_no_entropy(self):
        self.assertEqual(estimate_entropy("", character_classes("")), 0.0)

    def test_longer_password_has_more_entropy(self):
        short = estimate_entropy("abc", character_classes("abc"))
        long = estimate_entropy("abcdefgh", character_classes("abcdefgh"))
        self.assertGreater(long, short)


class ScoringTest(unittest.TestCase):
    def test_empty_password_scores_zero(self):
        result = score_password("")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["length"], 0)

    def test_mixed_password_beats_weak_one(self):
        weak = score_password("abc")
        strong = score_password("Tr0ub4dor&3-pony")
        self.assertGreater(strong["score"], weak["score"])

    def test_common_fragment_is_flagged(self):
        result = score_password("password")
        self.assertIn("common weak fragment", result["warnings"])

    def test_repeated_run_is_flagged(self):
        result = score_password("aaaaaa")
        self.assertIn("repeated character runs", result["warnings"])

    def test_sequence_is_flagged(self):
        result = score_password("abcdef")
        self.assertIn("predictable sequence", result["warnings"])

    def test_password_is_not_returned(self):
        secret = "S3cret-value!"
        result = score_password(secret)
        self.assertNotIn(secret, result.values())


class VerdictTest(unittest.TestCase):
    def test_verdict_bands(self):
        self.assertEqual(verdict_for(0), "very weak")
        self.assertEqual(verdict_for(20), "weak")
        self.assertEqual(verdict_for(40), "fair")
        self.assertEqual(verdict_for(60), "strong")
        self.assertEqual(verdict_for(80), "very strong")


if __name__ == "__main__":
    unittest.main()
