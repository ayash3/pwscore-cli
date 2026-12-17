import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class EmptyInputTest(unittest.TestCase):
    def test_empty_password_scores_zero(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "pwscore.py"), "--stdin"],
            input="",
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["length"], 0)
        self.assertEqual(payload["score"], 0)


if __name__ == "__main__":
    unittest.main()
