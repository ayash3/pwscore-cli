import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "pwscore.py"


class CliTest(unittest.TestCase):
    def run_cli(self, stdin_text, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--stdin", *args],
            input=stdin_text,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_outputs_json(self):
        result = self.run_cli("Tr0ub4dor&3-pony")
        self.assertEqual(result.returncode, 0)
        payload = json.loads(result.stdout)
        self.assertIn("score", payload)
        self.assertIn("verdict", payload)
        self.assertNotIn("Tr0ub4dor", result.stdout)

    def test_pretty_output_is_indented(self):
        result = self.run_cli("abc123", "--pretty")
        self.assertEqual(result.returncode, 0)
        self.assertIn('  "score"', result.stdout)

    def test_missing_stdin_flag_errors(self):
        result = subprocess.run(
            [sys.executable, str(SCRIPT)],
            input="abc",
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--stdin is required", result.stderr)


if __name__ == "__main__":
    unittest.main()
