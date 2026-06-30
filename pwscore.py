"""Password strength scoring for values supplied on standard input."""

from __future__ import annotations

import argparse
import json
import math
import re
import sys

COMMON_FRAGMENTS = (
    "password",
    "passw0rd",
    "qwerty",
    "letmein",
    "welcome",
    "admin",
    "monkey",
    "dragon",
    "football",
    "iloveyou",
    "abc123",
    "123456",
)

SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)

VERDICT_BANDS = (
    (20, "very weak"),
    (40, "weak"),
    (60, "fair"),
    (80, "strong"),
    (101, "very strong"),
)


def character_classes(password: str) -> dict[str, bool]:
    """Return which ASCII character classes occur in the password."""
    return {
        "lower": bool(re.search(r"[a-z]", password)),
        "upper": bool(re.search(r"[A-Z]", password)),
        "digit": bool(re.search(r"[0-9]", password)),
        "symbol": bool(re.search(r"[^A-Za-z0-9]", password)),
    }


def pool_size(classes: dict[str, bool]) -> int:
    """Estimate the search space size from the present character classes."""
    size = 0
    if classes["lower"]:
        size += 26
    if classes["upper"]:
        size += 26
    if classes["digit"]:
        size += 10
    if classes["symbol"]:
        size += 33
    return size


def estimate_entropy(password: str, classes: dict[str, bool]) -> float:
    """Estimate bits of entropy for a random password of this shape."""
    if not password:
        return 0.0
    size = pool_size(classes)
    if size <= 1:
        return 0.0
    return round(math.log2(size) * len(password), 2)


def repeated_penalty(password: str) -> tuple[int, list[str]]:
    """Penalise three or more identical characters in a row."""
    runs = re.findall(r"(.)\1{2,}", password)
    if not runs:
        return 0, []
    return min(len(runs) * 6, 18), ["repeated character runs"]


def sequence_penalty(password: str) -> tuple[int, list[str]]:
    """Penalise common alphabetic, numeric, and keyboard sequences."""
    lower = password.lower()
    hits = 0
    for sequence in SEQUENCES:
        for index in range(len(sequence) - 2):
            chunk = sequence[index : index + 3]
            if chunk in lower or chunk[::-1] in lower:
                hits += 1
    if not hits:
        return 0, []
    return min(hits * 3, 15), ["predictable sequence"]


def common_penalty(password: str) -> tuple[int, list[str]]:
    """Penalise known weak fragments without storing submitted values."""
    lower = password.lower()
    hits = sum(1 for fragment in COMMON_FRAGMENTS if fragment in lower)
    if not hits:
        return 0, []
    return min(hits * 12, 24), ["common weak fragment"]


def verdict_for(score: int) -> str:
    """Map a numeric score to a human-readable band."""
    for ceiling, label in VERDICT_BANDS:
        if score < ceiling:
            return label
    return "very strong"


def score_password(password: str) -> dict[str, object]:
    """Score a password and return a JSON-serialisable summary.

    The password itself is never included in the returned mapping.
    """
    classes = character_classes(password)
    length = len(password)
    entropy = estimate_entropy(password, classes)

    length_points = min(length * 4, 40)
    class_points = sum(1 for present in classes.values() if present) * 10
    entropy_points = min(int(entropy / 5), 20)
    long_bonus = 5 if length >= 12 else 0
    very_long_bonus = 5 if length >= 16 else 0

    score = length_points + class_points + entropy_points
    score += long_bonus + very_long_bonus

    warnings: list[str] = []
    if length < 8:
        score -= 10
        warnings.append("shorter than 8 characters")
    if not any(classes.values()):
        warnings.append("no character classes detected")
    elif sum(1 for present in classes.values() if present) == 1:
        warnings.append("only one character class")

    for penalty, notes in (
        repeated_penalty(password),
        sequence_penalty(password),
        common_penalty(password),
    ):
        score -= penalty
        warnings.extend(notes)

    score = max(0, min(100, int(round(score))))
    return {
        "score": score,
        "verdict": verdict_for(score),
        "length": length,
        "entropy_bits": entropy,
        "classes": classes,
        "warnings": warnings,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments for the stdin-only interface."""
    parser = argparse.ArgumentParser(
        prog="pwscore",
        description="Score one password read from standard input.",
    )
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="read the password from standard input (required)",
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="indent the JSON output",
    )
    args = parser.parse_args(argv)
    if not args.stdin:
        parser.error("--stdin is required")
    return args


def main(argv: list[str] | None = None) -> int:
    """Read one line from stdin, print a JSON score, and exit cleanly."""
    args = parse_args(argv)
    raw = sys.stdin.read()
    password = raw.splitlines()[0] if raw else ""
    result = score_password(password)
    json.dump(result, sys.stdout, indent=2 if args.pretty else None)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
