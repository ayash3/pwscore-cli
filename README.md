# pwscore-cli

A small stdlib-only scorer for password strength. It reads one password from
standard input, so the value never appears in shell history or process
arguments.

## Why

Password meters often reward length alone. This tool combines length, character
class diversity, estimated entropy, and simple pattern penalties. It does not
write, log, or return the password itself.

## What it does

- reads exactly one line from standard input
- reports a score from 0 to 100 and a verdict band
- counts lowercase, uppercase, digit, and symbol classes
- subtracts points for repeated runs, keyboard/alphabetic sequences, and common fragments
- adds a small bonus for longer passwords while keeping the scale bounded
- emits JSON with score, verdict, length, entropy estimate, classes, and warnings

## Usage

```sh
echo 'correct horse battery staple' | python pwscore.py --stdin
```

The output is JSON on stdout:

```json
{
  "score": 82,
  "verdict": "strong",
  "length": 28,
  "entropy_bits": 131.5,
  "classes": {"lower": true, "upper": false, "digit": false, "symbol": false},
  "warnings": []
}
```

Use `--pretty` for indented JSON. The scorer is intentionally conservative:
short passwords and common fragments lose points quickly.

## Caveats

- The entropy estimate is a heuristic, not a guarantee.
- Character classes are ASCII-oriented; Unicode symbols count as symbols.
- This is not a breach-checking service and never stores submitted values.

## Tests

```sh
python -m unittest discover -s tests
```
