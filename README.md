# Password Guesser

Small CLI tool to check password strength.

It shows:

- zxcvbn score and feedback
- estimated crack times
- basic NIST-style checks
- breach lookup using Have I Been Pwned (HIBP)

## Requirements

- Python 3.13+
- uv

Install uv (macOS/Linux):

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

## Install

```bash
uv sync
```

## Run

```bash
uv run python password_guess.py
```

Type your password when prompted (input is hidden).

## Privacy

- Your plain password is not sent online.
- For breach checking, the script sends only the first 5 characters of the SHA-1 hash to HIBP (k-anonymity).
