import getpass
import hashlib
import math
import urllib.error
import urllib.request
from zxcvbn import zxcvbn

SCORE_LABELS = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"]


def score_bar(score):
    filled = "█" * (score + 1)
    empty = "░" * (4 - score)
    return f"[{filled}{empty}] {SCORE_LABELS[score]}"


def check_hibp(password):
    """k-anonymity: only 5-char SHA1 prefix is sent; full hash never leaves."""
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        with urllib.request.urlopen(url, timeout=5) as resp:
            body = resp.read().decode()
        for line in body.splitlines():
            h, count = line.split(":")
            if h == suffix:
                return int(count), None
        return 0, None
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as exc:
        return None, f"network error ({exc.__class__.__name__})"
    except (ValueError, UnicodeDecodeError) as exc:
        return None, f"unexpected HIBP response ({exc.__class__.__name__})"


def pattern_summary(sequence):
    results = []
    for m in sequence:
        p = m.get("pattern", "")
        token = m.get("token", "")
        if p == "dictionary":
            d = m.get("dictionary_name", "unknown")
            results.append(f"dictionary word '{token}' ({d})")
        elif p == "spatial":
            results.append(f"keyboard pattern '{token}'")
        elif p == "repeat":
            results.append(f"repeated sequence '{token}'")
        elif p == "sequence":
            results.append(f"sequential characters '{token}'")
        elif p == "date":
            results.append(f"date pattern '{token}'")
        elif p == "regex":
            results.append(f"common pattern '{token}'")
    return results


def nist_status(password, breached):
    """
    NIST SP 800-63B key rules:
      - Min 8 chars (required); 15+ recommended for memorized secrets
      - Must be checked against known breached passwords
      - Complexity rules (uppercase, symbols) are NOT mandated
            - Verifiers should accept passwords at least up to length 64
    """
    fails = []
    warns = []

    length = len(password)
    if length < 8:
        fails.append(f"length {length} — minimum is 8")
    elif length < 15:
        warns.append(f"length {length} — meets minimum (8), recommended is 15+")

    if breached is None:
        fails.append(
            "breach check unavailable — cannot verify against known breached passwords"
        )
    elif breached > 0:
        fails.append(f"found {breached:,}x in breach databases — must be rejected")

    return fails, warns


def main():
    password = getpass.getpass("Password: ")
    if not password:
        print("No password entered.")
        return

    result = zxcvbn(password)
    score = result["score"]
    guesses = result["guesses"]
    crack_times = result["crack_times_display"]
    feedback = result["feedback"]
    sequence = result.get("sequence", [])

    entropy = math.log2(max(guesses, 2))

    print()
    print("━" * 52)
    print("  PASSWORD STRENGTH ANALYSIS")
    print("━" * 52)

    print(f"\n  Score:    {score_bar(score)}")
    print(f"  Entropy:  {entropy:.1f} bits  (pattern-aware, via zxcvbn guesses)")
    print(f"  Length:   {len(password)} characters")

    print("\n  ── Crack Time Estimates ──────────────────────")
    scenarios = [
        ("Online, throttled (100/hr)", "online_throttling_100_per_hour"),
        ("Online, unthrottled (10/s)", "online_no_throttling_10_per_second"),
        ("Offline, slow hash (10k/s)", "offline_slow_hashing_1e4_per_second"),
        ("Offline, fast hash (10B/s)", "offline_fast_hashing_1e10_per_second"),
    ]
    for label, key in scenarios:
        print(f"  {label:<36} {crack_times[key]}")

    patterns = pattern_summary(sequence)
    if patterns:
        print("\n  ── Detected Weaknesses ───────────────────────")
        for p in patterns:
            print(f"  ! {p}")

    if feedback["warning"]:
        print(f"\n  Warning: {feedback['warning']}")
    if feedback["suggestions"]:
        print("\n  ── Suggestions ───────────────────────────────")
        for s in feedback["suggestions"]:
            print(f"  • {s}")

    print("\n  ── NIST SP 800-63B ───────────────────────────")
    print("  Checking breach databases...", end="", flush=True)
    breached, hibp_error = check_hibp(password)
    print("\r" + " " * 40 + "\r", end="")

    if breached is None:
        print(f"  ? Breach check: unavailable ({hibp_error})")
    elif breached > 0:
        print(f"  ✗ Breach check: found {breached:,} times in leaked datasets")
    else:
        print("  ✓ Breach check: not found in known breaches (HIBP)")

    fails, warns = nist_status(password, breached)

    for w in warns:
        print(f"  ~ {w}")
    for f in fails:
        print(f"  ✗ {f}")

    print("  i Complexity rules (uppercase, symbols): not required by NIST")
    print("    NIST prioritizes length + breach-checking over character rules.")

    if fails:
        print("\n  RESULT: does not meet NIST SP 800-63B baseline")
    else:
        print("\n  RESULT: meets NIST SP 800-63B baseline requirements")

    print()


if __name__ == "__main__":
    main()
