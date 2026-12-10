"""pwncheck - check whether a password appeared in known data breaches (Have I Been Pwned, k-anonymity).

Only the first 5 characters of the SHA-1 hash are sent; the password never leaves your machine.
"""
import argparse
import getpass
import hashlib
import os
import sys
import urllib.error
import urllib.request

API = "https://api.pwnedpasswords.com/range/"


def sha1_parts(password):
    h = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()  # codescan:ignore (SHA-1 is required by the HIBP range API)
    return h[:5], h[5:]


def count_in_response(body, suffix):
    for line in body.splitlines():
        s, _, n = line.strip().partition(":")
        if s.upper() == suffix:
            return int(n or 0)
    return 0


def pwned_count(password, timeout=8):
    prefix, suffix = sha1_parts(password)
    base = os.environ.get("PWNED_API_URL", API)
    req = urllib.request.Request(base + prefix, headers={"User-Agent": "sectools-pwncheck/1.0", "Add-Padding": "true"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return count_in_response(r.read().decode("utf-8"), suffix)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pwncheck", description="Check a password against known breaches.")
    ap.add_argument("password", nargs="?", help="(avoid: it stays in shell history) omit to be prompted")
    ap.add_argument("--stdin", action="store_true", help="read the password from stdin")
    ap.add_argument("--timeout", type=float, default=8)
    a = ap.parse_args(argv)
    pw = a.password
    if pw is None:
        pw = sys.stdin.readline().rstrip("\n") if a.stdin else getpass.getpass("Password to check: ")
    try:
        n = pwned_count(pw, a.timeout)
    except (urllib.error.URLError, OSError) as e:
        print(f"error: could not reach the breach API: {e}", file=sys.stderr)
        return 2
    if n:
        print(f"[!] FOUND in {n:,} breaches. Do not use this password anywhere.")
        return 1
    print("not found in known breaches (this does not prove it is strong).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
