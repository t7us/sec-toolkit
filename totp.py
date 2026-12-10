"""totp - generate and verify TOTP (RFC 6238) two-factor codes, offline."""
import argparse
import base64
import hashlib
import hmac
import secrets
import struct
import sys
import time


def hotp(secret_b32, counter, digits=6, algo="sha1"):
    key = base64.b32decode(secret_b32.replace(" ", "").upper() + "=" * (-len(secret_b32.replace(" ", "")) % 8))
    mac = hmac.new(key, struct.pack(">Q", counter), getattr(hashlib, algo)).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp(secret_b32, at=None, period=30, digits=6, algo="sha1"):
    at = time.time() if at is None else at
    return hotp(secret_b32, int(at // period), digits, algo)


def verify(secret_b32, code, window=1, **kw):
    now = time.time()
    period = kw.get("period", 30)
    return any(hmac.compare_digest(totp(secret_b32, now + d * period, **kw), code.strip()) for d in range(-window, window + 1))


def new_secret(nbytes=20):
    return base64.b32encode(secrets.token_bytes(nbytes)).decode().rstrip("=")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="totp", description="TOTP 2FA code generator/verifier.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("code"); s.add_argument("secret"); s.add_argument("--digits", type=int, default=6)
    s.add_argument("--period", type=int, default=30); s.add_argument("--algo", default="sha1", choices=["sha1", "sha256", "sha512"])
    s.add_argument("--at", type=float, help="unix time (default: now)")
    s = sub.add_parser("verify"); s.add_argument("secret"); s.add_argument("code"); s.add_argument("--window", type=int, default=1)
    sub.add_parser("new", help="generate a new random base32 secret")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "code":
            at = a.at if a.at is not None else time.time()
            print(totp(a.secret, at, a.period, a.digits, a.algo))
            if a.at is None:
                print(f"(valid for {a.period - int(at) % a.period}s)", file=sys.stderr)
        elif a.cmd == "verify":
            ok = verify(a.secret, a.code, a.window)
            print("valid" if ok else "invalid")
            return 0 if ok else 1
        else:
            print(new_secret())
    except (ValueError, base64.binascii.Error) as e:
        print(f"error: invalid secret: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
