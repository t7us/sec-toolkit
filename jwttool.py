"""jwttool - decode and audit JSON Web Tokens. Test only tokens you own or are authorised to test."""
import argparse
import base64
import hashlib
import hmac
import json
import sys
import time

WEAK_SECRETS = ["secret", "password", "123456", "admin", "key", "jwt", "jwtsecret", "changeme", "default",
                "test", "qwerty", "letmein", "your-256-bit-secret", "supersecret", "mysecret", "token", "s3cr3t", ""]
HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def decode(token):
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("a JWT has three dot-separated parts")
    return json.loads(b64d(parts[0])), json.loads(b64d(parts[1])), parts


def sign(parts, secret, alg):
    mac = hmac.new(secret.encode(), f"{parts[0]}.{parts[1]}".encode(), HASHES[alg]).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode()


def audit(token, now=None):
    header, payload, parts = decode(token)
    now = now or time.time()
    issues = []
    alg = str(header.get("alg", ""))
    if alg.lower() == "none":
        issues.append(("critical", "alg is 'none': signature is not verified"))
    if not parts[2]:
        issues.append(("critical", "token has an empty signature"))
    if alg in HASHES:
        issues.append(("info", f"{alg} is symmetric: the secret must be long and random"))
    if "exp" not in payload:
        issues.append(("medium", "no 'exp' claim: token never expires"))
    else:
        if payload["exp"] < now:
            issues.append(("info", "token is expired"))
        elif "iat" in payload and payload["exp"] - payload["iat"] > 7 * 86400:
            issues.append(("medium", "lifetime longer than 7 days"))
    if header.get("jku") or header.get("x5u"):
        issues.append(("high", "header has jku/x5u (remote key URL): check it is not attacker-controlled"))
    if "kid" in header:
        issues.append(("low", "header has 'kid': make sure it is not used unsafely (path/SQL injection)"))
    return {"header": header, "payload": payload, "issues": [{"severity": s, "message": m} for s, m in issues]}


def crack(token, wordlist=None):
    header, _, parts = decode(token)
    alg = header.get("alg")
    if alg not in HASHES:
        raise ValueError("only HS256/HS384/HS512 tokens can be checked for weak secrets")
    for secret in (wordlist if wordlist is not None else WEAK_SECRETS):
        if hmac.compare_digest(sign(parts, secret, alg), parts[2]):
            return secret
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(prog="jwttool", description="Decode and audit JWTs.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("decode"); s.add_argument("token")
    s = sub.add_parser("audit"); s.add_argument("token")
    s = sub.add_parser("weak", help="check whether the HMAC secret is a common weak one")
    s.add_argument("token"); s.add_argument("-w", "--wordlist", help="extra wordlist file (one secret per line)")
    s = sub.add_parser("verify"); s.add_argument("token"); s.add_argument("--secret", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "decode":
            h, p, _ = decode(a.token)
            print(json.dumps({"header": h, "payload": p}, indent=2, ensure_ascii=False))
            for k in ("iat", "nbf", "exp"):
                if k in p:
                    print(f"{k}: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(p[k]))}")
        elif a.cmd == "audit":
            r = audit(a.token)
            for i in r["issues"]:
                print(f"[{i['severity'].upper():<8}] {i['message']}")
            if not r["issues"]:
                print("no issues found.")
            return 1 if any(i["severity"] in ("critical", "high") for i in r["issues"]) else 0
        elif a.cmd == "weak":
            words = None
            if a.wordlist:
                words = WEAK_SECRETS + [l.rstrip("\n") for l in open(a.wordlist, encoding="utf-8", errors="ignore")]
            found = crack(a.token, words)
            print(f"[!] WEAK SECRET FOUND: {found!r}" if found is not None else "secret not found in the list.")
            return 1 if found is not None else 0
        else:
            h, _, parts = decode(a.token)
            ok = h.get("alg") in HASHES and hmac.compare_digest(sign(parts, a.secret, h["alg"]), parts[2])
            print("signature valid" if ok else "signature INVALID")
            return 0 if ok else 1
    except (ValueError, KeyError, json.JSONDecodeError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
