"""cookiecheck - audit the security flags (Secure, HttpOnly, SameSite) of cookies a site sets."""
import argparse
import json
import re
import sys
import urllib.error
import urllib.request

SESSION_HINT = re.compile(r"(sess|auth|token|jwt|sid|login|csrf|remember)", re.I)


def parse_set_cookie(header):
    parts = [p.strip() for p in header.split(";")]
    name, _, _ = parts[0].partition("=")
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        attrs[k.lower()] = v
    return name, attrs


def audit_cookie(header, https=True):
    name, attrs = parse_set_cookie(header)
    sensitive = bool(SESSION_HINT.search(name))
    issues = []
    if "secure" not in attrs and https:
        issues.append(("high" if sensitive else "medium", "missing Secure flag (cookie can travel over plain HTTP)"))
    if "httponly" not in attrs:
        issues.append(("high" if sensitive else "low", "missing HttpOnly flag (JavaScript/XSS can read it)"))
    ss = attrs.get("samesite", "").lower()
    if not ss:
        issues.append(("medium" if sensitive else "low", "missing SameSite attribute (CSRF risk)"))
    elif ss == "none" and "secure" not in attrs:
        issues.append(("high", "SameSite=None requires Secure"))
    if name.startswith("__Host-") and ("secure" not in attrs or attrs.get("path") != "/" or "domain" in attrs):
        issues.append(("medium", "__Host- prefix rules violated"))
    return {"name": name, "sensitive": sensitive, "attributes": attrs,
            "issues": [{"severity": s, "message": m} for s, m in issues]}


def fetch_cookies(url, timeout=8):
    req = urllib.request.Request(url, headers={"User-Agent": "sectools-cookiecheck/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as e:
        return e.headers.get_all("Set-Cookie") or []


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cookiecheck", description="Audit cookie security flags.")
    ap.add_argument("url")
    ap.add_argument("--timeout", type=float, default=8)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    url = a.url if a.url.startswith(("http://", "https://")) else "https://" + a.url
    try:
        res = [audit_cookie(c, url.startswith("https")) for c in fetch_cookies(url, a.timeout)]
    except (urllib.error.URLError, OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        for c in res:
            print(f"{c['name']}{'  (session-like)' if c['sensitive'] else ''}")
            for i in c["issues"]:
                print(f"    [{i['severity'].upper():<6}] {i['message']}")
            if not c["issues"]:
                print("    ok")
        if not res:
            print("the site set no cookies on this request.")
    return 1 if any(i["severity"] == "high" for c in res for i in c["issues"]) else 0


if __name__ == "__main__":
    sys.exit(main())
