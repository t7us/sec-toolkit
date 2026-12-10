"""headercheck - audit the HTTP security headers of a website."""
import argparse
import json
import sys
import urllib.error
import urllib.request

# header -> (weight, advice)
CHECKS = {
    "strict-transport-security": (20, "Add HSTS: Strict-Transport-Security: max-age=31536000; includeSubDomains"),
    "content-security-policy": (25, "Add a Content-Security-Policy to limit script/style sources"),
    "x-content-type-options": (10, "Add X-Content-Type-Options: nosniff"),
    "x-frame-options": (10, "Add X-Frame-Options: DENY (or CSP frame-ancestors)"),
    "referrer-policy": (10, "Add Referrer-Policy: strict-origin-when-cross-origin"),
    "permissions-policy": (10, "Add a Permissions-Policy to restrict browser features"),
    "cross-origin-opener-policy": (5, "Add Cross-Origin-Opener-Policy: same-origin"),
}
LEAKY = ("server", "x-powered-by", "x-aspnet-version")


def fetch_headers(url, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": "sectools-headercheck/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return {k.lower(): v for k, v in e.headers.items()}


def audit(headers):
    score, present, missing = 0, [], []
    for h, (w, advice) in CHECKS.items():
        if h in headers:
            score += w
            present.append(h)
        else:
            missing.append({"header": h, "advice": advice})
    leaks = [{"header": h, "value": headers[h]} for h in LEAKY if h in headers]
    grade = "A" if score >= 90 else "B" if score >= 70 else "C" if score >= 50 else "D" if score >= 30 else "F"
    return {"score": score, "grade": grade, "present": present, "missing": missing, "information_leaks": leaks}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="headercheck", description="Audit HTTP security headers.")
    ap.add_argument("url")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--timeout", type=float, default=10)
    a = ap.parse_args(argv)
    url = a.url if a.url.startswith(("http://", "https://")) else "https://" + a.url
    try:
        result = audit(fetch_headers(url, a.timeout))
    except (urllib.error.URLError, OSError) as e:
        print(f"error: could not reach {url}: {e}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"{url}\nScore: {result['score']}/100  Grade: {result['grade']}")
        for h in result["present"]:
            print(f"  [ok]      {h}")
        for m in result["missing"]:
            print(f"  [missing] {m['header']}\n            {m['advice']}")
        for l in result["information_leaks"]:
            print(f"  [leak]    {l['header']}: {l['value']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
