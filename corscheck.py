"""corscheck - test a URL for dangerous CORS configuration. Test only sites you are authorised to test."""
import argparse
import json
import sys
import urllib.error
import urllib.request


def probe(url, origin, timeout=8):
    req = urllib.request.Request(url, headers={"Origin": origin, "User-Agent": "sectools-corscheck/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            h = r.headers
    except urllib.error.HTTPError as e:
        h = e.headers
    return (h.get("Access-Control-Allow-Origin"), (h.get("Access-Control-Allow-Credentials") or "").lower() == "true")


def check(url, timeout=8):
    evil = "https://evil.example"
    issues = []
    acao, creds = probe(url, evil, timeout)
    if acao == evil:
        issues.append(("high" if creds else "medium",
                       "reflects ANY Origin" + (" and allows credentials: attacker sites can read authenticated responses" if creds else "")))
    elif acao == "*":
        issues.append(("high" if creds else "low", "wildcard origin" + (" with credentials (invalid but dangerous if honoured)" if creds else " (fine for public data only)")))
    acao_null, creds_null = probe(url, "null", timeout)
    if acao_null == "null":
        issues.append(("high" if creds_null else "medium", "trusts the 'null' origin (sandboxed iframes/files can abuse it)"))
    sub = "https://" + "evil." + url.split("//", 1)[-1].split("/")[0].split(":")[0]
    acao_sub, _ = probe(url, sub, timeout)
    if acao_sub == sub and acao != evil:
        issues.append(("medium", "trusts look-alike origins (weak origin matching/regex)"))
    return {"url": url, "allow_origin": acao, "allow_credentials": creds,
            "issues": [{"severity": s, "message": m} for s, m in issues]}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="corscheck", description="Test CORS configuration.")
    ap.add_argument("url")
    ap.add_argument("--timeout", type=float, default=8)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        r = check(a.url, a.timeout)
    except (urllib.error.URLError, OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(r, indent=2))
    else:
        print(f"{a.url}\n  Access-Control-Allow-Origin: {r['allow_origin']}  credentials: {r['allow_credentials']}")
        for i in r["issues"]:
            print(f"  [{i['severity'].upper():<6}] {i['message']}")
        if not r["issues"]:
            print("  no dangerous CORS behaviour detected.")
    return 1 if any(i["severity"] == "high" for i in r["issues"]) else 0


if __name__ == "__main__":
    sys.exit(main())
