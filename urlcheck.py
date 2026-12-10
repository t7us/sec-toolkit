"""urlcheck - offline heuristics to spot phishing / suspicious URLs. Never visits the URL."""
import argparse
import ipaddress
import json
import re
import sys
import urllib.parse

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at"}
BAD_TLDS = {"zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "country", "support", "work"}
KEYWORDS = ("login", "signin", "verify", "secure", "account", "update", "confirm", "banking", "password", "wallet", "gift", "free", "prize")
BRANDS = ("paypal", "apple", "google", "microsoft", "amazon", "netflix", "facebook", "instagram", "snapchat",
          "tiktok", "discord", "steam", "whatsapp", "telegram", "absher", "stcpay", "alrajhi", "binance")


def registered_domain(host):
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "edu") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def analyse(url):
    if "://" not in url:
        url = "http://" + url
    p = urllib.parse.urlparse(url)
    host = (p.hostname or "").lower()
    reasons, score = [], 0

    def add(points, why):
        nonlocal score
        score += points; reasons.append(why)

    try:
        ipaddress.ip_address(host); add(30, "host is a raw IP address")
    except ValueError:
        pass
    if p.scheme != "https": add(10, "not using HTTPS")
    if "@" in p.netloc: add(30, "contains '@' (can hide the real destination)")
    if "xn--" in host: add(25, "punycode domain (possible look-alike characters)")
    if any(ord(c) > 127 for c in host): add(25, "non-ASCII characters in host")
    if host in SHORTENERS: add(20, "URL shortener hides the real destination")
    if host.rsplit(".", 1)[-1] in BAD_TLDS: add(15, "TLD often abused for abuse/phishing")
    if host.count(".") >= 4: add(15, "many subdomains")
    if host.count("-") >= 3: add(10, "many hyphens in host")
    if len(url) > 100: add(10, "very long URL")
    reg = registered_domain(host)
    for b in BRANDS:
        if b in host and b not in reg.split(".")[0]:
            add(30, f"brand '{b}' appears in subdomain but the real domain is {reg}")
        elif b in p.path.lower() and b not in reg:
            add(15, f"brand '{b}' in path of an unrelated domain")
    hits = [k for k in KEYWORDS if k in (host + p.path).lower()]
    if hits: add(5 * min(len(hits), 3), "suspicious keywords: " + ", ".join(hits))
    if re.search(r"%[0-9a-f]{2}", p.path + p.query, re.I) and len(re.findall(r"%[0-9a-f]{2}", p.path + p.query, re.I)) > 6:
        add(10, "heavy percent-encoding")
    score = min(score, 100)
    verdict = "high risk" if score >= 60 else "suspicious" if score >= 30 else "low risk"
    return {"url": url, "host": host, "registered_domain": reg, "score": score, "verdict": verdict, "reasons": reasons}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="urlcheck", description="Heuristic phishing URL check (offline).")
    ap.add_argument("urls", nargs="*")
    ap.add_argument("-f", "--file", help="file with one URL per line")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    urls = list(a.urls)
    if a.file:
        urls += [l.strip() for l in open(a.file, encoding="utf-8") if l.strip()]
    if not urls:
        ap.error("give at least one URL")
    res = [analyse(u) for u in urls]
    if a.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        for r in res:
            print(f"{r['verdict'].upper():<11} {r['score']:>3}/100  {r['url']}")
            for why in r["reasons"]:
                print(f"    - {why}")
    return 1 if any(r["score"] >= 60 for r in res) else 0


if __name__ == "__main__":
    sys.exit(main())
