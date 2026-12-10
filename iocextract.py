"""iocextract - extract indicators of compromise (URLs, IPs, domains, emails, hashes, CVEs) from text/binaries."""
import argparse
import ipaddress
import json
import re
import sys

PATTERNS = {
    "urls": r"\b(?:https?|ftp)://[^\s'\"<>)\]]+",
    "ipv4": r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
    "emails": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    "domains": r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|tk|ml|ga|cf|gq|co|me|cc|sa|ae|eg|uk|de|fr|us|onion)\b",
    "md5": r"\b[a-fA-F0-9]{32}\b",
    "sha1": r"\b[a-fA-F0-9]{40}\b",
    "sha256": r"\b[a-fA-F0-9]{64}\b",
    "cves": r"\bCVE-\d{4}-\d{4,7}\b",
}


def printable_strings(data, min_len=6):
    return "\n".join(m.decode("ascii") for m in re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data))


def extract(text, public_only=False):
    res = {}
    for name, pat in PATTERNS.items():
        found = sorted(set(re.findall(pat, text, re.I if name == "cves" else 0)))
        if name == "ipv4" and public_only:
            found = [i for i in found if ipaddress.ip_address(i).is_global]
        res[name] = found
    return {k: v for k, v in res.items() if v}


def defang(v):
    return v.replace("http", "hxxp").replace(".", "[.]")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="iocextract", description="Extract indicators of compromise.")
    ap.add_argument("file", nargs="?", default="-")
    ap.add_argument("--strings", action="store_true", help="treat input as binary: extract printable strings first")
    ap.add_argument("--public-only", action="store_true", help="drop private/reserved IPs")
    ap.add_argument("--defang", action="store_true", help="defang output (hxxp, [.]) for safe sharing")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    data = sys.stdin.buffer.read() if a.file == "-" else open(a.file, "rb").read()
    text = printable_strings(data) if a.strings else data.decode("utf-8", errors="replace")
    res = extract(text, a.public_only)
    if a.defang:
        keys = ("urls", "domains", "ipv4", "emails")
        res = {k: ([defang(v) for v in vs] if k in keys else vs) for k, vs in res.items()}
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        for k, vs in res.items():
            print(f"== {k} ({len(vs)})")
            for v in vs:
                print(f"  {v}")
        if not res:
            print("no indicators found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
