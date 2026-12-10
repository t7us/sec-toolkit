"""emailheaders - analyse raw email headers for spoofing and phishing signs."""
import argparse
import email
import email.utils
import json
import re
import sys


def _domain(addr):
    _, a = email.utils.parseaddr(addr or "")
    return a.rsplit("@", 1)[-1].lower() if "@" in a else ""


def analyse(raw):
    msg = email.message_from_string(raw)
    findings, score = [], 0
    auth = " ".join(msg.get_all("Authentication-Results", []))
    spf_hdr = (msg.get("Received-SPF") or "").strip()
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(\w+)", auth, re.I)
        if m:
            result = m.group(1).lower()
        elif mech == "spf" and spf_hdr:
            result = spf_hdr.split()[0].lower()
        else:
            result = "none"
        if result != "pass":
            score += 15 if mech == "dkim" else 25
            findings.append(f"{mech.upper()} result is '{result}' (not pass)")
    from_d, rp_d = _domain(msg.get("From")), _domain(msg.get("Return-Path"))
    reply_d, mid_d = _domain(msg.get("Reply-To")), _domain(msg.get("Message-ID"))
    if from_d and rp_d and from_d != rp_d and not rp_d.endswith("." + from_d) and not from_d.endswith("." + rp_d):
        score += 20; findings.append(f"From domain ({from_d}) differs from Return-Path domain ({rp_d})")
    if from_d and reply_d and from_d != reply_d:
        score += 15; findings.append(f"Reply-To domain ({reply_d}) differs from From domain ({from_d})")
    if from_d and mid_d and from_d != mid_d and not mid_d.endswith("." + from_d):
        score += 5; findings.append(f"Message-ID domain ({mid_d}) differs from From domain ({from_d})")
    name, _ = email.utils.parseaddr(msg.get("From", ""))
    if "@" in name:
        score += 15; findings.append("Display name contains an email address (common spoofing trick)")
    received = msg.get_all("Received", [])
    ips = [ip for r in received for ip in re.findall(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]", r)]
    verdict = "likely spoofed/phishing" if score >= 50 else "suspicious" if score >= 25 else "no strong indicators"
    return {"from": msg.get("From"), "subject": msg.get("Subject"), "hops": len(received),
            "origin_ips": ips, "score": min(score, 100), "verdict": verdict, "findings": findings}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="emailheaders", description="Analyse email headers.")
    ap.add_argument("file", nargs="?", default="-", help="raw email/headers file (default: stdin)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    raw = sys.stdin.read() if a.file == "-" else open(a.file, "r", errors="replace").read()
    r = analyse(raw)
    if a.json:
        print(json.dumps(r, indent=2))
    else:
        print(f"From: {r['from']}\nSubject: {r['subject']}\nHops: {r['hops']}  IPs: {', '.join(r['origin_ips']) or '-'}")
        print(f"Risk score: {r['score']}/100 - {r['verdict']}")
        for f in r["findings"]:
            print(f"  - {f}")
    return 1 if r["score"] >= 50 else 0


if __name__ == "__main__":
    sys.exit(main())
