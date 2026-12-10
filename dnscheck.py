"""dnscheck - audit a domain's email-security and DNS records (SPF, DKIM, DMARC, MX, CAA) over DNS-over-HTTPS."""
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

DOH = os.environ.get("DNSCHECK_DOH_URL", "https://cloudflare-dns.com/dns-query")
SELECTORS = ["default", "google", "selector1", "selector2", "k1", "mail", "dkim", "s1", "s2"]


def query(name, rtype="TXT", timeout=8):
    url = f"{os.environ.get('DNSCHECK_DOH_URL', DOH)}?{urllib.parse.urlencode({'name': name, 'type': rtype})}"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read().decode())
    out = []
    for ans in data.get("Answer", []):
        d = ans.get("data", "")
        out.append("".join(re.findall(r'"([^"]*)"', d)) if rtype == "TXT" and '"' in d else d)
    return out


def audit_spf(records):
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf:
        return [("high", "no SPF record: anyone can spoof this domain's email")]
    out = []
    if len(spf) > 1:
        out.append(("high", "multiple SPF records (invalid; receivers may ignore SPF)"))
    r = spf[0].lower()
    if r.endswith("+all") or " +all" in r:
        out.append(("high", "SPF ends with +all: allows everyone to send"))
    elif r.endswith("?all"):
        out.append(("medium", "SPF ends with ?all (neutral): effectively no protection"))
    elif r.endswith("~all"):
        out.append(("low", "SPF uses ~all (softfail); -all is stricter"))
    elif not r.endswith("-all") and "redirect=" not in r:
        out.append(("medium", "SPF has no terminating 'all' mechanism"))
    lookups = len(re.findall(r"\b(include:|a\b|mx\b|ptr\b|exists:|redirect=)", r))
    if lookups > 10:
        out.append(("medium", f"SPF needs ~{lookups} DNS lookups (limit is 10)"))
    if "ptr" in r.split():
        out.append(("low", "SPF uses the deprecated 'ptr' mechanism"))
    return out


def audit_dmarc(records):
    d = [r for r in records if r.lower().startswith("v=dmarc1")]
    if not d:
        return [("high", "no DMARC record: no policy against spoofed mail")]
    r = d[0].lower().replace(" ", "")
    out = []
    m = re.search(r"\bp=(\w+)", r)
    pol = m.group(1) if m else "none"
    if pol == "none":
        out.append(("medium", "DMARC policy is p=none (monitoring only, spoofed mail still delivered)"))
    elif pol == "quarantine":
        out.append(("low", "DMARC p=quarantine; p=reject is the strongest"))
    if "rua=" not in r:
        out.append(("low", "no rua= address: you will not receive aggregate reports"))
    pct = re.search(r"\bpct=(\d+)", r)
    if pct and int(pct.group(1)) < 100:
        out.append(("low", f"DMARC applies to only {pct.group(1)}% of mail"))
    return out


def check(domain, selectors=None, timeout=8):
    res = {"domain": domain, "records": {}, "issues": []}

    def add(sev, msg):
        res["issues"].append({"severity": sev, "message": msg})

    txt = query(domain, "TXT", timeout)
    res["records"]["spf"] = [t for t in txt if t.lower().startswith("v=spf1")]
    for sev, msg in audit_spf(txt):
        add(sev, msg)
    dm = query("_dmarc." + domain, "TXT", timeout)
    res["records"]["dmarc"] = dm
    for sev, msg in audit_dmarc(dm):
        add(sev, msg)
    found = []
    for sel in (selectors or SELECTORS):
        if any("v=dkim1" in t.lower() or "p=" in t.lower() for t in query(f"{sel}._domainkey.{domain}", "TXT", timeout)):
            found.append(sel)
    res["records"]["dkim_selectors"] = found
    if not found:
        add("low", "no DKIM key found for common selectors (use --selector if you use a custom one)")
    mx = query(domain, "MX", timeout)
    res["records"]["mx"] = mx
    if not mx:
        add("info", "no MX records (domain does not receive email)")
    caa = query(domain, "CAA", timeout)
    res["records"]["caa"] = caa
    if not caa:
        add("low", "no CAA record: any CA may issue certificates for this domain")
    return res


def main(argv=None):
    ap = argparse.ArgumentParser(prog="dnscheck", description="Audit SPF/DKIM/DMARC/MX/CAA via DNS-over-HTTPS.")
    ap.add_argument("domain")
    ap.add_argument("--selector", action="append", help="DKIM selector (repeatable)")
    ap.add_argument("--timeout", type=float, default=8)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        r = check(a.domain, a.selector, a.timeout)
    except (urllib.error.URLError, OSError, ValueError) as e:
        print(f"error: DNS-over-HTTPS query failed: {e}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(r, indent=2))
    else:
        print(f"{r['domain']}\n  SPF:   {r['records']['spf'] or 'MISSING'}\n  DMARC: {r['records']['dmarc'] or 'MISSING'}")
        print(f"  DKIM:  {r['records']['dkim_selectors'] or 'not found'}\n  MX:    {r['records']['mx'] or 'none'}")
        for i in r["issues"]:
            print(f"  [{i['severity'].upper():<6}] {i['message']}")
    return 1 if any(i["severity"] == "high" for i in r["issues"]) else 0


if __name__ == "__main__":
    sys.exit(main())
