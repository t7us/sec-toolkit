"""sslcheck - inspect a server's TLS certificate, protocol and cipher. Test only hosts you are authorised to test."""
import argparse
import datetime
import json
import socket
import ssl
import sys


def days_left(not_after, now=None):
    exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return (exp - now).days


def _name(rdns):
    return ", ".join("=".join(x) for r in rdns for x in r)


def connect(host, port, cafile=None, verify=True, timeout=8, tls_range=None):
    ctx = ssl.create_default_context(cafile=cafile)
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if tls_range:
        ctx.minimum_version, ctx.maximum_version = tls_range
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as s:
            return {"cert": s.getpeercert(), "version": s.version(), "cipher": s.cipher()}


def legacy_protocol_accepted(host, port, version, timeout=5):
    """True/False if the server accepts/rejects `version`; None if this client cannot test it."""
    try:
        connect(host, port, verify=False, timeout=timeout, tls_range=(version, version))  # codescan:ignore (intentional: inspect untrusted certs)
        return True
    except ssl.SSLError as e:
        return None if "no protocols available" in str(e).lower() else False
    except (ValueError, OSError):
        return None


def check(host, port=443, cafile=None, timeout=8, now=None):
    r = {"host": host, "port": port, "issues": [], "verified": True}

    def issue(sev, msg):
        r["issues"].append({"severity": sev, "message": msg})

    try:
        info = connect(host, port, cafile, True, timeout)
    except ssl.SSLCertVerificationError as e:
        r["verified"] = False
        issue("high", f"certificate verification failed: {e.verify_message}")
        info = connect(host, port, verify=False, timeout=timeout)  # codescan:ignore (intentional: inspect untrusted certs)
    except (ssl.SSLError, OSError) as e:
        raise ConnectionError(str(e))
    cert = info["cert"]
    r["protocol"], r["cipher"] = info["version"], info["cipher"][0]
    if cert:
        r["subject"], r["issuer"] = _name(cert["subject"]), _name(cert["issuer"])
        r["not_after"] = cert["notAfter"]
        r["days_left"] = days_left(cert["notAfter"], now)
        r["san"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        if r["days_left"] < 0:
            issue("high", f"certificate EXPIRED {-r['days_left']} days ago")
        elif r["days_left"] < 14:
            issue("high", f"certificate expires in {r['days_left']} days")
        elif r["days_left"] < 30:
            issue("medium", f"certificate expires in {r['days_left']} days")
        if cert["subject"] == cert["issuer"]:
            issue("medium", "certificate is self-signed")
    elif r["verified"]:
        issue("info", "server did not present a readable certificate")
    if r["protocol"] in ("TLSv1", "TLSv1.1", "SSLv3"):
        issue("high", f"negotiated an obsolete protocol: {r['protocol']}")
    for name, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        if legacy_protocol_accepted(host, port, ver, timeout):
            issue("high", f"server still accepts {name}")
    c = r["cipher"].upper()
    if any(w in c for w in ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5")):
        issue("high", f"weak cipher negotiated: {r['cipher']}")
    return r


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sslcheck", description="Inspect a TLS certificate and protocol.")
    ap.add_argument("host", help="host or host:port")
    ap.add_argument("--port", type=int)
    ap.add_argument("--cafile", help="trust this CA/cert file (e.g. internal CA)")
    ap.add_argument("--timeout", type=float, default=8)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    host, port = a.host, a.port or 443
    if ":" in host and not a.port:
        host, p = host.rsplit(":", 1); port = int(p)
    try:
        r = check(host, port, a.cafile, a.timeout)
    except ConnectionError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(r, indent=2, default=str))
    else:
        print(f"{host}:{port}  {r['protocol']}  {r['cipher']}")
        for k in ("subject", "issuer", "not_after", "days_left"):
            if k in r:
                print(f"  {k:<10} {r[k]}")
        for i in r["issues"]:
            print(f"  [{i['severity'].upper():<6}] {i['message']}")
        if not r["issues"]:
            print("  no issues found.")
    return 1 if any(i["severity"] == "high" for i in r["issues"]) else 0


if __name__ == "__main__":
    sys.exit(main())
