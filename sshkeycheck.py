"""sshkeycheck - audit SSH public keys / authorized_keys for weak or risky entries."""
import argparse
import base64
import hashlib
import json
import struct
import sys


def _read_string(buf, off):
    n = struct.unpack(">I", buf[off:off + 4])[0]
    return buf[off + 4:off + 4 + n], off + 4 + n


def parse_key(line):
    parts = line.strip().split()
    idx = next((i for i, p in enumerate(parts) if p.startswith(("ssh-", "ecdsa-", "sk-"))), None)
    if idx is None or idx + 1 >= len(parts):
        raise ValueError("not a public key line")
    ktype, b64 = parts[idx], parts[idx + 1]
    blob = base64.b64decode(b64)
    comment = " ".join(parts[idx + 2:])
    options = " ".join(parts[:idx])
    bits = None
    if ktype == "ssh-rsa":
        _, off = _read_string(blob, 0)
        _, off = _read_string(blob, off)           # exponent
        n, _ = _read_string(blob, off)
        bits = int.from_bytes(n, "big").bit_length()
    elif ktype == "ssh-dss":
        bits = 1024
    elif ktype == "ssh-ed25519":
        bits = 256
    elif ktype.startswith("ecdsa-sha2-nistp"):
        bits = int(ktype.rsplit("p", 1)[1])
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return {"type": ktype, "bits": bits, "comment": comment, "options": options, "fingerprint": fp}


def audit_key(k):
    issues = []
    if k["type"] == "ssh-dss":
        issues.append(("high", "DSA keys are deprecated and weak (1024-bit)"))
    if k["type"] == "ssh-rsa" and k["bits"]:
        if k["bits"] < 2048:
            issues.append(("high", f"RSA key is only {k['bits']} bits (use >= 3072 or Ed25519)"))
        elif k["bits"] < 3072:
            issues.append(("low", f"RSA {k['bits']} bits is acceptable but 3072+/Ed25519 is better"))
    if not k["comment"]:
        issues.append(("low", "key has no comment (hard to know who owns it)"))
    if not k["options"]:
        issues.append(("low", "no restrictions (consider from=, command=, no-port-forwarding)"))
    return issues


def audit(text):
    results, seen = [], {}
    for no, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            k = parse_key(line)
        except (ValueError, struct.error, base64.binascii.Error) as e:
            results.append({"line": no, "error": str(e), "issues": []})
            continue
        issues = audit_key(k)
        if k["fingerprint"] in seen:
            issues.append(("medium", f"duplicate of key on line {seen[k['fingerprint']]}"))
        seen[k["fingerprint"]] = no
        results.append({"line": no, **k, "issues": [{"severity": s, "message": m} for s, m in issues]})
    return results


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sshkeycheck", description="Audit SSH public keys.")
    ap.add_argument("file", nargs="?", default="~/.ssh/authorized_keys")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    import os
    try:
        text = open(os.path.expanduser(a.file), "r", errors="replace").read()
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    res = audit(text)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        for r in res:
            if "error" in r:
                print(f"line {r['line']}: unreadable ({r['error']})"); continue
            print(f"line {r['line']}: {r['type']} {r['bits'] or '?'} bits  {r['fingerprint']}  {r['comment']}")
            for i in r["issues"]:
                print(f"    [{i['severity'].upper()}] {i['message']}")
    return 1 if any(i["severity"] == "high" for r in res for i in r["issues"]) else 0


if __name__ == "__main__":
    sys.exit(main())
