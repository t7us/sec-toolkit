"""hashid - identify the likely type of a hash and judge it for password storage."""
import argparse
import json
import re
import sys

HEX = re.compile(r"^[0-9a-fA-F]+$")
# (regex on whole string, name, ok_for_passwords, note)
PREFIXED = [
    (r"^\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}$", "bcrypt", True, "good for password storage"),
    (r"^\$argon2(id|i|d)\$", "Argon2", True, "best-in-class for password storage"),
    (r"^\$6\$", "SHA-512 crypt", True, "acceptable (Linux shadow)"),
    (r"^\$5\$", "SHA-256 crypt", True, "acceptable (Linux shadow)"),
    (r"^\$1\$", "MD5 crypt", False, "obsolete, replace"),
    (r"^\$(P|H)\$", "phpass (WordPress/phpBB)", False, "weak by modern standards"),
    (r"^pbkdf2_sha256\$", "Django PBKDF2-SHA256", True, "good if iterations are high"),
    (r"^\*[0-9A-F]{40}$", "MySQL 4.1+ (SHA-1 of SHA-1)", False, "weak, unsalted"),
    (r"^\{SSHA\}", "Salted SHA-1 (LDAP)", False, "weak"),
    (r"^sha1\$", "Django SHA-1", False, "weak"),
    (r"^[a-f0-9]{32}:[a-f0-9]+$", "salted MD5 (hash:salt)", False, "weak"),
]
BY_LEN = {
    32: [("MD5", False, "broken for passwords"), ("NTLM", False, "Windows hash, weak"), ("MD4", False, "broken")],
    40: [("SHA-1", False, "broken for passwords"), ("RIPEMD-160", False, "not designed for passwords")],
    56: [("SHA-224", False, "fast hash: unsuitable for passwords")],
    64: [("SHA-256", False, "fast hash: unsuitable alone for passwords"), ("SHA3-256", False, "fast hash"), ("BLAKE2s", False, "fast hash")],
    96: [("SHA-384", False, "fast hash")],
    128: [("SHA-512", False, "fast hash: unsuitable alone for passwords"), ("SHA3-512", False, "fast hash"), ("Whirlpool", False, "fast hash")],
    8: [("CRC-32", False, "checksum, not a security hash")],
}


def identify(h):
    h = h.strip()
    out = []
    for pat, name, ok, note in PREFIXED:
        if re.search(pat, h):
            out.append({"type": name, "password_safe": ok, "note": note})
    if not out and HEX.match(h) and len(h) in BY_LEN:
        out = [{"type": n, "password_safe": ok, "note": note} for n, ok, note in BY_LEN[len(h)]]
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hashid", description="Identify hash types.")
    ap.add_argument("hashes", nargs="+")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    res = {h: identify(h) for h in a.hashes}
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        for h, cands in res.items():
            print(h if len(h) < 70 else h[:67] + "...")
            if not cands:
                print("    unknown format")
            for c in cands:
                flag = "ok for passwords" if c["password_safe"] else "NOT for passwords"
                print(f"    {c['type']:<28} [{flag}] {c['note']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
