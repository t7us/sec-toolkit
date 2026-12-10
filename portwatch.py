"""portwatch - list this machine's listening TCP ports and detect changes against a saved baseline (Linux/Android)."""
import argparse
import json
import socket
import sys

COMMON = {22: "ssh", 80: "http", 443: "https", 3306: "mysql", 5432: "postgres", 6379: "redis", 8080: "http-alt", 27017: "mongodb"}


def parse_proc(text, v6=False):
    ports = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) > 3 and f[3] == "0A":  # LISTEN
            addr, port = f[1].rsplit(":", 1)
            ports.append({"port": int(port, 16), "bind": addr_to_str(addr, v6)})
    return ports


def addr_to_str(h, v6):
    if not v6:
        return socket.inet_ntoa(bytes.fromhex(h)[::-1])
    raw = bytes.fromhex(h)
    raw = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    return socket.inet_ntop(socket.AF_INET6, raw)


def listening():
    res = []
    for path, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        try:
            res += parse_proc(open(path).read(), v6)
        except OSError:
            continue
    seen, uniq = set(), []
    for r in sorted(res, key=lambda r: (r["port"], r["bind"])):
        if (r["port"], r["bind"]) not in seen:
            seen.add((r["port"], r["bind"])); uniq.append(r)
    return uniq


def exposed(r):
    return r["bind"] not in ("127.0.0.1", "::1")


def diff(old, new):
    o = {(r["port"], r["bind"]) for r in old}; n = {(r["port"], r["bind"]) for r in new}
    return sorted(n - o), sorted(o - n)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="portwatch", description="Watch listening ports.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    s = sub.add_parser("snapshot"); s.add_argument("-o", "--out", default="ports.json")
    s = sub.add_parser("diff"); s.add_argument("baseline")
    a = ap.parse_args(argv)
    cur = listening()
    if not cur and a.cmd != "diff":
        print("no listening ports readable (needs Linux /proc/net/tcp).", file=sys.stderr)
    if a.cmd == "list":
        for r in cur:
            tag = "EXPOSED" if exposed(r) else "local"
            print(f"{r['port']:>6}  {r['bind']:<24} {COMMON.get(r['port'], ''):<10} {tag}")
    elif a.cmd == "snapshot":
        json.dump(cur, open(a.out, "w"), indent=2)
        print(f"saved {len(cur)} listening ports to {a.out}")
    else:
        try:
            old = json.load(open(a.baseline))
        except (OSError, json.JSONDecodeError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        new, gone = diff(old, cur)
        for p, b in new: print(f"+ NEW port {p} on {b}")
        for p, b in gone: print(f"- closed port {p} on {b}")
        print(f"{len(new)} new, {len(gone)} closed.")
        return 1 if new else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
