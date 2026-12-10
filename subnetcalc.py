"""subnetcalc - CIDR/subnet calculator and IP classifier (IPv4 and IPv6)."""
import argparse
import ipaddress
import json
import sys


def describe_network(cidr):
    n = ipaddress.ip_network(cidr, strict=False)
    d = {"network": str(n.network_address), "prefix": n.prefixlen, "netmask": str(n.netmask),
         "version": n.version, "total_addresses": n.num_addresses}
    if n.version == 4:
        d["wildcard"] = str(n.hostmask)
        d["broadcast"] = str(n.broadcast_address)
        usable = max(n.num_addresses - 2, 0) if n.prefixlen < 31 else n.num_addresses
        d["usable_hosts"] = usable
        d["first_host"] = str(n.network_address + 1) if n.prefixlen < 31 else str(n.network_address)
        d["last_host"] = str(n.broadcast_address - 1) if n.prefixlen < 31 else str(n.broadcast_address)
    else:
        d["last_address"] = str(n.broadcast_address)
    return d


def classify(ip):
    a = ipaddress.ip_address(ip)
    kinds = [k for k in ("is_private", "is_loopback", "is_link_local", "is_multicast", "is_reserved",
                         "is_unspecified", "is_global") if getattr(a, k)]
    return {"ip": str(a), "version": a.version, "properties": [k[3:] for k in kinds]}


def split(cidr, new_prefix):
    n = ipaddress.ip_network(cidr, strict=False)
    if new_prefix <= n.prefixlen:
        raise ValueError("new prefix must be longer than the original")
    return [str(s) for s in n.subnets(new_prefix=new_prefix)]


def main(argv=None):
    ap = argparse.ArgumentParser(prog="subnetcalc", description="Subnet calculator.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("info"); s.add_argument("cidr")
    s = sub.add_parser("split"); s.add_argument("cidr"); s.add_argument("prefix", type=int)
    s = sub.add_parser("contains"); s.add_argument("cidr"); s.add_argument("ip")
    s = sub.add_parser("classify"); s.add_argument("ip")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "info":
            r = describe_network(a.cidr)
            print(json.dumps(r, indent=2)) if a.json else [print(f"{k:<16}{v}") for k, v in r.items()]
        elif a.cmd == "split":
            print("\n".join(split(a.cidr, a.prefix)))
        elif a.cmd == "contains":
            ok = ipaddress.ip_address(a.ip) in ipaddress.ip_network(a.cidr, strict=False)
            print("yes" if ok else "no")
            return 0 if ok else 1
        else:
            r = classify(a.ip)
            print(json.dumps(r, indent=2)) if a.json else print(f"{r['ip']}: {', '.join(r['properties']) or 'none'}")
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
