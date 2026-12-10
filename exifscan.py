"""exifscan - find (and strip) privacy-leaking EXIF metadata such as GPS location in JPEG photos."""
import argparse
import json
import os
import struct
import sys

TAGS = {0x010F: "Make", 0x0110: "Model", 0x0131: "Software", 0x0132: "DateTime", 0x013B: "Artist",
        0x8298: "Copyright", 0xA430: "OwnerName", 0xA431: "BodySerialNumber", 0xA434: "LensModel", 0x9003: "DateTimeOriginal"}
TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}


def _segments(data):
    """Yield (marker, start, end) for JPEG segments up to start-of-scan."""
    if data[:2] != b"\xff\xd8":
        raise ValueError("not a JPEG file")
    i = 2
    while i + 4 <= len(data):
        if data[i] != 0xFF:
            break
        marker = data[i + 1]
        if marker == 0xDA:
            break
        length = struct.unpack(">H", data[i + 2:i + 4])[0]
        yield marker, i, i + 2 + length
        i += 2 + length


def _read_ifd(tiff, off, end):
    entries = {}
    n = struct.unpack(end + "H", tiff[off:off + 2])[0]
    for k in range(n):
        e = tiff[off + 2 + 12 * k: off + 14 + 12 * k]
        tag, typ, count = struct.unpack(end + "HHI", e[:8])
        size = TYPE_SIZE.get(typ, 1) * count
        raw = e[8:8 + size] if size <= 4 else tiff[struct.unpack(end + "I", e[8:12])[0]:][:size]
        if typ == 2:
            val = raw.split(b"\x00")[0].decode("ascii", "replace")
        elif typ == 3:
            val = struct.unpack(end + f"{count}H", raw)
        elif typ == 4:
            val = struct.unpack(end + f"{count}I", raw)
        elif typ == 5:
            nums = struct.unpack(end + f"{count * 2}I", raw)
            val = tuple((nums[j] / nums[j + 1]) if nums[j + 1] else 0.0 for j in range(0, len(nums), 2))
        else:
            val = raw
        entries[tag] = val
    return entries


def _deg(v, ref):
    d = v[0] + v[1] / 60 + v[2] / 3600
    return -d if ref in ("S", "W") else d


def read_exif(data):
    info = {}
    for marker, s, e in _segments(data):
        if marker == 0xE1 and data[s + 4:s + 10] == b"Exif\x00\x00":
            tiff = data[s + 10:e]
            end = "<" if tiff[:2] == b"II" else ">"
            ifd0 = _read_ifd(tiff, struct.unpack(end + "I", tiff[4:8])[0], end)
            for tag, name in TAGS.items():
                if tag in ifd0:
                    info[name] = ifd0[tag]
            if 0x8769 in ifd0:
                ex = _read_ifd(tiff, ifd0[0x8769][0], end)
                for tag, name in TAGS.items():
                    if tag in ex:
                        info[name] = ex[tag]
            if 0x8825 in ifd0:
                g = _read_ifd(tiff, ifd0[0x8825][0], end)
                if 2 in g and 4 in g:
                    info["GPS"] = {"latitude": round(_deg(g[2], g.get(1, "N")), 6),
                                   "longitude": round(_deg(g[4], g.get(3, "E")), 6)}
            break
    return info


def strip_exif(data):
    keep, last = [data[:2]], 2
    for marker, s, e in _segments(data):
        if marker == 0xE1 and data[s + 4:s + 10] == b"Exif\x00\x00":
            keep.append(data[last:s]); last = e
    keep.append(data[last:])
    return b"".join(keep)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="exifscan", description="Inspect or strip JPEG EXIF metadata.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan"); s.add_argument("files", nargs="+"); s.add_argument("--json", action="store_true")
    s = sub.add_parser("strip"); s.add_argument("file"); s.add_argument("-o", "--out", help="output (default: FILE.clean.jpg)")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "scan":
            leaks, out = False, {}
            for f in a.files:
                info = read_exif(open(f, "rb").read())
                out[f] = info
                leaks = leaks or "GPS" in info
                if not a.json:
                    print(f"{f}:")
                    for k, v in info.items():
                        print(f"  {k}: {v}")
                    if "GPS" in info:
                        g = info["GPS"]
                        print(f"  [!] LOCATION LEAK: https://maps.google.com/?q={g['latitude']},{g['longitude']}")
                    if not info:
                        print("  no EXIF metadata")
            if a.json:
                print(json.dumps(out, indent=2, default=str))
            return 1 if leaks else 0
        data = open(a.file, "rb").read()
        out = a.out or os.path.splitext(a.file)[0] + ".clean.jpg"
        open(out, "wb").write(strip_exif(data))
        print(f"wrote {out} (EXIF removed)")
    except (ValueError, OSError, struct.error) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
