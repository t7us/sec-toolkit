"""codec - encode/decode common formats (Base64, Base32, hex, URL, ROT13, binary, Morse) + auto-detect."""
import argparse
import base64
import binascii
import sys
import urllib.parse

MORSE = {"a": ".-", "b": "-...", "c": "-.-.", "d": "-..", "e": ".", "f": "..-.", "g": "--.", "h": "....", "i": "..",
         "j": ".---", "k": "-.-", "l": ".-..", "m": "--", "n": "-.", "o": "---", "p": ".--.", "q": "--.-", "r": ".-.",
         "s": "...", "t": "-", "u": "..-", "v": "...-", "w": ".--", "x": "-..-", "y": "-.--", "z": "--..",
         "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-", "5": ".....", "6": "-....",
         "7": "--...", "8": "---..", "9": "----."}
MORSE_R = {v: k for k, v in MORSE.items()}


def _rot13(s):
    return s.translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                                     "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"))


ENC = {
    "base64": lambda s: base64.b64encode(s.encode()).decode(),
    "base64url": lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("="),
    "base32": lambda s: base64.b32encode(s.encode()).decode(),
    "hex": lambda s: s.encode().hex(),
    "url": lambda s: urllib.parse.quote(s, safe=""),
    "rot13": _rot13,
    "binary": lambda s: " ".join(f"{b:08b}" for b in s.encode()),
    "morse": lambda s: " ".join(MORSE.get(c, "?") if c != " " else "/" for c in s.lower()),
}
DEC = {
    "base64": lambda s: base64.b64decode(s + "=" * (-len(s) % 4), validate=True).decode(),
    "base64url": lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode(),
    "base32": lambda s: base64.b32decode(s + "=" * (-len(s) % 8)).decode(),
    "hex": lambda s: bytes.fromhex(s.replace(" ", "")).decode(),
    "url": lambda s: urllib.parse.unquote(s),
    "rot13": _rot13,
    "binary": lambda s: bytes(int(b, 2) for b in s.split()).decode(),
    "morse": lambda s: "".join(" " if t == "/" else MORSE_R[t] for t in s.split()),
}


def detect(s):
    """Return [(encoding, decoded)] for every decoder that yields clean printable text."""
    out = []
    for name in ("base64", "base64url", "base32", "hex", "binary", "morse", "url"):
        try:
            d = DEC[name](s.strip())
        except (ValueError, KeyError, binascii.Error, UnicodeDecodeError):
            continue
        if d and d != s and all(c.isprintable() or c in "\n\t" for c in d):
            out.append((name, d))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="codec", description="Encode / decode / detect.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("enc", "dec"):
        s = sub.add_parser(name); s.add_argument("format", choices=sorted(ENC)); s.add_argument("text", nargs="+")
    s = sub.add_parser("detect", help="try every decoder"); s.add_argument("text", nargs="+")
    a = ap.parse_args(argv)
    text = " ".join(a.text)
    try:
        if a.cmd == "enc":
            print(ENC[a.format](text))
        elif a.cmd == "dec":
            print(DEC[a.format](text))
        else:
            res = detect(text)
            for name, d in res:
                print(f"[{name}] {d}")
            if not res:
                print("no encoding detected.")
    except (ValueError, KeyError, binascii.Error, UnicodeDecodeError) as e:
        print(f"error: cannot decode as {getattr(a, 'format', '')}: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
