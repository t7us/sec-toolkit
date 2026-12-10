"""cipher - classic ciphers for learning and CTFs: Caesar/ROT, Atbash, Vigenere, XOR brute force."""
import argparse
import string
import sys

FREQ = "etaoinshrdlcumwfgypbvkjxqz"
COMMON = ("the", "and", "that", "have", "for", "not", "with", "you", "this", "flag", "ctf")


def shift(text, k):
    out = []
    for c in text:
        if c.isascii() and c.isalpha():
            base = ord("A") if c.isupper() else ord("a")
            out.append(chr((ord(c) - base + k) % 26 + base))
        else:
            out.append(c)
    return "".join(out)


def atbash(text):
    return "".join((chr(ord("a") + 25 - (ord(c) - ord("a"))) if c.islower() else
                    chr(ord("A") + 25 - (ord(c) - ord("A")))) if c.isascii() and c.isalpha() else c for c in text)


def vigenere(text, key, decrypt=False):
    key = [ord(c.lower()) - 97 for c in key if c.isalpha()]
    if not key:
        raise ValueError("key must contain letters")
    out, i = [], 0
    for c in text:
        if c.isascii() and c.isalpha():
            k = -key[i % len(key)] if decrypt else key[i % len(key)]
            out.append(shift(c, k)); i += 1
        else:
            out.append(c)
    return "".join(out)


def english_score(text):
    t = text.lower()
    s = sum(t.count(w) * 3 for w in COMMON)
    s += sum(FREQ[:6].count(c) for c in t if c.isalpha())
    s -= sum(1 for c in t if not (c.isprintable()))
    return s


def caesar_brute(text):
    cands = [(k, shift(text, -k)) for k in range(1, 26)]
    return sorted(cands, key=lambda x: -english_score(x[1]))


def xor_brute(data, top=5):
    res = []
    for k in range(256):
        d = bytes(b ^ k for b in data)
        printable = sum(1 for b in d if chr(b) in string.printable)
        sc = printable / max(len(d), 1) + english_score(d.decode("latin-1")) / 100
        res.append((sc, k, d.decode("latin-1")))
    return sorted(res, reverse=True)[:top]


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cipher", description="Classic ciphers.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("caesar"); s.add_argument("text"); s.add_argument("-k", "--shift", type=int, help="shift (omit to brute force)")
    s.add_argument("-d", "--decrypt", action="store_true")
    s = sub.add_parser("atbash"); s.add_argument("text")
    s = sub.add_parser("vigenere"); s.add_argument("text"); s.add_argument("--key", required=True); s.add_argument("-d", "--decrypt", action="store_true")
    s = sub.add_parser("xor", help="brute-force single-byte XOR of a hex string"); s.add_argument("hex")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "caesar":
            if a.shift is None:
                for k, t in caesar_brute(a.text)[:5]:
                    print(f"shift {k:>2}: {t}")
            else:
                print(shift(a.text, -a.shift if a.decrypt else a.shift))
        elif a.cmd == "atbash":
            print(atbash(a.text))
        elif a.cmd == "vigenere":
            print(vigenere(a.text, a.key, a.decrypt))
        else:
            for sc, k, t in xor_brute(bytes.fromhex(a.hex)):
                print(f"key 0x{k:02x}: {t!r}")
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
