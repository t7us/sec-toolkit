"""passtool - generate strong passwords/passphrases and evaluate password strength."""
import argparse
import math
import re
import secrets
import string
import sys

WORDS = ("able acid aged also area army atom aunt baby back ball band bank base bath bear beat beef bell belt "
         "bike bird blue boat body bold bone book boot born boss bowl bulk burn bush busy cafe cake calm camp "
         "card care cart case cash cast cave cell chef chip city clay clip club coal coat code coin cold cook "
         "cool copy cord core corn cost crew crop dark data dawn deal deer desk dial dish dive dock door dove "
         "down draw drum duck dust east easy edge face fair farm fast fern file film fire fish flag flat flow "
         "foam fold food foot fork form fort frog fuel game gate gear gift glad glow goat gold golf good gray "
         "grid grow gulf hair hall hand hard hawk heat help herb hill hold home hook hope horn host huge hunt "
         "icon idea iron isle jade jazz join jump just keen keep kind king kite knot lake lamp land lark leaf "
         "lend lime line lion list loan lock loop lost loud love luck lung made mail main mall many mark mask "
         "mate maze meal melt mild mile milk mind mint moon moss move much myth nail navy neat nest nice node "
         "note oath ocean open oval pack page palm park path peak pear pine pink pipe plan play plum pond pool "
         "port pure quiz race rain ramp rare rice ring rock roof room root rope rose ruby rush safe sage sail "
         "salt sand seed ship silk site skin slim snow soft soil song soul star stem swim tail tale tank team "
         "tent tide tile time tone tool town tree trip true tube tune turn twin vale vast verb view vine wall "
         "wave west wild wind wing wire wise wolf wood wool yard year zero zone").split()

COMMON = {"password", "123456", "12345678", "qwerty", "abc123", "letmein", "admin", "welcome",
          "iloveyou", "monkey", "dragon", "111111", "123123", "password1", "000000", "1q2w3e4r"}


def generate(length=20, symbols=True):
    alphabet = string.ascii_letters + string.digits + ("!@#$%^&*()-_=+[]{}" if symbols else "")
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw)
                and (not symbols or any(c in "!@#$%^&*()-_=+[]{}" for c in pw))):
            return pw


def passphrase(words=5, sep="-"):
    return sep.join(secrets.choice(WORDS) for _ in range(words))


def evaluate(pw):
    pool = 0
    pool += 26 if re.search(r"[a-z]", pw) else 0
    pool += 26 if re.search(r"[A-Z]", pw) else 0
    pool += 10 if re.search(r"\d", pw) else 0
    pool += 32 if re.search(r"[^A-Za-z0-9]", pw) else 0
    bits = len(pw) * math.log2(pool) if pool else 0.0
    notes = []
    if pw.lower() in COMMON:
        bits = min(bits, 10)
        notes.append("is a very common password")
    if re.search(r"(.)\1{2,}", pw):
        bits -= 8
        notes.append("has repeated characters")
    if re.search(r"(0123|1234|2345|3456|abcd|bcde|qwer|asdf)", pw.lower()):
        bits -= 10
        notes.append("has an obvious sequence")
    if len(pw) < 12:
        notes.append("shorter than 12 characters")
    bits = max(bits, 0.0)
    label = ("very weak" if bits < 28 else "weak" if bits < 40 else "fair" if bits < 60
             else "strong" if bits < 80 else "very strong")
    return {"bits": round(bits, 1), "rating": label, "notes": notes}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="passtool", description="Password generator and checker.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gen"); g.add_argument("-l", "--length", type=int, default=20)
    g.add_argument("--no-symbols", action="store_true"); g.add_argument("-n", "--count", type=int, default=1)
    p = sub.add_parser("phrase"); p.add_argument("-w", "--words", type=int, default=5)
    p.add_argument("-s", "--sep", default="-"); p.add_argument("-n", "--count", type=int, default=1)
    c = sub.add_parser("check"); c.add_argument("password")
    a = ap.parse_args(argv)
    if a.cmd == "gen":
        for _ in range(a.count):
            print(generate(a.length, not a.no_symbols))
    elif a.cmd == "phrase":
        for _ in range(a.count):
            print(passphrase(a.words, a.sep))
    else:
        r = evaluate(a.password)
        print(f"Strength: {r['rating']} (~{r['bits']} bits)")
        for n in r["notes"]:
            print(f"  - {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
