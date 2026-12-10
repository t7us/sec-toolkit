"""filecrypt - encrypt/decrypt files with a password (AES-256-GCM, scrypt key derivation).

Requires the `cryptography` package:  pip install cryptography   (or: pip install ".[crypto]")
File format: b"T7ENC1" | salt(16) | nonce(12) | ciphertext+tag. Keep your password safe: it cannot be recovered.
"""
import argparse
import getpass
import hashlib
import os
import sys

MAGIC = b"T7ENC1"
SCRYPT = dict(n=2 ** 15, r=8, p=1, dklen=32, maxmem=128 * 1024 * 1024)


def _aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM
    except ImportError:
        raise RuntimeError("the 'cryptography' package is required: pip install cryptography")


def derive(password, salt):
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, **SCRYPT)


def encrypt_bytes(data, password):
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = _aesgcm()(derive(password, salt)).encrypt(nonce, data, MAGIC)
    return MAGIC + salt + nonce + ct


def decrypt_bytes(blob, password):
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 28 + 16:
        raise ValueError("not a filecrypt file")
    salt, nonce, ct = blob[6:22], blob[22:34], blob[34:]
    try:
        return _aesgcm()(derive(password, salt)).decrypt(nonce, ct, MAGIC)
    except Exception as e:
        if isinstance(e, RuntimeError):
            raise
        raise ValueError("wrong password or the file was modified/corrupted")


def get_password(a, confirm):
    if a.password_env:
        pw = os.environ.get(a.password_env)
        if pw is None:
            raise ValueError(f"environment variable {a.password_env} is not set")
        return pw
    pw = getpass.getpass("Password: ")
    if confirm and getpass.getpass("Repeat password: ") != pw:
        raise ValueError("passwords do not match")
    if not pw:
        raise ValueError("empty password")
    return pw


def main(argv=None):
    ap = argparse.ArgumentParser(prog="filecrypt", description="Password-based file encryption (AES-256-GCM).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("enc", "dec"):
        s = sub.add_parser(name); s.add_argument("file"); s.add_argument("-o", "--out")
        s.add_argument("--password-env", metavar="VAR", help="read the password from this environment variable")
    a = ap.parse_args(argv)
    try:
        with open(a.file, "rb") as f:
            data = f.read()
        if a.cmd == "enc":
            out = a.out or a.file + ".enc"
            result = encrypt_bytes(data, get_password(a, True))
        else:
            out = a.out or (a.file[:-4] if a.file.endswith(".enc") else a.file + ".dec")
            result = decrypt_bytes(data, get_password(a, False))
        if os.path.exists(out):
            raise ValueError(f"{out} already exists; choose another with -o")
        with open(out, "wb") as f:
            f.write(result)
        print(f"wrote {out}")
    except (ValueError, OSError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1 if "wrong password" in str(e) else 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
