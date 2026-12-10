import base64
import contextlib
import io
import json
import os
import struct
import subprocess
import tempfile
import time
import unittest

from sectools import (cipher, codec, cvss, dockerscan, emailheaders, envcheck, exifscan, hashid, iocextract,
                      jwttool, permcheck, portwatch, sshkeycheck, sshlog, subnetcalc, totp, urlcheck,
                      vulnreport, weblog)


def run(mod, *args):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        code = mod.main(list(args))
    return code, buf.getvalue()


class TmpDir(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.dir = self._t.name

    def tearDown(self):
        self._t.cleanup()

    def write(self, name, content="", mode=None, binary=False):
        p = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb" if binary else "w", **({} if binary else {"encoding": "utf-8"})) as f:
            f.write(content)
        if mode is not None:
            os.chmod(p, mode)
        return p


class TestSshLog(TmpDir):
    LOG = ("Dec 10 01:00:01 h sshd[1]: Failed password for root from 203.0.113.9 port 4000 ssh2\n" * 6 +
           "Dec 10 01:00:09 h sshd[1]: Failed password for invalid user admin from 203.0.113.9 port 4001 ssh2\n"
           "Dec 10 01:00:10 h sshd[1]: Invalid user test from 198.51.100.7 port 22\n"
           "Dec 10 01:01:00 h sshd[1]: Accepted password for root from 203.0.113.9 port 4005 ssh2\n"
           "Dec 10 01:02:00 h sshd[1]: Accepted publickey for thamer from 192.0.2.1 port 5000 ssh2\n")

    def test_analyse(self):
        r = sshlog.analyse(self.LOG.splitlines(), threshold=5)
        self.assertEqual(r["attackers"][0], {"ip": "203.0.113.9", "failures": 7})
        self.assertEqual(r["top_usernames"][0], ("root", 6))
        self.assertEqual([s["user"] for s in r["suspicious_logins"]], ["root"])

    def test_cli_exit_code(self):
        p = self.write("auth.log", self.LOG)
        self.assertEqual(run(sshlog, p)[0], 1)
        self.assertEqual(run(sshlog, self.write("ok.log", "nothing\n"))[0], 0)
        self.assertEqual(run(sshlog, "/no/file")[0], 2)


class TestWebLog(TmpDir):
    LOG = ('1.1.1.1 - - [10/Dec/2026:01:00:00 +0000] "GET /index.php?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 200 5 "-" "Mozilla"\n'
           '1.1.1.1 - - [10/Dec/2026:01:00:01 +0000] "GET /?q=<script>alert(1)</script> HTTP/1.1" 200 5 "-" "Mozilla"\n'
           '2.2.2.2 - - [10/Dec/2026:01:00:02 +0000] "GET /../../etc/passwd HTTP/1.1" 404 5 "-" "sqlmap/1.7"\n'
           '3.3.3.3 - - [10/Dec/2026:01:00:03 +0000] "GET /about HTTP/1.1" 200 5 "-" "Mozilla"\n'
           '4.4.4.4 - - [10/Dec/2026:01:00:04 +0000] "GET /.env HTTP/1.1" 404 5 "-" "curl"\n')

    def test_detects(self):
        r = weblog.analyse(self.LOG.splitlines())
        types = {h["type"] for h in r["hits"]}
        self.assertTrue({"sql-injection", "xss", "path-traversal", "lfi/rfi", "scanner-useragent", "sensitive-file"} <= types)
        ips = [s["ip"] for s in r["suspects"]]
        self.assertNotIn("3.3.3.3", ips)
        self.assertEqual(r["scanner_ips"], ["2.2.2.2"])

    def test_cli(self):
        self.assertEqual(run(weblog, self.write("a.log", self.LOG))[0], 1)
        self.assertEqual(run(weblog, self.write("b.log", self.LOG.splitlines()[3] + "\n"))[0], 0)


class TestPermCheck(TmpDir):
    def test_findings(self):
        self.write("ww.txt", "x", 0o666)
        self.write("app/.env", "K=v", 0o644)
        self.write("app/.env.good", "K=v", 0o600)
        self.write("script.sh", "x", 0o775)
        os.makedirs(os.path.join(self.dir, "open")); os.chmod(os.path.join(self.dir, "open"), 0o777)
        msgs = {(os.path.basename(r["path"]), r["issue"]) for r in permcheck.scan(self.dir)}
        self.assertIn(("ww.txt", "world-writable file"), msgs)
        self.assertIn((".env", "sensitive file readable by group/others (should be 600)"), msgs)
        self.assertIn(("open", "world-writable directory without sticky bit"), msgs)
        self.assertNotIn((".env.good", "sensitive file readable by group/others (should be 600)"), msgs)
        self.assertEqual(run(permcheck, self.dir)[0], 1)

    def test_suid(self):
        self.write("s", "x", 0o4755)
        self.assertTrue(any("SUID" in r["issue"] for r in permcheck.scan(self.dir, suid=True)))
        self.assertFalse(any("SUID" in r["issue"] for r in permcheck.scan(self.dir)))


class TestEmailHeaders(unittest.TestCase):
    BAD = ("From: \"PayPal\" <support@paypal.com>\nReturn-Path: <bounce@evil.ru>\nReply-To: <help@gmail.com>\n"
           "Authentication-Results: mx.example; spf=fail smtp.mailfrom=evil.ru; dkim=none; dmarc=fail\n"
           "Received: from mail.evil.ru ([203.0.113.5]) by mx.example\nMessage-ID: <abc@evil.ru>\nSubject: Verify now\n\nbody")
    GOOD = ("From: Bob <bob@example.com>\nReturn-Path: <bob@example.com>\n"
            "Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass\n"
            "Received: from mail.example.com ([192.0.2.10]) by mx.example\nMessage-ID: <1@example.com>\nSubject: Hi\n\nbody")

    def test_bad(self):
        r = emailheaders.analyse(self.BAD)
        self.assertGreaterEqual(r["score"], 50)
        self.assertEqual(r["origin_ips"], ["203.0.113.5"])
        self.assertTrue(any("Return-Path" in f for f in r["findings"]))

    def test_good(self):
        r = emailheaders.analyse(self.GOOD)
        self.assertEqual((r["score"], r["verdict"]), (0, "no strong indicators"))

    def test_received_spf_header_fallback(self):
        r = emailheaders.analyse("From: a@x.com\nReceived-SPF: pass (ok)\nAuthentication-Results: m; dkim=pass; dmarc=pass\n\n")
        self.assertEqual(r["score"], 0)


class TestUrlCheck(unittest.TestCase):
    def test_levels(self):
        self.assertEqual(urlcheck.analyse("https://www.google.com/search")["verdict"], "low risk")
        r = urlcheck.analyse("http://paypal.secure-login.evil.xyz/verify/account")
        self.assertEqual(r["verdict"], "high risk")
        self.assertTrue(any("brand 'paypal'" in x for x in r["reasons"]))
        self.assertTrue(any("raw IP" in x for x in urlcheck.analyse("http://192.168.1.5/login")["reasons"]))
        self.assertTrue(any("shortener" in x for x in urlcheck.analyse("https://bit.ly/abc")["reasons"]))
        self.assertTrue(any("punycode" in x for x in urlcheck.analyse("https://xn--pple-43d.com")["reasons"]))

    def test_registered_domain(self):
        self.assertEqual(urlcheck.registered_domain("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(urlcheck.registered_domain("a.b.example.com"), "example.com")

    def test_exit(self):
        self.assertEqual(run(urlcheck, "https://example.com")[0], 0)
        self.assertEqual(run(urlcheck, "http://paypal.verify-account.evil.top/login")[0], 1)


def make_jwt(header, payload, secret=None):
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    parts = [enc(header), enc(payload), ""]
    if secret is not None:
        parts[2] = jwttool.sign(parts, secret, header["alg"])
    return ".".join(parts)


class TestJwt(unittest.TestCase):
    def test_decode_audit(self):
        tok = make_jwt({"alg": "none"}, {"sub": "1"})
        issues = [i["message"] for i in jwttool.audit(tok)["issues"]]
        self.assertTrue(any("none" in m for m in issues))
        self.assertTrue(any("never expires" in m for m in issues))
        self.assertEqual(run(jwttool, "audit", tok)[0], 1)

    def test_weak_secret(self):
        tok = make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "exp": time.time() + 60}, "secret")
        self.assertEqual(jwttool.crack(tok), "secret")
        self.assertEqual(run(jwttool, "weak", tok)[0], 1)
        strong = make_jwt({"alg": "HS256"}, {"sub": "1"}, "Zx9!kQ2#mL7vP4wR8tY1uN6bC3dF5gH0")
        self.assertIsNone(jwttool.crack(strong))
        self.assertEqual(run(jwttool, "weak", strong)[0], 0)

    def test_verify(self):
        tok = make_jwt({"alg": "HS256"}, {"a": 1}, "k1")
        self.assertEqual(run(jwttool, "verify", tok, "--secret", "k1")[0], 0)
        self.assertEqual(run(jwttool, "verify", tok, "--secret", "k2")[0], 1)

    def test_bad_token(self):
        self.assertEqual(run(jwttool, "decode", "not-a-jwt")[0], 2)

    def test_expired_and_long_lifetime(self):
        tok = make_jwt({"alg": "HS256"}, {"iat": 1000, "exp": 1000 + 30 * 86400}, "x")
        self.assertTrue(any("longer than 7 days" in i["message"] for i in jwttool.audit(tok, now=500)["issues"]))
        self.assertTrue(any("expired" in i["message"] for i in jwttool.audit(tok, now=10 ** 10)["issues"]))


class TestDockerScan(TmpDir):
    def test_dockerfile(self):
        self.write("Dockerfile", "FROM python:latest\nENV API_KEY=abc123456\nADD http://x/y /y\nRUN curl http://x | sh\nRUN chmod 777 /app\nEXPOSE 22\n")
        msgs = " | ".join(r["message"] for r in dockerscan.scan_file(os.path.join(self.dir, "Dockerfile")))
        for needle in ("unpinned", "secret stored", "ADD used", "pipes a downloaded script", "chmod 777", "remote-admin", "runs as root", "HEALTHCHECK"):
            self.assertIn(needle, msgs)

    def test_clean_dockerfile(self):
        self.write("Dockerfile", "FROM python:3.12-slim\nCOPY . /app\nUSER app\nHEALTHCHECK CMD true\n")
        self.assertEqual(dockerscan.scan_file(os.path.join(self.dir, "Dockerfile")), [])
        self.assertEqual(run(dockerscan, self.dir)[0], 0)

    def test_compose(self):
        self.write("docker-compose.yml", "services:\n  db:\n    privileged: true\n    network_mode: host\n    environment:\n      - POSTGRES_PASSWORD=hunter2hunter2\n    ports:\n      - \"0.0.0.0:5432:5432\"\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n")
        msgs = " | ".join(r["message"] for r in dockerscan.scan_file(os.path.join(self.dir, "docker-compose.yml")))
        for needle in ("privileged", "host network", "Docker socket", "hard-coded secret", "all interfaces"):
            self.assertIn(needle, msgs)
        self.assertEqual(run(dockerscan, self.dir)[0], 1)


def rsa_line(bits, comment="me@host", options=""):
    mpint = lambda n: (lambda b: struct.pack(">I", len(b)) + b)((b"\x00" if (n >> (n.bit_length() - 1)) & 1 and n.bit_length() % 8 == 0 else b"") + n.to_bytes((n.bit_length() + 7) // 8, "big"))
    s = lambda b: struct.pack(">I", len(b)) + b
    blob = s(b"ssh-rsa") + mpint(65537) + mpint((1 << (bits - 1)) | 12345)
    return f"{options} ssh-rsa {base64.b64encode(blob).decode()} {comment}".strip()


class TestSshKeyCheck(unittest.TestCase):
    def test_rsa_sizes(self):
        self.assertEqual(sshkeycheck.parse_key(rsa_line(1024))["bits"], 1024)
        self.assertEqual(sshkeycheck.parse_key(rsa_line(4096))["bits"], 4096)
        weak = sshkeycheck.audit(rsa_line(1024))[0]
        self.assertTrue(any(i["severity"] == "high" for i in weak["issues"]))
        good = sshkeycheck.audit(rsa_line(4096, options='from="10.0.0.1"'))[0]
        self.assertEqual(good["issues"], [])

    def test_duplicates_and_garbage(self):
        line = rsa_line(3072)
        r = sshkeycheck.audit(line + "\n# comment\n" + line + "\nnot a key\n")
        self.assertTrue(any("duplicate" in i["message"] for i in r[1]["issues"]))
        self.assertIn("error", r[2])

    def test_ed25519(self):
        s = lambda b: struct.pack(">I", len(b)) + b
        blob = s(b"ssh-ed25519") + s(b"\x01" * 32)
        k = sshkeycheck.parse_key("ssh-ed25519 " + base64.b64encode(blob).decode() + " x")
        self.assertEqual((k["type"], k["bits"]), ("ssh-ed25519", 256))
        self.assertTrue(k["fingerprint"].startswith("SHA256:"))


class TestHashId(unittest.TestCase):
    def names(self, h):
        return [c["type"] for c in hashid.identify(h)]

    def test_types(self):
        self.assertIn("MD5", self.names("5f4dcc3b5aa765d61d8327deb882cf99"))
        self.assertIn("SHA-1", self.names("5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"))
        self.assertIn("SHA-256", self.names("5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"))
        self.assertEqual(self.names("$2b$12$" + "a" * 53), ["bcrypt"])
        self.assertEqual(self.names("$argon2id$v=19$m=65536,t=3,p=4$abc$def"), ["Argon2"])
        self.assertEqual(self.names("nothash!"), [])

    def test_password_safety_flag(self):
        self.assertFalse(hashid.identify("5f4dcc3b5aa765d61d8327deb882cf99")[0]["password_safe"])
        self.assertTrue(hashid.identify("$2b$12$" + "a" * 53)[0]["password_safe"])


class TestCodec(unittest.TestCase):
    def test_roundtrip_all(self):
        for fmt in codec.ENC:
            text = "Hello World 123"
            self.assertEqual(codec.DEC[fmt](codec.ENC[fmt](text)).lower() if fmt == "morse" else codec.DEC[fmt](codec.ENC[fmt](text)),
                             text.lower() if fmt == "morse" else text, fmt)

    def test_known_values(self):
        self.assertEqual(codec.ENC["base64"]("hi"), "aGk=")
        self.assertEqual(codec.ENC["hex"]("hi"), "6869")
        self.assertEqual(codec.ENC["rot13"]("Hello"), "Uryyb")
        self.assertEqual(codec.ENC["morse"]("sos"), "... --- ...")

    def test_detect(self):
        names = [n for n, _ in codec.detect("SGVsbG8gV29ybGQ=")]
        self.assertIn("base64", names)
        self.assertEqual(run(codec, "dec", "hex", "zz")[0], 2)


class TestSubnet(unittest.TestCase):
    def test_info(self):
        d = subnetcalc.describe_network("192.168.1.77/24")
        self.assertEqual((d["network"], d["broadcast"], d["usable_hosts"], d["netmask"]),
                         ("192.168.1.0", "192.168.1.255", 254, "255.255.255.0"))
        self.assertEqual(d["first_host"], "192.168.1.1")

    def test_split_classify_contains(self):
        self.assertEqual(subnetcalc.split("10.0.0.0/24", 26), ["10.0.0.0/26", "10.0.0.64/26", "10.0.0.128/26", "10.0.0.192/26"])
        self.assertIn("private", subnetcalc.classify("10.1.2.3")["properties"])
        self.assertIn("global", subnetcalc.classify("8.8.8.8")["properties"])
        self.assertEqual(run(subnetcalc, "contains", "10.0.0.0/8", "10.5.5.5")[0], 0)
        self.assertEqual(run(subnetcalc, "contains", "10.0.0.0/8", "11.5.5.5")[0], 1)
        self.assertEqual(run(subnetcalc, "info", "bad")[0], 2)


class TestCvss(unittest.TestCase):
    def test_reference_scores(self):
        cases = {"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": (9.8, "Critical"),
                 "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": (8.8, "High"),
                 "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": (6.1, "Medium"),
                 "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": (1.8, "Low"),
                 "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": (10.0, "Critical"),
                 "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": (0.0, "None")}
        for vec, (score, sev) in cases.items():
            r = cvss.score(vec)
            self.assertEqual((r["base_score"], r["severity"]), (score, sev), vec)

    def test_build_and_errors(self):
        self.assertEqual(run(cvss, "--av", "n", "--ac", "l", "--pr", "n", "--ui", "n", "--s", "u", "--c", "h", "--i", "h", "--a", "h")[1].split()[0], "9.8")
        self.assertEqual(run(cvss, "CVSS:2/AV:N")[0], 2)
        self.assertEqual(run(cvss, "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")[0], 2)


class TestCipher(unittest.TestCase):
    def test_caesar_vigenere_atbash(self):
        self.assertEqual(cipher.shift("Hello, World!", 3), "Khoor, Zruog!")
        self.assertEqual(cipher.shift("Khoor", -3), "Hello")
        self.assertEqual(cipher.atbash("Hello"), "Svool")
        self.assertEqual(cipher.vigenere("ATTACKATDAWN", "LEMON"), "LXFOPVEFRNHR")
        self.assertEqual(cipher.vigenere("LXFOPVEFRNHR", "LEMON", decrypt=True), "ATTACKATDAWN")

    def test_brute_force(self):
        enc = cipher.shift("the flag is hidden in the file and you have it", 7)
        self.assertEqual(cipher.caesar_brute(enc)[0][0], 7)
        data = bytes(b ^ 0x2A for b in b"the secret message is that you have the flag")
        self.assertEqual(cipher.xor_brute(data)[0][1], 0x2A)

    def test_errors(self):
        self.assertEqual(run(cipher, "vigenere", "abc", "--key", "123")[0], 2)


class TestIoc(unittest.TestCase):
    TEXT = ("Beacon to http://evil.example.ru/payload.exe from 203.0.113.50 and 10.0.0.5, contact bad@evil.example.ru "
            "md5 5f4dcc3b5aa765d61d8327deb882cf99 see CVE-2021-44228 cve-2023-1234")

    def test_extract(self):
        r = iocextract.extract(self.TEXT)
        self.assertIn("http://evil.example.ru/payload.exe", r["urls"])
        self.assertEqual(set(r["ipv4"]), {"203.0.113.50", "10.0.0.5"})
        self.assertEqual(r["emails"], ["bad@evil.example.ru"])
        self.assertEqual(r["md5"], ["5f4dcc3b5aa765d61d8327deb882cf99"])
        self.assertEqual(sorted(r["cves"]), ["CVE-2021-44228", "cve-2023-1234"])
        self.assertIn("evil.example.ru", r["domains"])

    def test_public_only_and_defang_and_strings(self):
        r = iocextract.extract("seen 8.8.8.8 and 10.0.0.5 and 203.0.113.50", public_only=True)
        self.assertEqual(r["ipv4"], ["8.8.8.8"])
        self.assertEqual(iocextract.defang("http://a.com"), "hxxp://a[.]com")
        self.assertIn("hello_world_string", iocextract.printable_strings(b"\x00\x01hello_world_string\x00\xff"))


class TestTotp(unittest.TestCase):
    SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # RFC 6238 test key "12345678901234567890"  # secretscan:ignore (public RFC 6238 test key)

    def test_rfc_vectors(self):
        for t, code in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (2000000000, "69279037")):
            self.assertEqual(totp.totp(self.SECRET, t, digits=8), code)

    def test_verify_window_and_new(self):
        self.assertTrue(totp.verify(self.SECRET, totp.totp(self.SECRET)))
        self.assertTrue(totp.verify(self.SECRET, totp.totp(self.SECRET, time.time() - 30)))
        self.assertFalse(totp.verify(self.SECRET, totp.totp(self.SECRET, time.time() - 300)))
        s = totp.new_secret()
        self.assertEqual(len(totp.totp(s)), 6)
        self.assertEqual(run(totp, "code", "!!!notbase32")[0], 2)


class TestEnvCheck(TmpDir):
    def git(self, *a):
        subprocess.run(["git", "-C", self.dir, *a], capture_output=True, check=True)

    def test_in_repo(self):
        self.git("init", "-q")
        self.write(".env", "TOKEN=abc"); self.write(".env.example", "TOKEN="); self.write("keys/server.pem", "x")
        self.write("other.key", "x"); self.write(".gitignore", "*.key\n")
        self.git("add", "-f", ".env")
        res = {r["file"]: r["severity"] for r in envcheck.check(self.dir)}
        self.assertEqual(res[".env"], "high")
        self.assertEqual(res[os.path.join("keys", "server.pem")], "medium")
        self.assertNotIn("other.key", res)
        self.assertNotIn(".env.example", res)
        self.assertEqual(run(envcheck, self.dir)[0], 1)

    def test_not_a_repo(self):
        self.write(".env", "A=1")
        self.assertEqual(envcheck.check(self.dir)[0]["severity"], "low")


class TestVulnReport(TmpDir):
    ITEMS = [{"severity": "high", "id": "PY001", "file": "a.py", "line": 3, "message": "Use of eval()", "fix": "Use literal_eval"},
             {"severity": "low", "type": "Private Key", "file": "k.txt", "line": 1}]

    def test_render_en_ar(self):
        en = vulnreport.render(self.ITEMS, author="Thamer", today="2026-12-10")
        self.assertIn("# Security Assessment Report", en)
        self.assertLess(en.index("Use of eval()"), en.index("Private Key"))
        self.assertIn("`a.py:3`", en)
        ar = vulnreport.render(self.ITEMS, lang="ar", today="2026-12-10")
        self.assertIn("# تقرير تقييم أمني", ar)
        self.assertIn("التوصية", ar)

    def test_cli(self):
        j = self.write("f.json", json.dumps(self.ITEMS))
        out = os.path.join(self.dir, "r.md")
        self.assertEqual(run(vulnreport, "from-json", j, "-o", out)[0], 0)
        with open(out, encoding="utf-8") as f:
            self.assertIn("Use of eval()", f.read())
        self.assertIn("Steps to reproduce", run(vulnreport, "template")[1])
        self.assertIn("خطوات إعادة الإنتاج", run(vulnreport, "template", "--lang", "ar")[1])
        self.assertEqual(run(vulnreport, "from-json", "/no/file.json")[0], 2)


def make_jpeg(with_gps=True):
    tiff = b"II*\x00" + struct.pack("<I", 8)
    n0 = 2 if with_gps else 1
    ifd0_len = 2 + 12 * n0 + 4
    make_off = 8 + ifd0_len
    make = b"Canon\x00"
    gps_off = make_off + len(make)
    ifd0 = struct.pack("<H", n0) + struct.pack("<HHI", 0x010F, 2, len(make)) + struct.pack("<I", make_off)
    if with_gps:
        ifd0 += struct.pack("<HHII", 0x8825, 4, 1, gps_off)
    ifd0 += b"\x00\x00\x00\x00"
    body = ifd0 + make
    if with_gps:
        lat_off = gps_off + 2 + 4 * 12 + 4
        lon_off = lat_off + 24
        gps = struct.pack("<H", 4)
        gps += struct.pack("<HHI", 1, 2, 2) + b"N\x00\x00\x00"
        gps += struct.pack("<HHII", 2, 5, 3, lat_off)
        gps += struct.pack("<HHI", 3, 2, 2) + b"E\x00\x00\x00"
        gps += struct.pack("<HHII", 4, 5, 3, lon_off)
        gps += b"\x00\x00\x00\x00"
        gps += struct.pack("<6I", 24, 1, 30, 1, 0, 1) + struct.pack("<6I", 46, 1, 45, 1, 0, 1)
        body += gps
    tiff += body
    app1 = b"\xff\xe1" + struct.pack(">H", 2 + 6 + len(tiff)) + b"Exif\x00\x00" + tiff
    return b"\xff\xd8" + app1 + b"\xff\xda\x00\x02" + b"\x01\x02\x03" + b"\xff\xd9"


class TestExif(TmpDir):
    def test_read_gps(self):
        info = exifscan.read_exif(make_jpeg())
        self.assertEqual(info["Make"], "Canon")
        self.assertEqual(info["GPS"], {"latitude": 24.5, "longitude": 46.75})

    def test_no_gps_and_strip(self):
        self.assertNotIn("GPS", exifscan.read_exif(make_jpeg(with_gps=False)))
        data = make_jpeg()
        clean = exifscan.strip_exif(data)
        self.assertEqual(exifscan.read_exif(clean), {})
        self.assertTrue(clean.startswith(b"\xff\xd8") and clean.endswith(b"\xff\xd9"))
        self.assertLess(len(clean), len(data))

    def test_cli(self):
        p = self.write("a.jpg", make_jpeg(), binary=True)
        code, out = run(exifscan, "scan", p)
        self.assertEqual(code, 1); self.assertIn("LOCATION LEAK", out)
        out_p = os.path.join(self.dir, "c.jpg")
        self.assertEqual(run(exifscan, "strip", p, "-o", out_p)[0], 0)
        self.assertEqual(run(exifscan, "scan", out_p)[0], 0)
        self.assertEqual(run(exifscan, "scan", self.write("t.txt", "nope"))[0], 2)


class TestPortWatch(unittest.TestCase):
    V4 = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
          "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1 0\n"
          "   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0\n"
          "   2: 0100007F:D431 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 3 1 0\n")

    def test_parse(self):
        r = portwatch.parse_proc(self.V4)
        self.assertEqual(r, [{"port": 8080, "bind": "127.0.0.1"}, {"port": 22, "bind": "0.0.0.0"}])
        self.assertFalse(portwatch.exposed(r[0])); self.assertTrue(portwatch.exposed(r[1]))

    def test_v6_and_diff(self):
        v6 = "hdr\n   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A x\n"
        self.assertEqual(portwatch.parse_proc(v6, True), [{"port": 80, "bind": "::1"}])
        old = [{"port": 22, "bind": "0.0.0.0"}]
        new = [{"port": 22, "bind": "0.0.0.0"}, {"port": 4444, "bind": "0.0.0.0"}]
        self.assertEqual(portwatch.diff(old, new), ([(4444, "0.0.0.0")], []))
        self.assertEqual(portwatch.diff(new, old), ([], [(4444, "0.0.0.0")]))


if __name__ == "__main__":
    unittest.main()
