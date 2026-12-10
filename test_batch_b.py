import contextlib
import datetime
import io
import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from sectools import (cookiecheck, corscheck, depscan, dnscheck, filecrypt, pwncheck, secretscan, sslcheck)


def run(mod, *args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = mod.main(list(args))
    return code, out.getvalue()


def serve(handler):
    srv = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class Quiet(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass


# ---------------------------------------------------------------- sslcheck
class TestSslCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.tmp.name
        cls.cert, cls.key = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", cls.key, "-out", cls.cert,
                        "-days", "365", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
                       check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cls.cert, cls.key)
        cls.sock = socket.socket(); cls.sock.bind(("127.0.0.1", 0)); cls.sock.listen(20)
        cls.port = cls.sock.getsockname()[1]
        cls.running = True

        def loop():
            while cls.running:
                try:
                    conn, _ = cls.sock.accept()
                except OSError:
                    return
                try:
                    conn.settimeout(3)
                    ctx.wrap_socket(conn, server_side=True).close()
                except (ssl.SSLError, OSError):
                    conn.close()
        threading.Thread(target=loop, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.running = False
        cls.sock.close(); cls.tmp.cleanup()

    def test_trusted_cert(self):
        r = sslcheck.check("127.0.0.1", self.port, cafile=self.cert)
        self.assertTrue(r["verified"])
        self.assertIn(r["protocol"], ("TLSv1.2", "TLSv1.3"))
        self.assertTrue(360 <= r["days_left"] <= 365)
        self.assertIn("localhost", r["san"])
        msgs = [i["message"] for i in r["issues"]]
        self.assertIn("certificate is self-signed", msgs)
        self.assertFalse([m for m in msgs if "still accepts" in m or "EXPIRED" in m])

    def test_untrusted_cert_fails_verification(self):
        r = sslcheck.check("127.0.0.1", self.port)
        self.assertFalse(r["verified"])
        self.assertTrue(any("verification failed" in i["message"] for i in r["issues"]))
        self.assertEqual(run(sslcheck, f"127.0.0.1:{self.port}")[0], 1)

    def test_cli_ok_json(self):
        code, out = run(sslcheck, "127.0.0.1", "--port", str(self.port), "--cafile", self.cert, "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["port"], self.port)

    def test_days_left_and_expiry_messages(self):
        now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        self.assertEqual(sslcheck.days_left("Jan 11 00:00:00 2026 GMT", now), 10)
        self.assertEqual(sslcheck.days_left("Dec 30 00:00:00 2025 GMT", now), -2)

    def test_unreachable(self):
        self.assertEqual(run(sslcheck, "127.0.0.1", "--port", "1", "--timeout", "1")[0], 2)


# ---------------------------------------------------------------- dnscheck
ZONES = {
    ("good.test", "TXT"): ["v=spf1 include:_spf.example.com -all"],
    ("_dmarc.good.test", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@good.test"],
    ("default._domainkey.good.test", "TXT"): ["v=DKIM1; k=rsa; p=ABC"],
    ("good.test", "MX"): ["10 mail.good.test."],
    ("good.test", "CAA"): ['0 issue "letsencrypt.org"'],
    ("weak.test", "TXT"): ["v=spf1 +all", "v=spf1 -all"],
    ("_dmarc.weak.test", "TXT"): ["v=DMARC1; p=none"],
}


class DoH(Quiet):
    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        name, rtype = q["name"][0], q["type"][0]
        recs = ZONES.get((name, rtype), [])
        ans = [{"data": ('"%s"' % r) if rtype == "TXT" else r} for r in recs]
        body = json.dumps({"Answer": ans} if ans else {"Status": 3}).encode()
        self.send_response(200); self.end_headers(); self.wfile.write(body)


class TestDnsCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = serve(DoH)
        os.environ["DNSCHECK_DOH_URL"] = f"http://127.0.0.1:{cls.srv.server_port}/dns-query"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); os.environ.pop("DNSCHECK_DOH_URL", None)

    def test_good_domain(self):
        r = dnscheck.check("good.test")
        self.assertEqual(r["records"]["dkim_selectors"], ["default"])
        self.assertEqual(r["issues"], [])
        self.assertEqual(run(dnscheck, "good.test")[0], 0)

    def test_missing_everything(self):
        msgs = [i["message"] for i in dnscheck.check("nothing.test")["issues"]]
        self.assertTrue(any("no SPF" in m for m in msgs) and any("no DMARC" in m for m in msgs))
        self.assertEqual(run(dnscheck, "nothing.test")[0], 1)

    def test_weak_policies(self):
        msgs = [i["message"] for i in dnscheck.check("weak.test")["issues"]]
        self.assertTrue(any("multiple SPF" in m for m in msgs))
        self.assertTrue(any("+all" in m for m in msgs))
        self.assertTrue(any("p=none" in m for m in msgs))

    def test_audit_functions(self):
        self.assertEqual(dnscheck.audit_spf(["v=spf1 -all"]), [])
        self.assertEqual(dnscheck.audit_spf(["v=spf1 ~all"])[0][0], "low")
        self.assertEqual(dnscheck.audit_spf(["v=spf1 ?all"])[0][0], "medium")
        self.assertEqual(dnscheck.audit_dmarc(["v=DMARC1; p=reject; rua=mailto:a@b.c"]), [])
        self.assertTrue(any("50%" in m for _, m in dnscheck.audit_dmarc(["v=DMARC1; p=reject; pct=50; rua=mailto:a@b.c"])))


# ---------------------------------------------------------------- pwncheck
class Pwned(Quiet):
    seen = {}

    def do_GET(self):
        Pwned.seen = {"path": self.path, "padding": self.headers.get("Add-Padding")}
        body = b""
        if self.path.endswith("/5BAA6"):
            body = b"0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n"
        self.send_response(200); self.end_headers(); self.wfile.write(body)


class TestPwnCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = serve(Pwned)
        os.environ["PWNED_API_URL"] = f"http://127.0.0.1:{cls.srv.server_port}/range/"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); os.environ.pop("PWNED_API_URL", None)

    def test_k_anonymity(self):
        self.assertEqual(pwncheck.sha1_parts("password"), ("5BAA6", "1E4C9B93F3F0682250B6CF8331B7EE68FD8"))
        self.assertEqual(pwncheck.pwned_count("password"), 9545824)
        self.assertEqual(Pwned.seen["path"], "/range/5BAA6")  # only the 5-char prefix is sent
        self.assertNotIn("1E4C9B", Pwned.seen["path"])
        self.assertEqual(Pwned.seen["padding"], "true")

    def test_cli(self):
        code, out = run(pwncheck, "password")
        self.assertEqual(code, 1); self.assertIn("9,545,824", out)
        self.assertEqual(run(pwncheck, "Zq!9-unique-Horse-Battery-77")[0], 0)

    def test_parse(self):
        self.assertEqual(pwncheck.count_in_response("AAA:0\nBBB:5", "BBB"), 5)
        self.assertEqual(pwncheck.count_in_response("AAA:0", "CCC"), 0)


# ---------------------------------------------------------------- corscheck
class Cors(Quiet):
    def do_GET(self):
        origin = self.headers.get("Origin", "")
        self.send_response(200)
        if self.path == "/reflect":
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        elif self.path == "/star":
            self.send_header("Access-Control-Allow-Origin", "*")
        elif self.path == "/null" and origin == "null":
            self.send_header("Access-Control-Allow-Origin", "null")
        elif self.path == "/safe":
            self.send_header("Access-Control-Allow-Origin", "https://good.example")
        self.end_headers()


class TestCorsCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = serve(Cors); cls.base = f"http://127.0.0.1:{cls.srv.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def sev(self, path):
        return [(i["severity"], i["message"]) for i in corscheck.check(self.base + path)["issues"]]

    def test_reflect_with_credentials_is_high(self):
        self.assertEqual(self.sev("/reflect")[0][0], "high")
        self.assertEqual(run(corscheck, self.base + "/reflect")[0], 1)

    def test_wildcard_low_and_safe_clean(self):
        self.assertEqual(self.sev("/star"), [("low", "wildcard origin (fine for public data only)")])
        self.assertEqual(self.sev("/safe"), [])
        self.assertEqual(run(corscheck, self.base + "/safe")[0], 0)

    def test_null_origin(self):
        self.assertTrue(any("null" in m for _, m in self.sev("/null")))

    def test_unreachable(self):
        self.assertEqual(run(corscheck, "http://127.0.0.1:1/", "--timeout", "1")[0], 2)


# ---------------------------------------------------------------- cookiecheck
class Cookies(Quiet):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Set-Cookie", "sessionid=abc123; Path=/")
        self.send_header("Set-Cookie", "theme=dark; Secure; HttpOnly; SameSite=Lax")
        self.end_headers()


class TestCookieCheck(unittest.TestCase):
    def test_audit_cookie(self):
        bad = cookiecheck.audit_cookie("sessionid=abc; Path=/")
        self.assertTrue(bad["sensitive"])
        self.assertEqual(sorted(i["severity"] for i in bad["issues"]), ["high", "high", "medium"])
        good = cookiecheck.audit_cookie("sessionid=abc; Secure; HttpOnly; SameSite=Strict; Path=/")
        self.assertEqual(good["issues"], [])
        self.assertTrue(any("requires Secure" in i["message"] for i in cookiecheck.audit_cookie("x=1; SameSite=None; HttpOnly")["issues"]))
        self.assertTrue(any("__Host-" in i["message"] for i in cookiecheck.audit_cookie("__Host-a=1; Secure; Path=/x; HttpOnly; SameSite=Lax")["issues"]))

    def test_live(self):
        srv = serve(Cookies)
        try:
            code, out = run(cookiecheck, f"http://127.0.0.1:{srv.server_port}/", "--json")
        finally:
            srv.shutdown()
        data = json.loads(out)
        self.assertEqual([c["name"] for c in data], ["sessionid", "theme"])
        self.assertEqual(code, 1)  # HttpOnly missing on a session cookie
        self.assertEqual(data[1]["issues"], [])


# ---------------------------------------------------------------- depscan
class OSV(Quiet):
    last = None

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        OSV.last = body
        res = [{"vulns": [{"id": "GHSA-xxxx-0001"}]} if q["package"]["name"].lower() == "flask" else {} for q in body["queries"]]
        self.send_response(200); self.end_headers(); self.wfile.write(json.dumps({"results": res}).encode())


class TestDepScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = serve(OSV)
        os.environ["OSV_API_URL"] = f"http://127.0.0.1:{cls.srv.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); os.environ.pop("OSV_API_URL", None)

    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); self.dir = self.t.name

    def tearDown(self):
        self.t.cleanup()

    def write(self, name, text):
        with open(os.path.join(self.dir, name), "w") as f:
            f.write(text)

    def test_parsers(self):
        self.assertEqual(depscan.parse_requirements("Flask==0.12  # old\nrequests>=2\n-e .\nPyYAML[extra]==5.1\n"),
                         [("PyPI", "Flask", "0.12"), ("PyPI", "PyYAML", "5.1")])
        self.assertEqual(depscan.parse_package_json('{"dependencies":{"express":"^4.17.1","lodash":"*"},"devDependencies":{"jest":"29.0.0"}}'),
                         [("npm", "express", "4.17.1"), ("npm", "jest", "29.0.0")])
        self.assertEqual(depscan.parse_go_mod("module x\n\ngo 1.21\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n)\nrequire golang.org/x/text v0.3.0\n"),
                         [("Go", "github.com/gin-gonic/gin", "1.9.0"), ("Go", "golang.org/x/text", "0.3.0")])
        self.assertEqual(depscan.parse_package_lock('{"packages":{"":{},"node_modules/a":{"version":"1.0.0"},"node_modules/a/node_modules/b":{"version":"2.0.0"}}}'),
                         [("npm", "a", "1.0.0"), ("npm", "b", "2.0.0")])

    def test_scan_reports_vulns(self):
        self.write("requirements.txt", "flask==0.12\nclick==8.1.0\n")
        code, out = run(depscan, self.dir, "--json")
        res = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual([(r["package"], r["id"]) for r in res], [("flask", "GHSA-xxxx-0001")])
        self.assertIn({"package": {"name": "flask", "ecosystem": "PyPI"}, "version": "0.12"}, OSV.last["queries"])

    def test_clean_and_empty(self):
        self.write("requirements.txt", "click==8.1.0\n")
        self.assertEqual(run(depscan, self.dir)[0], 0)
        e = tempfile.TemporaryDirectory()
        try:
            code, out = run(depscan, e.name)
            self.assertEqual(code, 0); self.assertIn("no pinned dependencies", out)
        finally:
            e.cleanup()

    def test_api_down(self):
        self.write("requirements.txt", "flask==0.12\n")
        old = os.environ["OSV_API_URL"]
        os.environ["OSV_API_URL"] = "http://127.0.0.1:1"
        try:
            self.assertEqual(run(depscan, self.dir, "--timeout", "1")[0], 2)
        finally:
            os.environ["OSV_API_URL"] = old


# ---------------------------------------------------------------- secretscan --history
class TestSecretHistory(unittest.TestCase):
    def test_finds_deleted_secret(self):
        with tempfile.TemporaryDirectory() as d:
            git = lambda *a: subprocess.run(["git", "-C", d, *a], capture_output=True, text=True, check=True)
            git("init", "-q"); git("config", "user.email", "t@t"); git("config", "user.name", "t")
            path = os.path.join(d, "config.py")
            with open(path, "w") as f:
                f.write("KEY = '" + "AKIA" + "ABCDEFGHIJKLMNOP'\n")
            git("add", "."); git("commit", "-q", "-m", "oops")
            with open(path, "w") as f:
                f.write("KEY = os.environ['KEY']\n")
            git("commit", "-q", "-am", "fix")
            self.assertEqual(secretscan.main([d, "--fail"]), 0)  # current files are clean
            res = secretscan.scan_history(d)
            self.assertEqual([(r["file"], r["type"]) for r in res], [("config.py", "AWS Access Key")])
            self.assertEqual(len(res[0]["commit"]), 10)
            self.assertEqual(run(secretscan, d, "--history", "--fail")[0], 1)

    def test_not_a_repo(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(run(secretscan, d, "--history")[0], 2)


# ---------------------------------------------------------------- filecrypt
class TestFileCrypt(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); self.dir = self.t.name
        os.environ["FC_PW"] = "correct horse battery staple"

    def tearDown(self):
        os.environ.pop("FC_PW", None); self.t.cleanup()

    def p(self, name):
        return os.path.join(self.dir, name)

    def test_roundtrip_cli(self):
        with open(self.p("a.txt"), "wb") as f:
            f.write(b"top secret \x00\xff data" * 100)
        self.assertEqual(filecrypt.main(["enc", self.p("a.txt"), "--password-env", "FC_PW"]), 0)
        enc = open(self.p("a.txt.enc"), "rb").read()
        self.assertTrue(enc.startswith(b"T7ENC1"))
        self.assertNotIn(b"top secret", enc)
        self.assertEqual(filecrypt.main(["dec", self.p("a.txt.enc"), "-o", self.p("back.txt"), "--password-env", "FC_PW"]), 0)
        self.assertEqual(open(self.p("back.txt"), "rb").read(), b"top secret \x00\xff data" * 100)

    def test_wrong_password_and_tamper(self):
        blob = filecrypt.encrypt_bytes(b"hello", "pw1")
        self.assertEqual(filecrypt.decrypt_bytes(blob, "pw1"), b"hello")
        with self.assertRaisesRegex(ValueError, "wrong password"):
            filecrypt.decrypt_bytes(blob, "pw2")
        bad = bytearray(blob); bad[-1] ^= 1
        with self.assertRaisesRegex(ValueError, "wrong password or the file was modified"):
            filecrypt.decrypt_bytes(bytes(bad), "pw1")
        with self.assertRaisesRegex(ValueError, "not a filecrypt file"):
            filecrypt.decrypt_bytes(b"plain text file", "pw1")

    def test_unique_ciphertexts_and_no_overwrite(self):
        self.assertNotEqual(filecrypt.encrypt_bytes(b"x", "p"), filecrypt.encrypt_bytes(b"x", "p"))
        with open(self.p("a.txt"), "w") as f:
            f.write("x")
        with open(self.p("a.txt.enc"), "w") as f:
            f.write("existing")
        self.assertEqual(filecrypt.main(["enc", self.p("a.txt"), "--password-env", "FC_PW"]), 2)
        self.assertEqual(open(self.p("a.txt.enc")).read(), "existing")

    def test_wrong_password_exit_code(self):
        with open(self.p("a.txt"), "w") as f:
            f.write("x")
        filecrypt.main(["enc", self.p("a.txt"), "--password-env", "FC_PW"])
        os.environ["FC_PW"] = "wrong"
        self.assertEqual(filecrypt.main(["dec", self.p("a.txt.enc"), "-o", self.p("o.txt"), "--password-env", "FC_PW"]), 1)
        self.assertFalse(os.path.exists(self.p("o.txt")))


if __name__ == "__main__":
    unittest.main()
