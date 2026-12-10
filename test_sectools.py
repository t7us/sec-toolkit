import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from sectools import cli, codescan, hashtool, headercheck, passtool, portscan, secretscan


def run(mod, *args):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = mod.main(list(args))
    return code, buf.getvalue()


class TmpDir(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.dir = self._t.name

    def tearDown(self):
        self._t.cleanup()

    def write(self, name, content):
        p = os.path.join(self.dir, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write(content)
        return p


class TestSecretScan(TmpDir):
    def test_detects_aws_and_generic(self):
        self.write("a.js", 'const k = "AKIAABCDEFGHIJKLMNOP";\nconst password = "x9Kq2LmZp4Rt7Vw";\n')  # secretscan:ignore
        code, out = run(secretscan, self.dir, "--json")
        types = {r["type"] for r in json.loads(out)}
        self.assertIn("AWS Access Key", types)
        self.assertIn("Generic Secret Assignment", types)

    def test_low_entropy_ignored_and_fail_flag(self):
        self.write("b.py", 'password = "aaaaaaaaaa"\n')
        self.assertEqual(run(secretscan, self.dir, "--fail")[0], 0)
        self.write("c.py", "k = 'AKIAABCDEFGHIJKLMNOP'\n")  # secretscan:ignore
        self.assertEqual(run(secretscan, self.dir, "--fail")[0], 1)

    def test_match_is_masked(self):
        self.write("a.py", "k = 'AKIAABCDEFGHIJKLMNOP'\n")  # secretscan:ignore
        _, out = run(secretscan, self.dir, "--json")
        self.assertNotIn("ABCDEFGHIJKLMNOP", out)  # secretscan:ignore


    def test_inline_ignore(self):
        self.write("i.py", "k = 'AKIA" + "ABCDEFGHIJKLMNOP'  # secretscan:ignore\n")
        self.assertEqual(run(secretscan, self.dir, "--fail")[0], 0)


class TestCodeScan(TmpDir):
    def test_inline_ignore(self):
        self.write("i.py", "eval(x)  # codescan:ignore\n")
        self.assertEqual(codescan.scan(self.dir), [])

    def test_python_rules(self):
        self.write("x.py", "import os\nos.system('ls')\neval(data)\n")
        ids = {r["id"] for r in codescan.scan(self.dir)}
        self.assertTrue({"PY001", "PY004"} <= ids)

    def test_other_languages(self):
        self.write("a.js", "el.innerHTML = x;\n")
        self.write("b.go", "tls.Config{InsecureSkipVerify: true}\n")
        self.write("c.php", "<?php system($_GET['c']); ?>\n")
        ids = {r["id"] for r in codescan.scan(self.dir)}
        self.assertTrue({"JS002", "GO001", "PH001"} <= ids)

    def test_sql_injection_and_comments_skipped(self):
        self.write("q.py", 'q = "SELECT * FROM users WHERE id=" + uid\n# eval(x)\n')
        ids = [r["id"] for r in codescan.scan(self.dir)]
        self.assertIn("ALL01", ids)
        self.assertNotIn("PY001", ids)

    def test_fail_on(self):
        self.write("x.py", "eval(a)\n")
        self.assertEqual(run(codescan, self.dir, "--fail-on", "high")[0], 1)
        self.assertEqual(run(codescan, os.path.join(self.dir), "--min-severity", "high")[0], 0)


class TestPortScan(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(portscan.parse_ports("22,80,100-102"), [22, 80, 100, 101, 102])

    def test_detects_open_port(self):
        import socket
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
        port = srv.getsockname()[1]
        try:
            self.assertEqual(portscan.scan("127.0.0.1", [port], 1), [port])
        finally:
            srv.close()
        self.assertEqual(portscan.scan("127.0.0.1", [port], 0.3), [])


class TestHashTool(TmpDir):
    def test_hash_verify(self):
        p = self.write("f.txt", "hello")
        h = hashtool.file_hash(p)
        self.assertEqual(h, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
        self.assertEqual(run(hashtool, "verify", p, h)[0], 0)
        self.assertEqual(run(hashtool, "verify", p, "0" * 64)[0], 1)

    def test_snapshot_diff(self):
        self.write("a.txt", "1"); self.write("b.txt", "2")
        m = os.path.join(tempfile.gettempdir(), "sectools_manifest.json")
        run(hashtool, "snapshot", self.dir, "-o", m)
        self.assertEqual(run(hashtool, "diff", self.dir, m)[0], 0)
        self.write("a.txt", "changed"); self.write("c.txt", "new"); os.remove(os.path.join(self.dir, "b.txt"))
        code, out = run(hashtool, "diff", self.dir, m)
        self.assertEqual(code, 1)
        self.assertIn("added    c.txt", out); self.assertIn("removed  b.txt", out); self.assertIn("modified a.txt", out)
        os.remove(m)


class TestPassTool(unittest.TestCase):
    def test_generate(self):
        pw = passtool.generate(24)
        self.assertEqual(len(pw), 24)
        self.assertTrue(any(c.isdigit() for c in pw) and any(c.isupper() for c in pw))
        self.assertNotEqual(passtool.generate(24), pw)

    def test_phrase(self):
        self.assertEqual(len(passtool.passphrase(6).split("-")), 6)

    def test_evaluate(self):
        self.assertEqual(passtool.evaluate("password")["rating"], "very weak")
        self.assertIn(passtool.evaluate(passtool.generate(24))["rating"], ("strong", "very strong"))


class _H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Strict-Transport-Security", "max-age=1")
        self.send_header("X-Powered-By", "Express")
        self.end_headers()

    def log_message(self, *a):
        pass


class TestHeaderCheck(unittest.TestCase):
    def test_audit_local_server(self):
        srv = HTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            code, out = run(headercheck, f"http://127.0.0.1:{srv.server_port}", "--json")
        finally:
            srv.shutdown()
        r = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(r["score"], 30)
        self.assertIn("x-powered-by", [l["header"] for l in r["information_leaks"]])
        self.assertIn("content-security-policy", [m["header"] for m in r["missing"]])

    def test_unreachable(self):
        self.assertEqual(run(headercheck, "http://127.0.0.1:1", "--timeout", "1")[0], 2)


class TestCli(unittest.TestCase):
    def test_help_and_unknown(self):
        self.assertEqual(run(cli, "--help")[0], 0)
        self.assertEqual(cli.main(["nope"]), 2)


if __name__ == "__main__":
    unittest.main()
