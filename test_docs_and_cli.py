import ast
import contextlib
import glob
import importlib
import io
import os
import re
import subprocess
import sys
import unittest

from sectools import cli
from sectools.info import CATEGORIES, TOOLS_INFO, render_text

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ARABIC = re.compile(r"[؀-ۿ]")
NAMES = [t["name"] for t in TOOLS_INFO]


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(args))
    return code, out.getvalue()


class TestRegistry(unittest.TestCase):
    def test_unique_and_count(self):
        self.assertEqual(len(NAMES), len(set(NAMES)))
        self.assertEqual(len(NAMES), 32)

    def test_fields_and_languages(self):
        for t in TOOLS_INFO:
            self.assertIn(t["category"], CATEGORIES)
            for k in ("en_title", "ar_title", "en_what", "ar_what", "en_benefit", "ar_benefit", "en_notes", "ar_notes"):
                self.assertTrue(t[k].strip(), f"{t['name']}.{k} is empty")
            for k in ("ar_title", "ar_what", "ar_benefit", "ar_notes"):
                self.assertRegex(t[k], ARABIC, f"{t['name']}.{k} has no Arabic")
            for k in ("en_title", "en_what", "en_benefit", "en_notes"):
                self.assertNotRegex(t[k], ARABIC, f"{t['name']}.{k} contains Arabic")
            self.assertGreaterEqual(len(t["examples"]), 1)
            for cmd, en, ar in t["examples"]:
                self.assertTrue(any(n in cmd for n in NAMES), f"{t['name']}: example mentions no tool: {cmd}")
                self.assertRegex(ar, ARABIC)

    def test_active_tools_have_legal_notice(self):
        active = {t["name"] for t in TOOLS_INFO if t["active"]}
        self.assertTrue({"portscan", "sslcheck", "headercheck", "cookiecheck", "corscheck"} <= active)
        for t in TOOLS_INFO:
            if t["name"] in ("portscan", "sslcheck", "headercheck", "cookiecheck", "corscheck"):
                self.assertIn("permission", t["en_notes"].lower())
                self.assertIn("إذن", t["ar_notes"])


class TestModules(unittest.TestCase):
    def test_every_tool_importable_and_help_works(self):
        for name in NAMES:
            mod = importlib.import_module("sectools." + name)
            self.assertTrue(callable(mod.main), name)
            with self.assertRaises(SystemExit) as cm, contextlib.redirect_stdout(io.StringIO()):
                mod.main(["--help"])
            self.assertEqual(cm.exception.code, 0, name)

    def test_no_orphan_modules(self):
        mods = {os.path.basename(p)[:-3] for p in glob.glob(os.path.join(ROOT, "src", "sectools", "*.py"))}
        mods -= {"__init__", "__main__", "cli", "info"}
        self.assertEqual(mods, set(NAMES))

    def test_pyproject_scripts_match(self):
        text = open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8").read()
        scripts = dict(re.findall(r'^(\w+) = "sectools\.cli:(\w+)"$', text, re.M))
        self.assertEqual(set(scripts), set(NAMES) | {"sectools"})
        for n in NAMES:
            self.assertEqual(scripts[n], n)
            self.assertTrue(callable(getattr(cli, n)), n)   # entry point resolves
        self.assertEqual(scripts["sectools"], "main")
        with self.assertRaises(AttributeError):
            cli.not_a_tool

    def test_python38_syntax(self):
        for path in glob.glob(os.path.join(ROOT, "src", "sectools", "*.py")) + glob.glob(os.path.join(ROOT, "scripts", "*.py")):
            with open(path, encoding="utf-8") as f:
                ast.parse(f.read(), filename=path, feature_version=(3, 8))


class TestCli(unittest.TestCase):
    def test_list(self):
        code, out = run("list")
        self.assertEqual(code, 0)
        for n in NAMES:
            self.assertIn(n, out)
        code, out = run("list", "--lang", "ar")
        self.assertIn("الشبكات والويب", out)

    def test_info(self):
        code, out = run("info", "jwttool")
        self.assertEqual(code, 0)
        self.assertIn("JWT Decoder", out); self.assertIn("Usage:", out)
        code, out = run("info", "jwttool", "--lang", "ar")
        self.assertRegex(out, ARABIC); self.assertIn("طريقة الاستخدام", out)
        self.assertIn("Legal", run("info", "portscan")[1])
        self.assertIn("تنبيه", run("info", "portscan", "--lang", "ar")[1])
        self.assertEqual(run("info", "nope")[0], 2)
        self.assertEqual(run("info")[0], 2)

    def test_dispatch_and_help(self):
        code, out = run("cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual((code, out.split()[0]), (0, "9.8"))
        self.assertEqual(run("--help")[0], 0)
        self.assertEqual(run("nope")[0], 2)

    def test_render_text_every_tool_both_languages(self):
        for t in TOOLS_INFO:
            self.assertIn(t["en_title"], render_text(t, "en"))
            self.assertIn(t["ar_title"], render_text(t, "ar"))


class TestPipeSafety(unittest.TestCase):
    def test_no_traceback_when_piped_to_head(self):
        env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
        for args in (["list"], ["cvss", "--help"]):
            p = subprocess.Popen([sys.executable, "-m", "sectools"] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            p.stdout.readline(); p.stdout.close()
            err = p.stderr.read().decode(); p.stderr.close(); p.wait()
            self.assertNotIn("Traceback", err)
            self.assertNotIn("BrokenPipe", err)

    def test_entry_point_function_runs_tool(self):
        self.assertEqual(cli.cvss(["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"]), 0)


class TestGeneratedDocs(unittest.TestCase):
    def test_docs_up_to_date(self):
        env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
        r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "gen_docs.py"), "--check"],
                           capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_every_tool_has_bilingual_doc_page(self):
        for n in NAMES:
            with open(os.path.join(ROOT, "docs", n + ".md"), encoding="utf-8") as f:
                text = f.read()
            self.assertIn("## English", text); self.assertIn("## العربية", text)
            self.assertIn('dir="rtl"', text)
        with open(os.path.join(ROOT, "docs", "README.md"), encoding="utf-8") as f:
            idx = f.read()
        for n in NAMES:
            self.assertIn(f"({n}.md)", idx)


if __name__ == "__main__":
    unittest.main()
