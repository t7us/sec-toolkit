"""Unified entry point: `sectools <tool> [args]`, `sectools list`, `sectools info <tool> [--lang ar|en]`."""
import importlib
import os
import sys

from .info import CATEGORIES, TOOLS_INFO, get, render_text

TOOLS = {t["name"]: ("sectools." + t["name"], t["en_title"]) for t in TOOLS_INFO}


def _run_tool(name, argv=None):
    """Run a tool; exit quietly when the output pipe is closed (e.g. `tool | head`)."""
    argv = sys.argv[1:] if argv is None else list(argv)
    try:
        code = importlib.import_module("sectools." + name).main(argv) or 0
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        return 0


def __getattr__(name):
    """Console-script entry points: `sectools.cli:<tool>` (e.g. secretscan = "sectools.cli:secretscan")."""
    if name in TOOLS:
        return lambda argv=None: _run_tool(name, argv)
    raise AttributeError(name)


def print_list(lang="en"):
    ar = lang == "ar"
    for key, (en, arb) in CATEGORIES.items():
        print(f"\n{arb if ar else en}")
        for t in TOOLS_INFO:
            if t["category"] == key:
                print(f"  {t['name']:<13} {t['ar_title'] if ar else t['en_title']}")


def main(argv=None):
    try:
        return _main(argv)
    except BrokenPipeError:
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except (OSError, ValueError):
            pass
        return 0


def _main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if not argv or argv[0] in ("-h", "--help"):
        print("usage: sectools <tool> [options]\n       sectools list [--lang ar]\n       sectools info <tool> [--lang ar]")
        print("الاستخدام: sectools <أداة> [خيارات] | sectools list --lang ar | sectools info <أداة> --lang ar")
        print_list()
        print("\nRun `sectools <tool> --help` for options, `sectools info <tool>` for a full description.")
        return 0
    lang = "ar" if "--lang" in argv and argv[argv.index("--lang") + 1:argv.index("--lang") + 2] == ["ar"] else "en"
    if argv[0] == "list":
        print_list(lang)
        return 0
    if argv[0] == "info":
        names = [a for a in argv[1:] if not a.startswith("--") and a not in ("ar", "en")]
        t = get(names[0]) if names else None
        if not t:
            print("usage: sectools info <tool> [--lang ar|en]", file=sys.stderr)
            return 2
        print(render_text(t, lang))
        return 0
    if argv[0] not in TOOLS:
        print(f"unknown tool: {argv[0]}  (run `sectools list`)", file=sys.stderr)
        return 2
    return _run_tool(argv[0], argv[1:])


if __name__ == "__main__":
    sys.exit(main())
