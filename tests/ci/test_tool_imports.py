#!/usr/bin/env python3
"""Tests that what the suite imports is in the repository, not just on this disk.

`tools/` is in `.gitignore`: the tooling there is local research that gets
force-added when it is ready to be. The failure mode of that arrangement is
quiet and expensive - a test imports `scan` from `tools/adt`, passes on the
machine where the file was written, and fails on a clean checkout with
`ModuleNotFoundError`, which is exactly how CI went red for a file nobody had
deleted. The same applies to a fixture: a test that opens a `tools/...` path
that was never added fails only on the runner.

The check runs against the filesystem, so on a machine that has the file it
passes; the point is that a clean checkout is the machine that matters, and this
makes the missing file a named, immediate failure instead of a stack trace in
whichever test happened to import it first.
"""

import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TESTS = os.path.join(ROOT, "tests")

TOOLS_JOIN = re.compile(
    r"os\.path\.join\(\s*REPO\s*,\s*((?:\"[^\"]+\"\s*,?\s*)+)\)")
IMPORT = re.compile(r"^\s*(?:import|from)\s+([A-Za-z_]\w*)", re.M)
PATH_LITERAL = re.compile(
    r"\"(tools[/\\\\][^\"]+\.(?:py|json|txt|md|sh|m|c|h))\"|"
    r"'(tools[/\\\\][^']+\.(?:py|json|txt|md|sh|m|c|h))'")
# `try: import capstone ... except ImportError:` - an import the test is written
# to survive without. Those are never a missing repository file, and flagging
# them would make this check demand that CI install every optional package.
#
# Found by scanning lines rather than by a regex over the block: the obvious
# pattern for "an indented run of lines" is `(?:[ \t]+.*\n)+`, and when the
# `except` never arrives that grouping is exponential in the length of the run.
HANDLER = re.compile(r"\s*except\b.*\bImportError\b")


def guarded_imports(source):
    """The module names imported inside a `try`/`except ImportError` block."""
    lines = source.splitlines()
    names = set()
    for index, line in enumerate(lines):
        if line.strip() != "try:":
            continue
        base = len(line) - len(line.lstrip())
        body = []
        cursor = index + 1
        while cursor < len(lines):
            current = lines[cursor]
            if current.strip() and len(current) - len(current.lstrip()) <= base:
                break
            body.append(current)
            cursor += 1
        if cursor < len(lines) and HANDLER.match(lines[cursor]):
            names.update(IMPORT.findall("\n".join(body)))
    return names


def test_files():
    for directory, _, names in os.walk(TESTS):
        for name in sorted(names):
            if name.startswith("test_") and name.endswith(".py"):
                yield os.path.join(directory, name)


def tool_paths(source):
    """Every path a test builds with `os.path.join(REPO, "tools", ...)`."""
    found = set()
    for group in TOOLS_JOIN.findall(source):
        parts = [piece.strip().strip('"') for piece in group.split(",")]
        if not parts or parts[0] != "tools":
            continue
        found.add(os.path.join(ROOT, *[part for part in parts if part]))
    return found


def module_exists(directory, name):
    if os.path.isfile(os.path.join(directory, name + ".py")):
        return True
    return os.path.isfile(os.path.join(directory, name, "__init__.py"))


BUILTIN = ("os", "sys", "re", "json", "struct", "unittest")


def missing_modules(source, directories):
    """The names a test imports that none of `directories` can supply."""
    optional = guarded_imports(source)
    missing = []
    for name in set(IMPORT.findall(source)):
        if name in sys.stdlib_module_names or name in BUILTIN or name in optional:
            continue
        if not any(module_exists(directory, name) for directory in directories):
            missing.append(name)
    return sorted(missing)


class ImportTests(unittest.TestCase):
    def test_a_guarded_import_is_recognised(self):
        """The exemption is a regex; a silent mismatch would flag every optional."""
        source = (
            "try:\n"
            "    import capstone  # noqa: F401\n"
            "    HAVE_CAPSTONE = True\n"
            "except ImportError:  # the tests are written to run without it\n"
            "    HAVE_CAPSTONE = False\n"
            "\n"
            "import scan\n"
        )
        self.assertEqual(guarded_imports(source), {"capstone"})

    def test_every_tools_path_a_test_joins_exists(self):
        missing = []
        for path in test_files():
            with open(path, encoding="utf-8", errors="replace") as handle:
                source = handle.read()
            for joined in tool_paths(source):
                if not os.path.exists(joined):
                    missing.append((os.path.basename(path), joined))
        self.assertEqual(missing, [])

    def test_a_missing_module_is_still_caught(self):
        """The exemption must not swallow the case the check exists for."""
        directories = [os.path.join(ROOT, "tools", "adt")]
        if not os.path.isdir(directories[0]):
            raise unittest.SkipTest("the adt tools are not in this checkout")
        source = "import scan\nimport notatool\n"
        self.assertEqual(missing_modules(source, directories), ["notatool"])

    def test_every_module_a_test_imports_from_tools_is_present(self):
        missing = []
        for path in test_files():
            with open(path, encoding="utf-8", errors="replace") as handle:
                source = handle.read()
            directories = [joined for joined in tool_paths(source)
                           if os.path.isdir(joined)]
            if not directories:
                continue
            for name in missing_modules(source, directories):
                missing.append((os.path.basename(path), name))
        self.assertEqual(missing, [])

    def test_every_tools_path_a_test_opens_exists(self):
        missing = []
        for path in test_files():
            with open(path, encoding="utf-8", errors="replace") as handle:
                source = handle.read()
            for pair in PATH_LITERAL.findall(source):
                relative = pair[0] or pair[1]
                absolute = os.path.join(ROOT, relative.replace("\\", os.sep).replace("/", os.sep))
                if not os.path.exists(absolute):
                    missing.append((os.path.basename(path), relative))
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
