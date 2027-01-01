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


class ImportTests(unittest.TestCase):
    def test_every_tools_path_a_test_joins_exists(self):
        missing = []
        for path in test_files():
            with open(path, encoding="utf-8", errors="replace") as handle:
                source = handle.read()
            for joined in tool_paths(source):
                if not os.path.exists(joined):
                    missing.append((os.path.basename(path), joined))
        self.assertEqual(missing, [])

    def test_every_module_a_test_imports_from_tools_is_present(self):
        missing = []
        for path in test_files():
            with open(path, encoding="utf-8", errors="replace") as handle:
                source = handle.read()
            directories = [joined for joined in tool_paths(source)
                           if os.path.isdir(joined)]
            if not directories:
                continue
            for name in set(IMPORT.findall(source)):
                if name in sys.stdlib_module_names:
                    continue
                if name in ("os", "sys", "re", "json", "struct", "unittest"):
                    continue
                if not any(module_exists(directory, name) for directory in directories):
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
