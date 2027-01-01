#!/usr/bin/env python3
"""Run the repository's test suite on a CI runner.

Many tests compile a small C or Objective-C harness with clang, swizzle the
macOS SDK, or need bash; those cannot run on a Windows runner. Everything else
is plain Python and is expected to pass. This runner discovers the test_*.py
files, skips the ones that need a macOS toolchain, and runs the rest with UTF-8
mode so source files with non-ASCII text decode the same way as on macOS.

On a macOS runner pass --all: nothing is skipped and every harness runs.

usage: run_windows_tests.py [--list] [--all] [--timeout SECONDS]
"""
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
TESTS = ROOT / "tests"
TOOLCHAIN = re.compile(
    r"""\[\s*["'](?:cc|clang|clang\+\+|xcrun|xcodebuild|otool|lipo|"""
    r"""codesign|ldid|swiftc|bash|make)["']""")
SKIP_SOURCE = re.compile(
    r"^\s*import fcntl\b|\bgen_support_matrix\b|"
    r"^\s*(?:from\s+offset_harness\s+import|import\s+offset_harness\b)",
    re.M)


def test_files():
    for path in sorted(TESTS.rglob("test_*.py")):
        if path.name == "offset_harness.py":
            continue
        yield path


def skipped(path):
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "unreadable"
    if TOOLCHAIN.search(source):
        return "macOS toolchain"
    if SKIP_SOURCE.search(source):
        return "compiled allowlist or POSIX-only"
    return None


def main():
    argv = sys.argv[1:]
    only_list = "--list" in argv
    run_all = "--all" in argv
    timeout = 120
    if "--timeout" in argv:
        timeout = int(argv[argv.index("--timeout") + 1])
    env = dict(os.environ, PYTHONUTF8="1")
    platform = "macOS" if sys.platform == "darwin" else (
        "Windows" if os.name == "nt" else sys.platform)
    failed = []
    ran = 0
    skipped_files = []
    for path in test_files():
        reason = None if run_all else skipped(path)
        if reason:
            skipped_files.append((path, reason))
            continue
        rel = path.relative_to(ROOT)
        if only_list:
            print(f"run  {rel}")
            continue
        ran += 1
        try:
            result = subprocess.run([sys.executable, str(path)], cwd=ROOT,
                                    env=env, capture_output=True, text=True,
                                    timeout=timeout)
        except subprocess.TimeoutExpired:
            failed.append((rel, f"timed out after {timeout}s", ""))
            print(f"FAIL {rel} (timeout)")
            continue
        if result.returncode != 0:
            failed.append((rel, result.stdout, result.stderr))
            print(f"FAIL {rel}")
        else:
            print(f"ok   {rel}")

    for path, reason in skipped_files:
        print(f"skip {path.relative_to(ROOT)} ({reason})")
    if only_list:
        return 0
    if failed:
        print(f"\n{len(failed)} of {ran} test files failed on {platform}\n")
        for rel, out, err in failed:
            print(f"===== {rel}")
            if out:
                print(out[-4000:])
            if err:
                print(err[-4000:])
        return 1
    if skipped_files:
        print(f"\n{ran} test files passed on {platform}; "
              f"{len(skipped_files)} need a macOS toolchain")
    else:
        print(f"\n{ran} test files passed on {platform}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
