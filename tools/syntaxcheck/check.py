#!/usr/bin/env python3
"""Compiler-free syntax check for the SPTM chain sources.

The two pieces of this chain that no CI runner in this repository can build are
the Dopamine module (`Dopamine/Application/Dopamine/Exploits/SPTMBypass/`) and
the Termius seam (`Cyanide/kexploit/terminus_dopamine.c`). The module needs the
iOS SDK, libjailbreak and IOKit; the seam only compiles when libjailbreak is in
the include path. Neither is part of this app's build.

This check parses them instead, against the deliberately minimal declaration
set in `tools/syntaxcheck/stubs`, with every system include replaced
(`-nostdinc`). It catches what a typo review misses: syntax errors, undeclared
identifiers, wrong argument and field types, bad struct members, unclosed
blocks. It does not emit code and does not replace a real build.

The stub declarations are a second risk in their own right: `gPrimitives`,
`gSystemInfo` and the `kconstant`/`ksymbol`/`koffsetof` macros are written here
by hand, so a stub that disagrees with the fork's own headers would let a real
mismatch through. When the Dopamine checkout is present the module sources are
therefore parsed **a second time against libjailbreak's real headers**
(`BaseBin/libjailbreak/src/*.h`), copied into a temporary overlay. Only `util.h`
is short-circuited there: the real one pulls jbclient -> jbroot -> signatures ->
ChOma -> the whole Mach-O SDK for the sake of one prototype, and the overlay
keeps that prototype verbatim instead.

Usage:
    python tools/syntaxcheck/check.py                    # seam only
    python tools/syntaxcheck/check.py --module DIR       # seam + module sources
    python tools/syntaxcheck/check.py --verbose          # also print warnings
    python tools/syntaxcheck/check.py --no-real-headers   # stubs only
    python tools/syntaxcheck/check.py path/to/file.c ... # add a file

On a machine with clang (macOS runners, any Linux with clang) it shells out to
`clang -fsyntax-only`. Otherwise it uses libclang through the `clang` Python
package (`python -m pip install libclang`), which ships a self-contained
libclang.dll for Windows.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
STUBS = os.path.join(HERE, "stubs")

SEAM = os.path.join(REPO, "Cyanide", "kexploit", "terminus_dopamine.c")
CHAIN_BACKEND = os.path.join(REPO, "Cyanide", "kexploit", "terminus_chain_backend.m")
CHAIN_INCLUDES = (
    os.path.join(REPO, "Cyanide", "kexploit"),
    os.path.join(REPO, "Cyanide", "terminus", "sources", "krw"),
    os.path.join(REPO, "Cyanide", "terminus", "sources", "kaslr"),
    os.path.join(REPO, "Cyanide", "terminus", "third_party", "libgrabkernel2", "include"),
)
MODULE_SOURCES = ("gfx_g13.c", "sptm_bypass.c")
MODULE_DEFAULT = os.path.join(
    os.path.dirname(REPO), "Dopamine", "Application", "Dopamine", "Exploits", "SPTMBypass")

COMMON_ARGS = [
    "-std=gnu17",
    "-fblocks",
    "-nostdinc",
    "-isystem", STUBS,
    "--target=arm64e-apple-ios17.0",
    "-ferror-limit=0",
]


def targets(args):
    """Return [(path, extra_include_dirs)].

    A source is included only if it exists, so the same command works in a
    checkout that has neither the Dopamine tree nor a built product.
    """
    found = []
    if os.path.exists(SEAM):
        found.append((SEAM, []))
    if os.path.exists(CHAIN_BACKEND):
        found.append((CHAIN_BACKEND, list(CHAIN_INCLUDES)))

    module_dir = args.module or (MODULE_DEFAULT if os.path.isdir(MODULE_DEFAULT) else None)
    if module_dir:
        if not os.path.isdir(module_dir):
            sys.exit(f"module directory not found: {module_dir}")
        for name in MODULE_SOURCES:
            path = os.path.join(module_dir, name)
            if not os.path.exists(path):
                sys.exit(f"module source not found: {path}")
            found.append((path, [module_dir]))

    for extra in args.files:
        path = os.path.abspath(extra)
        if not os.path.exists(path):
            sys.exit(f"source not found: {path}")
        found.append((path, []))

    return found


# The module uses exactly one thing from libjailbreak's util.h. The real header
# reaches jbclient_xpc.h -> jbroot.h -> signatures.h -> ChOma -> <mach-o/...>,
# which is a large slice of the SDK to reproduce for a prototype the overlay can
# carry verbatim (BaseBin/libjailbreak/src/util.h:25).
UTIL_H_OVERLAY = """\
#ifndef OVERLAY_UTIL_H
#define OVERLAY_UTIL_H
#include <stdint.h>
uint64_t proc_self(void);
void jbinfo_initialize_boot_constants(void);
#endif
"""


def libjailbreak_headers(module_dir):
    """The fork's own libjailbreak headers, if this checkout has the Dopamine tree."""
    path = os.path.abspath(module_dir)
    for _ in range(6):
        path = os.path.dirname(path)
        if not path or path == os.path.dirname(path):
            break
        candidate = os.path.join(path, "BaseBin", "libjailbreak", "src")
        if os.path.isdir(candidate):
            return candidate
    return None


def real_header_overlay(source_dir):
    """Copy libjailbreak's headers into a temp overlay with util.h short-circuited.

    Returns the overlay directory, or None if it could not be built. The caller
    removes it.
    """
    overlay = tempfile.mkdtemp(prefix="syntaxcheck-libjailbreak-")
    real = os.path.join(overlay, "libjailbreak")
    os.makedirs(real)
    for name in sorted(os.listdir(source_dir)):
        if name.endswith(".h"):
            shutil.copyfile(os.path.join(source_dir, name), os.path.join(real, name))
    with open(os.path.join(real, "util.h"), "w", encoding="utf-8") as handle:
        handle.write(UTIL_H_OVERLAY)
    return overlay


def run_clang(path, includes, verbose):
    args = ["clang", "-fsyntax-only", "-Wall"] + COMMON_ARGS
    for include in includes:
        args += ["-I", include]
    args.append(path)
    result = subprocess.run(args, capture_output=True, text=True)
    output = (result.stderr or "") + (result.stdout or "")
    lines = [line for line in output.splitlines() if line.strip()]
    if not verbose:
        lines = [line for line in lines if ": warning:" not in line]
    return result.returncode, lines


def run_libclang(path, includes, verbose):
    try:
        from clang import cindex
    except ImportError:
        return None, ["libclang is not installed (python -m pip install libclang)"]

    args = list(COMMON_ARGS)
    for include in includes:
        args += ["-I", include]

    index = cindex.Index.create()
    tu = index.parse(path, args=args)
    lines = []
    errors = 0
    for diagnostic in tu.diagnostics:
        is_error = diagnostic.severity >= cindex.Diagnostic.Error
        if not is_error and not (verbose and diagnostic.severity == cindex.Diagnostic.Warning):
            continue
        if is_error:
            errors += 1
        location = diagnostic.location
        if location.file:
            where = f"{location.file.name}:{location.line}:{location.column}"
        else:
            where = "<unknown>"
        lines.append(f"{where}: {'error' if is_error else 'warning'}: {diagnostic.spelling}")
    return errors, lines


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--module", help="directory holding gfx_g13.c and sptm_bypass.c")
    parser.add_argument("--verbose", action="store_true", help="also report warnings")
    parser.add_argument("--no-real-headers", action="store_true",
                        help="skip the pass against the fork's real libjailbreak headers")
    parser.add_argument("files", nargs="*", help="extra .c files to check")
    args = parser.parse_args()

    sources = targets(args)
    if not sources:
        sys.exit("nothing to check")

    # The second pass needs to know which sources are the module and where the
    # fork's own headers are.
    module_dir = args.module or (MODULE_DEFAULT if os.path.isdir(MODULE_DEFAULT) else None)
    real_includes = []
    overlay = None
    if module_dir and not args.no_real_headers:
        real = libjailbreak_headers(module_dir)
        if real:
            overlay = real_header_overlay(real)
            real_includes = [overlay, real]
        else:
            # Not a failure: a runner with this repository alone cannot have the
            # fork. Say so, because a pass that quietly disappears is worse.
            print("note: no libjailbreak headers next to the module; stubs only")

    have_clang = shutil.which("clang") is not None
    if not have_clang:
        # Windows: make the pip-installed libclang importable without touching
        # the global site-packages.
        for candidate in (os.path.join(REPO, ".work", "py"),
                          os.path.join(os.path.dirname(REPO), ".work", "py"),
                          os.path.join(HERE, "py")):
            if os.path.isdir(candidate):
                sys.path.insert(0, candidate)

    def check(path, includes, label_suffix=""):
        if have_clang:
            errors, lines = run_clang(path, includes, args.verbose)
            if errors is None:
                errors = 0
        else:
            errors, lines = run_libclang(path, includes, args.verbose)
            if errors is None:
                print(f"== {os.path.basename(path)}: skipped, no compiler and no libclang")
                return 0
        label = os.path.relpath(path, REPO) if path.startswith(REPO) else path
        print(f"== {label}{label_suffix}: {len(lines)} diagnostic(s)")
        for line in lines:
            print("   " + line)
        return errors

    failed = 0
    try:
        for path, includes in sources:
            failed += check(path, includes)
            if real_includes and module_dir and path.startswith(os.path.abspath(module_dir)):
                failed += check(path, includes + real_includes,
                                " (against the fork's own libjailbreak headers)")
    finally:
        if overlay:
            shutil.rmtree(overlay, ignore_errors=True)

    print()
    if failed:
        print(f"FAILED: {failed} error(s)")
        return 1
    print(f"syntax check OK ({len(sources)} source(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
