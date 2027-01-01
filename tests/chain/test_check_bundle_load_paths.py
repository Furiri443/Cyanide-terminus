#!/usr/bin/env python3
"""Tests for tools/chain/check_bundle_load_paths.py.

Everything is synthetic Mach-O bytes, because the question is about the graph and
not about the app: which load commands exist, what `@loader_path` and
`@executable_path` expand to for the image that wrote them, and which images the
app is going to load at all.

The case that matters is the one a device found:

    Library not loaded: @loader_path/libjailbreak.dylib
    Reason: tried: '.../Terminus.framework/libjailbreak.dylib' (no such file)

which is `Frameworks/Terminus.framework/Terminus` asking for a copy that lives one
directory up, at the bundle root.
"""

import os
import struct
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHAIN = os.path.join(REPO, "tools", "chain")
if CHAIN not in sys.path:
    sys.path.insert(0, CHAIN)

import check_bundle_load_paths as checker  # noqa: E402

LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_RPATH = 0x1C | 0x80000000


def pad8(value):
    return value + b"\x00" * (-len(value) % 8)


def dylib_command(cmd, name):
    raw = name.encode("utf-8") + b"\x00"
    size = 24 + len(raw)
    size += -size % 8
    return struct.pack("<IIIIII", cmd, size, 24, 0, 0, 0) + raw.ljust(size - 24, b"\x00")


def rpath_command(path):
    raw = path.encode("utf-8") + b"\x00"
    size = 12 + len(raw)
    size += -size % 8
    return struct.pack("<III", LC_RPATH, size, 12) + raw.ljust(size - 12, b"\x00")


def macho(loads=(), rpaths=(), ident=None):
    """A one-architecture 64-bit Mach-O with just the commands asked for."""
    commands = b""
    count = 0
    if ident:
        commands += dylib_command(LC_ID_DYLIB, ident)
        count += 1
    for name in loads:
        commands += dylib_command(LC_LOAD_DYLIB, name)
        count += 1
    for path in rpaths:
        commands += rpath_command(path)
        count += 1
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 6,
                         count, len(commands), 0, 0)
    return header + commands


def fat(slices):
    """A universal binary wrapping the given thin images."""
    header = struct.pack(">II", 0xCAFEBABE, len(slices))
    entries = b""
    offset = 8 + 20 * len(slices)
    body = b""
    for blob in slices:
        entries += struct.pack(">IIIII", 0x0100000C, 0, offset, len(blob), 12)
        padded = blob + b"\x00" * (-len(blob) % 16)
        body += padded
        offset += len(padded)
    return header + entries + body


class ExpansionTests(unittest.TestCase):
    def test_loader_path_is_the_directory_of_the_image(self):
        self.assertEqual(
            checker.expand("@loader_path/libjailbreak.dylib",
                           "Frameworks/Terminus.framework/Terminus"),
            "Frameworks/Terminus.framework/libjailbreak.dylib")

    def test_executable_path_is_the_bundle_root(self):
        self.assertEqual(
            checker.expand("@executable_path/libjailbreak.dylib",
                           "Frameworks/Terminus.framework/Terminus"),
            "libjailbreak.dylib")

    def test_loader_path_of_the_main_executable_is_the_bundle_root(self):
        self.assertEqual(checker.expand("@loader_path/libjailbreak.dylib", "Dopamine"),
                         "libjailbreak.dylib")

    def test_a_system_path_has_no_expansion(self):
        self.assertIsNone(checker.expand("/usr/lib/libz.1.dylib", "Dopamine"))


class GraphTests(unittest.TestCase):
    def test_loader_path_reference_from_a_framework_is_missing(self):
        bundle = {
            "Dopamine": macho(loads=["@rpath/Terminus.framework/Terminus"],
                              rpaths=["@executable_path/Frameworks"]),
            "Frameworks/Terminus.framework/Terminus":
                macho(loads=["@loader_path/libjailbreak.dylib"]),
            "libjailbreak.dylib": macho(ident="@loader_path/libjailbreak.dylib"),
        }
        problems, _, _ = checker.scan(bundle, checker.bootstrap_rpaths(bundle))
        self.assertEqual(len(problems), 1)
        image, value, tried = problems[0]
        self.assertEqual(image, "Frameworks/Terminus.framework/Terminus")
        self.assertEqual(value, "@loader_path/libjailbreak.dylib")
        self.assertEqual(tried, ["Frameworks/Terminus.framework/libjailbreak.dylib"])

    def test_the_same_reference_is_fine_when_the_copy_is_beside_it(self):
        bundle = {
            "Frameworks/Terminus.framework/Terminus":
                macho(loads=["@loader_path/libjailbreak.dylib"]),
            "Frameworks/Terminus.framework/libjailbreak.dylib":
                macho(ident="@loader_path/libjailbreak.dylib"),
        }
        problems, resolved, _ = checker.scan(bundle)
        self.assertEqual(problems, [])
        self.assertEqual(resolved[0][2], "Frameworks/Terminus.framework/libjailbreak.dylib")

    def test_executable_path_reference_from_a_framework_resolves_to_the_root_copy(self):
        bundle = {
            "Frameworks/Terminus.framework/Terminus":
                macho(loads=["@executable_path/libjailbreak.dylib"]),
            "libjailbreak.dylib": macho(ident="@loader_path/libjailbreak.dylib"),
        }
        problems, resolved, _ = checker.scan(bundle)
        self.assertEqual(problems, [])
        self.assertEqual(resolved[0][2], "libjailbreak.dylib")

    def test_system_libraries_are_not_judged(self):
        bundle = {"Frameworks/Terminus.framework/Terminus":
                  macho(loads=["/usr/lib/libz.1.dylib",
                               "/System/Library/Frameworks/Foundation.framework/Foundation"])}
        problems, resolved, _ = checker.scan(bundle)
        self.assertEqual(problems, [])
        self.assertEqual(resolved, [])

    def test_an_unreachable_nested_copy_is_not_judged(self):
        # Every framework here points at the app root, so the copies embedded
        # inside them are never loaded - and their own load commands are
        # therefore nobody's problem.
        bundle = {
            "Frameworks/Terminus.framework/Terminus":
                macho(loads=["@executable_path/libjailbreak.dylib"]),
            "Frameworks/Terminus.framework/Frameworks/libjailbreak.dylib":
                macho(loads=["@loader_path/libchoma.dylib"],
                      ident="@loader_path/libjailbreak.dylib"),
            "libjailbreak.dylib": macho(ident="@loader_path/libjailbreak.dylib"),
        }
        problems, _, visited = checker.scan(bundle)
        self.assertEqual(problems, [])
        self.assertIn("Frameworks/Terminus.framework/Terminus", visited)
        self.assertNotIn("Frameworks/Terminus.framework/Frameworks/libjailbreak.dylib",
                         visited)


class RootsTests(unittest.TestCase):
    def test_the_main_executable_and_every_framework_are_roots(self):
        found = checker.roots({
            "Dopamine": b"",
            "Frameworks/Terminus.framework/Terminus": b"",
            "Frameworks/SPTMBypass.framework/SPTMBypass": b"",
            "Frameworks/SPTMBypass.framework/Info.plist": b"",
            "libjailbreak.dylib": b"",
        })
        self.assertEqual(found, ["Dopamine",
                                 "Frameworks/Terminus.framework/Terminus",
                                 "Frameworks/SPTMBypass.framework/SPTMBypass"])

    def test_a_framework_is_not_a_root_for_another_targets_binary(self):
        # `Frameworks/X.framework/Helpers/Y` is not the framework's own image.
        found = checker.roots({"Frameworks/X.framework/Helpers/Y": b""})
        self.assertEqual(found, [])


class ParsingTests(unittest.TestCase):
    def test_rpath_is_expanded_before_the_check(self):
        bundle = {
            "Dopamine": macho(loads=["@rpath/Titan.framework/Titan"],
                              rpaths=["@executable_path/Frameworks"]),
            "Frameworks/Titan.framework/Titan": macho(loads=["@executable_path/libjailbreak.dylib"]),
            "libjailbreak.dylib": macho(ident="@loader_path/libjailbreak.dylib"),
        }
        problems, resolved, _ = checker.scan(bundle, checker.bootstrap_rpaths(bundle))
        self.assertEqual(problems, [])
        self.assertEqual(resolved[0][2], "Frameworks/Titan.framework/Titan")

    def test_an_rpath_that_matches_nothing_is_reported_with_its_candidates(self):
        bundle = {"Dopamine": macho(loads=["@rpath/Nope.framework/Nope"],
                                    rpaths=["@executable_path/Frameworks"])}
        problems, _, _ = checker.scan(bundle, checker.bootstrap_rpaths(bundle))
        self.assertEqual(problems[0][2], ["Frameworks/Nope.framework/Nope"])

    def test_every_slice_of_a_fat_binary_is_read(self):
        blob = fat([macho(loads=["@executable_path/a.dylib"]),
                    macho(loads=["@loader_path/b.dylib"])])
        record = checker.image_record(blob)
        self.assertEqual(record["loads"], ["@executable_path/a.dylib",
                                           "@loader_path/b.dylib"])

    def test_install_name_is_recorded_and_not_treated_as_a_dependency(self):
        record = checker.image_record(macho(loads=["@executable_path/x.dylib"],
                                            ident="@rpath/libjailbreak.dylib"))
        self.assertEqual(record["id"], "@rpath/libjailbreak.dylib")
        self.assertEqual(record["loads"], ["@executable_path/x.dylib"])

    def test_truncated_bytes_do_not_raise(self):
        self.assertEqual(checker.image_record(b"\xcf\xfa\xed\xfe")["loads"], [])
        self.assertEqual(list(checker.thin_slices(b"\xcf\xfa\xed\xfe")), [])


if __name__ == "__main__":
    unittest.main()
