#!/usr/bin/env python3
"""Tests for tools/panic/map.py -- naming a panic's addresses in a kernelcache.

A panic log gives runtime addresses; the kernelcache the phone booted has static
ones. The difference is the slide, and everything after that is bookkeeping that
is easy to get subtly wrong: iOS 26+ ships the kernel as `MH_FILESET`, so a
segment's `fileoff` is absolute within the outer file, the image name is an
`lc_str` relative to the command rather than to the file, and the image that
owns an address has to be found before a byte can be read.

These tests build a two-image fileset of their own, so they do not need a real
kernelcache and do not depend on any device build.
"""

import json
import os
import struct
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "tools", "panic"))

import map as panmap  # noqa: E402

try:
    import capstone  # noqa: F401
    HAVE_CAPSTONE = True
except ImportError:  # the reader's binary layout is testable without it
    HAVE_CAPSTONE = False

needs_capstone = unittest.skipUnless(HAVE_CAPSTONE, "capstone is not installed")

MH_MAGIC_64 = 0xFEEDFACF
MH_FILESET = 12
LC_SEGMENT_64 = 0x19
LC_FILESET_ENTRY = 0x80000035

RET = 0xD65F03C0
PACIBSP = 0xD503237F
NOP = 0xD503201F


def adrp(rd, page_delta):
    """`adrp rd, page_delta * 4096` from an instruction on the page it targets."""
    immlo = page_delta & 0x3
    immhi = page_delta >> 2
    return 0x90000000 | (immlo << 29) | (immhi << 5) | rd


def add_imm(rd, rn, imm):
    return 0x91000000 | (imm << 10) | (rn << 5) | rd


def words(*values):
    return b"".join(struct.pack("<I", value) for value in values)


def mach_header(ncmds, filetype=MH_FILESET):
    return struct.pack("<IiiIIIII", MH_MAGIC_64, 0x0100000C, 0, filetype, ncmds, 0, 0, 0)


def segment(name, vmaddr, vmsize, fileoff, filesize, initprot):
    header = struct.pack("<II", LC_SEGMENT_64, 72)
    body = name.encode("ascii").ljust(16, b"\x00")
    body += struct.pack("<QQQQ", vmaddr, vmsize, fileoff, filesize)
    body += struct.pack("<iiII", 7, initprot, 0, 0)
    return header + body


class Image:
    """One fileset member: a header, its own segments, and where its bytes live."""

    def __init__(self, name, vmaddr, code, data=b"", data_vmaddr=None, initprot=5):
        self.name = name
        self.vmaddr = vmaddr
        self.code = code
        self.data = data
        self.data_vmaddr = data_vmaddr if data_vmaddr is not None else vmaddr + 0x1000
        self.initprot = initprot
        self.fileoff = 0

    def build(self, at):
        self.fileoff = at
        segments = 1 + (1 if self.data else 0)
        header = mach_header(segments, filetype=0x0B)  # MH_KEXT_BUNDLE
        code_off = at + 32 + 72 * segments
        table = segment("__TEXT", self.vmaddr, 0x1000, code_off, len(self.code), self.initprot)
        blob = header + table
        if self.data:
            data_off = code_off + len(self.code)
            blob += segment("__DATA", self.data_vmaddr, 0x1000, data_off, len(self.data), 3)
        else:
            data_off = code_off + len(self.code)
        body = bytearray(code_off - at)
        body[:len(blob)] = blob
        body += self.code
        body += self.data
        return bytes(body)


def fileset(images):
    """An MH_FILESET whose members follow the command list."""
    count = len(images)
    commands_size = 0
    for image in images:
        commands_size += 32 + len(image.name) + 1
    at = 32 + commands_size
    bodies = []
    commands = b""
    for image in images:
        body = image.build(at)
        name_offset = 32
        command = struct.pack("<IIQQII", LC_FILESET_ENTRY, 32 + len(image.name) + 1,
                              image.vmaddr, image.fileoff, name_offset, 0)
        commands += command + image.name.encode("ascii") + b"\x00"
        bodies.append(body)
        at += len(body)
    assert len(commands) == commands_size, (len(commands), commands_size)
    return mach_header(count) + commands + b"".join(bodies)


FIRST = 0xFFFFFFF007000000
SECOND = 0xFFFFFFF007400000

# __TEXT of the first image:
#   0x00 pacibsp
#   0x04 adrp x0, 0x1000        -> the string lives on the next page
#   0x08 add  x0, x0, #0x10
#   0x0c nop
#   0x10 ret
CODE_A = words(PACIBSP, adrp(0, 1), add_imm(0, 0, 0x10), NOP, RET)
STRING = b"kernel panic @%s:%d\x00"
STRING_AT = FIRST + 0x1010

# The second image is a `ret` followed by a nop, so a lookup that lands in the
# wrong image, or a backward walk that runs past a return, is obvious.
CODE_B = words(RET, NOP)


class Fixture(unittest.TestCase):
    def setUp(self):
        self.images = [Image("com.apple.kernel", FIRST, CODE_A, data=b"\x00" * 0x10 + STRING),
                       Image("com.apple.iokit", SECOND, CODE_B)]
        self.directory = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.directory.name, "kernelcache.release.iphone13")
        with open(self.path, "wb") as handle:
            handle.write(fileset(self.images))
        self.cache = panmap.KernelCache(self.path)

    def tearDown(self):
        self.directory.cleanup()


class LayoutTests(Fixture):
    def test_both_images_are_listed(self):
        names = [image["name"] for image in self.cache.images]
        self.assertEqual(names, ["com.apple.kernel", "com.apple.iokit"])

    def test_segment_table_survives_the_absolute_file_offset(self):
        _, segment = self.cache.locate(FIRST)
        self.assertEqual(segment["name"], "__TEXT")
        self.assertTrue(segment["executable"])
        self.assertEqual(segment["vmaddr"], FIRST)

    def test_data_segment_is_not_executable(self):
        _, segment = self.cache.locate(FIRST + 0x1000)
        self.assertEqual(segment["name"], "__DATA")
        self.assertFalse(segment["executable"])
        self.assertEqual(segment["initprot"], 3)

    def test_address_in_the_second_image_resolves_to_it(self):
        name, _ = self.cache.locate(SECOND)
        self.assertEqual(name, "com.apple.iokit")

    def test_gap_and_low_addresses_resolve_to_nothing(self):
        self.assertEqual(self.cache.locate(FIRST + 0x800000), (None, None))
        self.assertEqual(self.cache.locate(0x1000), (None, None))

    def test_reading_past_the_segment_is_clamped(self):
        # vmsize is a page but only the code exists on disk, so the bytes past
        # the file image must come back short rather than run into the next
        # image's data.
        got = self.cache.read(FIRST + 0x12, 0x10)
        self.assertEqual(len(got), 2)

    def test_reading_the_string_segment_through_the_kernel(self):
        got = self.cache.read(STRING_AT, len(STRING))
        self.assertEqual(got, STRING)

    def test_unmapped_address_raises(self):
        with self.assertRaises(KeyError):
            self.cache.read(FIRST + 0x800000, 4)


@needs_capstone
class DisassemblyTests(Fixture):
    def test_addresses_are_static_and_the_word_is_the_faulting_one(self):
        insns = self.cache.disasm(FIRST + 0x10, count=1)
        self.assertEqual(len(insns), 1)
        self.assertEqual(insns[0].address, FIRST + 0x10)
        self.assertEqual(insns[0].mnemonic, "ret")

    def test_leading_instructions_are_included(self):
        insns = self.cache.disasm(FIRST + 0x0C, count=1, before=3)
        self.assertEqual([insn.mnemonic for insn in insns],
                         ["pacibsp", "adrp", "add", "nop"])

    def test_function_start_is_the_prologue_of_the_enclosing_function(self):
        self.assertEqual(self.cache.function_start(FIRST + 0x10), FIRST)
        self.assertEqual(self.cache.function_start(FIRST + 0x00), FIRST)

    def test_function_start_stops_just_after_a_return(self):
        # The instruction after a `ret` belongs to the next function and is that
        # function's first instruction, so the walk must not go past it.
        self.assertEqual(self.cache.function_start(SECOND + 0x04), SECOND + 0x04)

    def test_strings_in_names_the_function(self):
        # The pair is reported at the `add`, which is where the address becomes
        # a string pointer; the `adrp` alone is only a page.
        found = self.cache.strings_in(FIRST, count=8)
        self.assertEqual(found, [(FIRST + 0x08, "kernel panic @%s:%d")])


class SlideTests(unittest.TestCase):
    def write(self, text):
        handle = tempfile.NamedTemporaryFile("w", suffix=".ips", delete=False,
                                             encoding="utf-8")
        with handle:
            handle.write(text)
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_slide_comes_out_of_the_panic_body(self):
        body = "KernelCache slide: 0x0000000033fd4000\npanic: nope\n"
        path = self.write('{"bug_type": "210"}\n' + json.dumps({"panicString": body}))
        self.assertEqual(panmap.slide_from_panic(path), 0x33FD4000)

    def test_a_log_without_the_line_is_an_error(self):
        path = self.write('{"bug_type": "210"}\n' + json.dumps({"panicString": "x\n"}))
        with self.assertRaises(SystemExit):
            panmap.slide_from_panic(path)


class RejectionTests(unittest.TestCase):
    def check(self, blob):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "bogus")
            with open(path, "wb") as handle:
                handle.write(blob)
            with self.assertRaises(SystemExit) as caught:
                panmap.KernelCache(path)
            return str(caught.exception)

    def test_not_a_mach_o(self):
        self.assertIn("not a Mach-O", self.check(b"\x00" * 64))

    def test_a_single_image_kernel_is_not_a_fileset(self):
        message = self.check(mach_header(0, filetype=2))
        self.assertIn("not an MH_FILESET", message)

    def test_a_fileset_with_no_members_is_rejected(self):
        self.assertIn("no LC_FILESET_ENTRY", self.check(mach_header(0)))


class CommandLineTests(Fixture):
    def run_main(self, argv):
        import contextlib
        import io

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = panmap.main(argv)
        return code, out.getvalue()

    def test_slide_can_come_from_the_flag(self):
        if not HAVE_CAPSTONE:
            self.skipTest("capstone is not installed")
        code, out = self.run_main(["--kernelcache", self.path, "--slide", "0x1000",
                                   hex(FIRST + 0x1000 + 0x1000)])
        self.assertEqual(code, 0)
        self.assertIn("com.apple.kernel/__DATA", out)

    def test_an_address_needs_a_slide(self):
        with self.assertRaises(SystemExit):
            self.run_main(["--kernelcache", self.path, hex(FIRST)])

    def test_naming_a_runtime_address_applies_the_slide(self):
        if not HAVE_CAPSTONE:
            self.skipTest("capstone is not installed")
        code, out = self.run_main(["--kernelcache", self.path, "--slide", "0x1000",
                                   "--strings", hex(FIRST + 0x04 + 0x1000)])
        self.assertEqual(code, 0)
        self.assertIn("2 images, slide 0x1000", out)
        self.assertIn("com.apple.kernel/__TEXT", out)
        self.assertIn("kernel panic @%s:%d", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
