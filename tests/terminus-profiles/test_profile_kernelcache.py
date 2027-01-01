"""A profile's addresses are checked against the ground it claims to stand on.

The profile that matters here is `iphone13,2-24a446.json`, the one the phone
that panicked runs: it is the only A14 24A446 row, it was written from the
kernelcache rather than run on hardware, and its addresses are what the exploit
turns into `scratch_base`, the trace ring, and the firmware descriptor bases.
A digit wrong in any of them is not a failed read - it is a write somewhere
else.

Two kinds of evidence, so two kinds of test:

  arithmetic  self-consistency over every profile in the tree. Always runs.

  kernelcache segment, digest and instruction checks against a kernelcache. The
              exact kc.bin is not in the repository, so the tests that need one
              build a small fileset of their own - which also means they check
              the checks, rather than checking that Apple's binary is unchanged.
"""

import json
import os
import struct
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "tools", "terminus"))

import validate_profile

A14 = os.path.join(validate_profile.PROFILES, "iphone13,2-24a446.json")

MH_MAGIC_64 = 0xFEEDFACF
MH_FILESET = 12
MH_KEXT_BUNDLE = 0x0B
LC_SEGMENT_64 = 0x19
LC_FILESET_ENTRY = 0x80000035

BASE = 0xFFFFFFF007000000
EXEC = 0xFFFFFFF009000000
DATA = 0xFFFFFFF00AC54000
DATA_SIZE = 0x250000
INFO = 0xFFFFFFF00B000000


def mach_header(ncmds, filetype):
    return struct.pack("<IiiIIIII", MH_MAGIC_64, 0x0100000C, 0, filetype,
                       ncmds, 0, 0, 0)


def segment_command(name, vmaddr, vmsize, fileoff, filesize, initprot):
    command = struct.pack("<II", LC_SEGMENT_64, 72)
    command += name.encode("ascii").ljust(16, b"\x00")
    command += struct.pack("<QQQQ", vmaddr, vmsize, fileoff, filesize)
    command += struct.pack("<iiII", 7, initprot, 0, 0)
    return command


class Member:
    """One fileset image: its segments, and the bytes each of them holds."""

    def __init__(self, name, segments):
        self.name = name
        self.segments = segments  # (name, vmaddr, vmsize, bytes, initprot)

    def build(self, at):
        count = len(self.segments)
        payload_at = at + 32 + 72 * count
        commands = b""
        payloads = b""
        for name, vmaddr, vmsize, payload, initprot in self.segments:
            commands += segment_command(name, vmaddr, vmsize,
                                        payload_at + len(payloads),
                                        len(payload), initprot)
            payloads += payload
        return mach_header(count, MH_KEXT_BUNDLE) + commands + payloads


def fileset(members):
    """An MH_FILESET whose members follow the command list.

    The members' bodies are laid out after the command list, and each
    `LC_FILESET_ENTRY` names its own offset into the file - which is the part of
    the format `tools/panic/map.py` has to get right, so it is spelled out here
    rather than shared with it.
    """
    commands_size = sum(32 + len(member.name) + 1 for member in members)
    at = 32 + commands_size
    commands = b""
    bodies = []
    for member in members:
        body = member.build(at)
        command = struct.pack("<IIQQII", LC_FILESET_ENTRY,
                              32 + len(member.name) + 1,
                              BASE, at, 32, 0)
        commands += command + member.name.encode("ascii") + b"\x00"
        bodies.append(body)
        at += len(body)
    return mach_header(len(members), MH_FILESET) + commands + b"".join(bodies)


def kernel_member(signature_word=0x9BA87EE9):
    """`com.apple.kernel` with the segments the profile checks look for.

    `image_size` in a profile ends where `__LINKINFO` starts, so that segment is
    present and empty on purpose: it is the boundary the size is measured to.
    `__DATA` is one large segment because the A14 row's own addresses - the bulk
    and host-stats bases, the trace ring, the scratch region - are all inside
    the kernel's data, and a fileset of three pages would report every one of
    them as unmapped for a reason that has nothing to do with the profile.
    """
    text = b"\x00" * 0x4000
    exec_ = struct.pack("<I", signature_word) + b"\x00" * 0x3FFC
    return Member("com.apple.kernel", [
        ("__TEXT", BASE, 0x4000, text, 1),
        ("__TEXT_EXEC", EXEC, 0x4000, exec_, 5),
        ("__DATA", DATA, DATA_SIZE, b"", 3),
        ("__LINKINFO", INFO, 0x4000, b"", 1),
    ])


class Workspace:
    """A temporary kernelcache plus the profile numbers that describe it."""

    def __init__(self, signature_word=0x9BA87EE9):
        self.blob = fileset([kernel_member(signature_word)])
        handle = tempfile.NamedTemporaryFile(suffix=".bin", delete=False)
        handle.write(self.blob)
        handle.close()
        self.path = handle.name
        self.cache = validate_profile.load_kernelcache(self.path)
        self.digest = validate_profile.file_sha256(self.path)
        self.profile = validate_profile.load(A14)
        self.profile["addresses"]["static_kernel_base"] = hex(BASE)
        self.profile["addresses"]["text_exec_base"] = hex(EXEC)
        self.profile["addresses"]["image_size"] = hex(INFO - BASE)
        self.profile["kernel_sha256"] = self.digest
        self.profile["evidence"]["host_stats_signature"] = hex(EXEC)

    def check(self, profile=None):
        return validate_profile.check_kernelcache(profile or self.profile,
                                                  self.cache, self.digest)

    def close(self):
        os.unlink(self.path)


class ArithmeticTests(unittest.TestCase):
    """What every profile says about itself, on every run."""

    def test_every_profile_is_self_consistent(self):
        problems = []
        for path in validate_profile.profile_paths():
            for problem in validate_profile.check_arithmetic(
                    validate_profile.load(path)):
                problems.append(f"{os.path.basename(path)}: {problem}")
        self.assertEqual(problems, [])

    def test_the_a14_24a446_row_is_covered_by_that_sweep(self):
        """The sweep is only worth anything if the row that matters is in it."""
        names = [os.path.basename(path)
                 for path in validate_profile.profile_paths()]
        self.assertIn("iphone13,2-24a446.json", names)

    def moved(self, field, delta):
        data = validate_profile.load(A14)
        data["addresses"][field] = hex(validate_profile.kernel_address(data, field)
                                       + delta)
        return validate_profile.check_arithmetic(data)

    def test_a_trace_ring_off_its_base_is_caught(self):
        problems = self.moved("trace_ring_base", 0x10)
        self.assertTrue(any("trace_ring_base" in problem for problem in problems),
                        problems)

    def test_a_trace_counter_off_its_base_is_caught(self):
        problems = self.moved("trace_ring_counter", 0x10)
        self.assertTrue(any("trace_ring_counter" in problem for problem in problems),
                        problems)

    def test_a_declared_scratch_size_must_end_at_the_counter(self):
        data = validate_profile.load(A14)
        data["addresses"]["scratch_size"] = hex(0x4000)  # the tail is 0x3000
        problems = validate_profile.check_arithmetic(data)
        self.assertTrue(any("scratch_base" in problem for problem in problems),
                        problems)

    def test_an_implied_scratch_size_is_what_is_left_over(self):
        """`trace-ring-tail` without a size cannot contradict itself.

        The A14 row declares no `scratch_size`, so the size is the gap to the
        trace counter and the identity holds by construction; what remains
        checkable is that the region is inside the graphics data, which the
        containment check below covers.
        """
        data = validate_profile.load(A14)
        data["addresses"].pop("scratch_size", None)
        self.assertEqual(validate_profile.check_arithmetic(data), [])

    def test_a_scratch_region_outside_the_graphics_data_is_caught(self):
        problems = self.moved("scratch_base", -DATA_SIZE)
        self.assertTrue(any("scratch" in problem for problem in problems),
                        problems)

    def test_a_plan_claimed_for_an_unplanned_subtype_is_caught(self):
        data = validate_profile.load(A14)
        data["hwx_cpu_subtype"] = 8
        data["terminus_plan"] = {"plan_supported": True}
        problems = validate_profile.check_arithmetic(data)
        self.assertTrue(any("carrier plan" in problem for problem in problems),
                        problems)

    def test_a_row_that_declares_no_plan_may_name_any_subtype(self):
        """The A12 rows say in `unsupported_reasons` why they have no plan."""
        data = validate_profile.load(A14)
        data["hwx_cpu_subtype"] = 1
        data["terminus_plan"] = {"plan_supported": False}
        self.assertEqual(validate_profile.check_arithmetic(data), [])


class NumberTests(unittest.TestCase):
    """Profile values are prose with numbers in them."""

    def test_an_annotated_address_is_read_by_its_leading_number(self):
        self.assertEqual(validate_profile.as_int(
            "0xfffffe0008c498f4 (bf0318f8: STUR XZR, [X29,#-0x80])"),
            0xFFFFFE0008C498F4)

    def test_a_range_names_both_of_its_ends(self):
        self.assertEqual(validate_profile.numbers_in(
            "0xfffffff00b4bb520-0xfffffff00b4be520"),
            [0xFFFFFFF00B4BB520, 0xFFFFFFF00B4BE520])

    def test_a_zero_means_the_profile_does_not_have_the_number(self):
        self.assertEqual(validate_profile.as_int(
            "0x0 (live-resolved at runtime via kernel_layout)"), 0)

    def test_a_value_that_names_no_address_is_reported(self):
        data = validate_profile.load(A14)
        data["addresses"]["scratch_base"] = "0xg123"
        problems = validate_profile.check_arithmetic(data)
        self.assertTrue(any("names no address" in problem for problem in problems),
                        problems)


class KernelcacheTests(unittest.TestCase):
    """The numbers against a kernelcache: segments, digest, instruction."""

    def setUp(self):
        self.workspace = Workspace()

    def tearDown(self):
        self.workspace.close()

    def test_the_described_kernel_passes(self):
        self.assertEqual(self.workspace.check(), [])

    def test_a_different_kernel_is_not_accepted(self):
        profile = json.loads(json.dumps(self.workspace.profile))
        profile["kernel_sha256"] = "0" * 64
        problems = self.workspace.check(profile)
        self.assertTrue(any("kernel_sha256" in problem for problem in problems),
                        problems)

    def test_a_base_that_is_not_the_text_segment_is_caught(self):
        profile = self.workspace.profile
        profile["addresses"]["static_kernel_base"] = hex(BASE + 0x1000)
        problems = self.workspace.check()
        self.assertTrue(any("static_kernel_base" in problem for problem in problems),
                        problems)

    def test_a_text_exec_that_does_not_start_an_executable_segment_is_caught(self):
        profile = self.workspace.profile
        profile["addresses"]["text_exec_base"] = hex(EXEC + 0x1000)
        problems = self.workspace.check()
        self.assertTrue(any("text_exec_base" in problem for problem in problems),
                        problems)

    def test_an_image_size_that_does_not_cut_at_a_segment_is_caught(self):
        profile = self.workspace.profile
        profile["addresses"]["image_size"] = hex(INFO - BASE + 0x1000)
        problems = self.workspace.check()
        self.assertTrue(any("image_size" in problem for problem in problems),
                        problems)

    def test_an_address_outside_every_segment_is_caught(self):
        profile = self.workspace.profile
        profile["addresses"]["scratch_base"] = hex(0xFFFFFFF00BA00000)
        problems = self.workspace.check()
        self.assertTrue(any("scratch_base" in problem for problem in problems),
                        problems)

    def test_the_host_stats_variant_is_the_instruction_in_the_kernel(self):
        self.assertEqual(self.workspace.check(), [])

    def test_a_variant_the_kernel_does_not_hold_is_caught(self):
        workspace = Workspace(signature_word=0xD503201F)  # nop
        try:
            problems = workspace.check()
            self.assertTrue(any("umull" in problem for problem in problems),
                            problems)
        finally:
            workspace.close()

    def test_a_smull_profile_against_a_umull_idiom_is_caught(self):
        profile = json.loads(json.dumps(self.workspace.profile))
        profile["evidence"]["host_stats_variant"] = "smull"
        problems = self.workspace.check(profile)
        self.assertTrue(any("smull" in problem for problem in problems),
                        problems)


if __name__ == "__main__":
    unittest.main()
