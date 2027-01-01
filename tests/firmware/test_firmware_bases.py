#!/usr/bin/env python3
"""Tests for tools/firmware/bases.py and the segment decoding it relies on.

The numbers this tool prints are pasted into the kernel-exploit seam as
`staticSptmBase` / `staticTxmBase`, so the rule that produces them has to match
ChOma's `macho_get_base_address()` exactly: lowest segment vmaddr, with
`__PAGEZERO` and the `__PRELINK*` / `__PLK*` segments ignored. Getting that rule
wrong shifts txmSlide by the difference and the trust-cache upload then writes
to an address that is merely plausible.

Everything here is synthetic -- the real images are IPSW members -- but a
synthetic Mach-O exercises exactly the load-command walk that the real one does.
"""

import os
import struct
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for sub in ("sptm", "firmware"):
    path = os.path.join(REPO, "tools", sub)
    if path not in sys.path:
        sys.path.insert(0, path)

import analyze  # noqa: E402
import bases  # noqa: E402

LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C


def macho(segments, uuid=None):
    """A minimal 64-bit Mach-O with the given (name, vmaddr, vmsize) segments."""
    cmds = b""
    count = 0
    for segname, vmaddr, vmsize in segments:
        cmds += struct.pack("<II16sQQQQiiII", LC_SEGMENT_64, 72, segname.encode(),
                            vmaddr, vmsize, 0, 0, 7, 7, 0, 0)
        count += 1
    if uuid:
        cmds += struct.pack("<II16s", LC_UUID, 24, bytes.fromhex(uuid))
        count += 1
    header = struct.pack("<IiiIIIII", MH_MAGIC_64, CPU_TYPE_ARM64, 2, 2,
                         count, len(cmds), 0, 0)
    return header + cmds


# What the two 27.0.1 images actually look like: __TEXT first, then the
# executable segment above it.
SPTM_SEGMENTS = [
    ("__TEXT", 0xFFFFFFF027004000, 0x18000),
    ("__DATA_CONST", 0xFFFFFFF02701C000, 0x8000),
    ("__LATE_CONST", 0xFFFFFFF027024000, 0x74000),
    ("__TEXT_EXEC", 0xFFFFFFF027098000, 0x5C000),
    ("__LAST", 0xFFFFFFF0270F4000, 0x4000),
    ("__DATA", 0xFFFFFFF0270F8000, 0x14000),
    ("__BOOTDATA", 0xFFFFFFF02710C000, 0x18000),
    ("__LINKEDIT", 0xFFFFFFF027124000, 0x4000),
]

TXM_SEGMENTS = [
    ("__TEXT", 0xFFFFFFF017004000, 0x40000),
    ("__TEXT_EXEC", 0xFFFFFFF017084000, 0x80000),
    ("__DATA_CONST", 0xFFFFFFF017104000, 0x4000),
]


class BaseAddressTests(unittest.TestCase):
    def test_text_is_the_base(self):
        parsed = analyze.MachO(macho(SPTM_SEGMENTS))
        self.assertEqual(parsed.base_address, 0xFFFFFFF027004000)

    def test_txm_base(self):
        parsed = analyze.MachO(macho(TXM_SEGMENTS, uuid="9F80F5EC09C83E9FA19613A6250C04E0"))
        self.assertEqual(parsed.base_address, 0xFFFFFFF017004000)
        self.assertEqual(parsed.uuid, "9F80F5EC09C83E9FA19613A6250C04E0")

    def test_pagezero_is_ignored(self):
        parsed = analyze.MachO(macho([("__PAGEZERO", 0, 0x400000000)] + TXM_SEGMENTS))
        self.assertEqual(parsed.base_address, 0xFFFFFFF017004000)

    def test_prelink_segments_are_ignored(self):
        # ChOma skips __PRELINK* with a case-sensitive 9-byte compare, so the
        # uppercase name -- and only that -- is dropped.
        prelink = [("__PRELINK_INFO", 0xFFFFFFF008128000, 0x4000),
                   ("__PRELINK_TEXT", 0xFFFFFFF008129000, 0x4000)]
        parsed = analyze.MachO(macho(SPTM_SEGMENTS + prelink))
        self.assertEqual(parsed.base_address, 0xFFFFFFF027004000)

    def test_mixed_case_prelink_is_not_ignored(self):
        # The kernelcache segment is spelled __PRELinkLINKEDIT, which does not
        # match the uppercase compare -- parity with macho_get_base_address().
        mixed = [("__PRELinkLINKEDIT", 0xFFFFFFF00AEC0000, 0x4000)]
        parsed = analyze.MachO(macho(SPTM_SEGMENTS + mixed))
        self.assertEqual(parsed.base_address, 0xFFFFFFF00AEC0000)

    def test_plk_prefix_is_ignored(self):
        parsed = analyze.MachO(macho([("__PLK_DATA", 0xFFFFFFF001000000, 0x1000)]
                                     + TXM_SEGMENTS))
        self.assertEqual(parsed.base_address, 0xFFFFFFF017004000)

    def test_no_segments(self):
        self.assertEqual(analyze.MachO(macho([])).base_address, 0)

    def test_segments_are_recorded_in_order(self):
        parsed = analyze.MachO(macho(TXM_SEGMENTS))
        self.assertEqual([s.segname for s in parsed.segments],
                         ["__TEXT", "__TEXT_EXEC", "__DATA_CONST"])
        self.assertEqual(parsed.segments[0].vmsize, 0x40000)


class TableTests(unittest.TestCase):
    def test_rows_render_bases_and_dashes(self):
        rows = [
            {"build": "24A446",
             "sptm": {"base": 0xFFFFFFF027004000, "uuid": "AA"},
             "txm": {"base": 0xFFFFFFF017004000,
                     "uuid": "9F80F5EC09C83E9FA19613A6250C04E0"}},
            {"build": "24A5390f", "sptm": {"base": 0xFFFFFFF027004000}, "txm": None},
        ]
        text = bases.format_table(rows)
        self.assertIn("| `24A446` | `0xfffffff027004000` | `0xfffffff017004000` |", text)
        self.assertIn("9F80F5EC09C83E9FA19613A6250C04E0", text)
        self.assertIn("| `24A5390f` | `0xfffffff027004000` | — | `—` |", text)

    def test_member_names(self):
        names = dict(bases.MEMBERS)
        self.assertEqual(names["sptm"].format(soc="t8101"),
                         "Firmware/sptm.t8101.release.im4p")
        self.assertEqual(names["txm"].format(soc="t8101"),
                         "Firmware/txm.iphoneos.release.im4p")

    def test_soc_for_machine(self):
        self.assertEqual(bases.machine_soc("iPhone13,2"), "t8101")
        self.assertEqual(bases.machine_soc("iPhone13,2", "t9999"), "t9999")


if __name__ == "__main__":
    unittest.main()
