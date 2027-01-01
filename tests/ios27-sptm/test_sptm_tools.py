#!/usr/bin/env python3
"""The SPTM tooling keeps parsing what it claims to parse.

`tools/sptm/` reads three formats by hand - a remote zip (IPSW), a DER IM4P
container and a Mach-O - so a regression there would silently produce empty or
wrong diff reports.  These checks build a known-good fixture of each format and
assert the parsers recover it, which they can do on every runner without Apple
tooling, network access or a 12 GB download.
"""
import contextlib
import io
import json
import pathlib
import struct
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/sptm"))

import analyze  # noqa: E402
import im4p  # noqa: E402
import inventory  # noqa: E402
import pipeline  # noqa: E402
import presence  # noqa: E402
import slicer  # noqa: E402
import xcheck  # noqa: E402

BASE = 0x100004000
STRINGS = [b"SPTM-820.0.16|2026-07-10:21:28:53.721404|",
           b"%s: assert '!(region_size & SPTM_PAGE_MASK)' failed.",
           b"sptm_region_op"]
CSTR_OFF = 0x1000
TEXT_OFF = 0x2000


def enc_adrp(rd, pc, target):
    delta = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
    return 0x90000000 | ((delta & 3) << 29) | (((delta >> 2) & 0x7FFFF) << 5) | rd


def enc_add(rd, rn, imm12):
    return 0x91000000 | (imm12 << 10) | (rn << 5) | rd


RET = 0xD65F03C0
NOP = 0xD503201F


def build_macho(text_words, cstrings=b"\0".join(STRINGS) + b"\0"):
    """A minimal but valid 64-bit Mach-O with __cstring and __text."""
    text = struct.pack(f"<{len(text_words)}I", *text_words)
    cmdsize = 72 + 80 * 2
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1,
                         cmdsize, 0x200001, 0)
    segment = struct.pack("<II16sQQQQiiII", 0x19, cmdsize, b"__TEXT".ljust(16, b"\0"),
                          BASE, 0x8000, 0, TEXT_OFF + len(text), 5, 5, 2, 0)
    cstr_sect = struct.pack("<16s16sQQIIIIIIII", b"__cstring".ljust(16, b"\0"),
                            b"__TEXT".ljust(16, b"\0"), BASE + CSTR_OFF,
                            len(cstrings), CSTR_OFF, 0, 0, 0, 2, 0, 0, 0)
    text_sect = struct.pack("<16s16sQQIIIIIIII", b"__text".ljust(16, b"\0"),
                            b"__TEXT".ljust(16, b"\0"), BASE + TEXT_OFF,
                            len(text), TEXT_OFF, 0, 0, 0, 0x80000400, 0, 0, 0)
    body = bytearray(TEXT_OFF + len(text))
    body[:len(header + segment + cstr_sect + text_sect)] = (
        header + segment + cstr_sect + text_sect)
    body[CSTR_OFF:CSTR_OFF + len(cstrings)] = cstrings
    body[TEXT_OFF:TEXT_OFF + len(text)] = text
    return bytes(body)


def string_ref_words(target_index, pc_index):
    """adrp/add pair that loads __cstring[target_index] at `pc_index`."""
    offset = CSTR_OFF + sum(len(s) + 1 for s in STRINGS[:target_index])
    pc = BASE + TEXT_OFF + pc_index * 4
    va = BASE + offset
    return [enc_adrp(0, pc, va), enc_add(0, 0, va & 0xFFF)]


def sample(words):
    return build_macho(words + [RET] * (4 - len(words)))


class MachOParsing(unittest.TestCase):
    def test_sections_and_strings_survive_the_round_trip(self):
        macho = analyze.MachO(sample(string_ref_words(0, 0)))
        names = [s.name for s in macho.sections]
        self.assertEqual(names, ["__cstring", "__text"])
        cstr = macho.section("__cstring")
        self.assertEqual(cstr.addr, BASE + CSTR_OFF)
        self.assertEqual([t for _, t in macho.strings()],
                         [s.decode() for s in STRINGS])
        self.assertEqual(macho.sptm_version(), "SPTM-820.0.16")

    def test_adrp_pairs_resolve_to_the_string_they_load(self):
        macho = analyze.MachO(sample(string_ref_words(1, 0)))
        found = analyze.code_strings(macho, BASE + TEXT_OFF, 16)
        self.assertIn("assert '!(region_size & SPTM_PAGE_MASK)' failed.",
                      found[0])
        xrefs = analyze.xrefs_to(macho, "region_size")
        self.assertEqual(len(xrefs), 1)

    def test_a_changed_instruction_shows_up_in_the_diff(self):
        old = analyze.MachO(sample(string_ref_words(2, 0)))
        new = analyze.MachO(build_macho(string_ref_words(2, 0) + [NOP] + [RET] * 3))
        report = analyze.diff_report(old, new, block=16)
        self.assertTrue(report["changed_blocks"])
        self.assertGreater(report["changed_bytes"], 0)
        self.assertEqual(report["old"]["version"], report["new"]["version"])
        # Identical inputs must produce an empty diff.
        clean = analyze.diff_report(old, analyze.MachO(sample(
            string_ref_words(2, 0))), block=16)
        self.assertEqual(clean["changed_blocks"], [])

    def test_the_diff_reports_which_functions_were_rewritten(self):
        old = analyze.MachO(sample(string_ref_words(2, 0)))
        new = analyze.MachO(build_macho(string_ref_words(2, 0) + [NOP] * 4))
        with tempfile.TemporaryDirectory() as tmp:
            for name, macho in (("old", old), ("new", new)):
                pathlib.Path(tmp, name).write_bytes(macho.data)
            args = analyze.argparse.Namespace(
                old=pathlib.Path(tmp, "old").as_posix(),
                new=pathlib.Path(tmp, "new").as_posix(),
                block=16, merge=0x80, label_window=0x120, labels=4,
                limit=5, json=True)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(analyze.cmd_regions(args), 0)
        self.assertIn("sptm_region_op", out.getvalue())


class IM4PParsing(unittest.TestCase):
    @staticmethod
    def der(tag, value):
        return struct.pack("<BB", tag, len(value)) + value

    def im4p_bytes(self, payload):
        body = (self.der(0x16, b"IM4P") + self.der(0x16, b"sptm") +
                self.der(0x16, b"1") + self.der(0x04, payload))
        return body

    def test_im4p_fields_are_recovered(self):
        payload = b"\xcf\xfa\xed\xfe" + b"\0" * 60
        fields = im4p.im4p_fields(self.im4p_bytes(payload))
        self.assertEqual(fields["magic"], "IM4P")
        self.assertEqual(fields["type"], "sptm")
        self.assertEqual(fields["description"], "1")
        self.assertEqual(fields["payload"], payload)
        raw, codec = im4p.decode_payload(fields["payload"])
        self.assertEqual(codec, "none")
        self.assertEqual(raw, payload)

    def test_an_enveloped_image_is_unwrapped(self):
        payload = b"\xcf\xfa\xed\xfe" + b"\0" * 32
        enveloped = struct.pack("<BB", 0x30, 0x83) + b"\0\0\0"
        inner = self.im4p_bytes(payload)
        enveloped = (struct.pack("<BB", 0x30, 0x83) +
                     len(inner).to_bytes(3, "big") + inner)
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp, "sptm.im4p")
            path.write_bytes(enveloped)
            fields = im4p.load(str(path))
        self.assertEqual(fields["payload"], payload)


class IPWSSlicing(unittest.TestCase):
    def test_a_member_can_be_read_out_of_a_zip(self):
        blob = b"\x16\x04IM4P" + b"\x00" * 500
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp, "fake.ipsw")
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("Firmware/sptm.t8101.release.im4p", blob,
                                 compress_type=zipfile.ZIP_DEFLATED)
                archive.writestr("kernelcache.release.iphone13", b"kernel")
            reader = slicer.open_source(str(path))
            entries = slicer.read_central_directory(reader)
            self.assertEqual(len(entries), 2)
            self.assertEqual(len(slicer.pick(entries, "sptm.t8101")), 1)
            self.assertEqual(len(slicer.pick(entries, "KernelCache")), 1)
            entry = slicer.pick(entries, "sptm.t8101")[0]
            self.assertEqual(slicer.read_entry(reader, entry), blob)

    def test_a_stored_member_is_copied_verbatim(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp, "stored.ipsw")
            with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as archive:
                archive.writestr("Firmware/sptm.t8101.release.im4p", b"abc")
            reader = slicer.open_source(str(path))
            entries = slicer.read_central_directory(reader)
            self.assertEqual(slicer.read_entry(reader, entries[0]), b"abc")


class DeviceMapping(unittest.TestCase):
    def test_the_iphone_12_family_maps_to_the_t8101_image(self):
        for machine in ("iPhone13,1", "iPhone13,2", "iPhone13,3", "iPhone13,4"):
            self.assertEqual(inventory.soc_for(machine), "t8101")
        self.assertEqual(inventory.soc_for("iPhone13,2", "t8110"), "t8110")
        with self.assertRaises(SystemExit):
            inventory.soc_for("iPad0,0")


class PresenceMatrix(unittest.TestCase):
    """The evidence list behind SPTM-BYPASS-ANALYSIS.md has to stay usable."""

    NEEDLES = ROOT / "tools/sptm/needles-820.txt"

    def args(self, **kwargs):
        import argparse
        defaults = dict(needles=None, needles_file=None)
        defaults.update(kwargs)
        return argparse.Namespace(**defaults)

    def test_the_evidence_list_loads_and_spans_every_release(self):
        needles = presence.load_needles(self.args(needles_file=str(self.NEEDLES)))
        self.assertGreaterEqual(len(needles), 40)
        # one anchor per section of the file
        for anchor in ("dispatch_cmd_handler",             # baseline, all builds
                       "validate_cputrace_va_region_id",   # 820.0.22
                       "uat_sync_outer_tlb_sapt_flush",    # 820.40.24
                       "sptm_remap_region_rnx"):           # 820.60.12
            self.assertIn(anchor, needles)
        # comments and blank lines are not needles
        self.assertFalse([n for n in needles if n.startswith("#") or not n])

    def test_a_needle_file_that_is_only_comments_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp, "empty.txt")
            path.write_text("# nothing here\n\n", encoding="utf-8")
            with self.assertRaises(SystemExit):
                presence.load_needles(self.args(needles_file=str(path)))

    def test_presence_is_reported_per_binary(self):
        old = build_macho([RET] * 4,
                          cstrings=b"SPTM-820.0.16|x|\0dispatch_cmd_handler\0")
        new = build_macho([RET] * 4,
                          cstrings=b"SPTM-820.0.22|x|\0dispatch_cmd_handler\0"
                                   b"uat_dekker_gate_lock\0")
        with tempfile.TemporaryDirectory() as tmp:
            paths = {}
            for name, blob in (("b4", old), ("27.2", new)):
                paths[name] = pathlib.Path(tmp, name)
                paths[name].write_bytes(blob)
            images = [("b4", paths["b4"]), ("27.2", paths["27.2"])]
            rows = presence.table(["dispatch_cmd_handler",
                                   "uat_dekker_gate_lock"], images)
        self.assertEqual([r[0] for r in rows],
                         ["dispatch_cmd_handler", "uat_dekker_gate_lock"])
        self.assertEqual(rows[0][1], {"b4": 1, "27.2": 1})
        self.assertEqual(rows[1][1], {"b4": 0, "27.2": 1})

    def test_the_markdown_table_marks_absences(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp, "b4.bin")
            path.write_bytes(build_macho([RET] * 4,
                                         cstrings=b"SPTM-820.0.16|x|\0"
                                                  b"dispatch_cmd_handler\0"))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                presence.main(["--needles", "dispatch_cmd_handler", "cputrace.c",
                               "--binaries", f"b4={path}", "--markdown"])
        text = out.getvalue()
        self.assertIn("| `dispatch_cmd_handler` | yes |", text)
        self.assertIn("| `cputrace.c` | **absent** |", text)


class OtoolCrossCheck(unittest.TestCase):
    """The apples-to-apples comparison against `otool -l` output."""

    # Real shape of the lines, including the dashed uuid.
    LISTING = """\
Load command 3
          cmd LC_UUID
      cmdsize 24
         uuid 1693386C-1F3A-346B-906D-804E7138B2F1
Load command 5
      cmd LC_SEGMENT_64
     segname __TEXT
  sectname __cstring
   segname __TEXT
  sectname __const
   segname __TEXT
"""

    def test_a_dashed_otool_uuid_matches_the_raw_one(self):
        self.assertEqual(xcheck.listing_uuid(self.LISTING),
                         "1693386C1F3A346B906D804E7138B2F1")
        self.assertIsNone(xcheck.listing_uuid("no uuid here"))

    def test_the_section_count_comes_from_the_sectname_lines(self):
        self.assertEqual(xcheck.listing_sections(self.LISTING), 2)

    def test_a_matching_listing_passes_and_a_short_one_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp, "image.bin")
            path.write_bytes(sample(string_ref_words(0, 0)))
            ok, message = xcheck.compare(path, self.LISTING)
        self.assertTrue(ok, message)
        self.assertIn("sections 2 vs otool 2", message)
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp, "image.bin")
            path.write_bytes(sample(string_ref_words(0, 0)))
            ok, message = xcheck.compare(
                path, self.LISTING + "  sectname __extra\n")
        self.assertFalse(ok)
        self.assertIn("MISMATCH", message)


class PipelineRun(unittest.TestCase):
    """`pipeline.py` must produce its report from local images alone.

    That is the CI contract: no IPSW download, no Apple CDN, just decode and
    diff.  Two synthetic builds stand in for the real ones.
    """

    @staticmethod
    def der(tag, value):
        if len(value) < 0x80:
            return struct.pack("<BB", tag, len(value)) + value
        return (struct.pack("<BB", tag, 0x83) +
                len(value).to_bytes(3, "big") + value)

    def im4p(self, version, extra_words=()):
        cstrings = (version.encode() + b"|x|\0sptm_region_op\0")
        payload = build_macho(list(extra_words) + [RET] * 4,
                              cstrings=cstrings)
        return (self.der(0x16, b"IM4P") + self.der(0x16, b"sptm") +
                self.der(0x16, b"1") + self.der(0x04, payload))

    def test_a_local_pair_yields_inventory_and_a_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = pathlib.Path(tmp, "old.im4p")
            new = pathlib.Path(tmp, "new.im4p")
            old.write_bytes(self.im4p("SPTM-820.0.16"))
            new.write_bytes(self.im4p("SPTM-820.0.22", extra_words=[NOP] * 4))
            out = pathlib.Path(tmp, "report")
            argv = ["--builds", "24A5390f", "24A446",
                    "--local", f"24A5390f={old}", "--local", f"24A446={new}",
                    "--out", str(out)]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(pipeline.main(argv), 0)
            for name in ("inventory.json", "report.md",
                         "diff-24A5390f-vs-24A446.md"):
                self.assertTrue((out / name).exists(), name)
            rows = json.loads((out / "inventory.json").read_text(encoding="utf-8"))
            self.assertEqual([r["sptm_version"] for r in rows],
                             ["SPTM-820.0.16", "SPTM-820.0.22"])
            # four RET words vs eight, i.e. 16 and 32 bytes of __text
            self.assertEqual([r["text_size"] for r in rows], [16, 32])
            diff = (out / "diff-24A5390f-vs-24A446.md").read_text(encoding="utf-8")
            self.assertIn("SPTM-820.0.16 -> SPTM-820.0.22", diff)
            self.assertNotIn("rewritten code: 0 bytes", diff)


PACIBSP = 0xD503237F


def enc_ldrb(rt, rn, imm12):
    return 0x39400000 | (imm12 << 10) | (rn << 5) | rt


def enc_strb(rt, rn, imm12):
    return 0x39000000 | (imm12 << 10) | (rn << 5) | rt


def enc_bl(pc, target):
    return 0x94000000 | (((target - pc) >> 2) & 0x03FFFFFF)


class GlobalAndCallers(unittest.TestCase):
    """The two commands the CTRR finding rests on, over a known fixture.

    `global` answers "does anything but this function write the flag", and
    `callers` answers "can this call return at all" - which is how the monitor's
    fatal diagnostics were told apart from ordinary logging. Both were read off
    a real binary first; these fixtures keep them honest.
    """

    GATE = BASE + 0x5E0

    def write(self, words):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = pathlib.Path(directory.name, "gate.bin")
        path.write_bytes(build_macho(words))
        return path

    def run_tool(self, argv):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.assertEqual(analyze.main(argv), 0)
        return buffer.getvalue()

    def gate_fixture(self, after_call):
        text = BASE + TEXT_OFF
        return self.write([
            enc_adrp(8, text + 0x00, self.GATE),
            enc_ldrb(8, 8, 0x5E0),
            enc_adrp(9, text + 0x08, self.GATE),
            enc_strb(31, 9, 0x5E0),
            PACIBSP,
            enc_bl(text + 0x14, text + 0x20),
            after_call,
            RET,
            NOP, NOP, NOP,
            RET,
        ])

    def test_a_flag_byte_shows_one_reader_and_one_writer(self):
        path = self.gate_fixture(PACIBSP)
        out = self.run_tool(["global", str(path), hex(self.GATE)])
        self.assertIn("2 reference(s)", out)
        self.assertIn("(1 write, 1 read)", out)
        self.assertIn("read  0x", out)
        self.assertIn("write 0x", out)

    def test_a_call_followed_by_a_prologue_does_not_return(self):
        path = self.gate_fixture(PACIBSP)
        out = self.run_tool(["callers", str(path), hex(BASE + TEXT_OFF + 0x20),
                             "--after", "1"])
        self.assertIn("1 call site(s)", out)
        self.assertIn("0/1 call site(s) resume into ordinary code", out)

    def test_a_call_followed_by_code_returns(self):
        path = self.gate_fixture(NOP)
        out = self.run_tool(["callers", str(path), hex(BASE + TEXT_OFF + 0x20),
                             "--after", "1"])
        self.assertIn("1/1 call site(s) resume into ordinary code", out)

    def test_an_address_with_no_direct_caller_says_so(self):
        path = self.gate_fixture(PACIBSP)
        out = self.run_tool(["callers", str(path), hex(BASE + TEXT_OFF + 0x30)])
        self.assertIn("0 call site(s)", out)
        self.assertIn("reached indirectly", out)


if __name__ == "__main__":
    unittest.main()