#!/usr/bin/env python3
"""Tests for tools/adt/parse.py -- the flat device tree parser.

Everything here is synthetic: a real DeviceTree payload is tens of megabytes
of IPSW download, so the format is pinned by building streams byte for byte and
checking that the parser reads them back, that it rejects what is not the
format, and that the ambiguity between a printable length word and a name
element is resolved by the search rather than by luck.
"""

import os
import struct
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "tools", "adt"))

import parse  # noqa: E402


PROLOGUE = struct.pack("<II", 0x17, 0x16)


def name(text):
    """A name element: NUL-terminated, padded to 4."""
    raw = text.encode("ascii") + b"\x00"
    return raw + b"\x00" * (-len(raw) % 4)


def value(payload, reference=False):
    """A value element: u32 length (bit 31 = syscfg reference), then paypad."""
    length = len(payload)
    if reference:
        length |= parse.HIGH_BIT
    return struct.pack("<I", length) + payload + b"\x00" * (-len(payload) % 4)


def pad(words):
    """Zero-length values, which is how this format pads."""
    return b"\x00" * (4 * words)


class ElementTests(unittest.TestCase):
    def test_name_padding(self):
        self.assertEqual(name("ab"), b"ab\x00\x00")
        self.assertEqual(name("abc"), b"abc\x00")

    def test_value_padding(self):
        self.assertEqual(value(b"\x01\x02\x03\x04"), b"\x04\x00\x00\x00\x01\x02\x03\x04")
        self.assertEqual(value(b"ab"), b"\x02\x00\x00\x00ab\x00\x00")

    def test_reference_sets_bit_31(self):
        raw = value(b"syscfg/Mod#/0x20", reference=True)
        self.assertEqual(struct.unpack_from("<I", raw)[0], parse.HIGH_BIT | 16)


class ParseTests(unittest.TestCase):
    def build(self, body):
        return PROLOGUE + body

    def test_reads_name_value_pairs(self):
        stream = self.build(
            name("name") + pad(5) + value(b"device-tree")
            + name("target-type") + pad(2) + value(b"D53g\x00")
            + name("#address-cells") + pad(4) + value(struct.pack("<I", 2))
        )
        adt = parse.Adt(stream)
        pairs = [(key, element.payload) for key, element in adt.pairs()]
        self.assertEqual(pairs, [
            ("name", b"device-tree"),
            ("target-type", b"D53g\x00"),
            ("#address-cells", struct.pack("<I", 2)),
        ])

    def test_empty_values_are_padding(self):
        stream = self.build(name("reg") + pad(7) + value(struct.pack("<QQ", 0x210F00000, 0x50000)))
        adt = parse.Adt(stream)
        self.assertEqual(list(adt.pairs())[0][0], "reg")
        self.assertEqual(sum(1 for e in adt.elements if e.kind == "value"), 8)

    def test_reference_is_flagged(self):
        stream = self.build(name("model-number") + pad(1) + value(b"syscfg/Mod#/0x20", reference=True))
        adt = parse.Adt(stream)
        element = list(adt.pairs())[0][1]
        self.assertTrue(element.reference)
        self.assertEqual(parse.format_value(element), "syscfg 'syscfg/Mod#/0x20'")

    def test_printable_length_is_not_mistaken_for_a_name(self):
        # 0x2C is ',' so the length word looks like a two-byte name element.
        # Only the reading that consumes the stream exactly can be right.
        payload = b"\x00" * (0x2C - 1) + b"\x7f"
        stream = self.build(
            name("blob") + value(payload) + name("after") + value(b"ok\x00")
        )
        adt = parse.Adt(stream)
        self.assertEqual([key for key, _ in adt.pairs()], ["blob", "after"])
        self.assertEqual(list(adt.pairs())[0][1].length, 0x2C)

    def test_garbage_is_rejected(self):
        stream = self.build(b"\x00\xff\xff\xff" + b"\xde\xad\xbe\xef" * 4)
        with self.assertRaises(parse.AdtError):
            parse.Adt(stream)

    def test_truncated_stream_is_rejected(self):
        stream = self.build(name("reg") + value(struct.pack("<QQ", 0x210F00000, 0x50000)))
        with self.assertRaises(parse.AdtError):
            parse.Adt(stream[:-4])

    def test_prologue_is_not_element_data(self):
        # The first 8 bytes read as a length pair (0x17, 0x16) and are not part
        # of the element stream: parsing from 0 turns the first record's name
        # into the tail of a value, and on a stream this short there is no
        # reading at all.
        stream = self.build(name("a") + value(b"1\x00"))
        self.assertEqual(parse.Adt(stream).elements[0].offset, 8)
        with self.assertRaises(parse.AdtError):
            parse.Adt(stream, start=0)

    def test_element_count_and_end(self):
        stream = self.build(name("a") + pad(1) + value(b"xyz\x00"))
        adt = parse.Adt(stream)
        self.assertEqual(len(adt.elements), 3)
        self.assertEqual(adt.elements[-1].offset, len(stream) - 8)


class ValueTests(unittest.TestCase):
    def element(self, payload, reference=False):
        return parse.Element(0, "value", length=len(payload), payload=payload,
                             reference=reference)

    def test_u32_is_little_endian(self):
        # "#address-cells" is 02 00 00 00 on the device, i.e. 2, not 0x2000000.
        self.assertEqual(parse.format_value(self.element(struct.pack("<I", 2))), "0x2")

    def test_u64_is_little_endian(self):
        self.assertEqual(
            parse.format_value(self.element(struct.pack("<Q", 0x210F00000))), "0x210f00000")

    def test_string_list(self):
        rendered = parse.format_value(self.element(b"D53gAP\x00iPhone13,2\x00"))
        self.assertEqual(rendered, "'D53gAP' | 'iPhone13,2'")

    def test_word_array(self):
        payload = struct.pack("<IIII", 0x10050000, 2, 0x10000, 0)
        rendered = parse.format_value(self.element(payload))
        self.assertEqual(rendered.split()[1:3], ["0x00000002", "0x00010000"])


class RegionTests(unittest.TestCase):
    def test_address_size_pairs(self):
        payload = struct.pack("<QQQQ", 0x210F00000, 0x50000, 0x211F00000, 0x2000)
        stream = (PROLOGUE + name("reg") + value(payload)
                  + name("name") + value(b"cpu0\x00"))
        regions = list(parse.Adt(stream).regions())
        self.assertEqual(regions[0], ("reg", 0x210F00000, 0x50000))
        self.assertEqual(regions[1], ("reg", 0x211F00000, 0x2000))

    def test_unpairable_payloads_are_skipped(self):
        stream = PROLOGUE + name("compatible") + value(b"AppleARM\x00")
        self.assertEqual(list(parse.Adt(stream).regions()), [])

    def test_zero_region_is_skipped(self):
        # "memory"/"vram" carry a zeroed reg that iBoot fills in at runtime.
        payload = struct.pack("<QQQQ", 0, 0, 0, 0)
        stream = PROLOGUE + name("reg") + value(payload)
        self.assertEqual(list(parse.Adt(stream).regions()), [])


class PmapTests(unittest.TestCase):
    """`pmap-io-ranges` is the only place the GPU register window is published."""

    @staticmethod
    def record(address, size, tag, flags=0x4007, pad=0):
        # The tag is stored reversed: "DENY" is written as "YNED".
        return struct.pack("<QIII4s", address, size, pad, flags, tag[::-1].encode("ascii"))

    def build(self, body):
        return PROLOGUE + name("pmap-io-ranges") + value(body) + name("name") + value(b"x\x00")

    def test_records_decode(self):
        body = (self.record(0x206000000, 0x50000, "DENY")
                + self.record(0x2412C0000, 0x4000, "DART"))
        adt = parse.Adt(self.build(body))
        payload = list(adt.pairs())[0][1].payload
        self.assertEqual(parse.pmap_records(payload), [
            (0x206000000, 0x50000, 0x4007, "DENY"),
            (0x2412C0000, 0x4000, 0x4007, "DART"),
        ])

    def test_tag_is_reversed(self):
        payload = self.record(0x620000000, 0x20000000, "PCIe", flags=0x27)
        self.assertEqual(parse.pmap_records(payload)[0][3], "PCIe")

    def test_not_a_record_list(self):
        self.assertIsNone(parse.pmap_records(b""))
        self.assertIsNone(parse.pmap_records(b"\x00" * 16))
        # Right length, wrong shape: an unmapped address and a misaligned size.
        self.assertIsNone(parse.pmap_records(struct.pack("<QIII4s", 0, 0x4000, 0, 0x4007, b"YNED")))
        self.assertIsNone(parse.pmap_records(struct.pack("<QIII4s", 0x206000000, 0x1001, 0, 0x4007, b"YNED")))

    def test_records_are_not_reported_as_regions(self):
        # 24 bytes divides by 16, so without the pmap check the first quadword
        # pair of the *second* record would be read as a region.
        body = (self.record(0x206000000, 0x50000, "DENY")
                + self.record(0x2412C0000, 0x4000, "DART"))
        adt = parse.Adt(self.build(body))
        self.assertEqual(list(adt.regions()), [])


class AmbiguityTests(unittest.TestCase):
    def test_many_short_names(self):
        # A stream dense in short names is where a naive scanner desynchronises.
        body = b""
        for i in range(200):
            body += name("k%d" % i) + pad(i % 3) + value(struct.pack("<I", i))
        adt = parse.Adt(PROLOGUE + body)
        pairs = list(adt.pairs())
        self.assertEqual(len(pairs), 200)
        self.assertEqual(pairs[-1][0], "k199")
        self.assertEqual(pairs[-1][1].payload, struct.pack("<I", 199))

    def test_long_value_after_short_name(self):
        payload = bytes(range(256)) * 4
        stream = PROLOGUE + name("blob") + value(payload) + name("tail") + value(b"t\x00")
        pairs = list(parse.Adt(stream).pairs())
        self.assertEqual([key for key, _ in pairs], ["blob", "tail"])
        self.assertEqual(pairs[0][1].payload, payload)


if __name__ == "__main__":
    unittest.main()
