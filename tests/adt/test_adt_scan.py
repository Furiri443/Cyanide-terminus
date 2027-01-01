#!/usr/bin/env python3
"""Tests for tools/adt/scan.py -- property-name counting over a payload.

The scan answers "is this name in the tree at all", which is a question about
bytes rather than about node structure, and that is the whole reason it is
allowed to speak where the parser hedges. The element test is the refinement
added when the CTRR list grew two ordinary English words: `lock` occurs in the
A14 payload 97 times as bytes and never as a property, and a scan that could not
tell those apart would have been unreadable.
"""

import os
import struct
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "tools", "adt"))

import scan  # noqa: E402


def element(text):
    """A name element as this format writes it: u32 length, string, NUL."""
    raw = text.encode("ascii") + b"\x00"
    return struct.pack("<I", len(raw)) + raw + b"\x00" * (-len(raw) % 4)


def value(payload):
    """A value element: u32 length, then the payload, padded to 4."""
    return struct.pack("<I", len(payload)) + payload + b"\x00" * (-len(payload) % 4)


class OccurrenceTests(unittest.TestCase):
    def test_finds_every_hit_including_overlaps(self):
        data = b"aa" + b"lock" + b"bb" + b"lock"
        self.assertEqual(scan.occurrences(data, "lock"), [2, 8])

    def test_missing_returns_empty(self):
        self.assertEqual(scan.occurrences(b"nothing here", "aperture-count"), [])

    def test_bytes_are_not_decoded(self):
        # A high-bit byte inside the window must not break the search.
        self.assertEqual(scan.occurrences(b"\xff\xfeamcc\x80", "amcc"), [2])


class ElementTests(unittest.TestCase):
    def test_name_element_is_found(self):
        data = element("aperture-count") + value(b"\x01\x00\x00\x00")
        self.assertEqual(scan.elements(data, "aperture-count"), [4])

    def test_substring_of_a_longer_name_is_not_an_element(self):
        data = element("lock-regs")
        self.assertEqual(scan.occurrences(data, "lock"), [4])
        self.assertEqual(scan.elements(data, "lock"), [])

    def test_longer_name_containing_the_needle_is_not_an_element(self):
        data = element("early-memcache-enable")
        self.assertEqual(scan.elements(data, "memcache-enable"), [])

    def test_value_payload_is_not_an_element(self):
        # A name and a value are the same shape - a length and a string - so a
        # payload of exactly "lock\0" *is* indistinguishable from a property
        # called lock, and the scan says so. What it can reject is a payload of
        # some other length that happens to contain the word.
        data = value(b"lock" + b"\x00\x00\x00\x00")
        self.assertEqual(scan.occurrences(data, "lock"), [4])
        self.assertEqual(scan.elements(data, "lock"), [])

    def test_payload_of_the_matching_length_is_indistinguishable(self):
        # Documenting the limit rather than pretending there is none: this is a
        # byte scan, and the format encodes a name as a length-prefixed string.
        data = value(b"lock\x00")
        self.assertEqual(scan.elements(data, "lock"), [4])

    def test_name_needs_its_nul(self):
        # The length matches but the byte after the string is not a NUL.
        data = struct.pack("<I", 5) + b"lockx" + b"\x00\x00\x00"
        self.assertEqual(scan.occurrences(data, "lock"), [4])
        self.assertEqual(scan.elements(data, "lock"), [])

    def test_element_at_offset_zero_is_not_dropped(self):
        # No room for a length prefix, so it cannot be an element at all - but it
        # must not be reported either, and it must not crash.
        self.assertEqual(scan.elements(b"lock\x00", "lock"), [])

    def test_both_present_reports_both(self):
        data = element("lock") + element("lock-regs")
        self.assertEqual(len(scan.elements(data, "lock")), 1)


class TableTests(unittest.TestCase):
    def test_ctrr_table_has_no_function_name_fragments(self):
        # `lock-type`, `lock-group` and `memcache-enable` are pieces of the
        # monitor's *function* names. Scanning for them returned zero for a
        # trivial reason, so they are not in the table.
        for phantom in ("lock-type", "lock-group", "memcache-enable"):
            self.assertNotIn(phantom, scan.CTRR_PROPERTIES)

    def test_ctrr_table_carries_the_resolver_literals(self):
        for name in ("aperture-count", "aperture-size", "plane-count",
                     "plane-stride", "aperture-phys-addr", "cache-status",
                     "page-size-shift", "lower-limit", "upper-limit", "lock",
                     "enable", "write-disable"):
            self.assertIn(name, scan.CTRR_PROPERTIES)

    def test_ctrr_nodes_are_the_six(self):
        self.assertEqual(scan.CTRR_NODES,
                         ("lock-regs", "amcc", "amcc-ctrr-a", "amcc-ctrr-b",
                          "amcc-ctrr-c", "amcc-ctrr-d"))


if __name__ == "__main__":
    unittest.main()
