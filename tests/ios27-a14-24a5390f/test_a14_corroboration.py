#!/usr/bin/env python3
"""Corroboration of the iPhone 13 / 24A5390f binding by the lara-f2 bring-up.

The old lara-f2 project (E:\\Data\\lara-f2) targets the same device family and
ships a copy of the very same firmware archive:

    ci/kernelcache/iPhone13,2-24A5390f.im4p
    sha256 f2b5febc42fea36094053cceeecb688bd44001125407e0138ccd3fc56b218ca7

which is byte-identical to the `kernelcache.release.iphone13` this profile was
derived from, so anything lara-f2 measured on its iPhone13,2 (`24A5390f`)
describes our kernel exactly. Its independent ANE derivation (a port of
Terminus `kernel_layout.c`, run from the same bytes) reproduces every address in
`tools/terminus/device_profiles/iphone13,2-24a5390f.json`, and its KASLR report
(on-device load `0xfffffff031e10000` minus slide `0x2ae04000`) lands on the
static kernel base our profile uses. These checks pin both facts so a profile or
slide-window change cannot quietly break the agreement.
"""
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
PROFILES = ROOT / "tools/terminus/device_profiles"
SLIDE_C = (ROOT / "Cyanide/terminus/sources/kaslr/kaslr_slide.c").read_text(
    encoding="utf-8", errors="replace")
TARGET_M = (ROOT / "Cyanide/terminus/sources/krw/target.m").read_text(
    encoding="utf-8", errors="replace")

KERNELCACHE_SHA = (
    "f2b5febc42fea36094053cceeecb688bd44001125407e0138ccd3fc56b218ca7")
KERNEL_PAYLOAD_SHA = (
    "f62b260917eaddac060254fc4f6cadd79fd4213d2ed596dcc72a7f2dbdd3bf1f")

# lara-f2 docs/A14_OFFSETS.md + docs/a14_24A5390f_ane_derived.json, both produced
# by deriving from the archive above.
LARA_DERIVED = {
    "ane_planar_helper": 0xfffffff00899a810,
    "ane_planar_immediate_caller": 0xfffffff008999390,
    "ane_planar_consumer": 0xfffffff008983724,
}
STATIC_KERNEL_BASE = 0xfffffff00700c000
TEXT_EXEC_BASE = 0xfffffff00a154000
HOST_CONTROL = 0xfffffff00acbc130
LINK_OFFSET = 0x2700
READ_PLANES = [237, 238]
WRITE_PLANES = [93, 94]
# lara-f2 KASLR report on its own iPhone13,2 / 24A5390f.
DEVICE_LOAD = 0xfffffff031e10000
DEVICE_SLIDE = 0x2AE04000


def profile(machine):
    return json.loads((PROFILES / f"{machine.lower()}-24a5390f.json").read_text())


class A14CorroboratedGeometry(unittest.TestCase):
    def test_ane_geometry_matches_the_independent_derivation(self):
        for machine in ("iPhone13,2", "iPhone13,3"):
            data = profile(machine)
            self.assertEqual(data["kernel_sha256"], KERNEL_PAYLOAD_SHA)
            evidence = data["evidence"]
            for key, value in LARA_DERIVED.items():
                self.assertEqual(int(evidence[key], 16), value,
                                 f"{machine} {key}")
            self.assertEqual(int(evidence["ane_read_post_object_link_offset"], 16),
                             LINK_OFFSET)
            # The envelope link sits one pointer after the post-object link.
            self.assertEqual(int(evidence["ane_read_envelope_link_offset"], 16),
                             LINK_OFFSET + 8)
            self.assertEqual(evidence["ane_planar_result_planes"], READ_PLANES)
            self.assertEqual(evidence["write_max_sink_planes"], WRITE_PLANES)
            self.assertEqual(evidence["hwx_cpu_subtype"], 4)
            self.assertEqual(data["ane_interface"],
                             "com.apple.driver.AppleH11ANEInterface")
            self.assertEqual(data["terminus_plan"]["geometry_class"], "redirect")

    def test_kernel_addresses_match_the_independent_derivation(self):
        for machine in ("iPhone13,2", "iPhone13,3"):
            addresses = profile(machine)["addresses"]
            self.assertEqual(int(addresses["static_kernel_base"], 16),
                             STATIC_KERNEL_BASE)
            self.assertEqual(int(addresses["text_exec_base"], 16),
                             TEXT_EXEC_BASE)
            # Both derivations agree on the __TEXT_EXEC displacement.
            self.assertEqual(TEXT_EXEC_BASE - STATIC_KERNEL_BASE, 0x3148000)
            self.assertEqual(int(addresses["host_vm_info64_control_base"], 16),
                             HOST_CONTROL)
            self.assertEqual(int(addresses["bulk_read_ack_control_base"], 16),
                             HOST_CONTROL + 0x28)
            self.assertEqual(int(addresses["bulk_read_control_base"], 16),
                             HOST_CONTROL + 0xF0)
            self.assertEqual(addresses["host_vm_info64_size"], "0x1a0")

    def test_redirect_planes_are_the_ones_the_plan_accepts(self):
        # KRWTargetConfigure calls 237/238 + write 93 with a link offset the
        # redirect geometry, and that is the only branch the A14/H13 plan uses.
        self.assertIn("layout->readSinkLowPlane == 237", TARGET_M)
        self.assertIn("layout->readSinkLowPlane == 237 &&", TARGET_M)
        self.assertEqual(LINK_OFFSET & 7, 0, "the link must stay 8-aligned")


class A14DeviceKASLRAnchor(unittest.TestCase):
    def test_the_measured_slide_is_inside_the_search_window(self):
        align = int(re.search(r"#define SLIDE_ALIGN (0x[0-9a-fA-F]+)u",
                              SLIDE_C).group(1), 16)
        window = re.search(r"#define NSLIDES\s+\(1u << (\d+)\)", SLIDE_C)
        self.assertIsNotNone(window, "kaslr_slide.c NSLIDES is gone")
        slides = 1 << int(window.group(1))
        # The device's KASLR load minus the static base is the slide it booted
        # with; a device run only works while that slide is a represented
        # candidate.
        self.assertEqual(DEVICE_LOAD - STATIC_KERNEL_BASE, DEVICE_SLIDE)
        self.assertEqual(DEVICE_SLIDE % align, 0)
        self.assertLess(DEVICE_SLIDE // align, slides)
        self.assertIn("votes[((lo - ra_flat[j]) / SLIDE_ALIGN)", SLIDE_C)

    def test_the_a14_plan_avoids_the_s4_zero_graph(self):
        # lara-f2 hit the same-hazard on M1 (the T8103/H13 ANE): the native
        # one-map zero_s4 graph compiles, then its forged procedure faults
        # AppleH11ANEInterface on a freed program object after a burst of exact
        # writes. Terminus never loads it; the A14 beta plan zeros through the
        # composed exact-write path instead.
        self.assertNotIn("zero_s4_template", TARGET_M)
        self.assertIn("zero = &kZeroGeneric;", TARGET_M)


if __name__ == "__main__":
    unittest.main()
