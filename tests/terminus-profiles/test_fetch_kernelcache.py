"""The kernelcache fetcher picks the right member before it downloads anything.

`fetch_kernelcache.py` range-fetches one member out of a 7 GB IPSW, so the name
it settles on is the whole download: the wrong entry is 20 MB that decodes to
something whose digest no profile pins, and the job then reports "nothing was
checked" - or, worse, checks nothing and passes. The names are not uniform across
products (`.release` and `.development` both exist for some), so the choice is
tested here rather than trusted.

Nothing in this file touches the network: `member_name()` takes the central
directory's entries, and they are built here.
"""

import os
import sys
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "tools", "terminus"))

import fetch_kernelcache


class Entry:
    """What `slicer.Entry` gives the choice: a name, and how big it is."""

    def __init__(self, name, size=1024):
        self.name = name
        self.usize = size


class ProductTests(unittest.TestCase):
    def test_the_product_is_the_machine_without_its_variant(self):
        self.assertEqual(fetch_kernelcache.product_of("iPhone13,2"), "iphone13")
        self.assertEqual(fetch_kernelcache.product_of("iPad13,17"), "ipad13")
        self.assertEqual(fetch_kernelcache.product_of("iPhone17,1"), "iphone17")


class MemberTests(unittest.TestCase):
    def test_the_products_own_kernelcache_is_preferred(self):
        entries = [
            Entry("Firmware/kernelcache.release.iphone14"),
            Entry("Firmware/kernelcache.release.iphone13"),
        ]
        chosen = fetch_kernelcache.member_name(entries, "iPhone13,2")
        self.assertEqual(chosen.name, "Firmware/kernelcache.release.iphone13")

    def test_a_development_build_is_not_taken_for_the_release(self):
        entries = [Entry("Firmware/kernelcache.development.iphone13"),
                   Entry("Firmware/kernelcache.release.iphone13")]
        chosen = fetch_kernelcache.member_name(entries, "iPhone13,2")
        self.assertEqual(chosen.name, "Firmware/kernelcache.release.iphone13")

    def test_a_single_release_entry_is_taken_whatever_the_product_name(self):
        """A product whose kernelcache is not named after it still resolves."""
        entries = [Entry("Firmware/kernelcache.release.somethingelse")]
        chosen = fetch_kernelcache.member_name(entries, "iPhone13,2")
        self.assertEqual(chosen.name, "Firmware/kernelcache.release.somethingelse")

    def test_two_candidates_and_no_product_match_is_not_a_choice(self):
        entries = [Entry("Firmware/kernelcache.release.a"),
                   Entry("Firmware/kernelcache.release.b")]
        self.assertIsNone(fetch_kernelcache.member_name(entries, "iPhone13,2"))

    def test_an_archive_without_a_kernelcache_is_not_a_choice(self):
        entries = [Entry("Firmware/sptm.t8101.release.im4p")]
        self.assertIsNone(fetch_kernelcache.member_name(entries, "iPhone13,2"))

    def test_the_choice_is_case_insensitive_in_the_archive(self):
        entries = [Entry("Firmware/KernelCache.release.iPhone13.IM4P")]
        chosen = fetch_kernelcache.member_name(entries, "iPhone13,2")
        self.assertEqual(chosen.name, "Firmware/KernelCache.release.iPhone13.IM4P")


if __name__ == "__main__":
    unittest.main()
