#!/usr/bin/env python3
"""Tests for tools/chain/plist_check.py.

The rules under test are read straight out of `-[DOExploit isSupported]`, and
each of them fails in a way that leaves no useful trace: an unsupported flavour
just never runs, and an invalid `DPExploitType` throws inside the manager's
discovery loop.  So the checker has to agree with the Objective-C exactly,
including the parts that are asymmetric.
"""

import os
import plistlib
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHAIN = os.path.join(REPO, "tools", "chain")
if CHAIN not in sys.path:
    sys.path.insert(0, CHAIN)

import plist_check  # noqa: E402


def flavour(**overrides):
    base = {
        "DPFlavorPriority": 500,
        "DPSupportedRanges": [{"Start": "27.0", "End": "27.2.1"}],
    }
    base.update(overrides)
    return base


def plist_dict(**overrides):
    base = {
        "DPExploitType": "PPL",
        "CFBundleIdentifier": "com.example.exploit",
        "CFBundleExecutable": "Exploit",
        "CFBundleDisplayName": "Exploit",
        "DPExploitFlavors": {"default": flavour()},
    }
    base.update(overrides)
    return base


class TempPlist:
    def __init__(self, payload):
        self.payload = payload
        self.path = None

    def __enter__(self):
        handle, self.path = tempfile.mkstemp(suffix=".plist")
        with os.fdopen(handle, "wb") as out:
            plistlib.dump(self.payload, out)
        return self.path

    def __exit__(self, *exc):
        os.unlink(self.path)
        return False


def check(payload):
    with TempPlist(payload) as path:
        return plist_check.check_plist(path)


class ValidPlistTests(unittest.TestCase):
    def test_complete_plist_has_no_problems(self):
        problems, warnings = check(plist_dict())
        self.assertEqual(problems, [])
        self.assertEqual(warnings, [])

    def test_source_plist_only_warns_about_bundle_keys(self):
        payload = plist_dict()
        del payload["CFBundleExecutable"]
        problems, warnings = check(payload)
        self.assertEqual(problems, [])
        self.assertEqual(len(warnings), 1)
        self.assertIn("CFBundleExecutable", warnings[0])

    def test_built_plist_missing_bundle_keys_is_an_error(self):
        payload = plist_dict(CFBundlePackageType="FMWK")
        del payload["CFBundleIdentifier"]
        problems, warnings = check(payload)
        self.assertEqual(len(problems), 1)
        self.assertIn("CFBundleIdentifier", problems[0])


class TypeTests(unittest.TestCase):
    def test_unknown_type_is_rejected(self):
        problems, _ = check(plist_dict(DPExploitType="Kext"))
        self.assertTrue(any("DPExploitType" in p for p in problems))

    def test_every_valid_type_passes(self):
        for kind in ("Kernel", "PAC", "PPL"):
            problems, _ = check(plist_dict(DPExploitType=kind))
            self.assertEqual(problems, [], kind)


class FlavourTests(unittest.TestCase):
    def test_missing_flavours_is_an_error(self):
        problems, _ = check(plist_dict(DPExploitFlavors={}))
        self.assertTrue(any("DPExploitFlavors" in p for p in problems))

    def test_missing_priority_is_an_error(self):
        payload = plist_dict()
        del payload["DPExploitFlavors"]["default"]["DPFlavorPriority"]
        problems, _ = check(payload)
        self.assertTrue(any("DPFlavorPriority" in p for p in problems))

    def test_flavour_without_ranges_is_an_error(self):
        # isSupported() only assigns _supported inside the range loop, so this
        # module would be discovered and then never run.
        payload = plist_dict()
        del payload["DPExploitFlavors"]["default"]["DPSupportedRanges"]
        problems, _ = check(payload)
        self.assertTrue(any("DPSupportedRanges" in p for p in problems))

    def test_reversed_range_is_an_error(self):
        payload = plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportedRanges=[{"Start": "27.2", "End": "27.0"}])})
        problems, _ = check(payload)
        self.assertTrue(any("after End" in p for p in problems))

    def test_bad_device_label_is_an_error(self):
        payload = plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportedDevices=["A14", "iPhone99"])})
        problems, _ = check(payload)
        self.assertTrue(any("DPSupportedDevices" in p for p in problems))

    def test_empty_device_array_is_an_error(self):
        payload = plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportedDevices=[])})
        problems, _ = check(payload)
        self.assertTrue(any("empty array" in p for p in problems))


class SupportSetTests(unittest.TestCase):
    def test_set_needs_devices_or_builds(self):
        payload = plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportInclude=[{"Comment": "everything"}])})
        problems, _ = check(payload)
        self.assertTrue(any("needs Devices or Builds" in p for p in problems))

    def test_bad_build_id_is_rejected(self):
        payload = plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportExclude=[{"Builds": ["24-A446"]}])})
        problems, _ = check(payload)
        self.assertTrue(any("Builds" in p for p in problems))

    def test_real_build_ids_are_accepted(self):
        # 24A5390f is a beta id: two digits, one uppercase letter, then
        # lowercase hex -- which is why the pattern allows mixed case in the tail.
        payload = plist_dict(DPExploitFlavors={
            "default": flavour(
                DPSupportExclude=[{"Builds": ["24A446", "24A5390f", "24B119"]}])})
        problems, _ = check(payload)
        self.assertEqual(problems, [])


class SupportEvaluationTests(unittest.TestCase):
    """The asymmetric half: what the module would actually do on a target."""

    MACHINE = "iPhone13,2"
    IOS = "27.0.1"
    BUILD = "24A446"

    def evaluate(self, info, machine=None, ios=None, build=None):
        return plist_check.supported_for(
            info, machine or self.MACHINE, ios or self.IOS, build or self.BUILD)

    def test_in_range_device_is_supported(self):
        info = plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportedDevices=["A14"])})
        self.assertTrue(self.evaluate(info)["default"])

    def test_out_of_range_is_not_supported(self):
        info = plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportedRanges=[{"Start": "15.0", "End": "16.5.1"}])})
        self.assertFalse(self.evaluate(info)["default"])

    def test_include_only_adds_builds_the_range_rejected(self):
        # 26.x is outside the range, so DPSupportInclude is consulted and the
        # listed build flips the answer to supported.
        info = plist_dict(DPExploitFlavors={
            "default": flavour(
                DPSupportedRanges=[{"Start": "27.0", "End": "27.2.1"}],
                DPSupportInclude=[{"Builds": ["24A446"]}])})
        self.assertTrue(self.evaluate(info, ios="26.1")["default"])
        self.assertFalse(self.evaluate(info, ios="26.1", build="24B119")["default"])

    def test_include_is_not_an_allowlist(self):
        # The same plist still supports an unlisted build inside the range,
        # because DPSupportInclude is only read when the range said no.
        info = plist_dict(DPExploitFlavors={
            "default": flavour(
                DPSupportedRanges=[{"Start": "27.0", "End": "27.2.1"}],
                DPSupportInclude=[{"Builds": ["24A446"]}])})
        self.assertTrue(self.evaluate(info, build="24C101")["default"])

    def test_exclude_removes_a_listed_build(self):
        info = plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportExclude=[{"Builds": ["24A446"]}])})
        self.assertFalse(self.evaluate(info)["default"])
        self.assertTrue(self.evaluate(info, build="24A437")["default"])

    def test_set_without_devices_matches_every_device(self):
        info = plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportExclude=[{"Builds": ["24A446"]}])})
        self.assertFalse(self.evaluate(info, machine="iPhone14,5")["default"])

    def test_first_matching_set_ends_the_loop(self):
        # The Objective-C breaks out of the set loop after the first set whose
        # Devices match, even when its Builds did not -- so the second set is
        # never reached.
        info = plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportExclude=[
                {"Devices": ["iPhone13,2"], "Builds": ["99Z999"]},
                {"Devices": ["iPhone13,2"]},
            ])})
        self.assertTrue(self.evaluate(info)["default"])

    def test_non_matching_set_continues(self):
        info = plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportExclude=[
                {"Devices": ["iPhone14,5"]},
                {"Devices": ["iPhone13,2"]},
            ])})
        self.assertFalse(self.evaluate(info)["default"])

    def test_arch_strings_are_matched(self):
        info = plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportExclude=[{"Devices": ["arm64"]}])})
        self.assertTrue(self.evaluate(info)["default"])
        self.assertFalse(plist_check.supported_for(
            info, self.MACHINE, self.IOS, self.BUILD, arm64e=False)["default"])

    def test_include_without_devices_readmits_an_excluded_cpu(self):
        # The shape this chain actually shipped once: the ranges say yes for
        # every device, DPSupportedDevices narrows that to A14, and then an
        # include set carrying only Builds undoes the narrowing, because the
        # include list is exactly what rescues a device the check just rejected.
        info = plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportedDevices=["A14"],
                               DPSupportInclude=[{"Builds": ["24A446"]}])})
        self.assertTrue(self.evaluate(info, machine="iPhone14,2")["default"],
                        "modelled behaviour: an unscoped include re-admits every CPU")

    def test_include_scoped_to_a14_keeps_the_device_restriction(self):
        info = plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportedDevices=["A14"],
                               DPSupportInclude=[{"Devices": ["A14"],
                                                  "Builds": ["24A446"]}])})
        self.assertFalse(self.evaluate(info, machine="iPhone14,2")["default"])
        self.assertTrue(self.evaluate(info)["default"])


class SetScopeWarningTests(unittest.TestCase):
    def scope_warnings(self, payload):
        _, warnings = check(payload)
        return [warning for warning in warnings if "applies to every device" in warning]

    def test_unscoped_include_beside_a_device_restriction_warns(self):
        found = self.scope_warnings(plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportedDevices=["A14"],
                               DPSupportInclude=[{"Builds": ["24A446"]}])}))
        self.assertEqual(len(found), 1, found)
        self.assertIn("A14", found[0])

    def test_unscoped_exclude_warns_too(self):
        found = self.scope_warnings(plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportedDevices=["A14"],
                               DPSupportExclude=[{"Builds": ["24A446"]}])}))
        self.assertEqual(len(found), 1, found)

    def test_scoped_set_does_not_warn(self):
        self.assertEqual(self.scope_warnings(plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportedDevices=["A14"],
                               DPSupportInclude=[{"Devices": ["A14"],
                                                  "Builds": ["24A446"]}])})), [])

    def test_unscoped_set_without_a_cpu_restriction_still_warns(self):
        found = self.scope_warnings(plist_dict(DPExploitFlavors={
            "default": flavour(DPSupportInclude=[{"Builds": ["24A446"]}])}))
        self.assertEqual(len(found), 1, found)
        self.assertNotIn("excludes", found[0])


class VersionTests(unittest.TestCase):
    def test_compare_pads_the_shorter_version(self):
        self.assertEqual(plist_check.compare_versions("27.0", "27.0.0"), 0)
        self.assertEqual(plist_check.compare_versions("27.0.1", "27.0"), 1)
        self.assertEqual(plist_check.compare_versions("26.10", "26.9"), 1)


class RepositoryPlistTests(unittest.TestCase):
    """The two plists this chain actually ships."""

    TERMINUS = os.path.join(REPO, "Cyanide", "kexploit", "Terminus", "Info.plist")
    SPTM = os.path.join(REPO, os.pardir, "Dopamine", "Application", "Dopamine",
                        "Exploits", "SPTMBypass", "Info.plist")

    def need_dopamine(self):
        # The PPL stage is a module of the Dopamine fork, which is a sibling
        # checkout locally and absent on a runner. Its plist is then simply not
        # part of what this repository ships, so there is nothing to assert.
        if not os.path.exists(self.SPTM):
            self.skipTest("no sibling Dopamine checkout")

    def shipped(self):
        """Both plists here, or only Terminus when the fork is somewhere else."""
        return [path for path in (self.TERMINUS, self.SPTM) if os.path.exists(path)]

    def test_terminus_is_a_kernel_module(self):
        problems, _ = check_path(self.TERMINUS)
        self.assertEqual(problems, [])

    def test_sptm_bypass_is_a_ppl_module(self):
        self.need_dopamine()
        problems, _ = check_path(self.SPTM)
        self.assertEqual(problems, [])

    def test_sptm_bypass_supports_the_a14_builds(self):
        self.need_dopamine()
        with open(self.SPTM, "rb") as handle:
            info = plistlib.load(handle)
        for build in ("24A437", "24A446", "24A5390f"):
            self.assertTrue(plist_check.supported_for(
                info, "iPhone13,3", "27.0.1", build)["default"], build)

    def test_the_chain_runs_on_every_a14_iphone(self):
        for path in self.shipped():
            with open(check_path_file(path), "rb") as handle:
                info = plistlib.load(handle)
            for machine in ("iPhone13,1", "iPhone13,2", "iPhone13,3", "iPhone13,4"):
                self.assertTrue(plist_check.supported_for(
                    info, machine, "27.0.1", "24A446")["default"], (path, machine))

    def test_the_chain_does_not_run_on_a_later_cpu(self):
        # An A15 has no kernel exploit on iOS 27, and the PPL stage is AGX G13
        # firmware: running either one on a later SoC is a crash, not a no-op.
        for path in self.shipped():
            with open(check_path_file(path), "rb") as handle:
                info = plistlib.load(handle)
            for machine in ("iPhone14,2", "iPhone14,5", "iPhone15,2", "iPhone16,1"):
                self.assertFalse(plist_check.supported_for(
                    info, machine, "27.0.1", "24A446")["default"], (path, machine))

    def test_the_chain_does_not_run_outside_its_version_range(self):
        # The build id has to be one the include list does not carry, because
        # `DPSupportInclude` flips a build in regardless of the version -- that
        # is what makes it useful for a build whose version string lags, and it
        # is why the pairing here matters: 26.6 shipped 23G93.
        pairs = (("26.6", "23G93"), ("27.3", "24D50"), ("28.0", "25A100"))
        for path in self.shipped():
            with open(check_path_file(path), "rb") as handle:
                info = plistlib.load(handle)
            for ios, build in pairs:
                self.assertFalse(plist_check.supported_for(
                    info, "iPhone13,3", ios, build)["default"], (path, ios))

    def test_no_shipped_plist_has_an_unscoped_support_set(self):
        for path in self.shipped():
            _, warnings = check_path(path)
            offending = [warning for warning in warnings
                         if "applies to every device" in warning]
            self.assertEqual(offending, [], path)


def check_path_file(path):
    if not os.path.exists(path):
        raise unittest.SkipTest(f"{path} is not in this checkout")
    return path


def check_path(path):
    if not os.path.exists(path):
        raise unittest.SkipTest(f"{path} is not in this checkout")
    return plist_check.check_plist(path)


if __name__ == "__main__":
    unittest.main()
