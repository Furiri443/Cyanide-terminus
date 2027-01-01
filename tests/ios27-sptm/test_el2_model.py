#!/usr/bin/env python3
"""The derived model of SPTM's enforcement surface stays true.

Two failure modes this guards against.

1. A monitor build that changes the model.  The chain's PPL stage assumes SPTM
   does not re-walk EL1 page tables per access and does not hold XNU under a
   stage-2 tree.  If a future SPTM starts doing either, the design in
   SPTM-BYPASS-ANALYSIS.md is obsolete, and the recorded models must be
   re-derived rather than quietly kept.

2. A regression in `el2_model.py` itself.  It had two, both silent and both
   producing a confident "absent" for something present:

     - a linear sweep without `skipdata` stopped at the first undecodable word,
       so most of `__text` was never scanned;
     - reading `msr sreg, Xt` with the `mrs` convention counted every register
       write as a read, so `msr hpfar_el2, x1` looked like fault-path reading.

   The fixtures below encode the register accesses by hand so the scan is
   checked against ARM64 encodings, not against the scanner's own parser.
"""
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/sptm"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import analyze  # noqa: E402
import el2_model  # noqa: E402

from test_sptm_tools import BASE, NOP, RET, TEXT_OFF, build_macho  # noqa: E402

MODELS = ROOT / "tools/sptm"
BUILDS = ("24A5390f", "24A437", "24A446", "24B119", "24C101")

# The two violation names 27.0 added to the T8020 DART enumeration.  They are
# the only addition to the EL1-facing surface across the whole iOS 27 series.
NEW_DART_VIOLATIONS = {
    "VIOLATION_T8020_DART_PS_WR_DIS_RACE",
    "VIOLATION_T8020_DART_SID_TRANSLATION_DISABLED",
}


def sysreg(op1, crn, crm, op2, rt=0, load=True):
    """Encode `mrs Rt, sreg` (load) or `msr sreg, Rt` for op0=3 system registers."""
    assert 0 <= rt < 32
    return (0xD5000000
            | (0x200000 if load else 0)       # bit 21: 1 = read
            | (3 << 19)                       # op0
            | (op1 << 16) | (crn << 12) | (crm << 8) | (op2 << 5) | rt)


HCR_EL2 = (4, 1, 1, 0)
HPFAR_EL2 = (4, 6, 0, 4)
FAR_EL2 = (4, 6, 0, 0)
ESR_EL2 = (4, 5, 2, 0)
VTTBR_EL2 = (4, 2, 1, 0)
VTCR_EL2 = (4, 2, 1, 2)

BTI_C = 0xD503245F
MSR_VTTBR_XZR = sysreg(*VTTBR_EL2, rt=31, load=False)   # xzr is register 31


def words(*encoded):
    return list(encoded)


def scan(*encoded):
    macho = analyze.MachO(build_macho(words(*encoded) + [RET] * 4))
    return el2_model.scan_code(macho)


class RegisterDirection(unittest.TestCase):
    def test_a_write_is_not_counted_as_a_read(self):
        # `msr hpfar_el2, x1` -- exactly what the monitor's exception return
        # does at 0xfffffff02709a78c in 24A446.  Counting it as a read makes
        # the fault path look like it consults fault information.
        code = scan(sysreg(*HPFAR_EL2, rt=1, load=False))
        self.assertEqual(code["regs"]["hpfar_el2"]["read"], [])
        self.assertEqual(len(code["regs"]["hpfar_el2"]["write"]), 1)

    def test_a_read_is_counted_as_a_read(self):
        code = scan(sysreg(*FAR_EL2, rt=0, load=True),
                    sysreg(*ESR_EL2, rt=1, load=True))
        self.assertEqual(len(code["regs"]["far_el2"]["read"]), 1)
        self.assertEqual(len(code["regs"]["esr_el2"]["read"]), 1)

    def test_an_xzr_write_is_recorded_as_a_clear(self):
        code = scan(MSR_VTTBR_XZR)
        self.assertEqual(len(code["regs"]["vttbr_el2"]["write"]), 1)
        self.assertEqual(len(code["regs"]["vttbr_el2"]["zero_write"]), 1)


class SweepCoverage(unittest.TestCase):
    def test_an_undecodable_word_does_not_end_the_sweep(self):
        # A jump table or literal pool inside __text used to stop capstone,
        # hiding everything after it.  The access after the bad word must
        # still be found, and the bad word must be accounted for.
        code = scan(NOP, 0xFFFFFFFF, NOP,
                    sysreg(*ESR_EL2, rt=2, load=True), RET)
        self.assertEqual(len(code["regs"]["esr_el2"]["read"]), 1)
        self.assertGreater(code["skipped_bytes"], 0)

    def test_the_scanned_instruction_count_is_reported(self):
        # `scan` pads each fixture with four RETs.
        code = scan(NOP, NOP, RET)
        self.assertEqual(code["decoded"], 7)


class MaskParsing(unittest.TestCase):
    def test_capstone_immediate_forms(self):
        self.assertEqual(el2_model.parse_and_mask("x0, x0, #0xfffffff"), 0xFFFFFFF)
        self.assertEqual(el2_model.parse_and_mask("x0, x0, #0xfffffffff8000001"),
                         0xFFFFFFFFF8000001)
        self.assertEqual(el2_model.parse_and_mask("x0, x0, #28"), 28)

    def test_forms_that_are_not_a_mask(self):
        self.assertIsNone(el2_model.parse_and_mask("x0, x1, x2"))
        self.assertIsNone(el2_model.parse_and_mask("x0, x0, x1, lsl #3"))
        self.assertIsNone(el2_model.parse_and_mask(""))


class LeafAccessor(unittest.TestCase):
    def test_bti_msr_ret_is_an_accessor(self):
        code = {"bti_sites": {0x1000}, "ret_sites": {0x1008}}
        self.assertTrue(el2_model.is_leaf_accessor(0x1004, code))

    def test_a_write_inside_a_larger_function_is_not(self):
        code = {"bti_sites": {0x1000}, "ret_sites": {0x2000}}
        self.assertFalse(el2_model.is_leaf_accessor(0x1004, code))


class RecordedModels(unittest.TestCase):
    """The committed snapshots agree with each other and with the design."""

    @classmethod
    def setUpClass(cls):
        cls.models = {b: json.loads((MODELS / f"el2-model-{b}.json").read_text())
                      for b in BUILDS}

    def test_every_build_answers_the_same_way(self):
        # The CPU-side model must not depend on which iOS 27 build is installed:
        # the chain runs on 27.0 beta 4 and on 27.0.1.
        for field in ("q1_fault_time_stage1_walk", "q2_second_stage_for_xnu",
                      "q3_tlb_maintenance", "q4_el1_roots_installed_from_el2",
                      "q5_dma_implementation"):
            answers = {b: self.models[b]["verdict"][field] for b in BUILDS}
            self.assertEqual(len(set(json.dumps(a, sort_keys=True)
                                     for a in answers.values())), 1,
                             f"{field} differs between builds: {answers}")

    def test_the_monitor_never_walks_a_table_in_the_fault_path(self):
        for build in BUILDS:
            verdict = self.models[build]["verdict"]
            self.assertEqual(verdict["q1_fault_time_stage1_walk"], "absent", build)
            evidence = self.models[build]["evidence"]
            self.assertEqual(evidence["hpfar_el2_reads"], 0, build)
            # The only FAR_EL2/ESR_EL2 reads sit in the exception frame save.
            self.assertEqual(evidence["fault_register_reads"], 2, build)
            self.assertLessEqual(evidence["fault_register_window"]["span"], 0x10, build)

    def test_the_single_at_operation_is_a_va_helper(self):
        for build in BUILDS:
            at_ops = self.models[build]["evidence"]["at_ops"]
            self.assertEqual([op["op"] for op in at_ops], ["s1e1r, x19"], build)

    def test_no_stage_two_walk(self):
        for build in BUILDS:
            verdict = self.models[build]["verdict"]
            self.assertEqual(verdict["q2_second_stage_for_xnu"], "not-walked", build)
            roles = {site["role"] for site in self.models[build]["evidence"]["stage2_sites"]}
            self.assertTrue(roles <= {"accessor", "clear"}, f"{build}: {roles}")

    def test_the_el1_roots_are_installed_from_el2(self):
        for build in BUILDS:
            evidence = self.models[build]["evidence"]
            self.assertTrue(self.models[build]["verdict"]["q4_el1_roots_installed_from_el2"],
                            build)
            self.assertGreater(evidence["el1_table_registers"]["ttbr1_el1_writes"], 0, build)
            self.assertGreater(evidence["tlbi_sites"], 0, build)

    def test_the_callable_surface_is_what_the_documents_claim(self):
        # 40 ids on every build but 27.3.1, which adds REMAP_REGION_RNX.
        expected = {"24A5390f": 40, "24A437": 40, "24A446": 40,
                    "24B119": 40, "24C101": 41}
        for build, count in expected.items():
            surface = self.models[build]["surface"]
            self.assertEqual(len(surface["function_ids"]), count, build)
            self.assertIn("SPTM_FUNCTIONID_MAP_PAGE", surface["mapping_calls"], build)
            # Every classified call must be a real id, and the two classes
            # must not overlap.
            self.assertTrue(set(surface["mapping_calls"])
                            <= set(surface["function_ids"]), build)
            self.assertFalse(set(surface["mapping_calls"])
                             & set(surface["boot_only_calls"]), build)

    def test_the_dart_violation_delta_is_exactly_the_two_new_checks(self):
        beta4 = set(self.models["24A5390f"]["surface"]["dart_violations"])
        later = set(self.models["24A446"]["surface"]["dart_violations"])
        self.assertEqual(later - beta4, NEW_DART_VIOLATIONS)
        self.assertEqual(beta4 - later, set())
        # 27.2 and 27.3.1 add nothing further on this path.
        for build in ("24B119", "24C101"):
            self.assertEqual(set(self.models[build]["surface"]["dart_violations"]), later)

    def test_the_a14_dma_engine_is_the_one_the_monitor_compiled_in(self):
        for build in BUILDS:
            surface = self.models[build]["surface"]
            self.assertEqual(surface["dart_tokens"], ["T8020"], build)
            self.assertIn("SPTM_DISPATCH_TABLE_T8020_DART_XNU",
                          surface["dispatch_tables"], build)


class DeviceTreeFacts(unittest.TestCase):
    """The A14 device tree declares the DART the monitor implements."""

    @classmethod
    def setUpClass(cls):
        cls.facts = json.loads((MODELS / "el2-device-a14.json").read_text())

    def test_the_a14_dart_is_t8020(self):
        self.assertIn("dart,t8020", self.facts["dart_compatible"])

    def test_the_gpu_sits_behind_its_own_mapper(self):
        self.assertIn("iommu-mapper,gfx", self.facts["iommu_mappers"])

    def test_the_ctrr_lock_groups_are_present(self):
        self.assertEqual(self.facts["ctrr_lock_groups"],
                         ["amcc-ctrr-a", "amcc-ctrr-b", "amcc-ctrr-c", "amcc-ctrr-d"])


if __name__ == "__main__":
    unittest.main()
