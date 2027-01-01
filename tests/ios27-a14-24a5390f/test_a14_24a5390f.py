#!/usr/bin/env python3
"""iPhone 12 family (iPhone13,1-13,4) on iOS 27.0 beta 4 (24A5390f).

All four models share one kernelcache.release.iphone13 whose decoded payload
SHA-256 is f62b260917eaddac060254fc4f6cadd79fd4213d2ed596dcc72a7f2dbdd3bf1f
(xnu-13432.0.94.502.2~2). The RemoteCall offset block was derived from that
exact kernelcache; the ANE carrier uses the generic one-map zero plan because
the two-map zero_h18 load is rejected on this beta with ANE code 6 (0x10004).
These checks are static and run without clang.
"""
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
KRW = ROOT / "Cyanide/terminus/sources/krw"
KEX = ROOT / "Cyanide/kexploit"
PROFILES = ROOT / "tools/terminus/device_profiles"
TARGET = "KRWDuoRemoteCallTarget24A5390fH13Phone13_3"
KERNEL_SHA = "f62b260917eaddac060254fc4f6cadd79fd4213d2ed596dcc72a7f2dbdd3bf1f"
MACHINES = ("iPhone13,1", "iPhone13,2", "iPhone13,3", "iPhone13,4")

OFF = (KRW / "offsets_24a94425.h").read_text(encoding="utf-8", errors="replace")
DUO = (KRW / "duo_milestone.m").read_text(encoding="utf-8", errors="replace")
TARGET_M = (KRW / "target.m").read_text(encoding="utf-8", errors="replace")
WRITE_M = (KRW / "krw_ane_write.m").read_text(encoding="utf-8", errors="replace")
BACK = (KEX / "terminus_backend.m").read_text(encoding="utf-8", errors="replace")
MANIFEST = (KRW / "kernel_manifest.h").read_text(encoding="utf-8", errors="replace")
PROFILE_M = (KRW / "target_profile.m").read_text(encoding="utf-8", errors="replace")
MATRIX = (ROOT / "SUPPORT-MATRIX.md").read_text(encoding="utf-8", errors="replace")
REFERENCE = (ROOT / "tools/terminus/rcfinder/reference.py").read_text(
    encoding="utf-8", errors="replace")


class A14BetaOffsets(unittest.TestCase):
    def test_enum_and_selector(self):
        enum = re.search(r"typedef enum \{[^}]*\} KRWDuoRemoteCallTarget;", OFF, re.S)
        self.assertIsNotNone(enum)
        self.assertIn(TARGET, enum.group(0))

        selector = OFF[OFF.index("KRWDuoRemoteCallTarget KRWDuoRemoteCallCurrentTarget"):
                       OFF.index("KRWDuoRemoteCallOffsetsForCurrentTarget(void)")]
        branch = selector[:selector.index(f"target = {TARGET};")].rsplit("else if", 1)[1]
        for machine in MACHINES:
            self.assertIn(f'"{machine}"', branch)
        self.assertIn('KRWDuoOffsetsBuildEquals("24A5390f")', branch)

    def test_offset_block(self):
        block = re.search(
            r"if \(target == " + TARGET +
            r"\) \{\s*static dispatch_once_t once;.*?"
            r"offsets = kKRWDuoRemoteCallOffsets24A94425;(.*?)"
            r"return &offsets;\s*\n    \}", OFF, re.S)
        self.assertIsNotNone(block, "24A5390f A14 RemoteCall offsets block missing")
        actual = {}
        body = block.group(1)[:block.group(1).index("if (TerminusResolvedProcTaskOffset)")]
        for m in re.finditer(
                r"offsets\.(\w+)\s*=\s*(?:UINT64_C\()?(0x[0-9a-fA-F]+|0)", body):
            actual[m.group(1)] = int(m.group(2), 0)
        expected = {
            "allproc": 0xfffffff00ad44740,
            "pid_hash_descriptor": 0xfffffff00ad864f8,
            "platform_task_policy": 0, "proc_list_next": 0, "proc_ro": 0x18,
            "proc_ro_ucred": 0x30, "proc_pid": 0x60, "proc_name": 0x55c,
            "proc_task": 0, "proc_pid_hash_link": 0xa0, "proc_uthlist": 0x90,
            "proc_sigacts": 0x190, "proc_sigmask": 0x548, "proc_sigignore": 0x54c,
            "proc_sigcatch": 0x550, "task_threads": 0x50, "task_map": 0x28,
            "task_itk_space": 0x310, "task_exc_guard": 0x5f4,
            "task_map_access_flags": 0x6c8, "task_shared_region_slide": 0x624,
            "vm_map_pmap": 0x58, "pmap_tte": 0, "pmap_ttep": 0x8, "pmap_min": 0x10,
            "pmap_max": 0x18, "pmap_pt_attr": 0x20, "thread_task_threads": 0x3f8,
            "thread_t_tro": 0x408, "thread_options": 0xc8,
            "thread_machine_flags": 0x100, "thread_control_port": 0x440,
            "thread_machine_user_state": 0x110, "thread_machine_kstackptr": 0x150,
            "thread_machine_cpu_data": 0x1b0, "thread_rop_pid": 0x1c8,
            "thread_jop_pid": 0x1d0, "thread_mutex_lck_mtx_data": 0x430,
            "thread_ctid": 0x4e0, "thread_mach_exc_os_reason": 0x3a8,
            "thread_mach_exc_type": 0x3ac, "thread_mach_exc_code": 0x3b0,
            "thread_mach_exc_subcode": 0x3b8, "thread_ipc_active": 0x423,
            "thread_ast": 0x424, "thread_size": 0x588,
            "cpu_active_thread": 0x30, "cpu_pending_ast": 0x4c,
            "uthread_siglist": 0xf4, "uthread_sigmask": 0xfc, "uthread_list": 0x118,
            "thread_zone_element_size": 0x788, "thread_ro_owner": 0,
            "thread_ro_task": 0x28, "thread_ro_exc_actions": 0x30,
            "arm_kernel_saved_state_sp": 0x60, "ipc_space_table": 0x48,
            "ipc_entry_object": 0, "ipc_entry_size": 0x18, "ipc_port_kobject": 0x50,
        }
        for key, value in expected.items():
            self.assertEqual(actual.get(key), value,
                             f"{key}: got {actual.get(key)!r}, expected {value:#x}")
        self.assertEqual(set(actual), set(expected))
        self.assertIn(KERNEL_SHA, OFF[:OFF.index(f"if (target == {TARGET})")])
        for override in ("TerminusResolvedAllproc", "TerminusResolvedPidHashDescriptor",
                         "TerminusResolvedPlatformTaskPolicy",
                         "TerminusResolvedProcTaskOffset",
                         "TerminusResolvedThreadTROOffset",
                         "TerminusResolvedThreadROTaskOffset"):
            self.assertIn(override, block.group(0))

    def test_runtime_layout_helpers(self):
        old = re.search(r"static BOOL RCIsOldKernelVALayout\(void\) \{(.*?)^\}",
                        DUO, re.S | re.M)
        self.assertIsNotNone(old)
        self.assertIn(TARGET, old.group(1))
        derive = re.search(r"static void RCDeriveProcTaskOffset\(uint64_t proc\) \{(.*?)\n\}",
                           DUO, re.S)
        self.assertIsNotNone(derive)
        self.assertIn(TARGET, derive.group(1))
        self.assertIn('"24A5390fH13Phone13_3"', REFERENCE)
        for machine in MACHINES:
            self.assertIn(f'("{machine}", "24A5390f")', REFERENCE)

    def test_profiles_manifest_and_admission(self):
        gate = BACK[BACK.index("static bool TerminusCyanideOffsetsSupported"):
                    BACK.index("static const KRWKernelManifestEntry *TerminusExperimentalEntry")]
        branch = gate[gate.index('// iPhone 12 family on iOS 27.0 beta 4 (24A5390f)'):]
        self.assertIn('isEqualToString:@"24A5390f"', branch)
        for machine in MACHINES:
            self.assertIn(f'isEqualToString:@"{machine}"', branch)
        self.assertLess(branch.index(f'isEqualToString:@"{MACHINES[0]}"'),
                        branch.index("return false;"))

        for machine in MACHINES:
            key = machine.split(",")[1]
            profile = json.loads((PROFILES / f"iphone13,{key}-24a5390f.json").read_text())
            self.assertEqual(profile["kernel_sha256"], KERNEL_SHA)
            self.assertEqual(profile["remotecall"], TARGET)
            self.assertEqual(profile["machine"], machine)
            self.assertEqual(profile["build"], "24A5390f")
            self.assertEqual(profile["terminus_plan"]["plan_supported"], True)
            self.assertEqual(profile["evidence"]["zero_map_count"], 1)
            self.assertEqual(profile["evidence"]["hwx_cpu_subtype"], 4)
            self.assertRegex(MANIFEST, rf'"iphone13,{key}-24A5390f", "{machine}", '
                                       rf'"24A5390f", "{KERNEL_SHA}", 4, 1, 1, 1')
            self.assertIn(f'.identifier = "iphone13,{key}-24A5390f", '
                          f'.machine = "{machine}", .build = "24A5390f"', PROFILE_M)
        self.assertIn("`24A5390f` | Supported | iPad17,3, iPhone 12, "
                      "iPhone 12 Pro, iPhone 12 Pro Max, iPhone 12 mini", MATRIX)

    def test_backend_allproc_anchor(self):
        start = BACK.index("static uint64_t TerminusAllprocStatic")
        body = BACK[start:BACK.index("uint64_t terminus_backend_allproc", start)]
        for machine in MACHINES:
            key = machine.split(",")[1]
            self.assertIn(f'strcmp(identifier, "iphone13,{key}-24A5390f") == 0', body)
        self.assertIn("return 0xfffffff00ad44740ULL;", body)
        # The backend anchor and the RemoteCall block must agree.
        block = OFF[OFF.index(f"if (target == {TARGET})"):]
        self.assertIn("offsets.allproc = UINT64_C(0xfffffff00ad44740);", block)


class A14BetaCarrierPlan(unittest.TestCase):
    def test_helper_and_case4_plan(self):
        helper = re.search(r"static BOOL KRWIsA14Phone13Beta24A5390f\(void\) \{(.*?)\n\}",
                           TARGET_M, re.S)
        self.assertIsNotNone(helper)
        body = helper.group(1)
        for machine in MACHINES:
            self.assertIn(f'"{machine}"', body)
        self.assertIn('if (strcmp(build, "24A5390f") != 0) return NO;', body)

        case4 = TARGET_M[TARGET_M.index("        case 4:\n"):TARGET_M.index("        case 5:\n")]
        self.assertIn("configured.transientZeroWrite = YES;", case4)
        self.assertIn('configured.cloneArchitecture = "h13";', case4)
        self.assertIn("read = &kReadH13;", case4)
        # Non-beta A14 keeps the two-map H18 zero carrier.
        self.assertIn("configured.zeroMapCount = 2;", case4)
        self.assertIn("zero = &kZeroRedirect;", case4)
        beta = case4[case4.index("KRWIsA14Phone13Beta24A5390f()"):]
        self.assertIn("configured.zeroMapCount = 1;", beta)
        self.assertIn("configured.acceptsCompletedLoad = YES;", beta)
        self.assertIn("zero = &kZeroGeneric;", beta)
        self.assertNotIn("m1IPad", beta)

    def test_expected_failure_diagnostic(self):
        for token in ("numIn=%u numOut=%u", "domain=%@ code=%ld",
                      "underlying=%@ stage=%@", 'result.loadError.userInfo'):
            self.assertIn(token, WRITE_M)


if __name__ == "__main__":
    unittest.main()
