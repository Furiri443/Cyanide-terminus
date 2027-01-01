# SPTM bypass surface for A14 / iOS 27.0 beta 4 (24A5390f), compared against 27.0.1 and later

Scope: iPhone13,2 / iPhone13,3 (A14 T8101, `RELEASE_ARM64_T8101`), the SPTM
monitor image inside the IPSW. The question is which parts of the monitor's
XNU-callable surface changed between the build we ship for (27.0 beta 4,
`24A5390f`, SPTM 820.0.16) and the builds the same devices run afterwards
(27.0.1 `24A446`, 27.2 `24B119`, 27.3.1 `24C101`), and therefore which beta-4
behaviour is worth attacking and which is wasted effort.

Everything below is derived from the images themselves. Nothing is quoted from
a CVE database, and no claim here says a bug is reachable - only that Apple
changed a specific check, in a specific function, on a specific path, between
two named builds.

## 1. Method

`Firmware/sptm.t8101.release.im4p` is not encrypted. It sits inside an 11 GB
zip64 IPSW, so the tooling fetches the zip central directory and the ~190 KB
member with HTTP range requests instead of the whole archive:

```
tools/sptm/slicer.py     remote/local zip64 range extractor
tools/sptm/im4p.py       DER IM4P parse + LZFSE decode
tools/sptm/analyze.py    Mach-O report / strings / diff / regions / xref / disasm
tools/sptm/inventory.py  build -> SPTM version map, per device
tools/sptm/pipeline.py   fetch + decode + diff + report, the CI entry point
tools/sptm/presence.py   "does this build contain this symbol" matrix
tools/sptm/xcheck.py     cross-check the parser against Apple's otool
tools/sptm/el2_model.py  derive what the monitor enforces (see §7)
```

The diff is content-based, not address-based: the image has no
`LC_FUNCTION_STARTS`, so `analyze.py diff` hashes 32-byte code blocks and runs a
`SequenceMatcher` over the hash streams. Code that moved is treated as equal;
code that changed shows up with its new address even when the whole text
section moved by `0x4000` (which it does: `__text` starts at
`0xfffffff027094000` in beta 4 and `0xfffffff027098000` from 27.0 GM on).
Each changed range is then labelled with the function-name strings reachable
from it through resolved `adrp`/`add` pairs, which is how the rewritten windows
below got their names.

Reproduce everything in this document:

```powershell
$env:PYTHONUTF8=1
python tools\sptm\pipeline.py --builds 24A5390f 24A437 24A446 24B119 24C101 `
  --local "24A5390f=D:\TermiusEX\iPhone13,2,iPhone13,3_27.0_24A5390f_Restore\Firmware\sptm.t8101.release.im4p" `
  --out D:\TermiusEX\.work\sptm
python tools/sptm\presence.py --needles-file tools\sptm\needles-820.txt `
  --binaries b4=D:\TermiusEX\.work\sptm\sptm-iPhone132-24A5390f.bin `
             27.0.1=D:\TermiusEX\.work\sptm\sptm-iPhone132-24A446.bin `
  --markdown
# and the derived model, which CI re-checks against the committed snapshots
python tools\sptm\el2_model.py model D:\TermiusEX\.work\sptm\sptm-24A446.bin `
  --json tools\sptm\el2-model-24A446.json
python tools\sptm\el2_model.py check D:\TermiusEX\.work\sptm\sptm-24A446.bin `
  tools\sptm\el2-model-24A446.json
```

Beta 4 is passed with `--local` because Apple's CDN only carries release
builds; the IPSW for it is the one already in the restore folder. Everything
else is sliced from `updates.cdn-apple.com` for `iPhone13,2`.

## 2. Version map

| build | iOS | SPTM | source version | `__text` | strings | uuid |
| --- | --- | --- | --- | --- | --- | --- |
| `24A5390f` | 27.0 beta 4 | `820.0.16` | `820.0.16.0.0` | 345,680 @ `0xfffffff027094000` | 2182 | `A0157110E731397E87171D938493E191` |
| `24A437` | 27.0 GM | `820.0.22` | `820.0.22.0.0` | 354,132 @ `0xfffffff027098000` | 2277 | `1693386C1F3A346B906D804E7138B2F1` |
| `24A446` | 27.0.1 | `820.0.22` | `820.0.22.0.0` | 354,132 @ `0xfffffff027098000` | 2277 | `1693386C1F3A346B906D804E7138B2F1` |
| `24B119` | 27.2 | `820.40.24` | `820.40.24.0.0` | 357,996 @ `0xfffffff027098000` | 2299 | `88CA33DCBE08313DAF19397E47C76983` |
| `24C101` | 27.3.1 | `820.60.12` | `820.60.12.0.0` | 359,076 @ `0xfffffff027098000` | 2308 | `A9D7130B92B437F6BFE4653FBC722AF0` |

Two rows matter for planning:

- **27.0 GM and 27.0.1 ship a byte-identical SPTM.** Same uuid, same text
  size, same string table, `diff --block 32` reports 0 rewritten bytes. So a
  monitor-level primitive derived against 27.0 covers 27.0.1 unchanged; the
  27.0.1 update is kernel-side.
- **Beta 4 is not a later build with holes - it is an older build with less
  code.** 820.0.16 has 95 fewer strings and no CPUTrace endpoint at all
  (section 3.2). Attack surface was *added* after beta 4, so "beta 4 is
  missing check X" is only interesting when X sits on a path beta 4 does
  expose.

## 3. What actually changed

### 3.1 The XNU-callable entry point set is frozen

`SPTM_FUNCTIONID_*` symbols, counted per build: **40, 40, 40, 40, 41**. The set
is identical from beta 4 through 27.2; 27.3.1 adds exactly one
(`SPTM_FUNCTIONID_REMAP_REGION_RNX`) and removes none. Names carrying the
`SPTM_DISPATCH_TABLE_` prefix number 16 in every build; §7.1's count comes from
that strict prefix, and a looser match that also catches
`SK_TO_SPTM_ENDPOINTID_REGISTER_DISPATCH_TABLE` (an entry-point id, not a
table) gives 17.

The dispatch validator is also unchanged - `dispatch_cmd_handler`,
`validate_dispatch_target`, `validate_dispatch_endpoint_id`,
`Invalid hop count in get_callee_state. hop_count: %lld`,
`Invalid calling_exec_mode %u` and
`Invalid calling domain in dispatch_cmd_handler` are present with identical
text in all five builds, and the hop/domain/permission violations
(`VIOLATION_ILLEGAL_DISPATCH_CMD / _DOMAIN / _TABLE / _PERMISSION /
_ENTRY_POINT / _TXM_STACK / _SPTM_DISPATCH_TABLE`) exist in beta 4 already.

Consequence: a primitive that has to *spoof caller domain / exec mode / hop
count* to reach an SPTM endpoint is not a beta-4 window. That validation has
not moved. Wrong-hop and wrong-domain calls panic in beta 4 exactly as they do
on 27.3.1.

### 3.2 820.0.16 -> 820.0.22 (27.0 beta 4 -> 27.0 GM / 27.0.1)

99 strings added, 4 removed (`SPTM-820.0.16` version banner plus three
`/Library/Caches/...` build-path strings), 234,624 bytes of code rewritten
across 507 ranges. Three substantive changes:

**(a) CPUTrace moves into the monitor.** The whole 13-endpoint
`SPTM_CPUTRACE_ENDPOINTID_*` family appears (`IS_MODE`, `PA_CRV_ADDR`,
`PA_CRV_SIZE`, `PA_SET_BASE`, `PA_START`, `PA_STOP`, `VA_DEINIT`,
`VA_FRM_LOCK`, `VA_FRM_UNLOCK`, `VA_INIT`, `VA_SET_BASE`, `VA_START`,
`VA_STOP`), with `cputrace.c`, `cputrace_validation.c`,
`validate_cputrace_va_region_id`, `validate_cputrace_pa_buffer`,
`validate_cputrace_strm_base_id`, `validate_cputrace_va_frame_vaddr`,
`validate_sptm_cputrace_mode`, `sptm_cputrace_hib_wake` and ten new
`VIOLATION_CPUTRACE_*` names. In beta 4 the *table id* exists
(`SPTM_DISPATCH_TABLE_CPUTRACE`) but none of the endpoints do - the monitor
reserved the slot before it had an implementation, so there is nothing on this
path to attack in 820.0.16.

Note the assert style on this new code: `%s: assert '...' failed.` appears for
the first time in 820.0.22, eight times, all inside CPUTrace, together with
`!(region_start & SPTM_PAGE_MASK)`, `!(region_size & SPTM_PAGE_MASK)`,
`!__builtin_add_overflow(region_start, region_size, &region_end)`,
`__builtin_add_overflow(region_size, SPTM_PAGE_SIZE, ...)` and
`non-canonical or unaligned output address %#llx`. Beta 4's monitor uses the
older `Assertion failed: %s, function %s, file %s, line %d.` form and has no
`assert '` strings at all - so a scan for those strings in 24A5390f correctly
returns nothing, and that absence means "this subsystem is not here", not
"this check was removed".

**(b) T8020 DART gains two translation-state violations.** The DART violation
enumeration is otherwise byte-identical between the two builds - the two new
names are appended at the end of the array, at
`0xfffffff02700ed0e` (`VIOLATION_T8020_DART_PS_WR_DIS_RACE`) and
`0xfffffff02700ed32` (`VIOLATION_T8020_DART_SID_TRANSLATION_DISABLED`) in
27.0.1. The whole `t8020dart.c` region was rewritten
(`0xfffffff0270d2c60` +38,432 bytes, labelled `sid`, `dart_id`, `cur_dva`,
`phys_addr`), along with `t8020dart_verify_txm_mapping`,
`t8020dart_validate_translation_settings`,
`t8020dart_write_or_verify_ttbr_locked` and
`t8020dart_bootstrap_dapf_instance_properties`. This is the only *new
security check* in the delta that sits on a path beta 4 exposes to XNU - see
candidate C1.

**(c) Frame pin state and FTE accounting.** `iommu_set_page_pinned_state`,
`set_page_pinned_state`, `frame_paddr`, `frame_vaddr`, `hib_validate_io_buffer_page`
and three `%s(%s:%d) - fte(%p), fte->type(%s), flags(%u), action(%u)` /
`in_flight_ops` / `policy` trace formats are new; the FTE type-class check
(`Type (%s) class of FTE (%p) does not match the type class of the
type-specific-data...`) exists in beta 4 but the windows around
`sptm_map_page`, `sptm_map_table`, `sptm_types.c` and
`cpu_page_table_tsd` were all rewritten. `release_uat_state_object` and
`state_guard_release` appear in the rewritten UAT window
(`0xfffffff0270ad800` +10,752 bytes).

### 3.3 820.0.22 -> 820.40.24 (27.2)

28 strings added. This is a *synchronisation* release for the memory paths:

- `uat_dekkerlock_lock`, `uat_dekker_gate_lock` with
  `UAT Dekker lock/gate acquisition timed out after %llu ns (spun for %llu
  cycles)` - bounded spinning on the two UAT locks.
- `uat_sync_outer_tlb_sapt_flush` - a named routine for pushing SAPT state to
  the outer TLB, which did not exist before.
- `verify-gmmu-tlbis-at-sync`, `gmmu-tlbi-verification-reg`,
  `gmmu-tlbi-verification-bit`, `%s: Failed to verify TLBI`,
  `%s: The GMMU TLBI verification register should be 8B-aligned` - the monitor
  now reads back a hardware TLBI counter to confirm flushes landed.
- `%s: %s: iommu_read_refcnt (0x%hhx) > read_refcnt(0x%x) for FTE %p` and the
  matching trace format gaining `iommu_read_refcnt(%u)` - an accounting
  invariant that did not exist in 27.0.
- `VIOLATION_NVME_ILLEGAL_HIBERNATION_QUEUE_LATCH` / `enforce_no_hib_latch`,
  `hib_header_copy->handoffPageCount < HIB_HANDOFF_PAGECOUNT_LIMIT`,
  `%s: unexpected size %u for property '%s'`,
  `sptm_allow_vm_isa_internal_guests` / `sptm_is_iuou_or_iuos_device`.

Read as a set: 27.2 is where Apple started *verifying* TLB state instead of
assuming it, added timeouts to monitor locks, and fixed reference counting on
DART frames. Those are the fixes you write after someone demonstrated a stale
translation.

### 3.4 820.40.24 -> 820.60.12 (27.3.1)

13 strings added, and the only functional novelty in the whole series:
`SPTM_FUNCTIONID_REMAP_REGION_RNX`, `sptm_remap_region_rnx`,
`sptm_prepare_region_for_remapping`, `target_papt.start`,
`target_papt.num_mappings`, plus PAPT range validation
(`PAPT_RANGE_ALLOCATE_BACKWARD cannot coexist with other flags`,
`no primary range found for requested alias at phys %p, size %u`,
`reserved VA range must not have a physical address`). A new region-remap
entry point with a mandatory primary-alias lookup - i.e. a new way to move a
mapping, and immediately a set of rules about which aliases it may target.

Irrelevant to beta 4 as an attack surface (the entry point does not exist
there); relevant as a hint that later 27.x keeps expanding region aliasing.

## 4. Presence matrix

Generated by `presence.py --needles-file tools/sptm/needles-820.txt`; the
needle list is in the repo so this table can be regenerated rather than
trusted.

| symbol | b4 `24A5390f` | 27.0 `24A437` | 27.0.1 `24A446` | 27.2 `24B119` | 27.3.1 `24C101` |
| --- | --- | --- | --- | --- | --- |
| `dispatch_cmd_handler` | yes | yes | yes | yes | yes |
| `validate_dispatch_target` | yes | yes | yes | yes | yes |
| `Invalid hop count in get_callee_state` | yes | yes | yes | yes | yes |
| `Invalid calling_exec_mode` | yes | yes | yes | yes | yes |
| `sptm_map_page` | yes | yes | yes | yes | yes |
| `sptm_map_table` | yes | yes | yes | yes | yes |
| `sptm_disjoint_op` | yes | yes | yes | yes | yes |
| `validate_surt_index` | yes | yes | yes | yes | yes |
| `sptm_validate_io_filters` | yes | yes | yes | yes | yes |
| `sptm_uat_prepare_fw_unmap` | yes | yes | yes | yes | yes |
| `cputrace_validation.c` | **absent** | yes | yes | yes | yes |
| `validate_cputrace_va_region_id` | **absent** | yes | yes | yes | yes |
| `sptm_cputrace_va_frame_unlock` | **absent** | yes | yes | yes | yes |
| `VIOLATION_CPUTRACE_VA_REGION` | **absent** | yes | yes | yes | yes |
| `assert '!(region_size & SPTM_PAGE_MASK)' failed.` | **absent** | yes | yes | yes | yes |
| `non-canonical or unaligned output address` | **absent** | yes | yes | yes | yes |
| `iommu_set_page_pinned_state` | **absent** | yes | yes | yes | yes |
| `hib_validate_io_buffer_page` | **absent** | yes | yes | yes | yes |
| `VIOLATION_T8020_DART_PS_WR_DIS_RACE` | **absent** | yes | yes | yes | yes |
| `VIOLATION_T8020_DART_SID_TRANSLATION_DISABLED` | **absent** | yes | yes | yes | yes |
| `uat_dekker_gate_lock` | **absent** | **absent** | **absent** | yes | yes |
| `uat_sync_outer_tlb_sapt_flush` | **absent** | **absent** | **absent** | yes | yes |
| `UAT Dekker gate acquisition timed out` | **absent** | **absent** | **absent** | yes | yes |
| `iommu_read_refcnt` | **absent** | **absent** | **absent** | yes | yes |
| `Failed to verify TLBI` | **absent** | **absent** | **absent** | yes | yes |
| `verify-gmmu-tlbis-at-sync` | **absent** | **absent** | **absent** | yes | yes |
| `enforce_no_hib_latch` | **absent** | **absent** | **absent** | yes | yes |
| `sptm_allow_vm_isa_internal_guests` | **absent** | **absent** | **absent** | yes | yes |
| `unexpected size %u for property` | **absent** | **absent** | **absent** | yes | yes |
| `SPTM_FUNCTIONID_REMAP_REGION_RNX` | **absent** | **absent** | **absent** | **absent** | yes |
| `sptm_remap_region_rnx` | **absent** | **absent** | **absent** | **absent** | yes |
| `PAPT_RANGE_ALLOCATE_BACKWARD cannot coexist with other flags` | **absent** | **absent** | **absent** | **absent** | yes |
| `reserved VA range must not have a physical address` | **absent** | **absent** | **absent** | **absent** | yes |

The two T8020 DART rows are the only DART violations that appear in this
series: they are appended after `VIOLATION_T8020_DART_INVALID_TLB_OP_INDEX`,
so every earlier enum value keeps its index across all five builds.

## 5. Ranked candidates for a 24A5390f SPTM bypass

Ranked by (reachable from a kernel read/write primitive beta 4 actually
exposes) x (Apple changed exactly this after beta 4). Each entry names the
mechanism to look at, not a bug that has been demonstrated.

### C1. T8020 DART translation state - highest value

Reachable: the T8101 build compiles `t8020dart.c` and carries
`IOMMU_ID_DART_T8020` plus the `dart,t8020` compatible string, and its dispatch
table id, `SPTM_DISPATCH_TABLE_T8020_DART_XNU`, is one of the 17 table ids in
every build. Behind it sit `SPTM_T8020_DART_INIT / MAP / MAP_TABLE / UNMAP /
UNMAP_TABLE / ENABLE_TRANSLATION / DISABLE_TRANSLATION / POWERUP / POWERDOWN /
CLEAR_ERR / CLEAR_PERF_INTERRUPTS / CLEAR_ALL_INTERRUPTS / QUERY_TLB /
SET_SMMU_WINDOW / CLEAR_SMMU_ERR / CLEAR_SMMU_PERF_INTERRUPTS`, all present in
beta 4. Which instances are actually registered comes from the device tree,
but the driver and the entry points are there in 820.0.16.

Changed after beta 4: the two new violations are a read-modify-write race on
the `PAGE_SIZE`/write-disable bit (`PS_WR_DIS_RACE`) and a stream whose
translation is disabled when the monitor believes it is enabled
(`SID_TRANSLATION_DISABLED`). Together with the rewritten
`t8020dart_verify_txm_mapping` and
`t8020dart_write_or_verify_ttbr_locked`, the shape of the fix is: after
writing translation settings, read the hardware back and confirm the mapping
and translation bits are what the monitor intended.

Why it is the top candidate: a DART stream that stops translating is not a
kernel-level problem. That peripheral then DMA-writes physical memory the
monitor has reserved - including SPTM's own page tables in `__LAST.__pinst`
and its `__TEXT_EXEC` - which makes this the shortest path from a kernel R/W
primitive to defeating SPTM itself rather than merely the kernel. It is also
the only beta-4-reachable subsystem that received *security* violations (as
opposed to trace formats or timeouts) in the 27.0 delta.

Concretely worth testing on beta 4: take a stream XNU is allowed to
`DISABLE_TRANSLATION` on, drive `MAP_TABLE` + `ENABLE_TRANSLATION` in a
different order than `t8020dart_validate_translation_settings` expects, and
see whether the monitor's pinned/TTBR state can be made to disagree with the
hardware for a window. On 27.0.1 the same sequence should hit
`PS_WR_DIS_RACE` or `SID_TRANSLATION_DISABLED`; if it panics there and not on
beta 4, that difference is the primitive.

### C2. UAT / SAPT outer-TLB synchronisation

Reachable: `SPTM_FUNCTIONID_MAP_PAGE / MAP_TABLE / UNMAP_TABLE /
UPDATE_REGION / UPDATE_DISJOINT / UPDATE_DISJOINT_MULTIPAGE / UNMAP_REGION /
UNMAP_DISJOINT`, and the SAPT revoke path
(`sptm_uat_revoke_sapt_multipage`, `SAPT Revocation is not supported (no
SAPT).` - present in beta 4).

Changed after beta 4 in three steps: 27.0 rewrote the
`prepare_fw_unmap` continuation machinery (`release_uat_state_object`,
`state_guard_release`, `Corrupted prepare_fw_unmap_data, cur_mapping greater
than num_mappings %p %zu %zu`); 27.2 added `uat_sync_outer_tlb_sapt_flush`
plus the Dekker lock/gate timeouts; 27.3.1 changed PAPT alias rules.

Why: `prepare_fw_unmap_data` is a kernel-supplied continuation struct that
carries an index (`cur_mapping`) against a count (`num_mappings`). An
in-monitor structure whose forward progress the caller drives is the classic
place for the monitor to walk one entry past what it validated. And "outer
TLB still holds a translation the monitor retired" is the standard way to keep
writing a frame after SPTM has retyped it to a monitor- or TXM-owned object.
The fact that 27.2 introduced a *named flush routine* for exactly that
boundary is the strongest available signal that the boundary needed
strengthening.

On beta 4 there is no `uat_sync_outer_tlb_sapt_flush` and no lock timeout, so
a SMAP-style map/unmap ping-pong against a mapped-then-retyped frame is worth
measuring: if the frame can be written after `UNMAP_REGION` returns, the
monitor's model and the hardware's disagree.

### C3. FTE read-reference accounting on frame retype

Reachable: `MAP_PAGE`/`MAP_TABLE` return frames; `RETYPE` and `LOCKDOWN`
operate on them; `VIOLATION_OVERFLOW_RO_REFCNT / _WX_REFCNT / _NESTED_REFCNT /
_USER_REFCNT` exist in beta 4.

Changed after beta 4: `iommu_set_page_pinned_state` is new in 27.0 (the
concept is absent in 820.0.16 by string), and 27.2 adds
`%s: %s: iommu_read_refcnt (0x%hhx) > read_refcnt(0x%x) for FTE %p` - an
explicit invariant that the peripherals' read count cannot exceed the FTE's
read reference count. A monitor that under-counts outstanding peripheral reads
will allow a retype that hardware is still reading through.

Beta 4's path is *different*, not merely unpatched: without pin state the
retype decision is made on refcounts alone. The experiment is to get
`read_refcnt` to zero (or one) while a DART stream still holds a read
reference, then retype the frame to a monitor-owned type and see whether
beta 4 accepts it and 27.2 does not.

### C4. SURT index validation

Reachable without a kernel bug: `SPTM_FUNCTIONID_SIGN_USER_POINTER`,
`BATCH_SIGN_USER_POINTER`, `SURT_ALLOC`, `SURT_FREE`, `AUTH_USER_POINTER`.
This is the userland-facing part of the monitor.

Changed after beta 4: `validate_surt_index` exists in all five builds but its
window is rewritten in 27.2 (`0xfffffff0270e8f20` +18,880 bytes) and again in
27.3.1 (`0xfffffff0270e9340` +18,944 bytes) - the largest single-range
rewrites in those two deltas after `sptm_hib_begin`.

Why it is last among the reachable ones: it is a small, self-contained index
check that has been revised twice, which usually means the fix is a bounds
predicate rather than a design change. It is worth a look because the SURT
table is monitor state rather than a caller-supplied buffer, so an escaped
index writes monitor-owned memory with an offset the caller chose - but the
opportunity is narrow.

### C5. Not a beta-4 target: `REMAP_REGION_RNX`

The 27.3.1 region-remap entry point (`SPTM_FUNCTIONID_REMAP_REGION_RNX`,
`sptm_prepare_region_for_remapping`, mandatory primary-alias lookup) does not
exist in beta 4 and cannot be probed there. Recorded so that a technique
derived against 27.3.1 is not carried backwards: on 27.0 beta 4 / 27.0 /
27.0.1 that dispatch ID resolves to nothing.

### C6. The monitor's own VA translation utility - see §7.7

Raised by the derivation in §7 rather than by the diff, and deliberately not
ranked yet: `at s1e1r` at `0xfffffff0270ed978` makes the monitor translate a
caller-supplied EL1 address through whatever the EL1 tables currently say.

## 6. What this analysis does not establish

- A diff shows where Apple changed code, not that the old code was wrong.
  Every release also reflows unrelated functions: `sptm_hib_begin`,
  `validate_surt_index`, `sptm_first_phys`/`sptm_last_phys` and the
  `t8020dart` window are rewritten in deltas whose new strings say nothing
  about them.
- No candidate here has been exercised. Confirming any of C1-C4 needs a
  kernel read/write primitive on a live iPhone13,2/13,3 running 24A5390f, plus
  a 27.0.1 device for the differential check (does it panic there and not on
  beta 4). Neither is available in this workspace.
- Where a claimed write lands has to be checked, not assumed. The image has 13
  sections in every build and none of them is the monitor's translation
  tables: `__LAST.__pinst` is a 12-byte marker (`0xfffffff0270f0000` in beta 4,
  `0xfffffff0270f4000` from 27.0 GM on) and the tables are built into
  boot-reserved frames at run time. The ranges a primitive can meaningfully be
  aimed at are `__TEXT_EXEC.__text` (`0xfffffff027094000` in beta 4,
  `0xfffffff027098000` from 27.0 GM on, 345,680 / 354,132 bytes) and
  `__BOOTDATA.__data` (`0xfffffff027108000` / `0xfffffff02710c000`, 0x18000
  bytes). A "write" that lands in `__LATE_CONST.__late_const` or
  `__TEXT.__cstring` proves nothing.
- Absence of a string in beta 4 is absence of a *subsystem*, as with CPUTrace.
  Reading it as a removed check inverts the conclusion: beta 4 has less
  monitor surface, not a weaker version of the 27.0 surface.

## 7. The monitor's model, derived from the binaries

Sections 3-5 read the monitor as a *diff*: what changed. This section answers
the question the chain actually depends on - what does SPTM enforce, and does
it enforce it per access or only when called - and it answers it from the
instruction stream rather than from prose.

`tools/sptm/el2_model.py` computes the answers; `tests/ios27-sptm/test_el2_model.py`
re-checks them; the snapshots `tools/sptm/el2-model-<build>.json` are the
record. `check` fails CI if a build stops matching its snapshot, so a monitor
that starts policing accesses cannot be mistaken for one that does not.

### 7.1 The measured model

`model` over the five sliced binaries (full `__text` sweep, `skipdata` on):

| | b4 `24A5390f` | 27.0 `24A437` | 27.0.1 `24A446` | 27.2 `24B119` | 27.3.1 `24C101` |
| --- | --- | --- | --- | --- | --- |
| SPTM version | 820.0.16 | 820.0.22 | 820.0.22 | 820.40.24 | 820.60.12 |
| instructions decoded | 88,338 | 90,451 | 90,451 | 91,417 | 91,687 |
| `at` operations | 1 | 1 | 1 | 1 | 1 |
| HPFAR_EL2 reads | 0 | 0 | 0 | 0 | 0 |
| HPFAR_EL2 writes | 1 | 1 | 1 | 1 | 1 |
| FAR_EL2 + ESR_EL2 reads | 2 | 2 | 2 | 2 | 2 |
| VTTBR_EL2 r/w | 1/2 | 1/2 | 1/2 | 1/2 | 1/2 |
| VTCR_EL2 r/w | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 |
| TLB maintenance ops | 61 | 61 | 61 | 61 | 61 |
| TTBR0_EL1 writes | 4 | 4 | 4 | 4 | 4 |
| TTBR1_EL1 writes | 4 | 4 | 4 | 4 | 4 |
| EL1 function ids | 40 | 40 | 40 | 40 | 41 |
| DART violation names | 38 | 40 | 40 | 40 | 40 |
| fault-time stage-1 walk | absent | absent | absent | absent | absent |
| second-stage for XNU | not-walked | not-walked | not-walked | not-walked | not-walked |

Every CPU-side answer is identical across the whole series. The model does not
depend on which iOS 27 build is installed.

### 7.2 What each answer rests on

**No fault-time translation.** The monitor reads `FAR_EL2` and `ESR_EL2`
exactly once each, four bytes apart, at `0xfffffff02709839c` and
`0xfffffff0270983a0`, inside the synchronous-exception frame save that stores
`ELR_EL2`/`SPSR_EL2`/`FPSR`/`FPCR` into the same trap frame. It stores the
fault address and syndrome and continues; it never consults them to decide
anything. It never reads `HPFAR_EL2` at all - the single access is
`msr hpfar_el2, x1` at `0xfffffff02709a78c`, restoring the saved value on the
way back to EL1. There is no `at s12e1r`/`at s1e2r`, and no second-stage walk.

**The one `at`.** `at s1e1r, x19` at `0xfffffff0270ed978` sits in a small
helper that masks interrupts (`mrs daif` / `tst #0x1c0`), performs the
translation, reads `PAR_EL1`, and recombines `(PAR & ~0xFFF) | (VA & 0xFFF)`.
It is a VA-to-PA utility for a caller that already holds an EL1 virtual
address - the opposite of a fault handler. It is recorded as candidate C6
below because a utility that makes the monitor translate an
attacker-influenced EL1 address through attacker-controlled leaf tables is a
confused deputy by construction.

**No stage-2 tree.** VTTBR_EL2 and VTCR_EL2 appear five times in 90,451
instructions, and every one of them is a `bti c ; msr/mrs ; ret` accessor
(`0xfffffff0270c2b94`, `0xfffffff0270c2ba0`, `0xfffffff0270c2bac`,
`0xfffffff0270ecde8`, `0xfffffff0270ece0c`) or the `msr vttbr_el2, xzr` that
clears the register on the way back to XNU (`0xfffffff0270ddbe8`). A monitor
that walked a stage-2 tree would execute the walk itself; this one hands the
register to another routine. `guests` are handled by the `GUEST_*` function
ids, which is what the guest save/restore block at `0xfffffff0270ecde0` is for.

**The monitor owns the top of the EL1 walk.** `TTBR0_EL1`, `TTBR1_EL1`,
`TCR_EL1` and `SCTLR_EL1` are written from EL2 (`0xfffffff027098200` region,
via the `*_el12` aliases) and followed by `tlbi vmalle1`. Together with the
`CONFIGURE_ROOT`/`SWITCH_ROOT` function ids this is a root-install capability:
SPTM decides which top-level table EL1 uses, and leaves the leaves to XNU.

### 7.3 The resulting picture

The monitor enforces through three mechanisms, none of which is per-access:

1. **CTRR lock groups** - `amcc-ctrr-a`..`d` (phandles `0xc`..`0xf` in the A14
   device tree), locked at boot (`ctrr_lock_boot`, `CTRR-A already enabled!`),
   with `assert_ctrr_group_region_unlocked` guarding later use. This is
   hardware region protection, decided once. See 7.8: on A14 the description
   these depend on is never read, so this mechanism does not come up at all.
2. **The call-gated map API** - 17 of the 40 EL1-callable ids can add, remove
   or restate a mapping; each validates what it is handed, and nothing
   re-validates afterwards.
3. **Monitor-owned IOMMU state** - the guest DMA tables, plus the T8020 DART
   entry points.

### 7.4 What that means for the chain

The design in `SPTM-JAILBREAK-CHAIN.md` assumes that a mapping created through
a device path is not revisited by the monitor. The derivation says that is not
a lucky property of one build but the structure of the monitor: there is no
code that could revisit it. Concretely:

- A leaf PTE written once through a bus master is not "re-checked on next
  touch"; nothing in SPTM touches it again. `CONDEMN_LEAF_TABLE` /
  `UNCONDEMN_LEAF_TABLE` are calls XNU makes, not reactions to an unexpected
  mapping, so a stale-but-valid entry persists until XNU itself changes it.
- The remaining question is therefore not "can SPTM detect the forgery" but
  "which lock group does the writing master belong to", which is what
  `assert_ctrr_group_region_unlocked` and the DART SID translation state
  decide. That is a device-tree and IOMMU question, not a monitor-logic one.
- Because the model is invariant from 820.0.16 to 820.60.12, a technique that
  works against beta 4 is not invalidated by the 27.0/27.0.1 delta on the
  CPU-side. The delta touched only the DART path (7.5).

### 7.5 The delta, measured against the model

`compare` between the snapshots: the entire `surface` block is byte-identical
across all five builds except one field. Between 820.0.16 and 820.0.22 the DART
violation set grows by exactly two names,
`VIOLATION_T8020_DART_PS_WR_DIS_RACE` and
`VIOLATION_T8020_DART_SID_TRANSLATION_DISABLED`; nothing is removed, and
820.40.24 and 820.60.12 add nothing further. This corroborates §3.2(b) from the
other direction: the only new *check* Apple added on a beta-4-reachable path is
on the DART, and it is the check that matters for C1.

Judgement: `PS_WR_DIS_RACE` is a read-modify-write race on the write-disable
bit and `SID_TRANSLATION_DISABLED` is "hardware says this stream is not
translating, the monitor thinks it is" - both are exactly the disagreement C1
needs to create. Their existence in 27.0.1 and absence in beta 4 is the
strongest available signal in either direction: Apple found this boundary worth
policing in the release *after* the one this port targets.

### 7.6 A14 device facts that C1 depends on

`el2_model.py dt` over `DeviceTree.d53gap.adt` (27.0.1, iPhone13,2/13,3):

- `compatible = "dart,t8020"` at 0x143ec, on a node with `page-size` and
  `diag-config`. The monitor's only compiled DMA implementation is also
  T8020, and `SPTM_DISPATCH_TABLE_T8020_DART_XNU` is one of the 16 table ids.
  The T8020 endpoints are therefore *this SoC's* DART, not a foreign driver
  compiled in by accident - which is the premise C1 needs and previously only
  asserted.
- 20 `dart*` nodes including `dart-ane`, `dart-isp`, `dart-disp0`, `dart-jpeg0`,
  `dart-aop`, `dart-sep`, `dart-sio`.
- `iommu-mapper,gfx` - the GPU's own mapper, separate from `iommu-parent`, over
  the two `DENY`-tagged apertures already recorded in `A14-24A446-BYPASS.md`.
- `amcc-ctrr-a`..`d`, plus `sart-*` keys (`sart,coastguard`, `sart-ans`,
  `sart-power-reg-offset`).

### 7.7 Candidate C6 - the VA translation utility

New, and the only candidate this derivation added. `at s1e1r` (see 7.2) makes
the monitor perform a stage-1 read translation of a caller-supplied EL1
address. If a caller can reach this helper while holding a virtual address
whose leaf PTE it controls, the monitor translates through it and acts on the
resulting physical address. Recorded rather than ranked: its reachability
depends on which of the 40 function ids call it, and that call-graph is the
next thing to derive, not something this pass established.

### 7.8 The CTRR lock groups are not configured on A14 - measured, not assumed

7.6 recorded `amcc-ctrr-a`..`d` as device-tree facts. Reading the monitor's own
CTRR code against that tree closes the model's third enforcement point (the
lock groups), and closes it in the useful direction.

The whole CTRR family is gated by one byte, `0xfffffff0270905e0` (24A446), and
only `sptm_determine_kernel_ctrr` (`0xfffffff0270b2488`) writes it, from
`/chosen/kernel-ctrr-to-be-enabled`:

```
0x…0b25e0  b.ne 0x…0b2628      ; property absent -> strb wzr, flag 0
0x…0b25f8  cmp  w8, #0         ; value 0 == "do not enable"
0x…0b25fc  cset w9, eq         ; -> flag 1
0x…0b2604  strb w9, [x10, #0x5e0]
```

`ctrr_dt_get_memcache_enable_status`, the raw AMCC register reader and
`ctrr_amcc_find_lock_group_data` all start `ldrb w8, [x8, #0x5e0]; tbnz -> skip`,
so flag 1 is the only thing that stops them.

`ctrr_amcc_find_lock_group_data` (`0xfffffff0270be1b8`) then requires, in order:
`/chosen/lock-regs`, its child `amcc`, then `aperture-count` as one u32, and the
rest of the aperture description - `aperture-size`, `plane-count`,
`plane-stride`, `aperture-phys-addr`, `cache-status`. After that it descends into
`amcc-ctrr-a` and reads the group itself: `page-size-shift` (fatal if absent),
then `lower-limit`, `upper-limit`, `lock`, `enable`, `write-disable`. So the
region the lock would protect is described by `lower-limit`/`upper-limit` - and
those two go through the default-taking helper, meaning the resolver can finish
without ever learning a region. The two properties belonging to the memcache half
are `early-memcache-enable` and `force-flush-offset`.

An earlier pass read `lock-type`, `lock-group` and `memcache-enable` out of the
string table and called them properties. They are fragments of the *function*
names `ctrr_dt_get_lock_type`, `ctrr_dt_get_lock_group` and
`ctrr_dt_get_memcache_enable_status`; §7.9 settles it, because in the
decompilation each property name is a literal argument and the function names are
just names.

None of those fifteen names occurs anywhere in the 255,496-byte decoded
`DeviceTree.d53gap.adt` - a byte scan, so no parse is involved - while
`lock-regs`, `amcc` and `amcc-ctrr-a`..`d` are six nodes carrying a phandle and
nothing else. The scan also asks whether a hit is a whole name element rather
than a substring, which matters for two of the names: `lock` occurs 97 times in
the payload as bytes and zero times as a property, `enable` 57 and zero. The tree
does not describe a lock under any node, not merely under `/chosen/lock-regs`.

The scan is not blind to what is there: `sart-ans` and `sart,coastguard` come
back as whole elements in the SART family that does run on A14. And the
diagnostics are not soft: every one of them reaches `0xfffffff0270ee4a0` →
`0xfffffff0270ee178`, a formatter with no `retab` in its body that ends in
`brk #1`. Reaching the resolver with this tree would halt the platform.

A14 boots, so the resolver never runs. Its callers are the CTRR family itself,
and the family's entry, `sptm_determine_kernel_ctrr`, has no caller in the text
at all - it is dispatched from EL1 through the SPTM table. The lock-group
description is therefore read on demand, and on A14 nothing asks.

That is the model's third enforcement point retired for this SoC: no lock group
is configured, so no lock group can refuse a write, and `ctrr_map_lock_group`
has nothing to consult. What remains between an EL1 primitive and a physical
write is the map call (which the chain avoids by not making it) and the
monitor-owned IOMMU (C1).

The corollary that keeps this honest was that it is a property of one device
tree, so it had to be re-checked per build and per machine. It now has been, for
the four A14 trees in reach:

| build | machine | tree | CTRR properties |
| --- | --- | --- | --- |
| 24A446 | iPhone13,2 | `d53gap`, 255,496 B | none of the 15 |
| 24A446 | iPhone13,3 | `d53pap`, 255,632 B | none of the 15 |
| 24A5390f | iPhone13,2 | `d53gap`, 255,500 B | none of the 15 |
| 24A5390f | iPhone13,3 | `d53pap`, 255,636 B | none of the 15 |

and the monitor side is invariant in the same way. On the port target,
`24A5390f`, the gate byte is `0xfffffff02708c5e0` - the data section sits
`0x4000` lower than 24A446's - with the same 2 writes and 5 reads:

```
$ python tools/sptm/analyze.py disasm .work/sptm/sptm-24A5390f.bin --at 0xfffffff0270ae550
0x…0ae558  cmp   w8, #0
0x…0ae55c  cset  w9, eq
0x…0ae564  strb  w9, [x10, #0x5e0]
0x…0ae56c  mov   w8, #7
0x…0ae574  strb  w8, [x9, #0x499]
0x…0ae578  mov   w8, #0xd
0x…0ae580  strb  w8, [x9, #0x49a]
0x…0ae588  strb  wzr, [x8, #0x5e0]   ; absent property
```

### 7.9 The same conclusion from decompiled C

Everything in 7.8 came from disassembly. It is worth having a second reader,
because the argument leans on instruction ordering and on which of two branches
writes the flag. `IPSW-DFF-RS` runs `dff.rea` on a Linux runner - the only host
in reach whose Ghidra has a native decompiler - and it resolves the string
references itself, since the stripped import has none to report.

Six needles, six traced, seven functions. `sptm_determine_kernel_ctrr` comes back
as:

```c
iVar8 = DTFindProperty(local_68, "kernel-ctrr-to-be-enabled", &local_70, &local_78, ...);
if (iVar8 != 1) goto LAB_fffffff0270b2628;
if ((int)local_78 != 4) {
    FUN_fffffff0270ee4a0("%s: unexpected size %xu for bool property 'kernel-ctrr-to-be-enabled'");
}
DAT_fffffff0270905e0 = *local_70 == 0;
if (*local_70 == 0) {
    DAT_fffffff027090499 = 7;
    DAT_fffffff02709049a = 0xd;
}
...
LAB_fffffff0270b2628:
DAT_fffffff0270905e0 = false;
```

Three things this adds to the derivation. The gate is the expression `value == 0`
in one instruction, so "0 means do not enable" is read rather than deduced. A
malformed property is fatal even though an absent one is not - which is the
distinction that lets A14 boot with the property missing. And the disable path
also writes `7` and `0xd` to `0xfffffff027090499`/`…049a`: state that exists
only when the kernel has said not to enable CTRR, so those two bytes are a second
witness to the same decision, observable on device.

`ctrr_amcc_find_lock_group_data` comes back as a short function whose shape is
the most useful part: a latch guard, then five fatal lookups.

```c
if ((DAT_fffffff0270f9158 & 1) != 0) { return; }
iVar2 = DTFindNode(gDeviceTree, 0, "/chosen/lock-regs", &local_60);
if (iVar2 != 1) { FUN_fffffff0270ee4a0("%s: /chosen/lock-regs not found"); }
```

with `/* WARNING: Subroutine does not return */` attached to every one of them by
the decompiler - an independent statement of 7.8's fatal-diagnostics claim that
did not come from `brk #1` hunting. The latch is worth noting on its own: a
second call is a no-op, so the failure, if it happened, would happen on the first
call after boot and only once.

Neither reader changes the conclusion, which is what makes the cross-check worth
recording: the model's third enforcement point is retired on A14, and what
remains is the first and third rows of §7.3 - the call gate the chain avoids by
not making the call, and the monitor-owned IOMMU that §7.4 says is a device-tree
question rather than a monitor-logic one.


## 8. Where this hooks into the existing port

The kernel-side work in this repo is independent of everything above: the
A14/24A5390f offsets and the RemoteCall target
(`KRWDuoRemoteCallTarget24A5390fH13Phone13_3`, `.allproc`,
`.pid_hash_descriptor`) come from the kernelcache, not the monitor, and are
recorded in `A14-24A5390F-VALIDATION.md`. SPTM sits one layer above: it
constrains what a kernel primitive can do to the monitor's memory, which is
what this document is about. The two only meet if a candidate reaches C1-C4,
and even then the deliverable is a monitor-level primitive, not a kernel one.
