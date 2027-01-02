# SPTM jailbreak chain: Termius + AGX G13 firmware PPL write

Status: implementation complete, **no on-device validation yet**. This document
records what the chain is, which numbers are derived rather than assumed, and
exactly which steps still have to be proven on hardware.

Targets: iPhone13,2 / iPhone13,3 (A14 T8101), iOS 27.0 (24A5390f) and 27.0.1
(24A446 / 24A437).

---

## 1. Why the chain has two halves

Dopamine's own stack already has every iOS 27 struct offset and every kernel
symbol patchfinder it needs (`BaseBin/libjailbreak/src/info.c` Darwin 27 block,
`BaseBin/XPF/src/sptm_txm.c`). That part is not the problem.

The problem is the primitive that `DOJailbreaker` wants before it can continue:

```objc
// DOJailbreaker.m, doExploitation
[kernelExploit run];
jbinfo_initialize_boot_constants();
libjailbreak_translation_init();
libjailbreak_IOSurface_primitives_init();
[pplBypass run];      // must leave an unrestricted physical write behind
...
buildPhysRWPrimitive  // physrw_pte, trust cache, launchdhook
```

On an SPTM device that last step needs a physical write that also reaches pages
SPTM keeps read-only for EL1: PAPT frames, the TXM trust cache repository,
`pmap_cs`. A kernel `kwrite` to `phystokv(pa)` does not reach them, and no
current `EXPLOIT_TYPE_PPL` module covers A14 on iOS 27:

| module | devices | iOS |
| --- | --- | --- |
| `dmaFail` | A15–A16 | 15.0 – 16.5.1 |
| `Titan` | A14–A17 | 16.1 – 17.3.1 |
| `momentarius` | A12 / A13 | 15.0 – 26.0.1 |
| **`SPTMBypass`** | **A14** | **27.0 – 27.2.1** |

So the chain is:

| stage | component | where |
| --- | --- | --- |
| kernel R/W on A14 / iOS 27 | Termius ANE carrier | `Cyanide/kexploit/terminus_backend.m` |
| kernel-exploit → libjailbreak seam | `terminus_dopamine.c` | `Cyanide/kexploit/` |
| SPTM (PPL) bypass | `SPTMBypass` framework | `Dopamine/Application/Dopamine/Exploits/SPTMBypass/` |
| phys r/w, trust cache, launchdhook | `libjailbreak` | `Dopamine/BaseBin/libjailbreak/` |

---

## 2. The primitive: what the GPU gives us that EL1 does not

The AGX firmware runs with its own TTBR1 and its stores are not checked against
PAPT permissions. `SPTMBypass` therefore does not attack SPTM at all — it makes
the GPU install one PTE on our behalf, then takes that PTE over. From then on it
is ordinary kernel writes.

1. The firmware registry page names the firmware window. Its payload is the
   firmware text physical address; the info block inside the text page (first
   qword `0x7777777777777700`) carries the data segment VA bounds and the
   encoded data / TTBR physical addresses.
2. We allocate four pages (pipe-buffer trick, so their kernel VAs are known
   without a `kalloc` hook) and build a fake TTBR1 root: a copy of the
   firmware's own root with the slot that covers `0xFFFFFFF000000000`
   (index 7, i.e. offset `0x38`) pointed at our L2, whose single descriptor
   maps a 32 MB block onto the L3 table that holds the PTE of a page we own.
3. The firmware's TTBR1 load path is patched so that, after loading our fake
   TTBR1, it executes `str x8, [x9]` with `x8` = the PTE we want and `x9` = the
   GPU VA of the target L3 slot. Two instruction streams are written by a
   copier loop that keeps re-writing them until the GPU has taken the bait
   (`gfx_write_cachelines_v1` / `_v2`, chosen by firmware flavour).
4. That PTE repoints the L3 entry of our alias page at the L3 table of our
   second page. After this, the kernel's mapping of the alias page *is* that L3
   table.
5. `target_rw_pte = self_ref_pt_kva + ((target_rw_mapping >> 11) & 0x3FF8)` is
   now a writable handle on the PTE of `target_rw_mapping`. One `kwrite64` there
   points that page at any physical page; a TLB flush makes it live.
6. `gfx_g13_write()` retargets, writes, restores, flushes — and splits writes
   that cross a page boundary, which the A13 original does not.

The install is verified twice: the PTE must read back exactly as written
(otherwise the GPU never ran the hook), and `sptm_bypass_verify_papt()` reads an
L3 page out and writes the identical bytes back through the primitive. That
second check is a genuine PAPT write — a page SPTM will not let EL1 write — with
nothing to corrupt: a failure leaves the page exactly as it was.

---

## 3. Derived, not assumed

Everything device-specific is either discovered at runtime or derived from the
IPSW; nothing is copied across devices.

| quantity | how it is obtained |
| --- | --- |
| firmware registry PA | tried at the known G13 address `0x206050000`, then scanned over `0x205000000`+32 MB in 64 KB steps, accepting only a page whose payload decodes into a self-consistent firmware window |
| firmware text PA | first qword of the registry page, masked to `0xFFFFFFFFE` |
| firmware virtual base | the unique candidate in `{0xFFFFFF8000000000, 0xFFFFFFF000000000, 0}` that puts both encoded pointers inside `[text_va, data_va)` with `data_va - text_va <= 32 MB`; A13 uses the first, A12 uses `0`, A14 is decided by the constraint |
| data / TTBR physical | byte-transposed qwords at the encoded offsets, both validated as plausible physical addresses before use |
| TTBR kernel VA | page-table walk over the *kernel* map (`proc_find(0)` → task → map → pmap), because `phystokv` only covers the linear window |
| firmware patch flavour | `msr TTBR1_EL1, x0` present ⇒ method 2 (`bfxil` + `mrs SCTLR_EL1` anchors), else method 1 (`cmp x0, #0` followed by a conditional branch) |
| hook / TTBR1 load / shellcode offsets | patchfind inside the firmware's second text page; shellcode goes to `0x2000`, the firmware's spare page |

Nothing in this path uses a hardcoded kernel offset: `koffsetof(task, map)`,
`koffsetof(vm_map, pmap)`, `koffsetof(pmap, tte/ttep)`, `koffsetof(vm_map_header,
first/last)` all come from Dopamine's already-correct iOS 27 struct table, and
`kconstant(physBase)` from `jbinfo_initialize_boot_constants()`.

Kernel-side facts this relies on, already verified from the extracted IPSWs:

- A14 uses `com.apple.AGXG13P` with `com.apple.AGXFirmwareKextG13PRTBuddy` and
  `com.apple.AGXFirmwareKextRTBuddy64` in the 24A446 and 24A5390f kernelcache
  filesets — the same GPU firmware family as A13, which is why the A13
  patchfinder applies.
- SPTM version map: 24A5390f → `820.0.16`, 24A437 and 24A446 → `820.0.22`
  (byte-identical SPTM), 24B119 → `820.40.24`, 24C101 → `820.60.12`.
- `__TEXT.__cstring` of SPTM sits at `0xfffffff0270048b0` in all four builds;
  `__LAST.__pinst` is a 12-byte marker at `0xfffffff0270f0000` (beta 4) /
  `0xfffffff0270f4000` (27.0+), *not* a page table, so nothing in this chain
  reads it as one.
- Unslid firmware bases, which libjailbreak wants as `staticSptmBase` /
  `staticTxmBase` (`tools/firmware/bases.py`): SPTM `0xfffffff027004000` on both
  builds; TXM `0xfffffff017004000` (`217.0.2.0.0`, uuid
  `9F80F5EC09C83E9FA19613A6250C04E0`) on 24A437 and 24A446. Beta 4 ships no
  `Firmware/txm.iphoneos.release.im4p`, so its TXM base is unrecorded rather
  than assumed.

The TXM base matters more than it looks. `jbinfo_initialize_boot_constants()`
computes `txmSlide = txmBase - staticTxmBase` (and the SPTM equivalent) once, and
every TXM-side and SPTM-side symbol is then resolved through it —
`ksymbol_txm(name) = txmSlide + offset`, `ksymbol_sptm(name) = sptmSlide +
offset`. `trustcache.c` reaches `txm_trustcache_root` that way and `kernel.c`
reaches `n_papt_ranges_compressed` that way, which are precisely the two
structures the rest of this chain reads and writes. XPF only fills
`staticTxmBase` if Dopamine could open the TXM image — searched for as `txm.img4`
in the app bundle, then in Documents, then at two preboot FUD paths — and none
of those is guaranteed on a 27.x install. If it is missing, the slide is the
whole runtime base, both structures resolve to garbage, and nothing in the log
says so. The seam therefore pins both bases when XPF left them empty, and only
on a kernel whose unslid base is the 27.0.x T8101 one (`0xfffffff007004000`); on
anything else it logs and leaves the zeros.

---

## 4. Build wiring

`SPTMBypass` is a `com.apple.product-type.framework` target in
`Dopamine/Application/Dopamine.xcodeproj`, modelled on `Titan`:

- sources `sptm_bypass.c`, `gfx_g13.c`; links `libjailbreak.dylib` and
  `IOKit.framework`, embeds `libjailbreak.dylib`
- install-name fix-up pass matching `Titan`'s
- `Info.plist`: `DPExploitType = PPL`, `DPSupportedDevices = [A14]`,
  `DPSupportedRanges = 27.0 … 27.2.1`,
  `DPSupportInclude = [24A437, 24A446, 24A5390f]` — the builds Termius has
  A14 profiles for
- one `gfx_board_t` per accepted SoC (A13 T8030, A14 T8101): registry hint, the
  family carveout window, the `pmap-io-ranges` `DENY` spans this SoC refuses to
  map, and the DART class/compatible the platform is asked about. A new device is
  a table row; the mechanism does not get a second copy.


The Termius seam (`Cyanide/kexploit/terminus_dopamine.c`) is compiled into the
`Terminus` kernel-exploit stage. It is guarded by
`__has_include(<libjailbreak/primitives.h>)`, so the Cyanide app build is
unaffected and produces an empty object.

`Terminus` is a second `com.apple.product-type.framework` target, also modelled
on `Titan`, that compiles the app-free half of Termius:

| what | where |
| --- | --- |
| the seam | `Cyanide/kexploit/terminus_dopamine.c` |
| the chain backend | `Cyanide/kexploit/terminus_chain_backend.m` — `init` / `kreadbuf` / `kwritebuf` / `deinit` / `is_ready` / `info`, and the kernelcache staging |
| the ANE carrier | `Cyanide/terminus/sources/krw/*.m` minus `duo_milestone.m` and `duo_worker_io.m` (the Duo SpringBoard session and its socket worker are the app's, and they are the only files that call `terminus_backend_*`) |
| the layout | `Cyanide/terminus/sources/kaslr/*.c` |
| the downloader | `Cyanide/terminus/third_party/libgrabkernel2/src/*.m` |
| the ANE templates | `Cyanide/terminus/resources/*.hwx`, copied as framework resources |

Those sources live in a separate repository, so the target references them by
path (`$(SRCROOT)/../../Cyanide-terminus/...`) rather than by copying them; a
copy drifts. Because the target is a ~340-line insertion into a 200 KB
`project.pbxproj`, it is generated:

```sh
python tools/chain/gen_terminus_target.py --write     # add or refresh
python tools/chain/gen_terminus_target.py --check     # gate (no-op without the Dopamine checkout)
```

The generator derives the source list from those directories — a new `krw_*.m`
joins the framework on its own, the `.hwx` list cannot fall behind — and it
re-validates the result (unique object ids, no dangling reference, balanced
braces, matching section markers) before writing. `tools/chain/plist_check.py`
covers the other half of the contract, the discovery rules in `-[DOExploit
isSupported]`. Both run in CI.

### 4.1 What the first real build found

Three defects in this wiring surfaced only when a runner compiled it, and each
one now has a checker that does not need Xcode:

| symptom | cause | checker |
| --- | --- | --- |
| `error: Multiple commands produce '.../Cyanide.app/Info.plist'` and the same for `README.md`, at the end of the IPA build | the app target uses a synchronized folder: every member of `Cyanide/` is a resource copied into the bundle root, and the module brought a second `Info.plist` and a second `README.md` | `tools/chain/bundle_collisions.py` models the group exactly (membership exceptions, opaque `.xcassets`/`.lproj`, resources flattened) and names both inputs; the two module files are excluded in the app's `membershipExceptions` |
| `error: no visible @interface for 'NSFileManager' declares the selector 'copyItemAtPath:toURL:error:'` | that method does not exist — the pairs are `Path`→`toPath:` and `URL`→`toURL:` — and the Foundation stub used by `tools/syntaxcheck` declared it, so the stub-less check was green | the stub now declares Foundation's real copy and move pairs; a stub that invents API is a check that cannot fail |
| the PPL stage reported supported on every CPU | `DPSupportInclude` without `Devices` matches every device (§6) | `tools/chain/plist_check.py` warns, and the tests assert A15/A16 are refused |

The first of those is the reason `build-ipa.yml` now runs
`bundle_collisions.py` before `./build.sh`: the failure names the output, the
inputs are three directories apart, and it costs eighteen seconds to find out.

---

## 5. Runtime order

1. `Terminus exploit_init` — ANE carrier up, KASLR resolved, `gPrimitives`
   kread/kwrite and `gSystemInfo.kernelConstant.slide` filled, plus
   `staticSptmBase` / `staticTxmBase` when XPF could not open the firmware
   images.
2. `jbinfo_initialize_boot_constants()` — kernel `base`, `physBase`,
   `physSize`, SPTM/TXM slides; then `libjailbreak_translation_init()` and
   `libjailbreak_IOSurface_primitives_init()`.
3. `SPTMBypass exploit_init` — read the platform (DART class and `compatible`,
   CTRR nodes, GPU service and its DART ancestor), diagnose (read-only), install,
   verify that the forged PTE is still live, verify the PAPT write, verify the PTE
   again after it, then publish `gPrimitives.physwritebuf`.
4. `libjailbreak_physrw_pte_init` — the iOS 27 `flush_tlb` workaround in
   `physrw_pte.c` now has a writer that can actually flush.
5. Trust cache upload, `launchdhook` injection.

The bypass must run **before** anything that writes page tables, and it must not
run twice: `gfx_g13_install()` is idempotent, and `gfx_g13_deinit()` restores the
original PTE, puts the three patched firmware regions back and closes the
framebuffer connection.


---

## 6. Failure modes

| symptom | cause | action |
| --- | --- | --- |
| `no G13 firmware registry` | the registry is neither in the board's hint span nor in the family carveout window it scans (`0x205000000` + 32 MB, minus the `DENY` apertures) | widen the board row's `window`/`window_size`; the hint span on A14 is already the whole unclaimed gap between the two `DENY` records, so a miss means the firmware registry moved, not that the window is too small |
| `wrong DART: this SoC publishes another board's DART` | the SoC is not the one the row claims (`AppleT8020DART` absent, another `AppleT80xxDART` present), so the firmware patch would target a stream the monitor was never described for | correct the board row; do not force the run |
| warning `AppleT8020DART not confirmed` | the registry did not publish the DART node or its `compatible` | not fatal: the install checks below still decide. Record the probe line from a real device and tighten the row once it is known |
| `unique firmware virtual base` fails (`fits != 1`) | the firmware on 27.x relocated its data segment, or the transposed decode is wrong for this build | dump the four registry fields and compare against the A13 layout |
| `patchfinder did not find the TTBR1 load path` | firmware generation changed between G13 builds | anchor on `msr TTBR1_EL1` alone and walk forward |
| `the GPU did not install the PTE within 4000 ms` | display never re-read TTBR1, or the patch never reached the firmware pages | confirm the `IOMobileFramebuffer` connection opened; the suspend/resume nudge fires every second, four times. The wait is bounded so this fails instead of hanging |
| `the installed PTE does not read back` | the GPU ran the shellcode but the store did not land where we expect | re-check the `target_gfx_addr` computation against the A13 formula |
| `the installed PTE is gone; re-arming the patch` then a failed write | something rewrote the forged entry — the one thing §7.1 says should not happen | the write fails rather than corrupting state; a repair that does not take is the signal that the model is wrong on this build |
| `did not read back identically` | the PTE was installed but the window does not alias the L3 table | re-check the `target_gfx_addr` computation against the A13 formula |
| fault or panic on the first `kwrite64` to the alias | SPTM re-validates EL1 leaf mappings against PAPT at TLB fill; see §7 | this is the one structural unknown in the port — move the *data* store into the firmware (§7) instead of installing a PTE for it |

| trust-cache upload reports success but nothing is trusted; `txm_trustcache_root` reads as nonsense | XPF had no TXM image, so `staticTxmBase` was 0 and `txmSlide` came out as the whole runtime base (§3) | the seam now pins both bases; check its `pinned unslid firmware bases` line in the log, and re-derive with `tools/firmware/bases.py` if the build is not 27.0.x |
| the module runs on an A15, or on any CPU the plist says it excludes | `DPSupportInclude` is consulted *after* the `DPSupportedDevices` check and a set with no `Devices` matches every device, so `[{Builds = (24A446)}]` beside `DPSupportedDevices = (A14)` means "every device, on 24A446" — it re-admits exactly the CPUs the plist had just excluded | every support set carries `Devices` as well as `Builds`; `tools/chain/plist_check.py` warns about the unscoped shape and `test_plist_check.py` asserts the shipped plists refuse A15/A16 (recorded below) |

`DPSupportInclude` scoping is worth spelling out because it was the one real bug
the plists had. `-[DOExploit isSupported]` (`Application/Dopamine/Jailbreak/DOExploit.m`)
runs in this order: ranges → `DPSupportedDevices` → include (when the ranges said
yes and the device check said no) or exclude (when they said yes). The include
list exists to rescue a build whose version string lags the range, and it does so
for *every* device unless the set names its own `Devices`. A chain whose stages
are AGX G13 firmware and an A14 ANE carrier therefore cannot leave that set
unscoped: on an A15 it does not degrade, it panics inside someone else's
firmware.

Fallbacks, ranked in `SPTM-BYPASS-ANALYSIS.md`, if the GPU path does not
resolve on 27.x: **C1** T8020 DART page-service write-disabled race, **C2**
UAT/SAPT outer TLB flush verification gap. Both were touched between
`820.0.16` and `820.0.22`, which is exactly the delta between 27.0 beta 4 and
27.0.1.

---

## 7. What is not proven

Three things this document asserts are engineering judgements, not measurements.
They are listed here so the first on-device run is read correctly.

1. **Whether SPTM re-validates EL1 leaf mappings at TLB fill.** The whole port
   rests on the model that the EL1 stage-1 tables stay authoritative for data
   access once a mapping exists, and that what SPTM guarantees is that the kernel
   cannot *create* a writable mapping of a page-table frame — which is exactly
   the step the GPU performs. If instead SPTM checks every fill against PAPT,
   the first `kwrite64` to the aliased PTE faults and the port is wrong in
   structure, not in detail. Nothing on this host can settle it: `momentarius`
   and `Titan` both ran on PPL devices, not SPTM ones, so neither is evidence.
   The fallback is to keep the GPU doing the writing: the same patched TTBR1
   path can be given a "copy N bytes from the firmware's spare page to physical
   address X" shellcode instead of a single `str x8, [x9]`, making
   `physwritebuf` a firmware copy rather than a PTE install. That is slower per
   write and needs a signalling channel, but it does not depend on the model
   above at all.

   The consequence of the model is at least measured rather than assumed:
   `sptm_bypass_init()` re-reads the forged PTE after the first physical write and
   refuses to publish `physwritebuf` if it is gone, and every `gfx_g13_write()`
   re-checks it and re-arms the patch once before failing. A model that is wrong
   in the benign direction (SPTM normalises the entry, writes still work) is
   repaired; a model wrong in the other direction fails at the first check with a
   log line instead of corrupting a page table.

2. **The GPU registry address on A14.** `0x206050000` is the A13 address, tried
   first and then scanned for over 32 MB. The DeviceTree for `d53g` is an Apple
   flat ADT stream, not FDT, and it is now decoded
   (`tools/adt/parse.py`, `.work/dt-d53g.dtb`). Its `pmap-io-ranges` list — the
   kernel's device apertures — contains two `DENY` windows where the GPU
   registers live on A14:

   | aperture | size | ends at |
   | --- | --- | --- |
   | `0x620000000` | `0x20000000` | PCIe |
   | `0x640000000` | `0x40000000` | PCIe |
   | `0x206000000` | `0x50000` | `0x206050000` |
   | `0x206110000` | `0x2f0000` | `0x206400000` |

   The A13 registry page sits exactly at the end of the first GPU window, and the
   A14 window ends on the same address, so `0x206050000` is a defensible first
   guess for A14 as well. What the DeviceTree cannot say is *which page
   inside/after the aperture* holds the firmware registry, because the registry is
   written by the GPU firmware at boot, not by the device tree. That is still the
   runtime scan's job.

   The code now reflects this rather than repeating the A13 constants: the A14
   row's hint is the whole `0x206050000 … 0x206110000` gap (12 pages, the only
   part of the block the kernel does not deny), and the two `DENY` spans are
   filtered in `gfx_page_denied()` before anything is mapped, so the 32 MB scan
   never touches an aperture whose first symptom would be a fault in our own
   process rather than a failed read.

   **Resolved 2027-01-02 11:33, in the other direction.** The eight bytes the
   last page of that window publishes (`0x0102008006d4001`) are not a registry
   pointer at all; masked at the A13 port's `0xFFFFFFFFE` they name
   `0x8006d4000`, which is the firmware image's own text base, and the page
   behind them holds the marker as an instruction literal rather than as a
   registry header. So on A14 the firmware is in main DRAM, not behind the GPU
   aperture, and there is nothing to decode at `marker + 0x8` because no info
   block was ever written there. The tables are derived from the image instead:
   the root from the stamped slot the firmware's own TTBR1 install reads
   (`__TEXT._rtk_patchbay + 0xb9`), the eight level-2 tables from
   `_rtk_page_tables`, both located by section rather than by a scan. The full
   derivation, the disassembly it rests on and the predictions it has to answer
   are in `A14-24A446-BYPASS.md`, "there is no info block, and what the image has
   instead". The 32 MB sweep stays in the code as the fallback for a firmware
   whose layout does not match, not as the primary path.


3. **That the port compiles.** No iOS toolchain on this host, and the Dopamine
   fork's Actions are not running, so the framework target has not been built.
   What it has is two parse passes (`tools/syntaxcheck/check.py` in the Cyanide
   tree): one against the stub headers, which is all a CI runner with this
   repository alone can do, and — when the Dopamine checkout sits next to it —
   one against **libjailbreak's own headers**. The second pass is the one that
   counts for the contract: `gPrimitives` (the struct the whole chain is built
   on), `gSystemInfo` and the `kconstant`/`ksymbol`/`koffsetof` macros are then
   read from the fork's text rather than from a hand-written copy of it, so a
   field the module names but libjailbreak does not have fails here. It still
   cannot catch a wrong struct offset at runtime, a missing framework in
   `project.pbxproj`, or a link error. First real build on a Mac will.

---

## 8. Validation plan

No A14/27.x hardware is attached, so the port is validated in two steps that
each isolate a different unknown.

**Step 1 — prove the refactor on A13.** `SPTMBypass` is a superset of
`momentarius` and runs on A13/15.0–26.0.1 where `momentarius` is known good.
Same three offsets, same PTE, same window. If the A13 run reproduces
`momentarius`, the diagnosis layer, the page-split writer and the PAPT
verification are all correct, and the only open variables for A14 are the
registry address and the firmware virtual base.

**Step 2 — A14/27.0.1.** On iPhone13,2/13,3, `gfx_g13_probe_environment()` runs
first and prints the DART class and `compatible`, the CTRR node count, the
`IOAccelerator` subclass and its nearest DART ancestor — the four facts the
static model says decide the write, and the ones `A14-24A446-BYPASS.md`'s
prediction table tests. Then `gfx_g13_report()` prints the registry PA, text
PA/VA, data window, the three patchfinder offsets and whether the forged PTE is
still live. Those numbers should be recorded in `A14-24A446-BYPASS.md` next to the
24A5390f set, and cross-checked against a second device of the same build:
identical firmware PAs across two boots would be surprising and would mean the
scan is matching the wrong page.

Then, in order: PAPT write verification, `physrw_pte` init, a trust cache upload
of a known binary, `launchdhook` in a spawned process. Any panic before step 3
finishes argues for the C1/C2 fallback rather than more surgery on the GPU path.

Then, in order: PAPT write verification, `physrw_pte` init, a trust cache upload
of a known binary, `launchdhook` in a spawned process. Any panic before step 3
finishes argues for the C1/C2 fallback rather than more surgery on the GPU path.
