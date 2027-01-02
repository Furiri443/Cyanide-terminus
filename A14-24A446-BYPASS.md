# A14 / 24A446 — SPTM bypass record

The sheet `SPTM-JAILBREAK-CHAIN.md` §8 fills in on hardware. Everything under
"known from the IPSW" came out of the extracted 27.0.1 image; everything under
"record from the device" is what `gfx_g13_report()` prints and has no value here
until it has been read on an iPhone13,2 / 13,3.

Target: `SPTMBypass` (Dopamine, `EXPLOIT_TYPE_PPL`) on top of Termius for the
kernel R/W. Kernel exploit side is already covered by
`A14-24A5390F-VALIDATION.md` for beta 4; this file is the bypass stage only.

---

## Known from the IPSW

| item | 24A5390f (27.0 beta 4) | 24A446 / 24A437 (27.0.1) |
| --- | --- | --- |
| SPTM version | `820.0.16` | `820.0.22` (24A437 and 24A446 are byte-identical) |
| SPTM image | `Firmware/sptm.t8101.release.im4p` | same |
| SPTM unslid base | `0xfffffff027004000` | `0xfffffff027004000` |
| TXM image | not shipped as `txm.iphoneos.release.im4p` | `txm.iphoneos.release.im4p`, `217.0.2.0.0`, uuid `9F80F5EC09C83E9FA19613A6250C04E0` |
| TXM unslid base | — | `0xfffffff017004000` |
| `__TEXT.__cstring` | `0xfffffff0270048b0` | `0xfffffff0270048b0` |
| `__text` | `0xfffffff027094000` | `0xfffffff027098000` |
| `__LAST.__pinst` | 12-byte marker at `0xfffffff0270f0000` | `0xfffffff0270f4000` |
| GPU firmware | `com.apple.AGXG13P`, `AGXFirmwareKextG13PRTBuddy` | same |
| `SPTMArgs` | — | `0xfffffff007c52470` (from `'SPTM load address: %p\n'` at `0xfffffff00a19fda8`) |
| CTRR gate byte | `0xfffffff02708c5e0` | `0xfffffff0270905e0` |
| CTRR decision trace | `0xfffffff02708c499` / `…c49a` | `0xfffffff027090499` / `…049a` |

Both builds are SPTM devices: 27.0.1 ships `Firmware/sptm.t8101.release.im4p`
and `Firmware/txm.iphoneos.release.im4p`, and Dopamine asks for a `PPL`-type
module on them, which is why `SPTMBypass` is the module this device needs.

The two unslid bases are `macho_get_base_address()` of each image and are what
libjailbreak subtracts from the runtime bases to get `sptmSlide` / `txmSlide`;
`tools/firmware/bases.py` re-derives them from the IPSW in about 600 KB of range
reads. They are pinned in the chain seam because Dopamine can only read the
images if `sptm.img4` / `txm.img4` happen to be reachable on the device, and a
missing base does not fail loudly — it makes `ksymbol_txm(txm_trustcache_root)`
resolve to the runtime base plus an offset, i.e. to the wrong page.
The static `DeviceTree.d53gap.im4p` cannot be used to confirm it: the
`MemoryMapReserved-0…15` entries are all zero and the payload contains no
`SPTM` string at all (only `txm` in three device names). iBoot fills that map in
at boot, so SPTM presence has to be read from the firmware set or from
`DOEnvironmentManager` on the device, not from this file.

### Device tree: the A14 GPU aperture

`DeviceTree.d53gap.im4p` is an Apple flat ADT stream, not an FDT blob; it is
decoded by `tools/adt/parse.py`. Its `pmap-io-ranges` property is the kernel's
list of device apertures, 80 records of 24 bytes each. The entries that matter
for the bypass:

| address | size | end | tag |
| --- | --- | --- | --- |
| `0x206000000` | `0x50000` | `0x206050000` | `DENY` |
| `0x206110000` | `0x2f0000` | `0x206400000` | `DENY` |
| `0x620000000` | `0x20000000` | `0x640000000` | `PCIe` |
| `0x640000000` | `0x40000000` | `0x680000000` | `PCIe` |

The G13 firmware registry page on A13 is `0x206050000`. On A14 that address is
**not** a page: it is the second window of the `gfx-asc` node, eight bytes wide.

| node | property | value |
| --- | --- | --- |
| `gfx-asc` (`device_type` `gfx-asc`, `role` `GFX`, compatible `iop,ascwrap-v4`) | `reg[0]` | `0x206400000` + `0x6c000` |
| `gfx-asc` | `reg[1]` | `0x206050000` + `0x8` |
| `iop-gfx-nub` (child) | compatible | `iommu-mapper,gfx` |

Read that against the `DENY` records above: the block
`0x206000000 … 0x206400000` is denied except for an `0xC0000` hole at
`0x206050000 … 0x206110000`, and the only eight published bytes inside the
denied half sit exactly on the A13 registry address. So the platform describes
the block as "not memory, except these two ASC windows", and the earlier A14
run — which mapped the 16 KB page at `0x206050000` and read qwords across it —
faulted on the first qword past the window. See `PANIC-24A446-084254.md`.

A14 therefore reads exactly those eight bytes and nothing else, and searches no
carveout window: `window_size` is zero, so no unbacked device address can be
mapped. The 32 MB window (`0x205000000 … 0x207000000`) is searched on A13 only,
where the port was proven and the address has a source behind it.

That the aperture table is the same on every A14 tree is still worth knowing:
`pmap-io-ranges` decodes to the same 80 records on all four A14 trees — `d53gap`
and `d53pap` on both 24A446 and 24A5390f — byte for byte, down to the flags. The
`0x206050000` window is therefore eight bytes wide on iPhone13,3 as well as
iPhone13,2, and on the beta as well as the release. The DART and bus-master
nodes are the same set on both machines, at offsets four bytes higher in
`d53pap` — which is the only difference this file needed to notice, and it is
why nothing here indexes the payload by absolute offset.

The SPTM delta between the two builds is what `SPTM-BYPASS-ANALYSIS.md` C1/C2
hang on; the GPU-firmware path in this chain does not depend on it, because it
does not execute in SPTM at all.

### Device tree: the bus masters that can reach a physical page

`el2_model.py dt` over the same file, recorded in `tools/sptm/el2-device-a14.json`:

| fact | value |
| --- | --- |
| DART compatible | `dart,t8020` (at `0x143ec`, with `page-size`, `diag-config`) |
| DART nodes | 20, incl. `dart-ane`, `dart-isp`, `dart-disp0`, `dart-jpeg0`, `dart-aop`, `dart-sep`, `dart-sio` |
| GPU mapper | `iommu-mapper,gfx` (separate from `iommu-parent`) |
| AMCC nodes | `amcc` + `amcc-ctrr-a`..`d` under `/chosen/lock-regs`; phandle only, no aperture property (see below) |
| SART | `sart,coastguard`, `sart-ans`, `sart-power-reg-offset` |

The monitor compiles exactly one DMA implementation, T8020, and the A14 device
tree declares the same one. So the DART endpoints SPTM validates are *this
SoC's* DART, and the GPU reaches memory through the DART stream that
`iommu-mapper,gfx` describes - not through a path the monitor never sees.

### The CTRR lock groups are never configured on this SoC (measured)

The third enforcement point in §7.1 - CTRR lock groups - does not exist on A14,
and this is measured on both sides rather than inferred from the absence of a
halt.

The monitor side. One byte, `0xfffffff0270905e0`, gates the whole family, and
only `sptm_determine_kernel_ctrr` (`0xfffffff0270b2488`) writes it, from
`/chosen/kernel-ctrr-to-be-enabled`:

```
0x…0b25e0  b.ne 0x…0b2628    ; absent -> strb wzr (flag 0)
0x…0b25f8  cmp  w8, #0       ; value 0 == "do not enable CTRR"
0x…0b25fc  cset w9, eq       ; -> flag 1, which every consumer tests
0x…0b2604  strb w9, [x10, #0x5e0]
```

and when that path is taken the monitor also writes `7` and `0xd` to
`0xfffffff027090499`/`…049a`, so the decision leaves a second trace: those two
bytes are set only when the kernel has said not to enable CTRR, and they are
readable from EL1 if the mapping is available. A device that reports 0 at
`0xfffffff0270905e0` should report `7`/`0xd` there.

`ctrr_amcc_find_lock_group_data` (`0xfffffff0270be1b8`) wants
`/chosen/lock-regs` → child `amcc` → `aperture-count` (one u32), then
`aperture-size`, `plane-count`, `plane-stride`, `aperture-phys-addr` and
`cache-status`; then it descends into `amcc-ctrr-a` for the group itself —
`page-size-shift` (fatal if absent), `lower-limit`, `upper-limit`, `lock`,
`enable`, `write-disable`. The memcache half of the family wants
`early-memcache-enable` and `force-flush-offset`. Every one of those fatal lookups
prints through `0xfffffff0270ee4a0` → `0xfffffff0270ee178`, and that function has
no `retab` in its body — it ends in `brk #1`. A monitor reaching the resolver with
a tree that is missing `aperture-count` *stops*, it does not fall back.

The names in that list are read off the function's decompilation rather than
guessed from adjacent strings, which corrected three of them: the resolver asks
for `plane-stride`, not `stride`, and `lock-type`/`lock-group`/`memcache-enable`
are fragments of function names (`ctrr_dt_get_lock_type`, `…_lock_group`,
`…_memcache_enable_status`), not properties at all.

The device tree side. None of the fifteen names occurs anywhere in the
255,496-byte decoded `DeviceTree.d53gap.adt`, and that holds for all four A14
trees in reach — `d53gap`/`d53pap` on both 24A446 and 24A5390f. `lock-regs`,
`amcc` and `amcc-ctrr-a`..`d` are six nodes, each carrying a phandle and nothing
else. Two of the names are ordinary English words, so the scan also asks whether
a hit is a whole name element: `lock` occurs 97 times as bytes and zero times as
a property, `enable` 57 and zero. The tree does not describe a lock under any
node. And the scan does find properties that are present — `sart-ans` and
`sart,coastguard`, in the family that does run here — so the zeros are the
tree's, not the tool's.

Together: the resolver cannot run on A14 without halting the platform, A14 boots,
so it never runs; `sptm_determine_kernel_ctrr` has no caller in the text and is
entered through the SPTM dispatch table, so the whole description is EL1-driven
and on A14 nothing asks. So `ctrr_map_lock_group` has no configured group to
consult, and a write is not refused for belonging to the wrong one.

This changes what prediction 2 below can show. It cannot show "the frame is in a
lock group that refuses EL1"; the frame is in no lock group. What it shows is
whether the map call and the monitor-owned IOMMU are the whole story — which is
the model's first and third rows, and the stronger result if it holds.


### What the monitor does not do (derived, see SPTM-BYPASS-ANALYSIS.md §7)

`tools/sptm/el2_model.py` answers this from the binary, identically on all five
iOS 27 monitors: no fault-time stage-1 walk, no second-stage tree walked for
XNU, EL1 roots installed from EL2, enforcement only through CTRR lock groups,
the call-gated map API and monitor-owned IOMMU state. Re-run before starting:

```powershell
python tools\sptm\el2_model.py check D:\TermiusEX\.work\sptm\sptm-24A446.bin `
  tools\sptm\el2-model-24A446.json
```

---

## Predictions the device run has to settle

Each row is falsifiable from the sheet above. A contradiction is not a failed
experiment - it is the fastest way to learn that the model in §7 is wrong, and
it says which part.

| # | prediction | how it is observed | in the code | if it contradicts |
| --- | --- | --- | --- | --- |
| 1 | the eight bytes published at `0x206050000` name the firmware's text window, i.e. they hold a DRAM pointer that decodes against the `7777777777777700` marker | the `hint span …`, `span … maps, N plausible pointers, head …` and `hint word … is DRAM; searching …` lines of the next run | `gfx_find_registry()` reads exactly `hint_size` and no more; `gfx_decode_window()` validates every candidate against measured DRAM; `gfx_search_dram_near()` follows the word only inside DRAM | if the qword is not a pointer (a `head` of zeros or `0xffff…`), this window is a doorbell and not a carriage: the registry has to be found through the kernel's own GPU state instead, and the A14 row gets no hint at all |
| 2 | an EL1 store to a page-table frame is refused *only* because that frame was never put in a lock group — i.e. the map call plus the monitor-owned IOMMU are the entire barrier on A14 | step 1 (`verified PAPT write`) plus one deliberate EL1 write to the same PA, and the `ctrr groups` row of the environment probe | `sptm_bypass_verify_papt()`; `gfx_g13_report_environment()` prints the group count it derives | if the EL1 store also succeeds, no barrier was crossed and the bypass is a plain kernel write; if it faults while the group count reads 0, something configures groups that this analysis has not found, and the monitor must be re-read from `ctrr_map_lock_group` outward |
| 3 | an installed PTE stays installed | `state … pte live` after the first write, then again after a fault storm | `gfx_g13_pte_live()` gates `sptm_bypass_init()` twice and is re-checked by every `gfx_g13_write()` | if it reverts, §7 is wrong about revalidation and the monitor must be re-read before any further work |
| 4 | `libjailbreak_physrw_pte_init` returns 0 on 24A5390f and on 24A446 with the same code path | step 2, both builds | unchanged chain step | a build-dependent failure means the difference is in the kernel side, not the monitor: check `A14-24A5390F-VALIDATION.md` offsets first |
| 5 | the DART ordering test panics on 27.0.1 and not on beta 4 | `SET_SMMU_WINDOW` / `DISABLE_TRANSLATION` sequence, both devices | not in the code: a deliberate-fault experiment, run by hand | a beta-4 panic contradicts the derived surface (the two violation names are absent in 820.0.16); record the panic string and stop |

Rows 2 and 5 are the two that actually test the SPTM model. Rows 1 and 4 test
the port; row 3 tests the assumption the whole design rests on.

Row 1 is settled as of the 09:49 run and the mechanism is recorded above: the
eight published bytes are a firmware base (`word & 0xFFFFFFFFE` = `0x8006d4000`,
bit 0 a flag, a counter above bit 36), and the page they name carries the marker.
What that run did not settle is the layout *inside* the marker page: at A13's
offset the info block reads as `data_va = 0x5400008ceb01001f`, which no base
fits. So the info block is now looked for at every eight-byte offset within
`0x40` of the marker, and a marker page that decodes at none of them is dumped
into the log — the offsets become data instead of a guess.

Row 2's first half is already enforced unconditionally by the code path: the
probe refuses the run when the SoC publishes another board's DART, because the
patch would then be aimed at a stream the monitor was never described for. What
stays an experiment is the second half — whether a *kernel* store to the same
frame is refused.


---

## Record from the device

Run once per build, on **two** devices of the same build. Identical firmware
physical addresses across two boots would mean the registry scan matched the
wrong page.

| field (`gfx_g13_report`) | device 1 | device 2 |
| --- | --- | --- |
| `board` (soc, gpu) | | |
| `registry` / `source` / `marker` / `mapped` | | |
| `text` PA / VA / size | | |
| `data` PA / VA / size | | |
| `ttbr` PA / kVA | | |
| method (1 or 2) | | |
| `ttbr1_load_offset` | | |
| `hook_offset` | | |
| `shc_offset` | | |
| `window` VA / `target_rw_pte` | | |
| `installed pte` / `target_kern_addr` | | |
| `state` (installed, repairs, pte live) | | |

And the platform probe, printed before any of that (`gfx_g13_report_environment`):

| field | device 1 | device 2 |
| --- | --- | --- |
| `dart` class / nodes / compatible | `AppleT8020DART` / 17 / not seen | |
| `gpu` class / DART ancestor / iommu-mapper | not published / no DART ancestor / not seen | |
| `ctrr groups` / `denied apertures` | 0 / 2 (`0x340000` bytes) | |
| `ctrr gate` at SPTM+`0x5e0`, and the bytes at `…+0x499`/`…+0x49a` | | |

The last row is the decision 7.8 derives, read back from hardware: the gate should
be `0` and the trace `7`/`0xd` on both builds, at
`0xfffffff0270905e0` on 24A446 and `0xfffffff02708c5e0` on 24A5390f — the slide
comes from `sptmSlide`, so print the resolved address rather than the static one.

### 2027-01-02 09:49 and 10:59 — the same binary answered prediction 1, twice

Build `e346760`, kernel slide `0x3cd4c000`, base `0xfffffff043d58000`, DRAM
`0x800000000..0x8e63d4000`. No panic: the span-bounded read did what the panic
write-up said it would.

```
hint span 0x206050000+0x8
span 0x206050000+0x8 maps, 1 plausible pointers, head 0x01020008006d4001 0 0 0
decode note: no single firmware base fits the info block (0, 0x5400008ceb01001f)
hint exhausted after 0x8 published bytes, no registry
```

That word is the answer, and it is not a doorbell. Split at the A13 port's mask:

```
word          0x01020008006d4001
word & 0xFFFFFFFFE  0x00000008006d4000     <- 36 bits, DRAM, 0x4000-aligned
bit 0                1                      <- the flag the A13 mask drops
word >> 36           0x102000               <- a counter, not an address
```

`0x8006d4000` is inside measured DRAM, and the page there **does** carry
`7777777777777700` — the decode found the marker and stopped at the info block,
because the fields at A13's offset do not describe the window. So the A14 tree's
eight-byte `gfx-asc` window is a carriage after all: it publishes the firmware
base with a flag in bit 0 and a counter above bit 36, and the only thing wrong
was the assumption that the block behind the marker sits where A13 puts it.

The 10:59 run at the same slide reproduced that block **byte for byte**, on a
freshly reinstalled app (a new data container: `6C1F0FCA…` rather than
`FCA0BC1E…`). That is not a second measurement, it is the first one again: the
installed `.app` carried the previous round's binaries. Two things in the log say
so without ambiguity — the give-up line is
`no G13 firmware registry in 0x206050000..0x206050000`, which `a24c9a2` replaced,
and the DRAM follow-up never logged even though `gfx_pa_is_dram(0x8006d4000)` is
true in every build since `41c60cd`.

Both runs also show the rest of the chain healthy, which is what makes the
round-trip worth protecting: KASLR derived from the exact kernelcache
(`sha256=76e0da78…d7611fd4`), slide `0x3cd4c000`, `FREEZE_POINTER`
observed==expected, carrier `socket`, and the failure arriving as
`JBErrorDomain Code=-4 "Failed to bypass PPL"` — the SPTM step, and nothing
before it. So the exploit now names its build: the first line of every run is
`build <commit> built <date> <time>`, from `-DCOMMIT_HASH` in the frame that CI
already passes. A hand-signed install can no longer pass for a new one.

Then, in this order, and stop at the first failure:

1. `verified PAPT write at <pa>` — the L3 page written back identically.
2. `libjailbreak_physrw_pte_init` returns 0.
3. Trust cache upload of a known binary succeeds; the binary launches.
4. `launchdhook` shows up in a spawned process.

A panic before (1) completes is the §7.1 case, not a wrong offset: it means EL1
stores to an aliased page-table frame are refused, and the write has to move
into the firmware shellcode.

---

### 2027-01-02 11:33 — there is no info block, and what the image has instead

Build `62eeca5`, same slide, same DRAM, no panic. The registry step ran the whole
search and dumped the two pages that carry the marker:

```
marker dump 0x8006d4a80 (17 qwords, 4 per line)
  ... 7777777777777700  0000000000000000  0000000000000000  0000000000000000
no G13 firmware registry ... JBErrorDomain Code=-4
```

The dump is the answer to a question three runs were asking in the wrong terms.
The seventeen qwords either side of the marker are the values the earlier
offline comparison already matched against the Mach-O image at offset 0x4a80,
and the words after the marker are zeros followed by that image's own stack
frame. There is no record at any offset within 0x40 of the marker, because the
marker is not a registry header: it is an instruction literal in the firmware's
MMU code, and `__gxf_data` around it is `__rtk_crt_mmu_gxf_stack`, the stack the
firmware builds its own tables on.

So the A13 model — a registry page that carries a marker and, behind it, the
firmware's text/ttbr fields — does not hold on this firmware at all. What does
hold is the file. `armfw_g13p.im4p` is a Mach-O image whose `__TEXT` the loader
places at `0x8006d4000` (the marker's PA minus `0xA80`, which the 11:33 run
confirmed byte for byte), and its section table is the map:

> The addresses below are virtual addresses in that image, and the offsets they
> imply inside each section are still right. What the 18:16 run disproved is that
> a section's address maps to `text_pa + (address)` — the segments are allocated
> separately, so only `__TEXT` sits at `text_pa`. See *2027-01-02 18:16* below for
> the placement that replaces it.

| section | VA | size | in the file |
| --- | --- | --- | --- |
| `__TEXT.__text` | `0xffffff8000000000` | `0x3f594` | code |
| `__TEXT.__gxf_code` | `0xffffff8000040000` | `0x1150` | code |
| `__TEXT.__gxf_shr_code` | `0xffffff8000044000` | `0x560` | code |
| `__TEXT.__cstring` | `0xffffff800004627c` | `0x1c79` | strings |
| `__TEXT._rtk_patchbay` | `0xffffff8000047ef5` | `0x231` | **zero — stamped at load** |
| `__TEXT._rtk_tunables` + `__chain_starts` | `0xffffff8000048126` | `0x200` | data |
| `__DATA.__gxf_data` | `0xffffff800004c000` | `0x4200` | **zero — the MMU stack** |
| `__DATA.__data` | `0xffffff8000054000` | `0xc60` | data |
| `__DATA._rtk_boot_l1` | `0xffffff8000061590` | `0x40` | **zero — the root** |
| `__DATA._rtk_boot` | `0xffffff8000064000` | `0xc000` | **zero — boot code** |
| `__DATA._rtk_mtab` + `_rtk_power` | `0xffffff8000070000` | `0x608` | data |
| `__DATA._rtk_page_tables` | `0xffffff8000074000` | `0x20000` | **zero — the L2 tables** |

Two of those rows are the whole model. `_rtk_boot_l1` is eight entries of the
TTBR1 root; `_rtk_page_tables` is eight 16 KB level-2 tables, one per root entry,
which is a 512 GB TTBR1 with a 64 GB stride — the same geometry the patch already
assumes (`GFX_TT_L1_SHIFT` 36, entry 7 = `0xFFFFFFF000000000`). Neither is in the
file, because the boot loader fills them, so the *offset* each one has inside
`__DATA` is what the table gives and the segment's base is what a run has to
find.

Where the loader gets the root is the one instruction sequence this needed, and
it is in the first text page. `__TEXT` disassembled at VA `0xffffff8000001c78`:

```
1c78  adrp  x0, 0xffffff8000047000
1c7c  add   x0, x0, #0xfa6          ; 0xffffff8000047fa6
1c80  add   x0, x0, #8              ;   ... the eight stamped bytes at +0xb9
1c84  bl    0xffffff8000001df0      ; read them, little-endian, eight bytes
1c88  msr   ttbr1_el1, x0
...
1cd8  dsb   sy                      ; 0x50 bytes after the msr
```

The routine at `0x1df0` is `ldrb`/`bfxil`/`ror` eight times — an unaligned
little-endian load, not the big-endian read earlier notes assumed; emulating it
on `01 02 03 04 05 06 07 08` returns `0x0807060504030201`. So the slot at VA
`0x47fae` *is* the value the firmware installs into TTBR1_EL1, and it reads as
zero in the file only because the loader stamps it.

That makes the derivation three reads instead of a DRAM sweep:

1. `text_pa + 0xA80` must hold `7777777777777700` — this is the image, not a
   page that happens to look like it;
2. the eight entries at `text_pa + 0x61590` (`__DATA._rtk_boot_l1`, named by the
   section table) are distinct level-2 table descriptors into DRAM, and entry 7's
   table maps `0xFFFFFFF000000000` — the window the shellcode writes through;
3. only then, and only if that fails, the slot at `text_pa + 0x47FAE` is tried in
   its three encodings, each masked the way TTBR1 masks it. The 16:57 run is why
   this is a fallback and not the primary: the slot holds `0x8` once boot is
   over, and `0x8` is the image's first page under every reading.

The prediction that the eight tables are exactly `_rtk_page_tables` is recorded
in the log (`N of 8 there`) and not required, so a firmware whose tables moved
still produces a usable root. Only steps 1–3 gate the run, and a failure at any
of them falls back to the A13 sweep unchanged.

> Step 2 as written reads `text_pa + 0x61590`, which is the 11:33 placement.
> *2027-01-02 22:10* replaces it: `__DATA` is a separate allocation and the
> address is `data_pa + 0x15590`, with `data_pa` found by the `_rtk_mtab`
> signature.

Two more things the disassembly changed, both of which would have been hangs:

* **The shellcode page.** The A13 port puts its shellcode at VA `0x2000`; on
  this image that page is 2987 non-zero bytes of live code, and branching a
  running firmware into what overwrote it is a hang with no log. There is no
  fully empty 16 KB page in `__TEXT` either — the trailing page holds the
  tunables and chain starts. What is empty is a 4 KB block inside that page
  (`0x49000`, after `__chain_starts`) and the gap between `__gxf_data` and
  `__data` (`0x51000`..`0x53000`). `gfx_find_spare_page()` tries those and
  accepts one only after reading it back as zero from live DRAM, because
  `__gxf_data` and `_rtk_page_tables` are zero in the file and filled on the
  phone.
* **The hook site.** A14 has no `bfxil` to hook and no `cmp x1, #0` in the
  second page; the two sites worth patching are the *call* that produces the
  root (`0x1c84`, replaced with a branch to shellcode that loads the new root
  into x0) and the `dsb` after the `msr` (`0x1cd8`, replaced with a branch to
  the PTE write). The order is not cosmetic: a shellcode that wrote the PTE
  first would store it through whatever the old root mapped at that VA.

The copier writes eight bytes at the load site — the branch and the word after
it — so that second word is carried through as the instruction that was there
(`msr ttbr1_el1, x0`), and the hook is restored by writing `dsb sy` back rather
than the A13 `cmp`. Both are now fields of `gfx_g13_info_t` precisely because a
wrong one of them is not a failed patch, it is an instruction that was never in
the firmware.

Predictions for the next run, all visible in one `gfx` report:

| # | prediction | line |
| --- | --- | --- |
| 6 | `structure: text 0x8006d4000 …` appears before any DRAM sweep | `structure:` |
| 7 | the section table's `_rtk_boot_l1` (`text_pa + 0x61590`) is eight distinct tables, 8 of 8 land inside `_rtk_page_tables` (`0x800748000`..`0x800768000`), and entry 7's table is `0x800764000` | `root candidate … (the section table's _rtk_boot_l1)`, `root[0..7]`, `N of 8 there`, `window table` |
| 8 | the shellcode lands at `0x49000` (or `0x51000`), the hook is at `0x1cd8` and nothing is written at `0x1c84` | `shellcode at`, `TTBR1 install at 0x1c88 … (the load site is not patched…)`, `firmware saved: … ttbr1 0x1c84 (not written)` |
| 9 | the GPU installs the PTE inside the 4-second window, after at most four suspend/resume nudges | `waiting for the PTE: …` lines and then `verified PAPT write` |

A contradiction in row 7 that still leaves eight valid distinct tables is
information, not a fault: it means the tables are not where the section table
says, and the log will have said where they are. A contradiction that leaves
fewer than eight means the frame at the slot is not this firmware's root, and
the run has already fallen back to the search.

---

### The `dsb` is a join point, so the patch moves onto it

The disassembly that produced the two patch sites also produced the reason to
keep only one of them. `__TEXT` at VA `0x1c60`, with the file mapping derived
below:

```
1c78  adrp  x0, 0xffffff8000047000
1c7c  add   x0, x0, #0xfa6
1c80  add   x0, x0, #8          ; the stamped eight bytes at 0x47fae
1c84  bl    0x1df0              ; read them, little-endian
1c88  msr   ttbr1_el1, x0       ; <- the install, and it runs once
...
1c9c  adrp  x7, 0xffffff8000045000
1ca0  add   x7, x7, #0x608      ; _rtk_tunables, a countdown
1ca4  ldr   x7, [x7]
1ca8  sub   x7, x7, #1
1cac  cbnz  x7, 0x1cd8          ; <- straight to the dsb, past the msr
...
1cd8  dsb   sy
1cdc  mrs   x0, sctlr_el1
```

The `dsb` at `0x1cd8` is reached two ways: by falling through `0x1cd4` after the
one-time setup, and by the `cbnz` at `0x1cac` on every pass after the first. So
the `msr` is a site that executes once and the `dsb` is a site that executes
every time - and the patch has to live where the passes are. A hook that relied
on the `msr` would, on the second display transition, write the PTE through
*the firmware's own* root, to whatever that root maps at the window's address:
not the page table, and not before a reboot.

What the shellcode does at `0x1cd8` therefore includes the install:

```
0x00  movz/movk/movk x0 = the L1 this run built
0x0c  msr  ttbr1_el1, x0
0x10  tlbi vmalle1
0x14  dsb  ish
0x18  isb
0x1c  mov/movk/movk x9 = 0xfffffff000000000 | offset
0x28  movz/movk×3   x8 = the PTE
0x38  str  x8, [x9]
0x3c  dsb  sy
0x40  b    0x1cdc
```

Seventeen words, `0x44` bytes, and the copier carries `0x48`. The `tlbi` is not
decoration: TTBR1 writes do not invalidate anything, the window's address may
still be cached against the old table, and a store that hits that entry writes
to the wrong page while looking like a success. Install, invalidate, then store,
in that order, in one instruction stream.

Because the root is installed by the shellcode, the load site at `0x1c84` is not
patched at all: a branch there would be a branch that mostly does not execute,
and the copier - which always writes both sites - is told to skip it
(`skip_ttbr1`, set from `patch_load_site`). Nothing is saved or restored at
`0x1c84` either, so no stale bytes can be written over live code.

### Two more things the image said

**The file mapping.** The 11:33 run's twelve-qword dump around the marker occurs
in `armfw_g13p.im4p` at `0x4aa0` and in both later sub-images, so for the first
one `file = VA + 0x4060` - not `0x4000`, which is what the segment's `fileoff`
suggests and what an earlier note used. With the derived delta, `bl 0x1df0` and
`msr ttbr1_el1, x0` sit exactly at `0x1c84` and `0x1c88`, the `dsb` at `0x1cd8`,
the slot at `0x47fae` reads zero (stamped at boot), and `_rtk_boot_l1` and
`_rtk_page_tables` read zero (filled at boot). Every constant the exploit uses
was re-checked against the file through that delta.

**The window table.** `_rtk_boot_l1`'s entry 7 at runtime points at an L2 table
that the firmware's own root uses for `0xFFFFFFF000000000`. The replacement L2 is
now a *copy* of that table with entry 0 changed, not a zeroed page with entry 0
set: after the patch the firmware keeps running on this root, so every other
entry in that window has to keep working. A zeroed table would turn any of them
into a fault on the next display transition - a hang with no log line, which is
the failure mode this section exists to avoid.

The copy is also the one read in this path that a wrong pointer turns into a bus
error, so it goes through `gfx_pa_is_dram()` like every other read, and a table
that cannot be read is a refusal (`cannot read the firmware's window table …;
refusing to install a root that maps nothing else in the window`) rather than a
degraded run. Since the patch installs our root, an empty window is no longer
survivable: the firmware would fault the next time it touched a window address
we did not write. A run that stops before writing anything leaves a phone that
still works, and that is the only acceptable way for this step to fail.

### 2027-01-02 16:57 — the slot is spent, so the section table is candidate zero

Build `d483c95` (cut 06:40:01 UTC) got further than any run before it: the whole
environment probe, the marker, the deny list, the measured DRAM — and then it
stopped on the root, in two lines that say exactly why:

```
structure: root candidate 0x8006d4000 (read as TTBR1 reads it)
structure: root 0x8006d4000 holds 0 of 8 distinct level-2 pointers into DRAM
  root[0] 0x140000a5
  root[1] 0 … root[7] 0
no G13 firmware registry: 0x8 published bytes at 0x206050000 …
```

The candidate is `text_pa` itself — the image's first page — and its first entry
is not a descriptor at all: `0x140000a5` is the first instruction of
`__TEXT.__text` (`b 0x294`, the branch over the image header). The only way that
page became a candidate is that the slot read as `0x8`, and `text_pa + (0x8 &
~0x3fff)` is `text_pa`. So the read is telling the truth about the slot: it
holds eight.

That is the useful result, and it is the last thing the slot could have taught.
The eight bytes at `0x47fae` are written by the loader before the firmware arms
its MMU and are spent by the time they are read: whatever a userspace process
finds there now is not the value that went into `TTBR1_EL1` — it is `0x8`.
The file's section table is the only statement that names the root and survives
boot, and its arithmetic closes:

| statement | number | what it says |
| --- | --- | --- |
| `__DATA._rtk_boot_l1` | `0x61590`, size `0x40` | eight level-1 entries, and nothing else |
| `__DATA._rtk_page_tables` | `0x74000`, size `0x20000` | eight level-2 tables of one stride |
| `0x20000 / 0x4000` | `8` | one table per entry, 64 GB each under the 512 GB TTBR1 |
| entry 7's table | `0x90000` → `0x800764000` | the window at `0xFFFFFFF000000000`, as an earlier dump saw |

So the derivation now asks the section table first: candidate zero is
`text_pa + (GFX_BOOT_L1_VA - GFX_IMAGE_VA)`, and the three encodings of the slot
are kept behind it. Nothing is trusted by the order — `gfx_root_shape()` still
decides, and eight distinct level-2 descriptors into DRAM is a test the image's
first page fails 0 of 8, which this run printed. What changed is which page the
run asks about first, and the log line that names the reading which won:
`structure: root is … from the section table's _rtk_boot_l1`.

One thing the file cannot settle: neither section is referenced by any immediate
in the firmware's own 755,166 instructions — searched for `adrp`/`add` pairs and
for the addresses as literals — so the tables are built by the loader, and
whether the loader builds them at their section addresses is a runtime fact. The
shape gate is what makes that fact cheap: eight reads, and a verdict either way.

The panic at 13:19:56, for the record, is not this build. It is `7574aca`, cut
06:09 UTC, ten minutes before `d483c95`; this run never reached a write, stopping
at `no G13 firmware registry` and then `Failed to bypass PPL`. The panic remains
its own finding — kernel data abort, `esr 0x96000006` (translation fault, level
2, read), `far 0x0`, in a task named `jinsb` — and the fact that `far` is zero
points at a null read from that task's own hook rather than at a firmware
descriptor this path would have followed.

### 2027-01-02 18:16 — the section table was right, the base under it was wrong

Build `83c9d3b` asked the section table first and got a different failure, and the
difference is the whole finding. Candidate zero was
`text_pa + (0x61590 - 0) = 0x800735590`; what came back was not a root and not
zero:

```
structure: root candidate 0x800735590 (the section table's _rtk_boot_l1)
structure: root 0x800735590 holds 0 of 8 distinct level-2 pointers into DRAM
  root[0] 0x… ldrb w9,[x0,#0x180] …
```

The entries are *code*. The address `0x800735590` is code from an **ISP
firmware**, matched byte for byte in `Firmware/isp_bni/adc-pallas-d5x.im4p` —
payload offset `0x19590`, which is that image's `__TEXT` virtual address
`0x15590`. And the second dump in the same run says the same thing about the
next page up: `0x800720000` is exactly `text_pa + 0x4c000`, the first byte past
`__TEXT`, and what it holds is that ISP image's own header and segment records
(`+0x7a8..`: `0x10d0000`, `0x10d8000`, `0x1044000`, `0x14ac900` — its `_rtk_boot`
file offset, `_rtk_page_tables` file offset, `__TEXT` vmsize, `__DATA_CONST` vm).

So the model that failed is the one sentence earlier runs were built on: "the
image is loaded contiguously, so every VA inside it is `text_pa + (va - va0)`".
`__TEXT` is at `text_pa` — that part holds, and the firmware's own `0xa40`
window occurs in `armfw_g13p.im4p` and in no other image this phone ships — but
the segment *after* it belongs to a different image entirely. Segments are
allocated separately, and a section address inside `__DATA` is therefore not an
offset from `__TEXT`.

What replaces it, in the order the evidence supports:

| step | evidence | gives |
| --- | --- | --- |
| find `__DATA` | `_rtk_mtab` (VA `0x70000`) is the only run of four qwords in all 55 images the 24A446 restore ships that occurs **once** (`tools/firmware/signature.py`, which exits non-zero if that ever stops being true) | `data_pa = hit - 0x24000` |
| confirm it | `__DATA+0x9000` is a page of `"RTKSTACK"`, the linker's fill; nothing else in this image looks like it | a hit that is not a coincidence |
| name the root | `_rtk_boot_l1` at `__DATA+0x15590` | `data_pa + 0x15590` |
| name the tables | `_rtk_page_tables` at `__DATA+0x28000` | `data_pa + 0x28000` |
| if that fails | scan the arena for the shape: eight qwords, each a level-2 descriptor into DRAM, 16 KB aligned, distinct; first `entry i == T + i*0x4000` for one base, then (only if that finds nothing) eight tables within 8 MB of one another; entry 7's table must map the window | the root, wherever the loader put it |
| if that fails | the text-relative offsets of the earlier runs | which model failed |

The scan is bounded to `text_pa - 32 MB .. text_pa + 32 MB` in 64 KB blocks.
Above `__TEXT` is the ISP image the 18:16 dump found at its end, 22 MB long, so
`__DATA` is past it; below is the same span, because nothing in this workspace
says which side of `__TEXT` the loader's arena starts on. Every page touched is
inside measured DRAM, so a wrong guess in there is a page without the bytes being
looked for and never a bus error — but it is not free, and the 20:04 run below is
what that costs: a *mapping* of a DRAM page SPTM protects panics the kernel on
the first read. The scans read through the kernel's own mapping of DRAM for that
reason.

The shape scan is worth more than its role as a fallback: it names the root
without the file at all. Eight 16 KB-aligned DRAM addresses, all distinct, all
allocated next to each other, all with bits 1:0 set, and the seventh mapping the
window at `0xFFFFFFF000000000` — a page of kernel data does not look like that,
and `gfx_root_shape()` still decides. A run whose log says
`structure: arena scan over N blocks: root is …` has found the root from first
principles rather than from a table it hoped was in the right place.

There is a trap in that search, and the 18:16 dump is what exposed it: an **ISP
image sits in the same arena and has its own `_rtk_page_tables` and its own
root**. Adopting that root would send the forged PTE through the wrong
firmware's window table — a write that would look like success and land in a
page the GPU firmware never touches. Two things prevent it:

* when `__DATA` was found by signature, the scan is confined to that segment
  (`data_pa .. data_pa + 0x9c000`), so only this image's pages are proposed;
* when it was not, the first pass requires the image's own layout —
  `_rtk_page_tables` is a single `0x20000` run, so entry *i* is `T + i*0x4000`
  for one base `T` — and only the second pass relaxes to "tables near each
  other", which the log names as the guess it is.

The log line distinguishes them: `entry i at T + i*0x4000` against `tables only
near each other`.

### 2027-01-02 20:04 — the sweep itself was the panic, and a mapping cannot fix it

The first run that swept the arena with the section-table model took the phone
down, and it is the useful kind of failure: the panic names the exact PTE.
`PANIC-24A446-200448.md` has the whole chain; the part that changes this file is
`pmap_force_pte_kernel_ro_if_protected_io` refusing our mapping with

```
Unsupported perms 7 for pte 0x460000801ee4c5f @pmap.c:1850
```

`0x801ee4000` is inside measured DRAM, the reader that touched it was
`_gfx_find_image_data` at `SPTMBypass+0xa564`, and the PTE decodes as AP[1]=1
(EL0-accessible), AP[2]=0, AttrIndx 7, tag `0b11`. The function that panicked
accepts two shapes of PTE — `3` and `0xb`, both with AP[1] clear — because its
only transformation sets AP[2] on a *kernel* mapping. A user mapping must have
AP[1] set, so no cache mode, no permission flag and no retry can produce a PTE
it accepts. Frames SPTM protects are therefore unreadable through any mapping
this process creates, and which frames they are is private to SPTM: the radix
tree its predicate walks (`0xa2bb320`, keyed on `pa >> 14`) has no readable
counterpart, and `pmap-io-ranges` lists only MMIO apertures.

> Corrected in *2027-01-02 22:10* below: the predicate's answer is not private.
> It is one byte of `libsptm_frame_table`, which this jailbreak already reads.

What replaces the mapping is the kernel's own map:

| step | mechanism |
| --- | --- |
| index DRAM once | `gfx_index_kernel_map()`: `vm_map → pmap → tte`, 8 L1 slots, 2048-entry 16 KB tables, 32 MB blocks or level-3 leaves; every DRAM leaf becomes a run (`pa`, `va`, length, AttrIndx) |
| read the arena | `gfx_kread_dram()`: copies out of the run's kernel VA with `kreadbuf()`; a 64 KB block inside a run is one read and no mapping |
| a block with no run | skipped and **counted**, first and last hole printed — "nothing there" and "nothing readable" are different answers |
| everything else that discovers firmware | the same reader: `gfx_root_shape`, `gfx_span_is_zero`, `gfx_decode_field`, `gfx_find_image_data` |
| the aperture fallback | only for pages the index does not cover, which on this device is `__TEXT` — the page every earlier run read successfully |

Two consequences worth stating:

* the index is also the first honest measurement of what the kernel maps in the
  arena. Its log line (`N of 8 slots, T level-3 tables, L leaves, D DRAM, V
  device-attributed, R runs`) is the answer to "is there a kernel alias for the
  firmware at all", which every earlier run assumed;
* the sweep no longer leaves up to 2048 live 64 KB user mappings behind it, one
  per block, each a `pmap` object the search does not own.

If the next run's `arena scan` line reports blocks outside the kernel map and
the `__DATA` signature was not among the readable ones, then the arena the image
lives in is not in the kernel's phys map and the derivation needs the firmware
VA from somewhere else — that is a finding about this build, not another guess.

The same run also closed a hole the 18:16 evidence opened and nothing had plugged:
the patch's own offsets are in `__DATA` (`_rtk_page_tables`, the spare pages
between `__gxf_data` and `__data`), and `text_pa + offset` for those addresses
lands in the ISP image. `gfx_image_pa()` translates by segment now — offsets
below `0x4c000` from `text_pa`, the rest from `data_pa`, and **zero** when
`__DATA` was not found, which a spare-page candidate treats as "not reachable"
instead of placing shellcode in somebody else's `__TEXT`.

---

### 2027-01-02 22:10 — the protected set is one byte, and `_rtk_mtab` is the locator

Three things closed at once: what the panic tests, why the 20:04 sweep read
nothing, and where `__DATA` actually is. Each is a fact about the firmware and
the kernel in hand rather than a new guess.

**1. `pmap_force_pte_kernel_ro_if_protected_io` asks SPTM, and SPTM answers with
one byte.** The function was disassembled from `0xa304180` and the branch that
panics is:

```
a3041d0  mov   x0, x23
a3041d4  bl    0xffffff00a9e1dec        ; sptm_get_frame_type(pa, &type)
a3041d8  cbnz  x0, 0xfffffff00a303cd8   ; no answer -> ordinary path
a304228  ...   ldrb  w8, [x12, #2]      ; the type byte, record + 2
a30422c  cmp   w8, #0x1b
a304230  b.ne  ordinary
         perms = ((pte >> 6) & 3) << 2 | ((pte >> 53) & 3)
         perms == 0xb -> ordinary
         perms == 3   -> rewrite to kernel RO
         otherwise    -> panic("Unsupported perms %llu for pte %#llx")
```

`0x1b` is not a radix tree and not a private structure: the record `0xa9e1dec`
indexes is `libsptm_frame_table`, sixteen bytes per 16 KB frame, and the jailbreak
publishes that symbol already (`pa_to_sptm_frame()`, `kernel.c:160`, reads the
same byte to tell a root frame from an ordinary one). So the protected set is
knowable **before** the first mapping, with three reads and no mapping at all:

```c
pa_index(pa) = atop(pa - kread64(ksymbol(vm_first_phys)))
record       = kread64(ksymbol(libsptm_frame_table)) + pa_index(pa) * 0x10
type         = kread8(record + koffsetof(sptm_frame, type))
```

`gfx_frame_type()` is that, and `gfx_map_phys()` now asks it about **every page**
of every mapping it makes (`gfx_page_mappable()`), next to the DENY check. A
frame of type `0x1b` is never mapped; a frame whose type cannot be read is not
mapped either. The 20:04 claim that the set is unknowable was wrong in exactly
one respect: it was believed to be a private radix tree, and the type byte is the
same answer through a published symbol.

**2. The 21:16 run says the whole arena is outside the kernel map.** Its index
line was `3 of 8 slots, 5 level-3 tables, 639 leaves, 150 DRAM (0
device-attributed, 115 blocks): 129 runs`, and the firmware is not in it:

```
structure: no __DATA signature in 0 blocks around text 0x8006d4000
           (621 blocks are not in the kernel map)
structure: unreadable blocks ran 0x800000000..0x8026d0000 (621 of 621)
```

Every one of the 621 blocks was unreadable, so the kernel map alone can never
read this firmware — 0x8006d4000 itself is read through the aperture in every
run, before this change and after it. The read path therefore has to be, in
order: the kernel map, the aperture **gated on the frame type**, and page by
page only for a block that straddles a protected frame. `gfx_read_arena_block()`
is that order, and it is now the single read path of both arena scans.

**3. `_rtk_mtab` occurs once in the restore, and its offset is the segment's.**
Re-ran `tools/firmware/signature.py` over all 55 images:

```
signature ccfc02000000308000000000000000000000000000000000b0fc020000002080
  Firmware\agx\armfw_g13p.im4p  +0x74060
1 occurrence(s) in 55 images
```

`+0x74060` is a **payload** offset, so the file offset is `0x19 + 0x74060 =
0x74079`. `armfw_g13p.im4p`'s `LC_SEGMENT_64` table, read by
`.work/tmp/mtab_map.py`, is

```
__TEXT           vm 0xffffff8000000000 vmsize 0x4c000 fileoff 0x4000  size 0x4c000
__DATA           vm 0xffffff800004c000 vmsize 0x9c000 fileoff 0x50000 size 0x9c000
__DATA_SHARED_RO vm 0xffffff80000e8000 vmsize 0x8000  fileoff 0xec000 size 0x8000
```

and `fileoff` is measured from the Mach-O header, which sits at payload `0x60`
(file `0x79`). So

```
image_off = vmaddr + (file_off - payload_off - macho_off - seg.fileoff)
0x74079 - 0x19 - 0x60 - 0x50000 = 0x24000   -> __DATA + 0x24000, VA 0x70000
```

which is `_rtk_mtab` exactly where the section table puts it. The same rule, run
on the two anchors that already exist, lands both on page boundaries:

| anchor | file | image off | base | |
| --- | --- | --- | --- | --- |
| AGX marker | `0x4af9` | `0xa80` | `0x8006d4000` | page aligned |
| ISP marker | `0x4803` | `0x7e8` | `0x800720000` | page aligned |

The ISP anchor in the earlier note was written `0x800727e8`; the correct reading
is `0x8007207e8`, and with it the rule reproduces every offset in this file. That
matters because the rule is what lets the module place `__DATA` from a signature
instead of from `text_pa + 0x4c000`, and `0x800720000` is why the latter was
wrong.

So the derivation becomes: find the 32 signature bytes in the arena →
`data_pa = hit - 0x24000` → confirm by `data_pa + 0x9000` being the
`"RTKSTACK"` fill → `_rtk_boot_l1 = data_pa + 0x15590`,
`_rtk_page_tables = data_pa + 0x28000`. The eight entries are still the gate:
they must be distinct level-2 descriptors into DRAM, and entry 7's table must map
`0xFFFFFFF000000000`.

What the next run has to show, in this order:

1. `frame: <pa> type <t>` for `0x8006d4000`, `0x800720000`, `0x800735590`,
   `0x801ee4000` — the first three must not be `0x1b`, and the last one must be;
2. `frame types in ...` over the arena — the histogram that explains the block
   counts that follow;
3. `structure: __DATA is <pa>, from the _rtk_mtab signature`;
4. `root[0..7]` all `<level-2 descriptor> -> table <pa>`, and `N of 8 there`
   with `N == 8`.

If (1) says the panic page is not `0x1b`, this table is not the one the kernel
tests and the gate has to be rebuilt from the kernel rather than trusted. If (3)
appears but (4) is all zeros, the loader never filled `_rtk_boot_l1` at that
segment and the root has to come from the shape scan confined to `data_pa`. Both
are distinguishable from the log alone, which is the point of printing all four.

---

## What would make this file valuable

Right now it is a form. It becomes evidence with two device runs: the table
filled from `gfx_g13_report()` on each, and the four verification steps with
their outcomes. Nothing in the bypass path was derived from a device — the
registry address is the A13 one (corroborated by the A14 aperture ending on the
same page) and the firmware window is decoded at runtime — so this table is the
only place those numbers will ever be checked against reality.
