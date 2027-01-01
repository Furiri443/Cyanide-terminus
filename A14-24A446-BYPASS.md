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
| TXM image | — | `Firmware/txm.iphoneos.release.im4p` |
| `__TEXT.__cstring` | `0xfffffff0270048b0` | `0xfffffff0270048b0` |
| `__text` | `0xfffffff027094000` | `0xfffffff027098000` |
| `__LAST.__pinst` | 12-byte marker at `0xfffffff0270f0000` | `0xfffffff0270f4000` |
| GPU firmware | `com.apple.AGXG13P`, `AGXFirmwareKextG13PRTBuddy` | same |
| `SPTMArgs` | — | `0xfffffff007c52470` (from `'SPTM load address: %p\n'` at `0xfffffff00a19fda8`) |

Both builds are SPTM devices: 27.0.1 ships `Firmware/sptm.t8101.release.im4p`
and `Firmware/txm.iphoneos.release.im4p`, and Dopamine asks for a `PPL`-type
module on them, which is why `SPTMBypass` is the module this device needs.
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

The G13 firmware registry page is the page the A13 module uses,
`0x206050000` — exactly the first GPU aperture's end, which is why the same
address is the right first guess on A14. The 32 MB scan window
(`0x205000000 … 0x207000000`) covers both GPU windows, so a registry that moved
inside either one is still found. Which page holds the registry is decided by
the GPU firmware at boot, so it stays a runtime lookup.

The SPTM delta between the two builds is what `SPTM-BYPASS-ANALYSIS.md` C1/C2
hang on; the GPU-firmware path in this chain does not depend on it, because it
does not execute in SPTM at all.

---

## Record from the device

Run once per build, on **two** devices of the same build. Identical firmware
physical addresses across two boots would mean the registry scan matched the
wrong page.

| field (`gfx_g13_report`) | device 1 | device 2 |
| --- | --- | --- |
| `registry` / `marker` | | |
| `text` PA / VA / size | | |
| `data` PA / VA / size | | |
| `ttbr` PA / kVA | | |
| method (1 or 2) | | |
| `ttbr1_load_offset` | | |
| `hook_offset` | | |
| `shc_offset` | | |
| `window` VA / `target_rw_pte` | | |
| `installed pte` / `target_kern_addr` | | |

Then, in this order, and stop at the first failure:

1. `verified PAPT write at <pa>` — the L3 page written back identically.
2. `libjailbreak_physrw_pte_init` returns 0.
3. Trust cache upload of a known binary succeeds; the binary launches.
4. `launchdhook` shows up in a spawned process.

A panic before (1) completes is the §7.1 case, not a wrong offset: it means EL1
stores to an aliased page-table frame are refused, and the write has to move
into the firmware shellcode.

---

## What would make this file valuable

Right now it is a form. It becomes evidence with two device runs: the table
filled from `gfx_g13_report()` on each, and the four verification steps with
their outcomes. Nothing in the bypass path was derived from a device — the
registry address is the A13 one (corroborated by the A14 aperture ending on the
same page) and the firmware window is decoded at runtime — so this table is the
only place those numbers will ever be checked against reality.
