# iPhone 12 family on iOS 27.0 beta 4 (`24A5390f`)

Status: admitted as a candidate; offsets and carrier plan derived from the
exact Apple kernelcache, not yet run on a device.

## Kernel

All four models use the same firmware and kernel:

| Model | Marketing name |
| --- | --- |
| `iPhone13,1` | iPhone 12 mini |
| `iPhone13,2` | iPhone 12 |
| `iPhone13,3` | iPhone 12 Pro |
| `iPhone13,4` | iPhone 12 Pro Max |

- Kernelcache: `kernelcache.release.iphone13` from
  `iPhone13,2,iPhone13,3_27.0_24A5390f_Restore`.
- Container: IM4P, LZFSE payload (`bvx2` at offset 51).
- Decoded payload SHA-256:
  `f62b260917eaddac060254fc4f6cadd79fd4213d2ed596dcc72a7f2dbdd3bf1f`
- Decoded size: 66,633,728 bytes.
- Version: `Darwin Kernel Version 27.0.0` /
  `xnu-13432.0.94.502.2~2/RELEASE_ARM64_T8101`.
- ANE driver: `com.apple.driver.AppleH11ANEInterface`, HWX subtype 4,
  redirect geometry, profile carrier plan supported.

## RemoteCall offsets

Target: `KRWDuoRemoteCallTarget24A5390fH13Phone13_3` in
`Cyanide/terminus/sources/krw/offsets_24a94425.h`.

- `.allproc = 0xfffffff00ad44740` and
  `.pid_hash_descriptor = 0xfffffff00ad864f8` came from
  `tools/terminus/rcfinder` against the decoded kernel (10/10 votes each).
  `pid_hash_descriptor` equals the profile's
  `evidence.socket_carrier.socket_pid_hash_descriptor`.
- The remainder of the block was checked field by field against the
  on-device-validated 24A446 A14 block on the same instructions. The struct
  layouts agree; only the two globals above differ.
- `task_map_access_flags` is diagnostic-only (bit `0x10` is logged by
  `RCLogTaskMapAccessSnapshot`). No typed task-struct site was found on this
  kernel, so the 24A446 value `0x6c8` is retained.
- `proc_task = 0`: `RCDeriveProcTaskOffset` resolves `proc_ro->pr_task` at
  runtime; `TerminusResolvedProcTaskOffset`,
  `TerminusResolvedThreadTROOffset` and
  `TerminusResolvedThreadROTaskOffset` override the static values after the
  layout resolver runs.
- `terminus_backend.m` records the same `allproc` for
  `iphone13,1-24A5390f` to `iphone13,4-24A5390f`, so the backend's
  `terminus_backend_allproc()` and the RemoteCall table cannot disagree.

## ANE carrier plan

On this beta the ANE rejects the two-map `zero_h18_template` at program load
with ANE code 6 (`0x10004`), as seen on A14 / 24A5390f and on iPad17,3 /
24A5390f. `KRWTargetConfigure` case 4 therefore selects, for
`iPhone13,1`-`iPhone13,4` on `24A5390f` only:

- `zeroMapCount = 1`
- `zero = &kZeroGeneric`
- `acceptsCompletedLoad = YES`
- `transientZeroWrite = YES`

It keeps the native H13 read carrier (`read = &kReadH13`,
`cloneArchitecture = "h13"`, `readCarrierKind = KRWReadCarrierNative`).
Final builds keep the two-map `kZeroRedirect` plan.

`expectedFailResult` now reports the full ANE load verdict (`domain`, `code`,
`underlying`, `stage`, `numIn`/`numOut`, and every `loadError.userInfo` key),
so a device log distinguishes a rejected load from the pinned post-store
failure.

## Independent corroboration (lara-f2)

The older `lara-f2` tree (`E:\Data\lara-f2`) targets the same phones and keeps
its own copy of the exact firmware archive:

| | |
| --- | --- |
| `ci/kernelcache/iPhone13,2-24A5390f.im4p` | 21,055,922 bytes, SHA-256 `f2b5febc42fea36094053cceeecb688bd44001125407e0138ccd3fc56b218ca7` |
| `iPhone13,2,iPhone13,3_27.0_24A5390f_Restore/kernelcache.release.iphone13` | same size, same SHA-256 (byte-identical) |

Because the archive is identical, anything lara-f2 measured on its own
iPhone13,2 / `24A5390f` describes our kernel too. Two things come out of it.

**1. A device-measured KASLR anchor.** lara-f2 read the load address of
`com.apple.kernel` (`0xfffffff031e10000`) and the slide (`0x2ae04000`):

```
0xfffffff031e10000 - 0x2ae04000 = 0xfffffff00700c000
```

which is the `static_kernel_base` in our profiles, so the profile base is not
just "the usual A14 value" — it is the base that device booted on. The slide is
a multiple of `kaslr_slide.c`'s `SLIDE_ALIGN` (`0x4000`) and sits well inside its
`NSLIDES` (`1 << 18`) window, so the slide search represents it.
`test_a14_corroboration.py` pins that arithmetic against the live constants.

**2. An independent ANE derivation.** lara-f2's `scripts/derive_ane_profile.py`
(a standalone port of Terminus `kernel_layout.c`, run from the same bytes)
reproduces every address in our imported profile:

| value | lara-f2 | our profile |
| --- | --- | --- |
| `ane_planar_helper` | `0xfffffff00899a810` | same |
| `ane_planar_immediate_caller` | `0xfffffff008999390` | same |
| `ane_planar_consumer` | `0xfffffff008983724` | same |
| `ane_read_post_object_link_offset` | `0x2700` | same (envelope `0x2708` = +8) |
| read sink planes | 237 / 238 | same |
| write sink planes | 93 / 94 | same |
| `static_kernel_base` | `0xfffffff00700c000` | same |
| `text_exec_base` | `0xfffffff00a154000` | same (displacement `0x3148000` both ways) |
| `host_vm_info64_control_base` | `0xfffffff00acbc130` | same |
| `bulk_read_ack_control_base` | `0xacbc130 + 0x28` | same |
| `bulk_read_control_base` | `0xacbc130 + 0xf0` | same |
| geometry class | `redirect` | `redirect` |

Only `image_size` differs (`0x3f7daf9` there vs the page-rounded `0x3ecc000`
here); the two derivations measure different spans and the value is not on the
A14 emit path.

Two more notes from that tree, both already reflected in our table:

- Its RemoteCall work records that the CPU active-thread pointer lives at
  `thread + 0x1b0` on A14 and that hardcoding it made every target thread look
  idle. Our block carries `thread_machine_cpu_data = 0x1b0`, taken from the
  table rather than a literal in the call path.
- A14 is a 39-bit, non-MTE kernel — the same 39-bit classic VA layout our
  `RCIsOldKernelVALayout` branch asserts.

One hazard it documents must stay documented here: on the T8103/H13 ANE (the
same `com.apple.driver.AppleH11ANEInterface`, subtype 4) the native one-map
`zero_s4_template` graph *compiles and runs* but its forged procedure corrupts
the ANE program object, and `AppleH11ANEInterface` faults on a freed 1024-byte
object after a short burst of exact writes. Terminus therefore never loads that
graph on H13 — the beta plan zeros through the composed exact-write path with
`kZeroGeneric` — and `test_a14_corroboration.py` fails if `zero_s4_template`
ever appears in `target.m` again.

## Files

- `Cyanide/terminus/sources/krw/offsets_24a94425.h`: enum, selector and
  offsets block.
- `Cyanide/terminus/sources/krw/duo_milestone.m`: old-VA layout and
  `RCDeriveProcTaskOffset` membership.
- `Cyanide/terminus/sources/krw/target.m`: beta carrier override.
- `Cyanide/terminus/sources/krw/krw_ane_write.m`: load-verdict diagnostic.
- `Cyanide/kexploit/terminus_backend.m`: allowlist branch.
- `tools/terminus/device_profiles/iphone13,{1,2,3,4}-24a5390f.json`: profile
  `remotecall` pointers.
- `tools/terminus/rcfinder/reference.py`: target mapping.
- `SUPPORT-MATRIX.md`, `README.md`: support status.
- `tests/ios27-a14-24a5390f/`: static regression tests, including
  `test_a14_corroboration.py`, which pins the lara-f2 cross-check (identical
  archive, measured KASLR anchor, derived ANE geometry).
- `tools/ci/run_windows_tests.py`, `.github/workflows/ci.yml`: Windows CI.

## Remaining device step

Install the build on an iPhone13,2 or iPhone13,3 running 24A5390f and check:

1. KASLR and kernel read/write self-tests.
2. The Duo RemoteCall self-tests (SpringBoard session, process list, task and
   thread reads).
3. One exact write and one zero write through the ANE carrier.
4. A short tweak run.

If a step fails, the in-app log now includes the full ANE load verdict; attach
it to the device-profile issue.
