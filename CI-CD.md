# CI/CD

Three workflows run on GitHub Actions. Nothing here needs a Mac in the loop:
the tests are static Python, and the IPA is built on a GitHub-hosted macOS
runner.

| Workflow | File | Runs on | Does |
| --- | --- | --- | --- |
| **CI** | `.github/workflows/ci.yml` | every push and pull request | Windows job: kernel manifest + toolchain-free tests. macOS job: the harnesses that need clang/xcrun/bash, `gen_support_matrix.py --check`, then the whole suite with `--all`. |
| **Build IPA** | `.github/workflows/build-ipa.yml` | every push to `main`, tags `v*` / `beta-*`, pull requests that touch the app, or a manual run | Builds the unsigned arm64e Release IPA with `./build.sh`, verifies it, uploads it as an artifact, and publishes a GitHub Release when it was a tag or an explicit opt-in. |
| **SPTM Analysis** | `.github/workflows/sptm-analysis.yml` | manual run, or weekly | Slices the SPTM monitor out of each build's IPSW, decodes it, diffs it against the previous build and publishes the report as an artifact. |

## Build IPA

```
checkout (full history + tags: the changelog generator walks them)
  → select the newest installed Xcode, fail loudly below 26.0 or iOS 26 SDK
  → ./build.sh                                    # Release, arm64e, unsigned
  → verify                                        # see the table below
  → upload artifact cyanide-ipa-<version>
  → [tag or opt-in] attach to a GitHub Release
```

`./build.sh` is the wrapper every released build went through, so CI cannot
drift from `scripts/release.sh`: same scheme, `CONFIG=Release`, `ARCHS=arm64e`,
`IPHONEOS_DEPLOYMENT_TARGET=17.0`, and the same `scripts/sdk-stamp.sh` pass that
names SDK 27.1 in the shipped binary.

### What the build gates on

| Gate | Why it fails the run |
| --- | --- |
| single `arm64e` slice | a plain arm64 slice has no PAC; every measured exploit / RemoteCall timing came from arm64e |
| `vtool` `sdk` ≥ 27.1 | the iPhone Duo full-screen stamp silently disappeared |
| `vtool` `minos` = 17.0 | older devices must still be able to open the app and be sent to Cyanide 1.x |
| no `_CodeSignature`, no `embedded.mobileprovision` | the IPA has to stay unsigned for AltStore / SideStore / TrollStore / Sideloadly |
| no `*.ips`, no `chain-*.log` | panic dumps carry kernel addresses and must never ship |
| `Changelog.plist` top entry = `CFBundleShortVersionString` | "What's New" would advertise the wrong version |
| `Payload/Cyanide.app/Cyanide` and `Payload/Cyanide.app/PlugIns/CyanideControls.appex/CyanideControls` | a half-packaged IPA would install and then fail |

Each artifact ships with `SHA256SUMS.txt` and `build-info.txt` (version, bundle
version, archs, sdk/minos, Xcode, iOS SDK, runner, commit, size, `signed: no`).
Artifacts expire after 30 days; a release is permanent. Every push to `main`
builds one, so the newest commit always has a downloadable, verified IPA.

### Publish a release

Tag push:

```sh
git tag -a v2.0.13 -m "Cyanide 2.0.13"
git push origin v2.0.13
```

The workflow builds that commit and creates `v2.0.13` with the IPA,
`SHA256SUMS.txt` and `build-info.txt`. If the release already exists the assets
are replaced (`gh release upload --clobber`), so re-running a tag is safe.

Manual run, artifact only:

```sh
gh workflow run build-ipa.yml
```

Manual run that also publishes:

```sh
gh workflow run build-ipa.yml -f release=true
# or onto a specific tag
gh workflow run build-ipa.yml -f release=true -f tag=v2.0.13
```

`workflow_dispatch` needs the workflow on the default branch, which is where it
lives.

### What CI deliberately does not do

- **No signing.** Cyanide ships unsigned by design.
- **No version bump and no `source.json` refresh.** `./scripts/release.sh` owns
  both (it bumps `MARKETING_VERSION`/`CURRENT_PROJECT_VERSION`, regenerates the
  changelog with a pending entry, and rewrites the AltStore feed). Publishing
  from CI is for verifying a commit and for attaching an IPA to a tag; a
  maintainer release still goes through `release.sh`.
- **No `CyanideVPhone` build.** That scheme needs `ldid` and the arm64 bridge;
  `SCHEME=CyanideVPhone CONFIG='VPhone Debug' ./build.sh` still builds it
  locally.

### If the release step returns 403

`Settings → Actions → General → Workflow permissions` must allow write
permissions; the workflow already asks for `contents: write` on that job only.

## CI

The Windows job skips harnesses that need clang, xcrun, bash or `fcntl`
(`tools/ci/run_windows_tests.py` prints every skip with its reason). The macOS
job runs the same runner with `--all`, so nothing is skipped there, plus
`gen_support_matrix.py --check` and `gen_kernel_manifest.py --check`.

Locally:

```sh
python tools/ci/run_windows_tests.py            # what the Windows job does
python tools/ci/run_windows_tests.py --all      # what the macOS job does
python tools/ci/run_windows_tests.py --list     # what would run
```

`tests/ci/test_workflows.py` pins the guarantees in this document (runner
labels, the `./build.sh` path, every artifact gate, the release opt-in), so a
workflow edit that weakens them fails locally without any toolchain.

## SPTM Analysis

`Firmware/sptm.<soc>.release.im4p` is not encrypted, and it is small: ~190 KB
inside an 11 GB archive. The job therefore fetches the zip central directory
and that one member over HTTP range requests instead of downloading an IPSW,
decodes the IM4P (LZFSE) to a Mach-O, and diffs consecutive builds by
32-byte code-block hash - the image has no `LC_FUNCTION_STARTS` and `__text`
moves between builds, so an address-based diff would be noise.

```sh
gh workflow run sptm-analysis.yml \
  -f machine=iPhone13,2 \
  -f builds="24A437 24A446 24B119 24C101"

# beta builds are not on Apple's CDN; import them from a restore folder
gh workflow run sptm-analysis.yml \
  -f builds="24A5390f 24A437" \
  -f local_build=24A5390f -f local_file=path/in/repo/sptm.t8101.release.im4p
```

The run publishes `report.md` (inventory, string deltas, labelled rewritten
windows) and cross-checks the hand-written Mach-O parser against Apple's own
`otool -l` on the same runner. Locally the same pipeline is:

```sh
python tools/sptm/pipeline.py --builds 24A437 24A446 --out .work/sptm
python tools/sptm/presence.py --needles-file tools/sptm/needles-820.txt \
  --binaries b4=.work/sptm/sptm-iPhone132-24A5390f.bin --markdown
```

`SPTM-BYPASS-ANALYSIS.md` is the analysis this workflow exists to regenerate.

The same job re-derives what the monitor *enforces* and holds it to the
committed snapshots, so a build that starts policing EL1 accesses cannot be
mistaken for one that does not:

```sh
python tools/sptm/el2_model.py model .work/sptm/24A446.bin --json /tmp/model.json
python tools/sptm/el2_model.py check .work/sptm/24A446.bin tools/sptm/el2-model-24A446.json
python tools/sptm/el2_model.py compare tools/sptm/el2-model-24A5390f.json \
  tools/sptm/el2-model-24A446.json
python tools/sptm/el2_model.py dt .work/dt-d53g.adt --json tools/sptm/el2-device-a14.json
```

`check` exits non-zero on any change to the verdict or to the callable surface,
which is what turns the design documents into something CI can falsify. The
device-tree snapshot is refreshed by hand: the member name depends on the SoC
(`d53gap` for iPhone13,1/13,2, `d53pap` for 13,3/13,4), so the workflow does not
guess it.

## Device tree

`Firmware/DeviceTree.d53gap.im4p` is not an FDT blob: it is an Apple flat ADT
stream, so `dtc` and `libfdt` cannot read it, and everything the chain needs
from it (the GPU aperture, `pmap-io-ranges`) had been assumed. `tools/adt/parse.py`
decodes it and validates itself by requiring the parse to consume the payload to
the byte:

```sh
python tools/adt/parse.py .work/dt-d53g.dtb --check
python tools/adt/parse.py .work/dt-d53g.dtb --pmap --min-address 0x200000000
python tools/adt/parse.py .work/dt-d53g.dtb --regions --min-address 0x200000000
python tools/adt/parse.py .work/dt-d53g.dtb --pairs --find reg
```

`--pmap` is the one that answered the A14 question: the GPU register apertures
are `0x206000000 + 0x50000` and `0x206110000 + 0x2f0000`, and the A13 firmware
registry page `0x206050000` is the first window's end — see
`SPTM-JAILBREAK-CHAIN.md` §7 item 2.

## Firmware bases

The unslid SPTM and TXM base addresses are needed by libjailbreak as
`kernelConstant.staticSptmBase` / `staticTxmBase`; a wrong one silently breaks
`ksymbol_txm()` and therefore the trust cache. They come from the IPSW, not from
a table someone typed, so the tool regenerates them:

```sh
python tools/firmware/bases.py --builds 24A446 24A437
python tools/firmware/bases.py --builds 24A5390f --local 24A5390f=sptm=sptm.t8101.release.im4p
```

It range-fetches only `Firmware/sptm.*.release.im4p` and
`Firmware/txm.iphoneos.release.im4p` (about 600 KB per build), decodes IM4P →
LZFSE, and prints `macho_get_base_address()` of each Mach-O — the same value
ChOma returns, including its case-sensitive `__PRELINK` / `__PLK` /
`__PAGEZERO` exclusions, which `tests/firmware/` pins.

## Chain sources that are not part of the app build

Two files in this chain never reach the IPA: `Cyanide/kexploit/terminus_dopamine.c`
(the kernel-exploit seam, empty in the app build because libjailbreak is absent)
and the Dopamine module in `../Dopamine/Application/Dopamine/Exploits/SPTMBypass/`.
Neither can be compiled by a runner that only has this repository, so CI parses
them instead:

```sh
python tools/syntaxcheck/check.py                  # the seam only
python tools/syntaxcheck/check.py --module DIR     # seam + gfx_g13.c + sptm_bypass.c
```

`tools/syntaxcheck/stubs/` holds deliberately minimal Darwin, IOKit and
libjailbreak declarations; the check runs with `-nostdinc` so nothing from the
host SDK leaks in, and `--target=arm64e-apple-ios17.0` keeps the pointer model
and the block syntax honest. On the macOS job it shells out to `clang
-fsyntax-only`; on Windows it uses libclang through `python -m pip install
libclang`. It catches syntax errors, undeclared identifiers, wrong argument and
field types and unclosed blocks. It is not a build: it cannot catch a wrong
struct offset, a missing framework in the Xcode project, or a link error.

The stubs have one rule, learned the hard way: declare only API that exists. The
Foundation stub once declared `-copyItemAtPath:toURL:error:`, which is not a
method in any SDK, and the backend called it — so the check stayed green for a
day while `xcodebuild` failed on that exact line with `no visible @interface for
'NSFileManager' declares the selector`. A stub that invents API is a check that
cannot fail.

That rule has a mirror image: a stub that declares *less* than the SDK does
turns a correct line into a false error. The libjailbreak stubs are a subset —
`struct kernel_constant_t` there carries the dozen fields the chain uses, the
real one carries twenty-eight — so `kconstant(kernel_el)` fails against the stub
and compiles against the fork. When the Dopamine checkout is checked out next to
this one, the module sources are therefore parsed a second time against
libjailbreak's own headers:

```sh
python tools/syntaxcheck/check.py            # both passes, when the tree is there
python tools/syntaxcheck/check.py --no-real-headers   # stubs only
```

`libjailbreak_headers()` walks up from the module directory to
`BaseBin/libjailbreak/src`, copies the headers into a temporary overlay and
short-circuits `util.h` — the real one reaches `jbclient_xpc.h` → `jbroot.h` →
`signatures.h` → ChOma → `<mach-o/...>`, a large slice of the SDK, to declare one
prototype the module uses. Every other header is the fork's own text, so
`gPrimitives`, `gSystemInfo`, the `kconstant`/`ksymbol`/`koffsetof` macros and
the pte/translation declarations are checked as they really are. That pass only
exists on a machine that has both checkouts; on a CI runner with this repository
alone it is skipped, which is why the stub pass has to stay correct on its own.

## One file, one producer

The app target uses Xcode's synchronized folder, so every file under `Cyanide/`
is a member and every resource is copied into the bundle root. That makes a
repeated base name anywhere in the tree a build failure at the very end of
`xcodebuild`:

```
error: Multiple commands produce '.../Cyanide.app/Info.plist'
error: Multiple commands produce '.../Cyanide.app/README.md'
```

which names the output and not the pair of inputs. It is checked directly:

```sh
python tools/chain/bundle_collisions.py           # names both paths, exits 1
python tools/chain/bundle_collisions.py --list    # what ships, and as what
```

`build-ipa.yml` runs it before `./build.sh` and `ci.yml` runs it on the Windows
job, so the failure costs a second and a message. The model is Xcode's: members
minus the group's `membershipExceptions`, sources compiled, headers not shipped,
`.xcassets`/`.lproj`/`.bundle` and similar copied whole, everything else
flattened into the bundle root. A member called `Info.plist` is always an error,
because the root one is the target's own processed plist. Two `krw.m` are a note
rather than a failure — that pair has built together for a year.

