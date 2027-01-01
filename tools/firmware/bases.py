#!/usr/bin/env python3
"""Record the unslid SPTM and TXM base addresses for a build.

libjailbreak does not use the firmware's entry point or its load address from the
kernel: it takes `macho_get_base_address()` of the SPTM and TXM Mach-Os
(`XPF/src/xpf.c`), hands them to jbserver as `kernelConstant.staticSptmBase` /
`staticTxmBase`, and subtracts the runtime values from them:

    sptmSlide = sptmBase - staticSptmBase
    txmSlide  = txmBase  - staticTxmBase

The TXM trust-cache upload then runs at `trust_cache + txmSlide`, so if XPF could
not open the two images the slides come out as garbage and the failure shows up
much later, as a trust-cache install that silently does nothing.

Dopamine looks for `sptm.img4` / `txm.img4` in the app bundle, then in
Documents, then at the preboot FUD paths -- none of which are guaranteed to
exist on a given 27.x install. This tool produces the same numbers from the
IPSW itself, so they can be pinned instead of hoped for.

    python tools/firmware/bases.py --builds 24A446 24A437
    python tools/firmware/bases.py --builds 24A5390f --local 24A5390f=sptm.t8101.release.im4p
    python tools/firmware/bases.py --builds 24A446 --json

Only the two IM4P members are range-fetched out of the archive (about 190 KB for
SPTM, 200-400 KB for TXM), which is why this is cheap enough to run in CI.
"""

import argparse
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
SPTM_TOOLS = HERE.parent / "sptm"
if str(SPTM_TOOLS) not in sys.path:
    sys.path.insert(0, str(SPTM_TOOLS))

import analyze  # noqa: E402
import im4p  # noqa: E402
import inventory  # noqa: E402
import slicer  # noqa: E402

DEFAULT_OUT = HERE.parent.parent / ".work" / "firmware"

MEMBERS = (
    ("sptm", "Firmware/sptm.{soc}.release.im4p"),
    ("txm", "Firmware/txm.iphoneos.release.im4p"),
)


def machine_soc(machine, soc=None):
    if soc:
        return soc
    return inventory.soc_for(machine)


def obtain(build, member, url, cache_dir, timeout):
    """Slice one IM4P out of the IPSW (or reuse the cached copy) and decode it."""
    tag = member.rsplit("/", 1)[-1].split(".")[0]
    im4p_path = cache_dir / f"{tag}-{build}.im4p"
    bin_path = cache_dir / f"{tag}-{build}.bin"
    if bin_path.exists():
        return bin_path.read_bytes()
    if im4p_path.exists():
        data = im4p_path.read_bytes()
    else:
        sys.stderr.write(f"{build}: slicing {member}\n")
        reader = slicer.open_source(url, timeout=timeout)
        entries = slicer.read_central_directory(reader)
        matches = slicer.pick(entries, member)
        if len(matches) != 1:
            raise SystemExit(f"{build}: {member} matched {len(matches)} entries")
        data = slicer.read_entry(reader, matches[0])
        im4p_path.write_bytes(data)
    raw, _codec = im4p.decode_payload(im4p.im4p_fields(data)["payload"])
    bin_path.write_bytes(raw)
    return raw


def bases_for_build(build, url, soc, cache_dir, timeout, local):
    row = {"build": build, "url": url}
    for tag, member_fmt in MEMBERS:
        member = member_fmt.format(soc=soc)
        override = local.get((build, tag))
        if override:
            raw, _codec = im4p.decode_payload(im4p.load(override)["payload"])
        else:
            if not url:
                row[tag] = None
                continue
            raw = obtain(build, member, url, cache_dir, timeout)
        try:
            macho = analyze.MachO(raw)
        except ValueError:
            row[tag] = None
            continue
        row[tag] = {
            "base": macho.base_address,
            "uuid": macho.uuid,
            "source_version": macho.describe()["source_version"],
            "segments": len(macho.segments),
        }
    return row


def format_table(rows):
    out = ["| build | SPTM base | TXM base | TXM uuid |", "| --- | --- | --- | --- |"]
    for row in rows:
        sptm = row.get("sptm") or {}
        txm = row.get("txm") or {}
        def cell(value):
            return f"`{value:#x}`" if isinstance(value, int) else "—"
        uuid = txm.get("uuid") or "—"
        out.append(f"| `{row['build']}` | {cell(sptm.get('base'))} | "
                   f"{cell(txm.get('base'))} | `{uuid}` |")
    return "\n".join(out)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--builds", nargs="+", required=True)
    parser.add_argument("--machine", default=inventory.DEFAULT_MACHINE)
    parser.add_argument("--soc")
    parser.add_argument("--out", default=str(DEFAULT_OUT),
                        help="cache directory for the sliced images")
    parser.add_argument("--local", action="append", default=[], metavar="BUILD=TAG=PATH",
                        help="use an already-extracted image, e.g. "
                             "24A5390f=sptm=sptm.t8101.release.im4p "
                             "(beta builds are not on the CDN; tag is sptm or txm)")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args(argv)

    soc = machine_soc(args.machine, args.soc)
    cache_dir = pathlib.Path(args.out)
    cache_dir.mkdir(parents=True, exist_ok=True)

    local = {}
    for spec in args.local:
        try:
            build, tag, path = spec.split("=", 2)
        except ValueError:
            raise SystemExit(f"--local wants BUILD=TAG=PATH, got {spec!r}")
        if tag not in ("sptm", "txm"):
            raise SystemExit(f"--local tag must be sptm or txm, got {tag!r}")
        local[(build, tag)] = path

    published = {}
    if any((build, tag) not in local for build in args.builds for tag, _ in MEMBERS):
        published = inventory.resolve_firmwares(args.machine)

    rows = []
    for build in args.builds:
        fw = published.get(build)
        if not fw and not any((build, tag) in local for tag, _ in MEMBERS):
            sys.stderr.write(f"{build}: not published for {args.machine} and not "
                             f"supplied with --local\n")
            continue
        rows.append(bases_for_build(build, (fw or {}).get("url"), soc, cache_dir,
                                    args.timeout, local))

    if args.json:
        print(json.dumps(rows, indent=1))
    else:
        print(format_table(rows))
        for row in rows:
            for tag, _ in MEMBERS:
                info = row.get(tag)
                if info:
                    print(f"  {row['build']} {tag}: source {info['source_version']}, "
                          f"{info['segments']} segments")
    return 0 if rows else 1


if __name__ == "__main__":
    sys.exit(main())
