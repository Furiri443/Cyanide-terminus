#!/usr/bin/env python3
"""Build an inventory of the SPTM monitor across iOS builds for one device.

SPTM lives in the IPSW as `Firmware/sptm.<soc>.release.im4p`: a DER-wrapped
IM4P whose payload is an LZFSE-compressed Mach-O of about 1.2 MB.  It is not
encrypted, so it can be inspected from any machine - the only trick is getting
those ~190 KB out of an 11 GB archive, which `slicer.py` does with HTTP range
requests.

    python inventory.py --builds 24A5390f 24A437 24A446 24B119 24C101

prints one row per build (SPTM version, UUID, text size, string count) and can
write the rows as JSON for the diff stage.  `--machine` selects the device the
IPSW is resolved for; the SoC name is derived from the model and can be
overridden with `--soc`.
"""
import argparse
import json
import os
import pathlib
import sys
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import analyze  # noqa: E402
import im4p  # noqa: E402
import slicer  # noqa: E402

# ProductType -> SoC image name used in Firmware/sptm.<soc>.*.im4p
SOC = {
    "iPhone13,1": "t8101", "iPhone13,2": "t8101",
    "iPhone13,3": "t8101", "iPhone13,4": "t8101",
    "iPhone14,2": "t8110", "iPhone14,3": "t8110",
    "iPhone14,4": "t8110", "iPhone14,5": "t8110",
    "iPhone15,2": "t8120", "iPhone15,3": "t8120",
    "iPhone15,4": "t8130", "iPhone15,5": "t8130",
    "iPhone16,1": "t8140", "iPhone16,2": "t8140",
    "iPhone17,1": "t8140", "iPhone17,2": "t8140",
    "iPhone17,3": "t8150", "iPhone17,4": "t8150",
    "iPhone18,1": "t8150", "iPhone18,2": "t8150",
    "iPhone18,3": "t8150", "iPhone18,4": "t8150",
}

DEFAULT_MACHINE = "iPhone13,2"
DEFAULT_OUT = pathlib.Path(".work/sptm")


def resolve_firmwares(machine):
    """{buildid: url} for every IPSW Apple publishes for `machine`."""
    url = f"https://api.ipsw.me/v4/device/{machine}?type=ipsw"
    with urllib.request.urlopen(url, timeout=60) as resp:
        payload = json.load(resp)
    return {fw["buildid"]: fw for fw in payload["firmwares"]}


def soc_for(machine, override=None):
    if override:
        return override
    if machine in SOC:
        return SOC[machine]
    raise SystemExit(f"unknown SoC for {machine}; pass --soc t8101")


def fetch(builds, machine, soc, out_dir, member_fmt, timeout=180, local=None):
    """Download (or import) and decode each build's SPTM.

    `local` maps a build id to an already-extracted `sptm.*.im4p` path, which is
    how beta builds are handled: Apple's CDN only serves release IPSWs, so a
    beta's SPTM has to come from the machine's own restore folder.
    """
    local = local or {}
    firmwares = resolve_firmwares(machine) if any(b not in local for b in builds) else {}
    out_dir.mkdir(parents=True, exist_ok=True)
    results = {}
    for build in builds:
        name = machine.replace(",", "")
        im4p_path = out_dir / f"sptm-{name}-{build}.im4p"
        bin_path = out_dir / f"sptm-{name}-{build}.bin"
        meta = {"build": build, "version": "?", "released": "", "url": None}
        if build in local:
            meta["url"] = str(local[build])
        else:
            fw = firmwares.get(build)
            if not fw:
                sys.stderr.write(f"{build}: not published for {machine}\n")
                continue
            meta.update(version=fw["version"],
                        released=fw.get("releasedate", "")[:10],
                        url=fw["url"])
        if not bin_path.exists():
            member = member_fmt.format(soc=soc)
            if build in local:
                data = pathlib.Path(local[build]).read_bytes()
            else:
                sys.stderr.write(f"{build}: slicing {member} from {meta['url']}\n")
                reader = slicer.open_source(meta["url"], timeout=timeout)
                entries = slicer.read_central_directory(reader)
                matches = slicer.pick(entries, member)
                if len(matches) != 1:
                    sys.stderr.write(f"{build}: {member} matched "
                                     f"{len(matches)} entries\n")
                    continue
                data = slicer.read_entry(reader, matches[0])
            im4p_path.write_bytes(data)
            fields = im4p.im4p_fields(data)
            raw, _codec = im4p.decode_payload(fields["payload"])
            bin_path.write_bytes(raw)
        results[build] = (analyze.MachO(bin_path.read_bytes()), meta)
    return results


def inventory(results):
    rows = []
    for build, (macho, meta) in results.items():
        info = macho.describe()
        rows.append({
            "build": build,
            "ios": meta["version"],
            "released": meta["released"],
            "sptm_version": info["sptm_version"],
            "source_version": info["source_version"],
            "uuid": info["uuid"],
            "text_size": info["text_size"],
            "cstrings": info["cstring_count"],
            "sha256": __import__("hashlib").sha256(
                macho.data).hexdigest(),
        })
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--machine", default=DEFAULT_MACHINE)
    parser.add_argument("--soc")
    parser.add_argument("--builds", nargs="+", required=True)
    parser.add_argument("--member", default="Firmware/sptm.{soc}.release.im4p")
    parser.add_argument("--local", action="append", default=[],
                        metavar="BUILD=PATH",
                        help="use an already-extracted im4p for this build "
                             "(needed for beta builds, which are not on the CDN)")
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--json", default=None,
                        help="write the inventory rows here")
    args = parser.parse_args(argv)

    soc = soc_for(args.machine, args.soc)
    out_dir = pathlib.Path(args.out)
    local = dict(arg.split("=", 1) for arg in args.local)
    results = fetch(args.builds, args.machine, soc, out_dir, args.member,
                    local=local)
    rows = inventory(results)
    width = max((len(r["sptm_version"] or "") for r in rows), default=8)
    print(f"{'build':<10} {'iOS':<8} {'released':<11} {'SPTM':<{width}} "
          f"{'text':>8} {'strings':>7} uuid")
    for row in rows:
        print(f"{row['build']:<10} {row['ios']:<8} {row['released']:<11} "
              f"{row['sptm_version'] or '-':<{width}} {row['text_size']:>8} "
              f"{row['cstrings']:>7} {row['uuid']}")
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(rows, indent=1),
                                           encoding="utf-8")
        print(f"\nwrote {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
