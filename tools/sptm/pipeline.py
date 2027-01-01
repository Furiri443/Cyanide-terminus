#!/usr/bin/env python3
"""Fetch, decode and diff SPTM across iOS builds; write a report directory.

This is the stage a CI job runs.  For every `--builds` value it resolves the
IPSW for `--machine`, range-slices `Firmware/sptm.<soc>.release.im4p`, decodes
the IM4P (LZFSE) to a Mach-O and then writes:

    <out>/inventory.json           one row per build
    <out>/<build>.json             per-build header facts
    <out>/<build>.txt              per-build cstring table
    <out>/diff-<a>-vs-<b>.md       block diff + region labels + string delta
    <out>/report.md                everything above, in one file

Nothing is downloaded but the firmware member and the zip's central directory,
so a run costs a few hundred kilobytes of traffic per build.
"""
import argparse
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import analyze  # noqa: E402
import inventory  # noqa: E402


def render_diff(old, new, report, limit=25):
    o, n = report["old"], report["new"]
    lines = [f"# SPTM diff {o['version']} -> {n['version']}", "",
             f"- old: `{o['path']}` uuid `{o['uuid']}`, "
             f"source {o['source_version']}, text {o['text_size']} B, "
             f"{o['cstrings']} strings",
             f"- new: `{n['path']}` uuid `{n['uuid']}`, "
             f"source {n['source_version']}, text {n['text_size']} B, "
             f"{n['cstrings']} strings",
             f"- rewritten code: {report['changed_bytes']} bytes in "
             f"{len(report['changed_blocks'])} ranges "
             f"(block size {report['block_size']})", ""]
    if report["strings_added"]:
        lines.append(f"## Strings added ({len(report['strings_added'])})")
        lines.append("")
        for s in report["strings_added"]:
            lines.append(f"- `{s}`" if "\n" not in s else f"- `{s.strip()}`")
        lines.append("")
    if report["strings_removed"]:
        lines.append(f"## Strings removed ({len(report['strings_removed'])})")
        lines.append("")
        for s in report["strings_removed"]:
            lines.append(f"- `{s.strip()}`")
        lines.append("")
    big = sorted(report["changed_blocks"], key=lambda c: -c["new_size"])[:limit]
    if big:
        lines.append("## Largest rewritten ranges")
        lines.append("")
        for entry in big:
            lines.append(f"- `{entry['new_addr']}` +{entry['new_size']} "
                         f"({entry['kind']})")
            for s in entry["strings"][:4]:
                lines.append(f"  - `{s}`")
        lines.append("")
    return "\n".join(lines)


def render_inventory(rows):
    lines = ["# SPTM inventory", "",
             "| build | iOS | released | SPTM | source version | text | strings | uuid |",
             "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for row in rows:
        lines.append(
            f"| `{row['build']}` | {row['ios']} | {row['released']} | "
            f"`{row['sptm_version']}` | `{row['source_version']}` | "
            f"{row['text_size']} | {row['cstrings']} | `{row['uuid']}` |")
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--machine", default=inventory.DEFAULT_MACHINE)
    parser.add_argument("--soc")
    parser.add_argument("--builds", nargs="+", required=True)
    parser.add_argument("--out", default=str(inventory.DEFAULT_OUT))
    parser.add_argument("--local", action="append", default=[],
                        metavar="BUILD=PATH")
    parser.add_argument("--block", type=int, default=32)
    args = parser.parse_args(argv)

    soc = inventory.soc_for(args.machine, args.soc)
    out = pathlib.Path(args.out)
    local = dict(arg.split("=", 1) for arg in args.local)
    results = inventory.fetch(args.builds, args.machine, soc, out,
                              "Firmware/sptm.{soc}.release.im4p", local=local)
    if not results:
        sys.stderr.write("nothing fetched\n")
        return 1
    rows = inventory.inventory(results)
    out.mkdir(parents=True, exist_ok=True)
    (out / "inventory.json").write_text(json.dumps(rows, indent=1),
                                        encoding="utf-8")

    docs = [render_inventory(rows)]
    for build, (macho, _meta) in sorted(results.items()):
        (out / f"{build}.json").write_text(
            json.dumps(macho.describe(), indent=1), encoding="utf-8")
        (out / f"{build}.txt").write_text(
            "\n".join(f"0x{va:016x} {text}" for va, text in macho.strings()),
            encoding="utf-8")
        # The decoded image, so `el2_model.py check` can re-derive the
        # enforcement model from the same bytes the report was built from.
        (out / f"{build}.bin").write_bytes(macho.data)

    ordered = [row["build"] for row in rows]
    for older, newer in zip(ordered, ordered[1:]):
        old_macho = results[older][0]
        new_macho = results[newer][0]
        report = analyze.diff_report(old_macho, new_macho, args.block)
        report["old"]["path"] = older
        report["new"]["path"] = newer
        markdown = render_diff(older, newer, report)
        path = out / f"diff-{older}-vs-{newer}.md"
        path.write_text(markdown, encoding="utf-8")
        docs.append(markdown)
        print(f"{path}")

    (out / "report.md").write_text("\n\n".join(docs), encoding="utf-8")
    print(f"{out / 'report.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
