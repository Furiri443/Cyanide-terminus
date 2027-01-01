#!/usr/bin/env python3
"""Compact "which build has this symbol" matrix across decoded SPTM images.

`analyze.py strings` answers that for one image, which does not scale to the
question that matters here: *did this check exist before the build I run*.
This tool takes a list of needles (symbols, assert expressions, violation
names) and prints one row per needle with one column per image, marked present
or absent.

    python presence.py --needles sptm_remap_region_rnx validate_cputrace_va_region_id \
        --binaries 24A5390f=.work/sptm/sptm-iPhone132-24A5390f.bin \
                   24A446=.work/sptm/sptm-iPhone132-24A446.bin

Needles can also come from a file (`--needles-file`, one per line, `#` starts a
comment), which is how the analysis doc keeps its evidence list in one place.
Exit status is 0 always: absent symbols are data, not an error.
"""
import argparse
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import analyze  # noqa: E402


def load_needles(args):
    needles = list(args.needles or [])
    if args.needles_file:
        for raw in pathlib.Path(args.needles_file).read_text(
                encoding="utf-8").splitlines():
            line = raw.split("#", 1)[0].strip()
            if line:
                needles.append(line)
    if not needles:
        raise SystemExit("no needles: pass --needles or --needles-file")
    return needles


def load_binaries(pairs):
    images = []
    for pair in pairs:
        if "=" not in pair:
            path = pathlib.Path(pair)
            images.append((path.stem, path))
        else:
            name, path = pair.split("=", 1)
            images.append((name, pathlib.Path(path)))
    return images


def table(needles, images):
    """rows: (needle, {build: count}, {build: first_va})"""
    rows = []
    for needle in needles:
        counts, where = {}, {}
        for name, path in images:
            macho = analyze.MachO(path.read_bytes())
            hits = [(va, text) for va, text in macho.strings()
                    if needle.lower() in text.lower()]
            counts[name] = len(hits)
            where[name] = hits[0][0] if hits else None
        rows.append((needle, counts, where))
    return rows


def render(needles, images, rows, show_va=False):
    names = [name for name, _ in images]
    width = max(len(n) for n in names)
    label = max(len(n) for n in needles)
    header = " " * (label + 2) + "  ".join(n.ljust(width) for n in names)
    lines = [header, " " * (label + 2) + "  ".join("-" * width for _ in names)]
    for needle, counts, where in rows:
        cells = []
        for name in names:
            if counts[name] == 0:
                cells.append("-".ljust(width))
            elif show_va:
                cells.append(f"0x{where[name]:x}".ljust(width))
            elif counts[name] == 1:
                cells.append("yes".ljust(width))
            else:
                cells.append(f"x{counts[name]}".ljust(width))
        lines.append(needle.ljust(label + 2) + "  ".join(cells))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--needles", nargs="*")
    parser.add_argument("--needles-file")
    parser.add_argument("--binaries", nargs="+", required=True,
                        metavar="NAME=PATH")
    parser.add_argument("--va", action="store_true",
                        help="show the address of the first hit")
    parser.add_argument("--markdown", action="store_true",
                        help="emit a markdown table instead of plain columns")
    args = parser.parse_args(argv)

    needles = load_needles(args)
    images = load_binaries(args.binaries)
    for name, path in images:
        if not path.exists():
            raise SystemExit(f"{name}: {path} does not exist")
    rows = table(needles, images)
    if args.markdown:
        names = [name for name, _ in images]
        print("| symbol | " + " | ".join(names) + " |")
        print("| --- | " + " | ".join("---" for _ in names) + " |")
        for needle, counts, _where in rows:
            print(f"| `{needle}` | " +
                  " | ".join("yes" if counts[n] else "**absent**"
                             for n in names) + " |")
        return 0
    print(render(needles, images, rows, show_va=args.va))
    return 0


if __name__ == "__main__":
    sys.exit(main())
