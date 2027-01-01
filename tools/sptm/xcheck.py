#!/usr/bin/env python3
"""Cross-check the tool's Mach-O parse against Apple's own `otool`.

`analyze.py` parses the SPTM Mach-O by hand, which is what makes the pipeline
runnable anywhere.  On a macOS runner there is a second opinion available for
free, so the workflow runs this: for every `*.bin` in the report directory it
compares the section table and the header facts that `otool -l` reports with
what the parser found, and fails if they disagree.

On any other platform there is no `otool`, and the check reports "skipped"
rather than failing.
"""
import glob
import os
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import analyze  # noqa: E402


def otool(path, flag):
    return subprocess.run(["otool", flag, path], capture_output=True,
                          text=True, timeout=120)


def listing_sections(text):
    """How many __TEXT/__DATA sections `otool -l` reported."""
    return len(re.findall(r"^  sectname __", text, re.M))


def listing_uuid(text):
    """The LC_UUID payload, undashed and uppercase, or None.

    `otool -l` prints it the way it is displayed - `1693386C-1F3A-346B-...` -
    while the load command and `analyze.py` carry the raw 16 bytes, so the
    dashes have to come off before the two can be compared.
    """
    match = re.search(r"^\s*uuid ([0-9A-Fa-f-]+)", text, re.M)
    return match.group(1).replace("-", "").upper() if match else None


def compare(path, listing_text):
    """(ok, message) for one image against its `otool -l` output."""
    macho = analyze.MachO(pathlib.Path(path).read_bytes())
    sections = listing_sections(listing_text)
    uuid = listing_uuid(listing_text)
    ok = sections == len(macho.sections)
    if uuid and macho.uuid:
        ok = ok and uuid == macho.uuid.upper()
    return ok, (f"{os.path.basename(path)}: sections {len(macho.sections)} vs "
                f"otool {sections}, uuid {macho.uuid} vs {uuid} "
                f"{'ok' if ok else 'MISMATCH'}")


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    directory = pathlib.Path(argv[0]) if argv else pathlib.Path(".work/sptm")
    if not directory.is_dir():
        print(f"{directory}: not a directory")
        return 1
    binaries = sorted(glob.glob(str(directory / "*.bin")))
    if not binaries:
        print(f"{directory}: no decoded images to check")
        return 1
    if subprocess.run(["which", "otool"], capture_output=True).returncode != 0:
        print("otool is not available here; cross-check skipped")
        return 0

    failed = 0
    for path in binaries:
        listing = otool(path, "-l")
        if listing.returncode != 0:
            print(f"{os.path.basename(path)}: otool failed")
            failed += 1
            continue
        ok, message = compare(path, listing.stdout)
        print(message)
        failed += 0 if ok else 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
