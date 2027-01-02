#!/usr/bin/env python3
"""Count how often a byte string from one firmware image occurs in all of them.

The SPTM bypass places `__DATA` by searching DRAM for a run of bytes out of
`armfw_g13p.im4p`, and a search like that is only worth anything if the bytes
occur once. That is a fact about the restore folder, not about the code, so it
belongs in a tool that can be re-run instead of in a comment.

    python tools/firmware/signature.py --image Firmware/agx/armfw_g13p.im4p \
        --offset 0x74060 --length 0x20

`--offset` is a payload offset in `--image`; the first `--length` bytes there are
the signature. Every `.im4p` (and any `.im4p.lzfse` sibling) under `--restore`
is decoded and searched, and the exit status is 1 unless there is exactly one
occurrence - so this can gate a build.

    --value 0x803000000002fccc,0,0,0x802000000002fcb0     # signature by value
    --json
"""

import argparse
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
SPTM_TOOLS = HERE.parent / "sptm"
if str(SPTM_TOOLS) not in sys.path:
    sys.path.insert(0, str(SPTM_TOOLS))

import im4p  # noqa: E402

# The restore folder this workspace keeps its IPSW extraction in.
DEFAULT_RESTORE = pathlib.Path(
    r"D:\TermiusEX\iPhone13,2,iPhone13,3_27.0.1_24A446_Restore")


def payload_of(path):
    """The decoded payload of one image, or None when it cannot be read."""
    try:
        fields = im4p.load(path)
    except (OSError, ValueError):
        return None
    try:
        raw, _codec = im4p.decode_payload(fields["payload"])
    except SystemExit:
        return None
    return raw


def signature_from_image(path, offset, length):
    raw = payload_of(path)
    if raw is None:
        raise SystemExit(f"{path}: not a readable IM4P")
    if offset + length > len(raw):
        raise SystemExit(f"{path}: offset {offset:#x} + {length:#x} is past the "
                         f"{len(raw):#x}-byte payload")
    return raw[offset:offset + length]


def signature_from_values(text):
    out = bytearray()
    for item in text.split(","):
        out += int(item.strip(), 0).to_bytes(8, "little")
    return bytes(out)


def images_under(root):
    found = sorted(root.rglob("*.im4p")) + sorted(root.rglob("*.im4p.lzfse"))
    return found


def occurrences(root, needle):
    hits = []
    for path in images_under(root):
        raw = payload_of(path)
        if raw is None:
            continue
        start = raw.find(needle)
        while start >= 0:
            hits.append((str(path.relative_to(root)), start))
            start = raw.find(needle, start + 1)
    return hits


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--restore", default=str(DEFAULT_RESTORE),
                        help="extracted IPSW folder to search")
    parser.add_argument("--image",
                        help="image the signature is taken from, relative to "
                             "--restore unless absolute")
    parser.add_argument("--offset", type=lambda v: int(v, 0),
                        help="payload offset of the signature in --image")
    parser.add_argument("--length", type=lambda v: int(v, 0), default=0x20,
                        help="how many bytes to take (default 0x20)")
    parser.add_argument("--value",
                        help="signature as comma-separated qwords, instead of "
                             "--image/--offset")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    restore = pathlib.Path(args.restore)
    if not restore.is_dir():
        raise SystemExit(f"{restore} is not a folder")

    if args.value:
        needle = signature_from_values(args.value)
    else:
        if not args.image or args.offset is None:
            raise SystemExit("give --value, or --image and --offset")
        image = pathlib.Path(args.image)
        if not image.is_absolute():
            image = restore / image
        needle = signature_from_image(image, args.offset, args.length)

    hits = occurrences(restore, needle)
    if args.json:
        print(json.dumps({"signature": needle.hex(), "hits": hits}, indent=1))
    else:
        print(f"signature {needle.hex()}")
        for name, offset in hits:
            print(f"  {name}  +{offset:#x}")
        print(f"{len(hits)} occurrence(s) in {len(images_under(restore))} images")
    return 0 if len(hits) == 1 else 1


if __name__ == "__main__":
    sys.exit(main())
