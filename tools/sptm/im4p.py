#!/usr/bin/env python3
"""Decode an IM4P firmware image to its Mach-O payload.

An IM4P is a DER SEQUENCE of IA5Strings (`IM4P`, the four-character type, a
description) followed by an OCTET STRING holding the payload.  For the images
this workspace cares about the payload is LZFSE-compressed (`bvx2`), except for
the already-raw research builds.  Apple does not encrypt `sptm`, `txm` or the
release `kernelcache` payloads inside an IPSW, so no keys are involved: the
container is just a wrapper.

    python im4p.py info  <file.im4p>
    python im4p.py decode <file.im4p> -o out.bin

`decode` accepts either a bare IM4P or the ASN.1 envelope Apple actually ships
on disk (the envelope is detected and skipped).
"""
import argparse
import pathlib
import sys

LZFSE_MAGIC = b"bvx2"
LZVN_MAGIC = b"bvxn"

ENVELOPE_TAGS = {0x16: "IA5String", 0x04: "OCTET STRING"}


def _der_objects(blob):
    """Walk top-level DER objects: yields (tag, value)."""
    pos = 0
    while pos + 2 <= len(blob):
        tag = blob[pos]
        pos += 1
        first = blob[pos]
        pos += 1
        if first & 0x80:
            count = first & 0x7F
            if count == 0 or pos + count > len(blob):
                break
            length = int.from_bytes(blob[pos:pos + count], "big")
            pos += count
        else:
            length = first
        if pos + length > len(blob):
            break
        yield tag, blob[pos:pos + length]
        pos += length


def _der_content(blob):
    """Return the contents of a DER TLV at the front of `blob` (any tag)."""
    pos = 1
    first = blob[pos]
    pos += 1
    if first & 0x80:
        count = first & 0x7F
        length = int.from_bytes(blob[pos:pos + count], "big")
        pos += count
    else:
        length = first
    return blob[pos:pos + length]


def _is_envelope(blob):
    """True when the file is the outer `SEQUENCE { IA5String "IM4P" ... }`."""
    if not blob or blob[0] != 0x30:
        return False
    return b"IM4P" in blob[:24]


def im4p_fields(blob):
    """Return magic, type, description and payload of an IM4P container."""
    idx = blob.find(b"IM4P")
    if idx < 0:
        raise ValueError("no IM4P marker")
    # Step back over the DER tag + length of the IA5String that holds "IM4P".
    start = idx - 2
    if start < 0 or blob[start] != 0x16:
        start = idx
    fields = list(_der_objects(blob[start:]))[:4]
    if len(fields) < 4 or fields[0][1] != b"IM4P":
        raise ValueError("malformed IM4P")
    return {
        "magic": fields[0][1].decode(),
        "type": fields[1][1].decode("utf-8", "replace"),
        "description": fields[2][1].decode("utf-8", "replace"),
        "payload": fields[3][1],
    }


def decode_payload(payload):
    """Decompress the IM4P payload if needed; return (bytes, codec-name)."""
    if payload[:4] in (LZFSE_MAGIC, LZVN_MAGIC):
        try:
            import lzfse
        except ImportError:  # pragma: no cover - documented fallback
            raise SystemExit(
                "payload is LZFSE-compressed; install the decoder with\n"
                "  python -m pip install lzfse\n"
                "or decode with the `lzfse` CLI:\n"
                "  lzfse -decode -i payload.bin -o out.bin")
        return lzfse.decompress(payload), "lzfse"
    return payload, "none"


def load(path):
    blob = pathlib.Path(path).read_bytes()
    if _is_envelope(blob):
        # The on-disk wrapper is one outer DER SEQUENCE: strip its header and
        # walk the fields it contains.
        assert blob[0] == 0x30
        blob = _der_content(blob)
    return im4p_fields(blob)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("info")
    p.add_argument("im4p")
    p = sub.add_parser("decode")
    p.add_argument("im4p")
    p.add_argument("-o", "--out", required=True)
    p.add_argument("--payload-only", action="store_true",
                   help="write the raw (still compressed) payload")
    args = parser.parse_args(argv)

    fields = load(args.im4p)
    payload = fields["payload"]
    if args.cmd == "info":
        print(f"type        {fields['type']}")
        print(f"description {fields['description']}")
        print(f"payload     {len(payload)} bytes, "
              f"magic {payload[:4].decode('latin-1')}")
        return 0
    if args.payload_only:
        open(args.out, "wb").write(payload)
        print(f"{args.out}: {len(payload)} bytes (raw payload)")
        return 0
    raw, codec = decode_payload(payload)
    open(args.out, "wb").write(raw)
    print(f"{args.out}: {len(raw)} bytes (codec {codec})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
