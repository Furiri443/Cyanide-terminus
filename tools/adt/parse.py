#!/usr/bin/env python3
"""Parser for Apple's flat device tree (the "ADT" in DeviceTree.<soc>.im4p).

The payload of ``DeviceTree.d53gAP.im4p`` (and its siblings) is *not* an FDT
blob. There is no magic, no struct block, no strings block: it is a flat stream
of two kinds of 4-byte-aligned elements.

  name element        A printable-ASCII, NUL-terminated string. It is either a
                      property key ("AAPL,phandle", "reg", "name", ...) or the
                      value of a preceding "name" key, which is how this format
                      names a node -- node names are not structural here.

  value element       ``u32 length`` followed by ``length`` bytes of payload.
                      If bit 31 of the length is set the payload is a reference
                      into the "syscfg" namespace, e.g.
                      ``0x80000011 "syscfg/RMd#/0x20"`` -- the boot loader
                      copies the named field into that property later.

Zero-length values occur as padding between a name and the next element.

Ambiguity and how it is resolved
--------------------------------
A value whose length is >= 0x20 has a printable low byte, so the two element
kinds cannot always be told apart by looking at one word: 0x2C could be the
length of a 44-byte value or the ASCII ','. The parser therefore does not
guess locally. It searches for the parse that consumes the file *exactly*,
memoised per offset, preferring the name reading. A file whose structure is
not this format has no such parse, which is the only validation that matters:
`--check` either reports "consumes N bytes exactly" or fails.

The first 8 bytes are a prologue that no parse needs to consume; they read as
(0x17, 0x16) on the A14 payload. Starting at offset 8 is what makes the walk
land on EOF, so that is where the parser starts by default.

Usage
-----
    python tools/adt/parse.py FILE --check
    python tools/adt/parse.py FILE --pairs --find gpu
    python tools/adt/parse.py FILE --regions --min-address 0x200000000
    python tools/adt/parse.py FILE --dump --limit 40

``--pairs`` is the useful view: for every value it prints the key it belongs
to, decoding the common payload shapes (u32, u64, u32/u64 arrays, strings,
syscfg references). ``--regions`` interprets payloads as (address, size) pairs,
which is what the memory-map and carveout nodes are made of. ``--pmap`` decodes
``pmap-io-ranges``, the kernel's list of device apertures, which is the only
place in this payload that publishes the GPU register window.
"""

import argparse
import struct
import sys

HIGH_BIT = 0x80000000
MAX_NAME = 250

# "pmap-io-ranges" record: address, size, padding, flags, four-character tag.
# The tag is stored in reverse byte order ("YNED" is "DENY"), which is what a
# little-endian store of a big-endian-packed C multi-character constant looks
# like; it is rendered forwards by pmap_records().
PMAP_RECORD = struct.Struct("<QIII4s")


class AdtError(Exception):
    pass


class Element:
    """One element of the stream."""

    __slots__ = ("offset", "kind", "name", "length", "payload", "reference")

    def __init__(self, offset, kind, name=None, length=None, payload=b"", reference=False):
        self.offset = offset
        self.kind = kind          # "name" or "value"
        self.name = name
        self.length = length
        self.payload = payload
        self.reference = reference

    def __repr__(self):
        if self.kind == "name":
            return f"<name {self.offset:#x} {self.name!r}>"
        return f"<value {self.offset:#x} {self.length}B>"


class Adt:
    def __init__(self, data, start=8):
        self.data = data
        self.start = start
        self.elements = self._parse()
        self.tree_end = self.elements[-1].offset if self.elements else start

    # -- parsing ---------------------------------------------------------

    def _name_length(self, offset):
        """Length including the NUL of the string at `offset`, or 0."""
        if not 0x20 <= self.data[offset] <= 0x7E:
            return 0
        end = self.data.find(b"\x00", offset)
        if end < 0 or end - offset > MAX_NAME:
            return 0
        if any(not 0x20 <= c <= 0x7E for c in self.data[offset:end]):
            return 0
        return end - offset + 1

    def _parse(self):
        data = self.data
        size = len(data)
        solved = {}

        # Iterative post-order: solved[offset] = True when the stream from
        # `offset` can be parsed to exactly EOF. Each state is visited once,
        # so ambiguity costs nothing on a well-formed file.
        stack = [(self.start, False)]
        while stack:
            offset, expanded = stack.pop()
            if offset in solved:
                continue
            if offset == size:
                solved[offset] = True
                continue
            if offset > size:
                solved[offset] = False
                continue

            if not expanded:
                stack.append((offset, True))
                name_len = self._name_length(offset)
                if name_len:
                    stack.append(((offset + name_len + 3) & ~3, False))
                if offset + 4 <= size:
                    length = struct.unpack_from("<I", data, offset)[0] & 0x7FFFFFFF
                    nxt = (offset + 4 + length + 3) & ~3
                    if nxt <= size:
                        stack.append((nxt, False))
                continue

            ok = False
            name_len = self._name_length(offset)
            if name_len and solved.get((offset + name_len + 3) & ~3):
                ok = True
            if not ok and offset + 4 <= size:
                length = struct.unpack_from("<I", data, offset)[0] & 0x7FFFFFFF
                nxt = (offset + 4 + length + 3) & ~3
                if nxt <= size and solved.get(nxt):
                    ok = True
            solved[offset] = ok

        if not solved.get(self.start):
            raise AdtError(
                "no parse of this file consumes it exactly; it is not a flat ADT "
                "stream (or the prologue is not 8 bytes)"
            )

        elements = []
        offset = self.start
        while offset < size:
            name_len = self._name_length(offset)
            if name_len and solved.get((offset + name_len + 3) & ~3):
                raw = data[offset:offset + name_len - 1]
                elements.append(Element(offset, "name", name=raw.decode("ascii")))
                offset = (offset + name_len + 3) & ~3
                continue
            word = struct.unpack_from("<I", data, offset)[0]
            length = word & 0x7FFFFFFF
            payload = data[offset + 4:offset + 4 + length]
            elements.append(Element(
                offset, "value", length=length, payload=payload,
                reference=bool(word & HIGH_BIT)))
            offset = (offset + 4 + length + 3) & ~3
        return elements

    # -- views -----------------------------------------------------------

    def pairs(self):
        """(key, value) in stream order.

        Names with no value between them are keys awaiting a value; a value
        with no key is payload left over from padding.
        """
        key = None
        for element in self.elements:
            if element.kind == "name":
                key = element.name
            else:
                if element.length == 0:
                    continue
                yield key, element
                key = None

    def regions(self):
        """(key, address, size) for payloads that are lists of memory regions.

        A region is two little-endian quadwords, address then size, repeated.
        Plenty of payloads have a length that happens to be a multiple of 16
        (string lists, bitmaps, arbitrary blobs), so each pair is also required
        to be plausible: page aligned on both sides, a size no larger than its
        own address and no larger than 4 GiB, and an address below 2^48. On the
        A14 payload that keeps `pmap-io-ranges`, `reg`, the per-cluster register
        apertures, and drops the noise.

        Sub-page entries (`enable_trace` is 0x108 bytes into a register block)
        are register fields, not regions, and are not reported here.
        """
        for key, element in self.pairs():
            if element.reference or element.length == 0 or element.length % 16:
                continue
            payload = element.payload
            if all(0x20 <= c <= 0x7E or c == 0 for c in payload):
                continue
            if pmap_records(payload) is not None:
                # 24-byte pmap-io records also divide by 16 and start with an
                # address, so read as 16-byte pairs they produce a plausible
                # but shifted list. They belong to --pmap.
                continue
            for i in range(0, len(payload), 16):
                address, size = struct.unpack_from("<QQ", payload, i)
                if not 0x1000 <= address < (1 << 48) or address % 0x1000:
                    continue
                if size % 0x1000 or not 0 < size <= address or size > (1 << 32):
                    continue
                yield key, address, size


def pmap_records(payload):
    """Decode a ``pmap-io-ranges`` payload, or return None if it is not one.

    Each record is 24 bytes: a 64-bit device physical address, a 32-bit size, a
    zero pad word, the pmap flags (0x4007 on every entry here), and a four
    character tag naming the block -- "DART", "SMMU", "PCIE", "PCIe", "DENY".
    """
    if not payload or len(payload) % PMAP_RECORD.size:
        return None
    records = []
    for offset in range(0, len(payload), PMAP_RECORD.size):
        address, size, pad, flags, tag = PMAP_RECORD.unpack_from(payload, offset)
        name = tag[::-1].rstrip(b"\x00").decode("ascii", "replace")
        if not 0 < address < (1 << 48) or address % 0x1000:
            return None
        if not 0 < size <= (1 << 36) or size % 0x1000:
            return None
        if pad != 0 or not name or not name.isprintable():
            return None
        records.append((address, size, flags, name))
    return records


def format_value(element):
    """Render a payload the way the format stores it: little-endian cells.

    Cell order is native, not FDT big-endian: "#address-cells" is
    ``02 00 00 00`` and a memory region is two little-endian quadwords, which is
    why ``--regions`` reads them with '<QQ'. Strings are NUL-separated lists.
    """
    payload = element.payload
    if element.reference:
        text = payload.rstrip(b"\x00").decode("ascii", "replace")
        return f"syscfg {text!r}"
    if payload and all(0x20 <= c <= 0x7E or c == 0 for c in payload) and payload.rstrip(b"\x00"):
        parts = payload.rstrip(b"\x00").split(b"\x00")
        return " | ".join(repr(p.decode("ascii", "replace")) for p in parts)
    if len(payload) in (4, 8):
        return f"{int.from_bytes(payload, 'little'):#x}"
    words = [int.from_bytes(payload[i:i + 4], "little")
             for i in range(0, len(payload) - 3, 4)]
    return " ".join(f"{w:#010x}" for w in words)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("path", help="DeviceTree payload (IM4P payload, decoded)")
    parser.add_argument("--start", type=lambda v: int(v, 0), default=8,
                        help="offset of the first element (default 8)")
    parser.add_argument("--check", action="store_true", help="validate and summarise")
    parser.add_argument("--dump", action="store_true", help="print the flat stream")
    parser.add_argument("--pairs", action="store_true", help="print key = value")
    parser.add_argument("--regions", action="store_true", help="print (address, size) pairs")
    parser.add_argument("--pmap", action="store_true",
                        help="print pmap-io-ranges device apertures")
    parser.add_argument("--find", help="only keys or values containing this text")
    parser.add_argument("--min-address", type=lambda v: int(v, 0), default=0,
                        help="--regions: skip addresses below this")
    parser.add_argument("--limit", type=int, default=0, help="stop after N lines")
    args = parser.parse_args(argv)

    with open(args.path, "rb") as handle:
        data = handle.read()
    try:
        adt = Adt(data, args.start)
    except AdtError as error:
        print(f"{args.path}: {error}", file=sys.stderr)
        return 1

    names = sum(1 for e in adt.elements if e.kind == "name")
    values = len(adt.elements) - names
    needle = args.find.lower() if args.find else None
    lines = 0

    def emit(text):
        nonlocal lines
        if needle and needle not in text.lower():
            return
        print(text)
        lines += 1
        return args.limit and lines >= args.limit

    if args.check or not (args.dump or args.pairs or args.regions or args.pmap):
        last = adt.elements[-1]
        end = (last.offset + 4 + (last.length or 0)) if last.kind == "value" else last.offset
        print(f"{args.path}: {len(data)} bytes, {len(adt.elements)} elements, "
              f"parses to EOF exactly (last element ends {end:#x})")
        print(f"  name elements:  {names}")
        print(f"  value elements: {values}")
        print(f"  syscfg refs:    {sum(1 for e in adt.elements if e.reference)}")
        print(f"  keys with data: {sum(1 for _ in adt.pairs())}")

    if args.dump:
        for element in adt.elements:
            if element.kind == "name":
                text = f"{element.offset:08x}  name      {element.name}"
            else:
                text = (f"{element.offset:08x}  value     "
                        f"{element.length:5d}  {format_value(element)}")
            if emit(text):
                return 0

    if args.pairs:
        for key, element in adt.pairs():
            if emit(f"{element.offset:08x}  {key if key is not None else '<orphan>':40s} "
                    f"{format_value(element)}"):
                return 0

    if args.regions:
        for key, address, size in adt.regions():
            if address < args.min_address:
                continue
            if emit(f"{(key or '<orphan>'):40s} {address:#012x}  size {size:#x}"):
                return 0

    if args.pmap:
        for key, element in adt.pairs():
            records = pmap_records(element.payload) if key == "pmap-io-ranges" else None
            for index, (address, size, flags, name) in enumerate(records or ()):
                if address < args.min_address:
                    continue
                if emit(f"{index:3d}  {address:#012x}  size {size:#010x}  "
                        f"flags {flags:#06x}  {name}"):
                    return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
