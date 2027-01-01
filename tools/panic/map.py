"""Name a panic's addresses against the kernelcache the phone is running.

A release kernelcache has no symbols, but a panic log gives the slide, so a
runtime address in it becomes a static address, and a static address becomes
code, a segment, and - through the string literals a function loads - a name.

    python tools/panic/map.py panic-full-2027-01-02-012346.0002.ips \\
        --kernelcache kernelcache.release.iphone13 \\
        0xfffffff03e6a6834

iOS 26+ ships the kernel as `MH_FILESET`: 250 Mach-O images in one file, each
with its own segment table and absolute vmaddrs. Reading a byte therefore means
finding the image that owns the address first; the top-level segment table only
describes the header.
"""

import argparse
import bisect
import struct
import sys

LC_SEGMENT_64 = 0x19
LC_FILESET_ENTRY = 0x80000035
MH_MAGIC_64 = 0xFEEDFACF
MH_FILESET = 12


class KernelCache:
    def __init__(self, path):
        with open(path, "rb") as handle:
            self.blob = handle.read()
        (magic, _, _, filetype, ncmds, _, _, _) = struct.unpack_from("<IiiIIIII", self.blob, 0)
        if magic != MH_MAGIC_64:
            raise SystemExit(f"{path}: not a Mach-O (magic {magic:#x})")
        if filetype != MH_FILESET:
            raise SystemExit(f"{path}: not an MH_FILESET kernelcache (filetype {filetype})")
        self.images = self._images(ncmds)
        if not self.images:
            raise SystemExit(f"{path}: no LC_FILESET_ENTRY images")
        index = []
        for image in self.images:
            for segment in image["segments"]:
                if segment["vmsize"]:
                    index.append((segment["vmaddr"], image["name"], segment))
        index.sort(key=lambda item: item[0])
        self.index = index
        self.starts = [item[0] for item in index]

    def _str(self, at):
        return self.blob[at:self.blob.index(b"\x00", at)].decode("utf-8", "replace")

    def _images(self, ncmds):
        images = []
        offset = 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", self.blob, offset)
            if cmd == LC_FILESET_ENTRY:
                vmaddr, fileoff, name_offset, _ = struct.unpack_from("<QQII", self.blob, offset + 8)
                # `name_offset` is an lc_str: relative to the command, not the file.
                images.append({"name": self._str(offset + name_offset),
                               "vmaddr": vmaddr, "fileoff": fileoff,
                               "segments": self._segments(fileoff)})
            offset += size
        return images

    def _segments(self, fileoff):
        (magic, _, _, _, ncmds, _, _, _) = struct.unpack_from("<IiiIIIII", self.blob, fileoff)
        if magic != MH_MAGIC_64:
            return []
        segments = []
        offset = fileoff + 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", self.blob, offset)
            if cmd == LC_SEGMENT_64:
                name = self.blob[offset + 8:offset + 24].split(b"\x00")[0].decode()
                vmaddr, vmsize, seg_off, filesize = struct.unpack_from("<QQQQ", self.blob, offset + 24)
                # maxprot(56) then initprot(60); the protection the segment runs
                # with is initprot, and that is what "executable" has to mean.
                initprot = struct.unpack_from("<I", self.blob, offset + 60)[0]
                segments.append({"name": name, "vmaddr": vmaddr, "vmsize": vmsize,
                                 "fileoff": seg_off, "filesize": filesize,
                                 "initprot": initprot,
                                 "executable": bool(initprot & 4)})
            offset += size
        return segments

    def locate(self, address):
        position = bisect.bisect_right(self.starts, address) - 1
        if position < 0:
            return None, None
        start, name, segment = self.index[position]
        if start <= address < start + segment["vmsize"]:
            return name, segment
        return None, None

    def read(self, address, size):
        _, segment = self.locate(address)
        if segment is None:
            raise KeyError(hex(address))
        start = segment["fileoff"] + (address - segment["vmaddr"])
        end = min(start + size, segment["fileoff"] + segment["filesize"])
        return self.blob[start:max(start, end)]

    def disasm(self, address, count=16, before=0):
        import capstone

        machine = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        start = address - before * 4
        try:
            blob = self.read(start, (count + before) * 4)
        except KeyError:
            # `before` walked off the front of the segment: a faulting address
            # can be the first instruction of one, and losing the lexical
            # context is better than losing the instruction itself.
            start, blob = address, self.read(address, count * 4)
        return list(machine.disasm(blob, start))

    def function_start(self, address, limit=0x2000):
        """Walk back to the prologue: `pacibsp`, or the instruction after a `ret`.

        A returned function's first instruction is the `pacibsp` itself, while a
        `ret` marks the *end* of the previous one, so the two cases have to
        return different addresses; getting that wrong puts every later
        disassembly one instruction into the function.
        """
        for _ in range(limit):
            address -= 4
            try:
                word = self.read(address, 4)
            except KeyError:
                return address + 4
            if len(word) < 4:
                return address + 4
            if word == b"\x7f\x23\x03\xd5":  # pacibsp
                return address
            if word in (b"\xc0\x03\x5f\xd6", b"\x00\x00\x00\x00"):  # ret, padding
                return address + 4
        return address

    def strings_in(self, start, count=0x200):
        """(address, string) for every `adrp`+`add` pair that lands on a string."""
        found = []
        page = None
        for insn in self.disasm(start, count=count):
            if insn.mnemonic == "adrp":
                page = int(insn.op_str.split("#")[1], 16)
                continue
            if insn.mnemonic == "add" and page is not None and ", #" in insn.op_str:
                try:
                    target = page + int(insn.op_str.split("#")[-1], 16)
                except ValueError:
                    page = None
                    continue
                page = None
                try:
                    chunk = self.read(target, 96)
                except KeyError:
                    continue
                end = chunk.find(b"\x00")
                if end > 6 and all(32 <= byte < 127 for byte in chunk[:end]):
                    found.append((insn.address, chunk[:end].decode()))
                continue
            if insn.mnemonic not in ("ldr", "ldrb", "ldrh", "str", "nop"):
                page = None
        return found


def slide_from_panic(path):
    """`KernelCache slide` out of a panic .ips, which is a JSON header plus body."""
    import json

    with open(path, encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    body = text[text.find("\n") + 1:]
    panic = json.loads(body).get("panicString", "")
    for line in panic.splitlines():
        if line.startswith("KernelCache slide:"):
            return int(line.split()[2], 16)
    raise SystemExit(f"{path}: no `KernelCache slide` line")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("addresses", nargs="*", help="runtime addresses from the panic")
    parser.add_argument("--kernelcache", required=True)
    parser.add_argument("--panic", help="panic .ips, for the slide")
    parser.add_argument("--slide", help="override the slide, e.g. 0x33fd4000")
    parser.add_argument("--strings", action="store_true",
                        help="also name the enclosing function by its literals")
    parser.add_argument("--count", type=int, default=12, help="instructions to show")
    args = parser.parse_args(argv)

    if args.slide is not None:
        slide = int(args.slide, 16)
    elif args.panic is not None:
        slide = slide_from_panic(args.panic)
    else:
        parser.error("one of --slide or --panic is required")

    cache = KernelCache(args.kernelcache)
    print(f"{len(cache.images)} images, slide {slide:#x}")

    for raw in args.addresses:
        runtime = int(raw, 16)
        static = runtime - slide
        image, segment = cache.locate(static)
        print(f"\n=== {raw} -> {static:#x} "
              f"{image or '?'}/{segment['name'] if segment else 'unmapped'}")
        if segment is None:
            continue
        print(f"    function start ~{cache.function_start(static):#x}")
        for insn in cache.disasm(static, count=args.count, before=4):
            mark = "*" if insn.address == static else " "
            print(f"  {mark} {insn.address:016x}: {insn.mnemonic:8s} {insn.op_str}")
        if args.strings:
            start = cache.function_start(static)
            for at, text in cache.strings_in(start, 0x200):
                print(f"    {at:#x} -> {text!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
