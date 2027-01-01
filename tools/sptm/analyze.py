#!/usr/bin/env python3
"""Static analysis of an SPTM Mach-O: header facts, code blocks, string refs, diffs.

SPTM (`Firmware/sptm.<soc>.release.im4p`) is the monitor that owns the kernel's
page tables, kernel text integrity and the trust-cache mapping on A14-and-later
boot chains.  It ships as a plain, unencrypted IM4P whose payload is an LZFSE
-compressed Mach-O, so it can be sliced out of a remote IPSW and inspected
without any Apple tooling: `slicer.py extract`, `im4p.py decode`, then this.

Three commands:

  report <macho>              header, sections, version, code size
  strings <macho>             the __TEXT.__cstring table, one per line
  diff <old> <new>            code-block diff annotated with referenced strings

SPTM is built without LC_FUNCTION_STARTS, so the diff aligns fixed-size code
blocks by content hash (SequenceMatcher over 32-byte blocks) instead of by
address or by function.  That survives the code motion a point release
introduces, and every changed range is annotated with the strings its
instructions reference, which is what turns a wall of `b.ne` into "the
two-level walk now checks the leaf entry".
"""
import argparse
import hashlib
import json
import pathlib
import struct
import sys
from difflib import SequenceMatcher

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x02
LC_UUID = 0x1B
LC_FUNCTION_STARTS = 0x26
LC_SOURCE_VERSION = 0x2A
LC_BUILD_VERSION = 0x32
PLATFORMS = {1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 5: "bridgeOS",
             6: "macCatalyst", 7: "iOS Simulator", 8: "tvOS Simulator",
             9: "watchOS Simulator", 10: "driverKit", 11: "visionOS"}


def load_bytes(path):
    """Read a file without leaking the handle (tests run with warnings on)."""
    return pathlib.Path(path).read_bytes()


class Section:
    __slots__ = ("segname", "name", "addr", "size", "offset", "flags")

    def __init__(self, segname, name, addr, size, offset, flags):
        self.segname = segname
        self.name = name
        self.addr = addr
        self.size = size
        self.offset = offset
        self.flags = flags

    @property
    def end(self):
        return self.addr + self.size

    def __contains__(self, va):
        return self.addr <= va < self.addr + self.size

    def __repr__(self):
        return f"{self.segname},{self.name}"


class Segment:
    __slots__ = ("segname", "vmaddr", "vmsize", "fileoff", "filesize")

    def __init__(self, segname, vmaddr, vmsize, fileoff, filesize):
        self.segname = segname
        self.vmaddr = vmaddr
        self.vmsize = vmsize
        self.fileoff = fileoff
        self.filesize = filesize

    def __repr__(self):
        return f"{self.segname}@{self.vmaddr:#x}+{self.vmsize:#x}"


def decode_version(value):
    return f"{(value >> 16) & 0xFFFF}.{(value >> 8) & 0xFF}.{value & 0xFF}"


class MachO:
    def __init__(self, data):
        self.data = data
        magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _ = \
            struct.unpack_from("<IiiIIIII", data, 0)
        if magic != MH_MAGIC_64:
            raise ValueError(f"not a 64-bit little-endian Mach-O (0x{magic:08x})")
        self.cputype = cputype
        self.cpusubtype = cpusubtype & 0x00FFFFFF
        self.filetype = filetype
        self.flags = flags
        self.sections = []
        self.segments = []
        self.function_starts = None
        self.uuid = None
        self.source_version = None
        self.build = None
        self.symtab = None
        off = 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", data, off)
            if cmd == LC_SEGMENT_64:
                segname, vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                    "<16sQQQQ", data, off + 8)
                self.segments.append(Segment(
                    segname.rstrip(b"\0").decode(), vmaddr, vmsize, fileoff, filesize))
                nsects = struct.unpack_from("<I", data, off + 64)[0]
                p = off + 72
                for _ in range(nsects):
                    (sectname, seg, addr, size, offset, _align, _reloff,
                     _nreloc, flags) = struct.unpack_from(
                        "<16s16sQQIIIII", data, p)
                    self.sections.append(Section(
                        seg.rstrip(b"\0").decode(),
                        sectname.rstrip(b"\0").decode(),
                        addr, size, offset, flags))
                    p += 80
            elif cmd == LC_FUNCTION_STARTS:
                self.function_starts = struct.unpack_from("<II", data, off + 8)
            elif cmd == LC_UUID:
                self.uuid = data[off + 8:off + 24].hex().upper()
            elif cmd == LC_SOURCE_VERSION:
                self.source_version = struct.unpack_from("<Q", data, off + 8)[0]
            elif cmd == LC_BUILD_VERSION:
                platform, minos, sdk, _ = struct.unpack_from("<IIII", data, off + 8)
                self.build = {
                    "platform": PLATFORMS.get(platform, platform),
                    "minos": decode_version(minos),
                    "sdk": decode_version(sdk),
                }
            elif cmd == LC_SYMTAB:
                self.symtab = struct.unpack_from("<IIII", data, off + 8)
            off += cmdsize
        self._strings = None
        self._blocks = None

    # -- layout -----------------------------------------------------------
    def section(self, name, seg=None):
        for s in self.sections:
            if s.name == name and (seg is None or s.segname == seg):
                return s
        return None

    @property
    def text(self):
        return self.section("__text")

    @property
    def base_address(self):
        """Lowest segment vmaddr, ignoring `__PAGEZERO` and the prelink segments.

        This is exactly `macho_get_base_address()` in ChOma, which is what
        libjailbreak stores as `kernelConstant.staticSptmBase` /
        `staticTxmBase` (`XPF/src/xpf.c`).  Those two are subtracted from the
        runtime SPTM/TXM bases to give `sptmSlide` / `txmSlide`, which the TXM
        trust-cache path needs -- so an unslid base recorded wrong here is a
        trust-cache failure much later, with no obvious symptom at boot.

        ChOma compares the raw 16-byte segname with `strncmp(..., 9)` and
        `strncmp(..., 5)` / `strncmp(..., 10)`, so the test is case-sensitive on
        that many bytes and no more.  `__PRELinkLINKEDIT` in the kernelcache is
        therefore *not* skipped, which does not matter for SPTM/TXM (neither has
        prelink segments) but does matter for reproducing the value exactly.
        """
        addrs = [s.vmaddr for s in self.segments
                 if not (s.segname[:9] == "__PRELINK"
                         or s.segname[:5] == "__PLK"
                         or s.segname[:10] == "__PAGEZERO")]
        return min(addrs) if addrs else 0

    def va_to_offset(self, va):
        for s in self.sections:
            if va in s and s.offset:
                return s.offset + (va - s.addr)
        return None

    def read(self, va, size):
        off = self.va_to_offset(va)
        if off is None:
            return None
        return self.data[off:off + size]

    # -- content ----------------------------------------------------------
    def functions(self):
        """[(addr, size)] from LC_FUNCTION_STARTS when the binary has them."""
        if not self.function_starts:
            return []
        dataoff, datasize = self.function_starts
        blob = self.data[dataoff:dataoff + datasize]
        base = self.text.addr if self.text else 0
        addrs = []
        value = 0
        shift = 0
        for byte in blob:
            value |= (byte & 0x7F) << shift
            if byte & 0x80:
                shift += 7
                continue
            if value or addrs:
                addrs.append(base + value)
            value = 0
            shift = 0
        end = self.text.end if self.text else base
        out = []
        for i, addr in enumerate(addrs):
            nxt = addrs[i + 1] if i + 1 < len(addrs) else end
            if 0 < nxt - addr < 0x20000:
                out.append((addr, nxt - addr))
        return out

    def strings(self):
        if self._strings is not None:
            return self._strings
        sect = self.section("__cstring")
        out = []
        if sect:
            blob = self.data[sect.offset:sect.offset + sect.size]
            pos = 0
            while pos < len(blob):
                end = blob.find(b"\0", pos)
                if end < 0:
                    break
                if end > pos:
                    try:
                        out.append((sect.addr + pos, blob[pos:end].decode("utf-8")))
                    except UnicodeDecodeError:
                        pass
                pos = end + 1
        self._strings = out
        return out

    def blocks(self, size=32):
        """[(addr, bytes)] over the machine-code section, for content diffing."""
        if self._blocks is not None:
            return self._blocks
        sect = self.text
        out = []
        if sect:
            blob = self.data[sect.offset:sect.offset + sect.size]
            for off in range(0, len(blob) - size + 1, size):
                out.append((sect.addr + off, blob[off:off + size]))
        self._blocks = out
        return out

    def describe(self):
        return {
            "uuid": self.uuid,
            "cpusubtype": hex(self.cpusubtype),
            "filetype": self.filetype,
            "build": self.build,
            "source_version": None if self.source_version is None else
            "%d.%d.%d.%d.%d" % ((self.source_version >> 40) & 0xFFFFFF,
                                (self.source_version >> 30) & 0x3FF,
                                (self.source_version >> 20) & 0x3FF,
                                (self.source_version >> 10) & 0x3FF,
                                self.source_version & 0x3FF),
            "sections": [{"seg": s.segname, "name": s.name, "addr": hex(s.addr),
                          "size": hex(s.size)} for s in self.sections],
            "text_size": self.text.size if self.text else 0,
            "cstring_count": len(self.strings()),
            "sptm_version": self.sptm_version(),
        }

    def sptm_version(self):
        for _, text in self.strings():
            if text.startswith("SPTM-8"):
                return text.split("|")[0]
        return None


def string_at(macho, va, limit=200):
    sect = macho.section("__cstring")
    if not sect or va not in sect:
        return None
    off = sect.offset + (va - sect.addr)
    end = macho.data.find(b"\0", off)
    if end < 0 or end - off > limit:
        return None
    try:
        return macho.data[off:end].decode("utf-8")
    except UnicodeDecodeError:
        return None


def code_strings(macho, addr, size):
    """Strings referenced from a range of instructions, in order."""
    sect = macho.section("__cstring")
    off = macho.va_to_offset(addr)
    if not sect or off is None:
        return []
    blob = macho.data[off:off + (size & ~3)]
    words = struct.unpack_from(f"<{len(blob) // 4}I", blob, 0)
    out = []
    for i, insn in enumerate(words):
        if insn & 0x9F000000 != 0x90000000 or i + 1 >= len(words):
            continue
        rd = insn & 0x1F
        delta = ((((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3)) << 12
        if delta & (1 << 32):
            delta -= 1 << 33
        target = ((addr + i * 4) & ~0xFFF) + delta
        nxt = words[i + 1]
        if nxt & 0xFFC00000 == 0x91000000 and (nxt & 0x1F) == rd:
            va = target + ((nxt >> 10) & 0xFFF)
        elif nxt & 0xFFC00000 == 0xF9400000 and (nxt & 0x1F) == rd:
            va = target + (((nxt >> 10) & 0xFFF) * 8)
        elif nxt & 0xFFC00000 == 0xF9000000 and (nxt & 0x1F) == rd:
            va = target + (((nxt >> 10) & 0xFFF) * 8)
        else:
            continue
        text = string_at(macho, va)
        if text and text not in out:
            out.append(text)
    return out


def xrefs_to(macho, needle):
    """[(string_va, text, [code_va, ...])] for cstrings containing `needle`."""
    cstr = macho.section("__cstring")
    text = macho.text
    if not cstr or not text:
        return []
    wanted = {}
    for va, value in macho.strings():
        if needle.lower() in value.lower():
            wanted[va] = value
    hits = {va: [] for va in wanted}
    blob = macho.data[text.offset:text.offset + text.size]
    words = struct.unpack_from(f"<{len(blob) // 4}I", blob, 0)
    for i, insn in enumerate(words):
        if insn & 0x9F000000 != 0x90000000 or i + 1 >= len(words):
            continue
        rd = insn & 0x1F
        delta = ((((insn >> 5) & 0x7FFFF) << 2) | ((insn >> 29) & 3)) << 12
        if delta & (1 << 32):
            delta -= 1 << 33
        target = ((text.addr + i * 4) & ~0xFFF) + delta
        nxt = words[i + 1]
        if nxt & 0xFFC00000 == 0x91000000 and (nxt & 0x1F) == rd:
            va = target + ((nxt >> 10) & 0xFFF)
        elif nxt & 0xFFC00000 in (0xF9400000, 0xF9000000) and (nxt & 0x1F) == rd:
            va = target + (((nxt >> 10) & 0xFFF) * 8)
        else:
            continue
        for key in wanted:
            if key <= va < key + 0x40:
                hits[key].append(text.addr + i * 4)
                break
    return [(va, wanted[va], hits[va]) for va in sorted(hits) if hits[va]]


def cmd_xref(args):
    macho = MachO(load_bytes(args.macho))
    results = xrefs_to(macho, args.needle)
    if not results:
        print("no references")
        return 1
    for va, value, sites in results:
        print(f"0x{va:016x} {value[:120]}")
        for site in sites:
            print(f"    ref @ 0x{site:016x}")
    return 0


def _engine():
    """A capstone decoder that keeps going past words it will not decode.

    `skipdata` is not cosmetic: without it the decoder stops at the first
    unknown word - 2048 instructions in, on 24A446 - and the rest of `__text`
    is invisible. Every count below would then be wrong in a silent way.
    """
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.skipdata = True
    md.detail = False
    return md


def _scan_text(macho):
    """Decode `__text` once, yielding (instruction, owning function start).

    The monitor carries no `LC_SYMTAB` and no `LC_FUNCTION_STARTS`, so a
    function start is recovered from the prologue: every non-leaf body opens
    with `pacibsp`. That is enough to attribute a `bl` to a function.
    """
    text = macho.text
    blob = macho.read(text.addr, text.size)
    owner = None
    for insn in _engine().disasm(blob, text.addr):
        if insn.mnemonic == "pacibsp":
            owner = insn.address
        yield insn, owner


def cmd_global(args):
    """Read and write references to one address, with the function that makes them.

    A monitor global is reached as `adrp <page>` then `[reg, #off]`, so the pair
    has to be resolved. The page map is cleared at every prologue: a register is
    not carried across a function boundary, and holding one there invents
    references that do not exist.
    """
    macho = MachO(load_bytes(args.macho))
    target = int(args.address, 0)
    pages = {}
    hits = []
    for insn, owner in _scan_text(macho):
        if insn.mnemonic == "pacibsp":
            pages.clear()
            continue
        if insn.mnemonic == "adrp":
            try:
                register, page = insn.op_str.split(",")
                pages[register.strip()] = int(page.split("#")[1], 0)
            except (ValueError, IndexError):
                pass
            continue
        if "[" not in insn.op_str:
            continue
        try:
            base, rest = insn.op_str.split("[", 1)
            operands = rest.rstrip("]").split(",")
            register = operands[0].strip()
            offset = int(operands[1].strip().lstrip("#"), 0) if len(operands) > 1 else 0
        except (ValueError, IndexError):
            continue
        page = pages.get(register)
        if page is None or page + offset != target:
            continue
        access = "write" if insn.mnemonic.startswith("str") else "read"
        hits.append((insn.address, access, insn.mnemonic, insn.op_str, owner))

    writes = sum(1 for hit in hits if hit[1] == "write")
    print(f"{len(hits)} reference(s) to 0x{target:016x} "
          f"({writes} write, {len(hits) - writes} read)")
    for address, access, mnemonic, operands, owner in hits:
        where = f"function 0x{owner:016x}" if owner else "before any prologue"
        print(f"  {access:<5s} 0x{address:016x}  {mnemonic:<6s} {operands:<26s} {where}")
    return 0


def cmd_callers(args):
    """Who calls one address, and what runs when the call returns.

    The second half answers a question the first cannot: whether a call can
    return at all. A diagnostic that ends in `brk` leaves its call site followed
    by whatever the compiler placed next, so a site whose successor is another
    function's prologue is a call that never comes back.
    """
    macho = MachO(load_bytes(args.macho))
    target = int(args.address, 0)
    decoded = list(_scan_text(macho))
    sites = []
    for index, (insn, owner) in enumerate(decoded):
        if insn.mnemonic != "bl":
            continue
        try:
            destination = int(insn.op_str.lstrip("#"), 16)
        except ValueError:
            continue
        if destination == target:
            sites.append((insn.address, owner, decoded[index + 1:index + 1 + args.after]))

    print(f"{len(sites)} call site(s) for 0x{target:016x}")
    if not sites:
        print("  none: this address is reached indirectly, or is not a function")
        return 0
    returning = 0
    for address, owner, following in sites:
        where = f"function 0x{owner:016x}" if owner else "?"
        if following and following[0][0].mnemonic not in ("pacibsp", "bti"):
            returning += 1
        call = f"0x{address:016x}  in {where}"
        print(f"  {call}")
        for insn, _ in following:
            print(f"        {insn.mnemonic:<9s} {insn.op_str}")
    if args.after:
        print(f"{returning}/{len(sites)} call site(s) resume into ordinary code; "
              f"the rest resume into a prologue, i.e. the call does not return")
    return 0


def cmd_disasm(args):
    try:
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    except ImportError:
        sys.stderr.write("capstone is required for disasm: "
                         "python -m pip install capstone\n")
        return 2
    macho = MachO(load_bytes(args.macho))
    start = int(args.at, 0) - args.before * 4
    blob = macho.read(start, args.count * 4 + args.before * 4)
    if blob is None:
        sys.stderr.write("address outside a file-backed section\n")
        return 1
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    adrp_pages = {}
    for insn in md.disasm(blob, start):
        mark = ">" if insn.address == int(args.at, 0) else " "
        text = f"{insn.mnemonic:<9} {insn.op_str}"
        # Annotate adrp+add/ldr pairs that land in __cstring.
        if insn.mnemonic == "adrp":
            try:
                page = int(insn.op_str.split("#")[1], 0)
                reg = insn.op_str.split(",")[0].strip()
                adrp_pages[reg] = page
            except (IndexError, ValueError):
                pass
        elif insn.mnemonic in ("add", "ldr", "str") and adrp_pages:
            parts = [p.strip() for p in insn.op_str.split(",")]
            if len(parts) >= 3 and parts[1] in adrp_pages:
                try:
                    imm = int(parts[2].lstrip("#"), 0)
                except ValueError:
                    imm = None
                if imm is not None:
                    scale = 8 if insn.mnemonic in ("ldr", "str") else 1
                    va = adrp_pages[parts[1]] + imm * scale
                    text_value = string_at(macho, va)
                    if text_value:
                        text += f'   ; "{text_value[:90]}"'
        print(f"{mark} 0x{insn.address:016x}  {text}")
    return 0


def cmd_map(args):
    """Translate an address in `new` to the corresponding one in `old`."""
    old = MachO(load_bytes(args.old))
    new = MachO(load_bytes(args.new))
    target = int(args.new_va, 0)
    old_blocks = old.blocks(args.block)
    new_blocks = new.blocks(args.block)
    old_keys = [hashlib.blake2b(b, digest_size=8).hexdigest() for _, b in old_blocks]
    new_keys = [hashlib.blake2b(b, digest_size=8).hexdigest() for _, b in new_blocks]
    matcher = SequenceMatcher(None, old_keys, new_keys, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag != "equal":
            continue
        if j1 < len(new_blocks) and j2 > j1:
            lo = new_blocks[j1][0]
            hi = new_blocks[j2 - 1][0] + args.block
            if lo <= target < hi:
                mapped = old_blocks[i1][0] + (target - lo)
                print(f"0x{target:016x} -> 0x{mapped:016x} "
                      f"(equal run 0x{lo:016x}..0x{hi:016x})")
                return 0
    print(f"0x{target:016x}: inside a rewritten region (no 1:1 mapping)")
    return 1


INTERESTING = ("sptm_", "cputrace_", "VIOLATION_", "SPTM_FUNCTIONID_",
               "SPTM_CPUTRACE_ENDPOINTID_", "SPTM_UAT_ENDPOINT_", "SPTM_HIB_ENDPOINTID_")


def cmd_regions(args):
    """Group rewritten code into windows and label each with its function strings."""
    old = MachO(load_bytes(args.old))
    new = MachO(load_bytes(args.new))
    old_blocks = old.blocks(args.block)
    new_blocks = new.blocks(args.block)
    old_keys = [hashlib.blake2b(b, digest_size=8).hexdigest() for _, b in old_blocks]
    new_keys = [hashlib.blake2b(b, digest_size=8).hexdigest() for _, b in new_blocks]
    matcher = SequenceMatcher(None, old_keys, new_keys, autojunk=False)
    windows = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        if not j2 > j1:
            continue
        start = new_blocks[j1][0]
        size = (j2 - j1) * args.block
        if windows and start - (windows[-1][0] + windows[-1][1]) <= args.merge:
            windows[-1][1] = start + size - windows[-1][0]
        else:
            windows.append([start, size])
    rows = []
    for start, size in windows:
        label_lo = max(new.text.addr, start - args.label_window)
        labels = []
        for text in code_strings(new, label_lo, min(size + 2 * args.label_window, 0x8000)):
            if any(t in text for t in INTERESTING) and text not in labels:
                labels.append(text)
        rows.append({"addr": hex(start), "offset": start - new.text.addr,
                     "size": size,
                     "pa_offset": (start - new.text.addr) & ~0xFFF,
                     "labels": labels[:args.labels]})
    rows.sort(key=lambda r: -r["size"])
    if args.json:
        print(json.dumps(rows, indent=1))
        return 0
    print(f"{old.sptm_version()} -> {new.sptm_version()}: "
          f"{len(rows)} rewritten windows, "
          f"{sum(r['size'] for r in rows)} bytes")
    for row in rows[:args.limit]:
        names = ", ".join(row["labels"]) or "(no name strings in range)"
        print(f"  +0x{row['offset']:06x} ({row['size']:6d} bytes) {names[:150]}")
    return 0


def cmd_report(args):
    macho = MachO(load_bytes(args.macho))
    info = macho.describe()
    info["path"] = args.macho
    if args.json:
        print(json.dumps(info, indent=1))
        return 0
    print(args.macho)
    print(f"  uuid            {info['uuid']}")
    print(f"  source version  {info['source_version']}")
    print(f"  sptm version    {info['sptm_version']}")
    print(f"  text            {info['text_size']} bytes, "
          f"{len(macho.blocks())} blocks")
    print(f"  cstrings        {info['cstring_count']}")
    for sect in info["sections"]:
        print(f"  {sect['seg'] + ',' + sect['name']:<24} "
              f"{sect['addr']} + {sect['size']}")
    return 0


def cmd_strings(args):
    macho = MachO(load_bytes(args.macho))
    for va, text in macho.strings():
        if args.grep and args.grep.lower() not in text.lower():
            continue
        print(f"0x{va:016x} {text}")
    return 0


def cmd_base(args):
    """Unslid base address, the number libjailbreak wants from this firmware."""
    macho = MachO(load_bytes(args.macho))
    facts = {
        "path": args.macho,
        "base": macho.base_address,
        "uuid": macho.uuid,
        "source_version": macho.describe()["source_version"],
        "segments": [{"name": s.segname, "vmaddr": s.vmaddr, "vmsize": s.vmsize}
                     for s in macho.segments],
    }
    if args.json:
        print(json.dumps(facts, indent=1))
        return 0
    print(f"{macho.base_address:#018x}  {args.macho}")
    for seg in macho.segments:
        mark = "base" if seg.vmaddr == macho.base_address else "    "
        print(f"  {mark}  {seg.segname:<16} {seg.vmaddr:#018x} + {seg.vmsize:#x}")
    return 0


def diff_report(old, new, block=32, samples=6):
    """Content-aligned diff of two Mach-Os; returns a JSON-able dict."""
    old_blocks = old.blocks(block)
    new_blocks = new.blocks(block)
    old_keys = [hashlib.blake2b(b, digest_size=8).hexdigest() for _, b in old_blocks]
    new_keys = [hashlib.blake2b(b, digest_size=8).hexdigest() for _, b in new_blocks]
    matcher = SequenceMatcher(None, old_keys, new_keys, autojunk=False)
    changed = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        addr = new_blocks[j1][0] if j1 < len(new_blocks) else (
            new_blocks[-1][0] + block if new_blocks else 0)
        size = (j2 - j1) * block
        changed.append({
            "kind": tag,
            "old_addr": hex(old_blocks[i1][0]) if i1 < len(old_blocks) else None,
            "old_size": (i2 - i1) * block,
            "new_addr": hex(addr) if size else None,
            "new_size": size,
            "offset_from_text": addr - new.text.addr if new.text else None,
            "strings": code_strings(new, addr, min(size, 0x4000))[:samples]
            if size else [],
        })
    old_strings = {t for _, t in old.strings()}
    new_strings = {t for _, t in new.strings()}
    return {
        "old": {"path": None, "uuid": old.uuid, "version": old.sptm_version(),
                "source_version": old.describe()["source_version"],
                "text_size": old.text.size if old.text else 0,
                "cstrings": len(old_strings)},
        "new": {"path": None, "uuid": new.uuid, "version": new.sptm_version(),
                "source_version": new.describe()["source_version"],
                "text_size": new.text.size if new.text else 0,
                "cstrings": len(new_strings)},
        "block_size": block,
        "changed_bytes": sum(c["new_size"] for c in changed),
        "added_bytes": sum(c["new_size"] for c in changed if c["kind"] == "insert"),
        "removed_bytes": sum(c["new_size"] for c in changed if c["kind"] == "delete"),
        "changed_blocks": changed,
        "strings_added": sorted(new_strings - old_strings),
        "strings_removed": sorted(old_strings - new_strings),
    }


def cmd_diff(args):
    old = MachO(load_bytes(args.old))
    new = MachO(load_bytes(args.new))
    report = diff_report(old, new, args.block, args.samples)
    report["old"]["path"] = args.old
    report["new"]["path"] = args.new
    changed = report["changed_blocks"]
    if args.json:
        print(json.dumps(report, indent=1))
        return 0
    o, n = report["old"], report["new"]
    print(f"{o['version']} ({o['source_version']}, text {o['text_size']}, "
          f"{o['cstrings']} strings)")
    print(f"  -> {n['version']} ({n['source_version']}, text {n['text_size']}, "
          f"{n['cstrings']} strings)")
    print(f"  shifted/rewritten code: {report['changed_bytes']} bytes "
          f"({report['added_bytes']} new, {report['removed_bytes']} gone) in "
          f"{len(changed)} ranges")
    for entry in changed[:args.ranges]:
        label = f"{entry['kind']:<6} new {entry['new_addr']} +{entry['new_size']}"
        if entry["old_addr"]:
            label += f"  (was {entry['old_addr']} +{entry['old_size']})"
        print(f"  {label}")
        for s in entry["strings"]:
            print(f"      | {s[:120]}")
    if len(changed) > args.ranges:
        print(f"  ... {len(changed) - args.ranges} more ranges (use --json)")
    if report["strings_added"]:
        print(f"\n  strings added ({len(report['strings_added'])}):")
        for s in report["strings_added"][:args.strings]:
            print(f"    + {s[:140]}")
    if report["strings_removed"]:
        print(f"\n  strings removed ({len(report['strings_removed'])}):")
        for s in report["strings_removed"][:args.strings]:
            print(f"    - {s[:140]}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("report")
    p.add_argument("macho")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("strings")
    p.add_argument("macho")
    p.add_argument("--grep")
    p.set_defaults(func=cmd_strings)

    p = sub.add_parser("base")
    p.add_argument("macho")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_base)

    p = sub.add_parser("diff")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--block", type=int, default=32)
    p.add_argument("--ranges", type=int, default=25)
    p.add_argument("--samples", type=int, default=6)
    p.add_argument("--strings", type=int, default=20)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_diff)

    p = sub.add_parser("xref")
    p.add_argument("macho")
    p.add_argument("needle")
    p.set_defaults(func=cmd_xref)

    p = sub.add_parser("global")
    p.add_argument("macho")
    p.add_argument("address", help="address of the global, e.g. 0xfffffff0270905e0")
    p.set_defaults(func=cmd_global)

    p = sub.add_parser("callers")
    p.add_argument("macho")
    p.add_argument("address", help="function address, e.g. 0xfffffff0270be1b8")
    p.add_argument("--after", type=int, default=0,
                   help="instructions to show after each call (3 answers "
                        "whether the callee returns)")
    p.set_defaults(func=cmd_callers)

    p = sub.add_parser("disasm")
    p.add_argument("macho")
    p.add_argument("--at", required=True)
    p.add_argument("--count", type=int, default=48)
    p.add_argument("--before", type=int, default=0)
    p.set_defaults(func=cmd_disasm)

    p = sub.add_parser("map")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--new-va", required=True)
    p.add_argument("--block", type=int, default=32)
    p.set_defaults(func=cmd_map)

    p = sub.add_parser("regions")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--block", type=int, default=32)
    p.add_argument("--merge", type=int, default=0x80)
    p.add_argument("--label-window", type=int, default=0x120)
    p.add_argument("--labels", type=int, default=4)
    p.add_argument("--limit", type=int, default=30)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_regions)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
