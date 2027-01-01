#!/usr/bin/env python3
"""Extract single members out of a (possibly remote) IPSW zip.

An IPSW is 10-12 GB, and the only things this workspace needs out of one are a
handful of tiny firmware images (`Firmware/sptm.*.im4p` is ~180 KB).  Downloading
the whole archive for that is wasteful on a workstation and impossible inside a
GitHub Actions job, so this module reads the zip the way `unzip` does but with
HTTP range requests: the end-of-central-directory record, then the central
directory, then only the bytes of the member that was asked for.

It understands zip64 (Apple's IPSWs exceed the 4 GiB zip limit) and both stored
and deflated members.  Nothing here needs Apple tooling, and nothing decrypts:
`sptm`/`txm`/`kernelcache` images are plain IM4P containers whose payload is
LZFSE-compressed (see `im4p.py`).
"""
import io
import json
import os
import struct
import sys
import urllib.request
import zipfile
import zlib

ZIP64_MAGIC = 0xFFFFFFFF
CHUNK = 1 << 20


class RangeReader:
    """A seekable, size-aware reader over an HTTP(S) URL using Range requests."""

    def __init__(self, url, timeout=180):
        self.url = url
        self.timeout = timeout
        self.pos = 0
        req = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            self.size = int(resp.headers["Content-Length"])
            self.ranges = resp.headers.get("Accept-Ranges", "none").lower() != "none"

    def read_at(self, offset, length):
        if length <= 0:
            return b""
        end = min(offset + length, self.size) - 1
        if end < offset:
            return b""
        req = urllib.request.Request(
            self.url, headers={"Range": f"bytes={offset}-{end}"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = resp.read()
        if len(data) != end - offset + 1:
            raise IOError(f"short range read at {offset}: {len(data)} of "
                          f"{end - offset + 1}")
        return data


class LocalReader:
    def __init__(self, path):
        self.path = path
        self.size = os.path.getsize(path)

    def read_at(self, offset, length):
        with open(self.path, "rb") as fh:
            fh.seek(offset)
            return fh.read(length)


def open_source(source, timeout=180):
    if source.startswith(("http://", "https://")):
        return RangeReader(source, timeout)
    return LocalReader(source)


class Entry:
    __slots__ = ("name", "method", "csize", "usize", "header_offset", "crc")

    def __init__(self, name, method, csize, usize, header_offset, crc):
        self.name = name
        self.method = method
        self.csize = csize
        self.usize = usize
        self.header_offset = header_offset
        self.crc = crc

    def as_dict(self):
        return {
            "name": self.name,
            "method": self.method,
            "csize": self.csize,
            "usize": self.usize,
            "header_offset": self.header_offset,
            "crc": self.crc,
        }


def _zip64_extra(extra, csize, usize, header_offset):
    """Apply the zip64 extended-information field when the 32-bit slots overflow."""
    if ZIP64_MAGIC not in (csize, usize, header_offset):
        return csize, usize, header_offset
    pos = 0
    while pos + 4 <= len(extra):
        hid, hsz = struct.unpack_from("<HH", extra, pos)
        body = extra[pos + 4:pos + 4 + hsz]
        if hid == 0x0001:
            off = 0

            def take(fmt, value):
                nonlocal off
                if value != ZIP64_MAGIC:
                    return value
                size = struct.calcsize(fmt)
                out = struct.unpack_from(fmt, body, off)[0]
                off += size
                return out

            usize = take("<Q", usize)
            csize = take("<Q", csize)
            header_offset = take("<Q", header_offset)
            break
        pos += 4 + hsz
    return csize, usize, header_offset


def read_central_directory(reader):
    """Return a list of Entry described by the archive's central directory."""
    tail_len = min(reader.size, 1 << 17)
    tail = reader.read_at(reader.size - tail_len, tail_len)
    idx = tail.rfind(b"PK\x05\x06")
    if idx < 0:
        raise ValueError("no end-of-central-directory record (not a zip/IPSW)")
    (_, _, _, _, n_total, cd_size, cd_off, _) = struct.unpack_from(
        "<IHHHHIIH", tail, idx)
    if cd_off == ZIP64_MAGIC or cd_size == ZIP64_MAGIC:
        loc = tail.rfind(b"PK\x06\x07", 0, idx)
        if loc < 0:
            raise ValueError("zip64 locator missing")
        _, _, z64_off, _ = struct.unpack_from("<IIQI", tail, loc)
        head = reader.read_at(z64_off, 56)
        fields = struct.unpack("<IQHHIIQQQQ", head)
        n_total = fields[7]
        cd_size = fields[8]
        cd_off = fields[9]
    cd = reader.read_at(cd_off, cd_size)
    entries = []
    pos = 0
    for _ in range(n_total):
        if cd[pos:pos + 4] != b"PK\x01\x02":
            raise ValueError(f"bad central directory header at {pos}")
        (_, _, _, _, method, _, _, crc, csize, usize, nlen, elen, clen,
         _, _, _, header_offset) = struct.unpack_from("<IHHHHHHIIIHHHHHII", cd, pos)
        name = cd[pos + 46:pos + 46 + nlen].decode("utf-8", "replace")
        extra = cd[pos + 46 + nlen:pos + 46 + nlen + elen]
        csize, usize, header_offset = _zip64_extra(
            extra, csize, usize, header_offset)
        entries.append(Entry(name, method, csize, usize, header_offset, crc))
        pos += 46 + nlen + elen + clen
    return entries


def read_entry(reader, entry):
    """Return the decompressed bytes of one central-directory entry."""
    head = reader.read_at(entry.header_offset, 30)
    if head[:4] != b"PK\x03\x04":
        raise ValueError(f"bad local header for {entry.name}")
    (_, _, _, _, _, _, _, _, _, nlen, elen) = struct.unpack_from(
        "<IHHHHHIIIHH", head)
    data = reader.read_at(entry.header_offset + 30 + nlen + elen, entry.csize)
    if entry.method == 0:
        out = data
    elif entry.method == 8:
        out = zlib.decompressobj(-15).decompress(data, entry.usize)
    else:
        raise ValueError(f"{entry.name}: unsupported compression method "
                         f"{entry.method}")
    if len(out) != entry.usize:
        raise ValueError(f"{entry.name}: got {len(out)} bytes, expected "
                         f"{entry.usize}")
    if entry.crc and zlib.crc32(out) & 0xFFFFFFFF != entry.crc:
        raise ValueError(f"{entry.name}: CRC mismatch")
    return out


def pick(entries, *needles):
    """Entries whose name matches every needle (case-insensitive)."""
    low = [(e, e.name.lower()) for e in entries]
    return [e for e, n in low if all(s.lower() in n for s in needles)]


def main(argv):
    if len(argv) < 3 or argv[1] not in ("list", "extract"):
        sys.stderr.write(
            "usage: slicer.py list <ipsw-url-or-path> [substring ...]\n"
            "       slicer.py extract <ipsw-url-or-path> <member> [-o out] "
            "[--index out.json]\n")
        return 2
    cmd, source = argv[1], argv[2]
    reader = open_source(source)
    entries = read_central_directory(reader)
    if cmd == "list":
        needles = argv[3:]
        for e in entries:
            name = e.name
            if needles and not all(s.lower() in name.lower() for s in needles):
                continue
            print(f"{e.usize:>12} {e.csize:>12} m={e.method} {name}")
        return 0
    member = argv[3]
    out = None
    index = None
    rest = argv[4:]
    i = 0
    while i < len(rest):
        if rest[i] == "-o":
            out = rest[i + 1]
            i += 2
        elif rest[i] == "--index":
            index = rest[i + 1]
            i += 2
        else:
            i += 1
    matches = pick(entries, member)
    if len(matches) != 1:
        sys.stderr.write(f"{member!r}: {len(matches)} matches\n")
        return 1
    entry = matches[0]
    data = read_entry(reader, entry)
    out = out or os.path.basename(entry.name)
    with open(out, "wb") as fh:
        fh.write(data)
    if index:
        with open(index, "w", encoding="utf-8") as fh:
            json.dump([e.as_dict() for e in entries], fh, indent=1)
    sys.stderr.write(f"{entry.name}: {len(data)} bytes -> {out}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
