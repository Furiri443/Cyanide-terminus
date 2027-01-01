#!/usr/bin/env python3
"""Check that every library an app bundle asks for is inside the bundle.

Terminus shipped, installed, downloaded the IPSW and built the whole sysinfo
table, and then dlopen refused it:

    Library not loaded: @loader_path/libjailbreak.dylib
    Referenced from: .../Terminus.framework/Terminus
    Reason: tried: '.../Terminus.framework/libjailbreak.dylib' (no such file)

`libjailbreak.dylib` is built with `LC_ID_DYLIB = @loader_path/libjailbreak.dylib`,
and a linker copies that string into the load command of whatever links it. In
the app bundle that is correct: `@loader_path` is `Dopamine.app`, which holds the
dylib. Inside a framework it is not: `@loader_path` is the framework's own
directory, and the copy is one level up, at the bundle root. Every other
framework target here rewrites the name to `@executable_path/...` in a script
phase; Terminus was generated without that phase and nothing on a build machine
notices a load command until something loads it.

This checks the bundle's own graph, which is the part a build machine can check:

    python tools/chain/check_bundle_load_paths.py Dopamine.ipa
    python tools/chain/check_bundle_load_paths.py /path/to/Dopamine.app --all

`--all` also lists references that do resolve. Absolute paths (the system
libraries, the Swift runtimes) are outside the bundle and are not judged. Exit
status is 1 when a bundle-relative reference cannot be resolved.
"""

import argparse
import os
import posixpath
import struct
import sys
import zipfile

LC_REQ_DYLD = 0x80000000
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_WEAK_DYLIB = 0x18 | LC_REQ_DYLD
LC_REEXPORT_DYLIB = 0x1F | LC_REQ_DYLD
LC_LAZY_LOAD_DYLIB = 0x20
LC_RPATH = 0x1C | LC_REQ_DYLD
LOAD_COMMANDS = (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB)

MAGIC_BYTES = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
               b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")
FAT_MAGIC = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")
# A dylib's install name is not a dependency; it only matters when something
# else references it, so LC_ID_DYLIB is read for reporting and never resolved.
IGNORED_PREFIXES = ("/usr/lib/", "/System/", "/Library/", "@rpath/libswift")


def thin_slices(blob):
    """Every architecture in a Mach-O, fat or thin."""
    if len(blob) < 8:
        return
    if blob[0:4] in FAT_MAGIC:
        wide = blob[0:4] == b"\xca\xfe\xba\xbf"
        count = struct.unpack_from(">I", blob, 4)[0]
        entry = 32 if wide else 20
        for index in range(count):
            at = 8 + index * entry
            if wide:
                _, _, offset, size, _, _ = struct.unpack_from(">IIQQII", blob, at)
            else:
                _, _, offset, size, _ = struct.unpack_from(">IIIII", blob, at)
            yield blob[offset:offset + size]
        return
    yield blob


def commands(blob, little=True):
    if len(blob) < 32:
        return
    magic = struct.unpack_from("<I", blob, 0)[0]
    if magic not in (0xFEEDFACF, 0xFEEDFACE):
        return
    wide = magic == 0xFEEDFACF
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    offset = 32 if wide else 28
    for _ in range(ncmds):
        if offset + 8 > len(blob):
            return
        cmd, size = struct.unpack_from("<II", blob, offset)
        if size < 8:
            return
        yield cmd, blob[offset:offset + size]
        offset += size


def read_string(payload, at):
    return payload[at:].split(b"\x00")[0].decode("utf-8", "replace")


def image_record(blob):
    """The dylibs an image loads, its rpaths, and its own install name."""
    record = {"loads": [], "rpaths": [], "id": None}
    for thin in thin_slices(blob):
        for cmd, payload in commands(thin):
            if cmd in LOAD_COMMANDS or cmd == LC_ID_DYLIB:
                name = read_string(payload, struct.unpack_from("<I", payload, 8)[0])
                if cmd == LC_ID_DYLIB:
                    record["id"] = name
                else:
                    record["loads"].append(name)
            elif cmd == LC_RPATH:
                record["rpaths"].append(read_string(payload, struct.unpack_from("<I", payload, 8)[0]))
    return record


def expand(value, owner):
    """Substitute the two dyld tokens a bundle-relative path can start with.

    `owner` is the bundle-relative path of the image that wrote `value`, so
    `@loader_path` is that image's directory. `@executable_path` is always the
    bundle root, which is where the app's own binary is.
    """
    if value == "@loader_path" or value.startswith("@loader_path/"):
        return posixpath.normpath(posixpath.join(posixpath.dirname(owner),
                                                 value[len("@loader_path"):].lstrip("/")))
    if value == "@executable_path" or value.startswith("@executable_path/"):
        return posixpath.normpath(value[len("@executable_path"):].lstrip("/") or ".")
    return None


def candidates(value, owner, rpaths, bootstrap):
    """Every bundle path dyld would try, in order, for one load command."""
    if value.startswith("@rpath/"):
        tail = value[len("@rpath/"):]
        found = []
        # The image's own rpaths first, then the main executable's, which is how
        # dyld walks the chain of images that led to this one.
        for rpath, rpath_owner in [(r, owner) for r in rpaths] + list(bootstrap):
            base = expand(rpath, rpath_owner)
            if base is None:
                continue
            found.append(posixpath.normpath(posixpath.join(base, tail)))
        return list(dict.fromkeys(found))
    single = expand(value, owner)
    return [single] if single is not None else []


def roots(bundle):
    """The images the app is going to load, whether by link or by dlopen.

    The main executable is linked, and every `Frameworks/X.framework/X` is a
    candidate for dlopen by name - Terminus is loaded exactly that way, by a
    path the app builds at runtime - so both are judged. A dylib copied *inside*
    a framework (`Frameworks/X.framework/Frameworks/libfoo.dylib`) is judged only
    if something reachable references it, because nothing loads those copies:
    every framework here points at the app root instead.
    """
    found = []
    for path in bundle:
        parts = path.split("/")
        if len(parts) == 1 and not path.endswith(".dylib"):
            found.append(path)
        elif (len(parts) == 3 and parts[0] == "Frameworks" and parts[1].endswith(".framework")
              and parts[2] == parts[1][: -len(".framework")]):
            found.append(path)
    return found


def scan(bundle, bootstrap=()):
    """Unresolved bundle-relative references, following only what gets loaded.

    `bundle` maps bundle-relative paths to bytes; `bootstrap` is a list of
    (rpath, owner) pairs contributed by the main executable.
    """
    names = set(bundle)
    problems = []
    resolved = []
    seen = set()
    queue = roots(bundle)
    while queue:
        path = queue.pop(0)
        if path in seen or path not in bundle:
            continue
        seen.add(path)
        record = image_record(bundle[path])
        for value in record["loads"]:
            if value.startswith(IGNORED_PREFIXES) or value.startswith("/"):
                continue
            tried = candidates(value, path, record["rpaths"], bootstrap)
            hit = next((candidate for candidate in tried if candidate in names), None)
            if hit is None:
                problems.append((path, value, tried))
            else:
                resolved.append((path, value, hit))
                queue.append(hit)
    return problems, resolved, seen


def from_zip(path):
    with zipfile.ZipFile(path) as archive:
        blob = {}
        for info in archive.infolist():
            if info.file_size < 32 or info.filename.endswith("/"):
                continue
            data = archive.read(info.filename)
            if len(data) < 8 or data[0:4] not in MAGIC_BYTES:
                continue
            # `Payload/Dopamine.app/Frameworks/Terminus.framework/Terminus` ->
            # `Frameworks/Terminus.framework/Terminus`, so that @executable_path
            # resolves to the bundle root rather than to the zip root.
            parts = info.filename.split("/")
            if len(parts) > 2 and parts[0] == "Payload" and parts[1].endswith(".app"):
                blob["/".join(parts[2:])] = data
    return blob


def from_directory(path):
    blob = {}
    for root, _, files in os.walk(path):
        for name in files:
            full = os.path.join(root, name)
            try:
                with open(full, "rb") as handle:
                    data = handle.read()
            except OSError:
                continue
            if len(data) < 8 or data[0:4] not in MAGIC_BYTES:
                continue
            relative = os.path.relpath(full, path).replace(os.sep, "/")
            blob[relative] = data
    return blob


def bootstrap_rpaths(bundle):
    """The main executable's rpaths, as (rpath, owner) pairs."""
    for candidate in ("Dopamine", "Cyanide"):
        if candidate in bundle:
            return [(rpath, candidate) for rpath in image_record(bundle[candidate])["rpaths"]]
    return []


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("bundle", help="an .ipa or an .app directory")
    parser.add_argument("--all", action="store_true", help="also list resolved references")
    args = parser.parse_args(argv)

    if os.path.isdir(args.bundle):
        bundle = from_directory(args.bundle)
    elif zipfile.is_zipfile(args.bundle):
        bundle = from_zip(args.bundle)
    else:
        print(f"not an .ipa or .app: {args.bundle}")
        return 2

    if not bundle:
        print(f"no Mach-O images in {args.bundle}")
        return 2

    problems, resolved, visited = scan(bundle, bootstrap_rpaths(bundle))

    if args.all:
        for image, value, hit in resolved:
            print(f"ok      {image}: {value} -> {hit}")
    for image, value, tried in problems:
        print(f"MISSING {image}: {value}")
        for candidate in tried:
            print(f"          tried {candidate}")
        if not tried:
            print("          (no bundle-relative expansion)")

    print(f"\n{len(bundle)} images, {len(visited)} reachable, {len(resolved)} resolved, "
          f"{len(problems)} missing")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
