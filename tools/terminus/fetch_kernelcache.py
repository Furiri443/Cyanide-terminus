#!/usr/bin/env python3
"""Fetch a build's kernelcache and check every profile that pins it.

`validate_profile.py` can prove a profile's addresses against the kernelcache
they were derived from, but it needs that kernelcache, and it is 20 MB of IM4P
in the middle of a 7 GB IPSW. This fetches just that member - HTTP range
requests against the central directory, the same way `tools/firmware/bases.py`
takes the SPTM and TXM images - decodes it, and then checks every profile whose
`kernel_sha256` names the result.

The digest is what makes this worth automating: one decoded kernelcache answers
for every device that shares it (iPhone13,1/2/3/4 on 24A446 are one file), and a
profile that drifts away from the kernel it claims is a phone that writes to a
page it does not own.

    python tools/terminus/fetch_kernelcache.py --build 24A446
    python tools/terminus/fetch_kernelcache.py --machine iPhone14,2 --build 24B119
    python tools/terminus/fetch_kernelcache.py --build 24A446 \\
        --local 24A446=.work/kc-24A446/kernelcache.release.iphone13

The kernelcache member is itself an IM4P wrapping an LZFSE stream; the digest a
profile carries is of the decoded Mach-O, not of the member.
"""

import argparse
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
TOOLS = HERE.parent
sys.path.insert(0, str(TOOLS / "sptm"))
sys.path.insert(0, str(HERE))

import im4p  # noqa: E402
import inventory  # noqa: E402
import slicer  # noqa: E402
import validate_profile  # noqa: E402

DEFAULT_OUT = TOOLS.parent / ".work" / "kernelcache"


def product_of(machine):
    """`iPhone13,2` -> `iphone13`: the name Apple gives the kernelcache."""
    return machine.split(",", 1)[0].lower()


def member_name(entries, machine):
    """The kernelcache entry for this product, out of the archive's names."""
    matches = slicer.pick(entries, "kernelcache.release.")
    if not matches:
        return None
    wanted = f"kernelcache.release.{product_of(machine)}"
    for entry in matches:
        # The archive names carry a directory: `Firmware/kernelcache...`.
        if entry.name.lower().rsplit("/", 1)[-1] == wanted:
            return entry
    # One product can ship several (`.release` and `.development`); only an
    # ambiguous match is a problem, and then the profile's own build decides.
    release = [entry for entry in matches if ".release." in entry.name.lower()]
    if len(release) == 1:
        return release[0]
    return None


def fetch(build, url, machine, cache_dir, timeout):
    """The decoded kernelcache for one build, from the cache or the CDN."""
    member = cache_dir / f"kc-{machine.split(',')[0].lower()}-{build}.bin"
    if member.exists():
        return member.read_bytes()
    im4p_path = cache_dir / f"kc-{machine.split(',')[0].lower()}-{build}.im4p"
    if im4p_path.exists():
        data = im4p_path.read_bytes()
    else:
        sys.stderr.write(f"{build}: slicing the kernelcache out of {url}\n")
        reader = slicer.open_source(url, timeout=timeout)
        entries = slicer.read_central_directory(reader)
        entry = member_name(entries, machine)
        if entry is None:
            raise SystemExit(f"{build}: no single kernelcache entry in the IPSW")
        sys.stderr.write(f"{build}: {entry.name}, {entry.usize} bytes\n")
        data = slicer.read_entry(reader, entry)
        im4p_path.write_bytes(data)
    raw, codec = im4p.decode_payload(im4p.im4p_fields(data)["payload"])
    sys.stderr.write(f"{build}: decoded {len(raw)} bytes ({codec})\n")
    member.write_bytes(raw)
    return raw


def profiles_pinning(digest):
    """Every profile whose `kernel_sha256` is this decoded kernelcache."""
    found = []
    for path in validate_profile.profile_paths():
        data = validate_profile.load(path)
        if str(data.get("kernel_sha256") or "").strip().lower() == digest:
            found.append(path)
    return found


def check_build(build, raw, out_dir, quiet=False):
    """Write the kernelcache, then check every profile that names it."""
    digest = __import__("hashlib").sha256(raw).hexdigest()
    path = out_dir / f"kc-{build}.bin"
    path.write_bytes(raw)

    cache = validate_profile.load_kernelcache(str(path))
    pinned = profiles_pinning(digest)
    problems = []
    for profile_path in pinned:
        data = validate_profile.load(profile_path)
        found = validate_profile.check_arithmetic(data)
        found += validate_profile.check_kernelcache(data, cache, digest)
        for problem in found:
            problems.append(f"{pathlib.Path(profile_path).name}: {problem}")
        if not found and not quiet:
            print(f"ok   {pathlib.Path(profile_path).name}")
    return digest, cache, pinned, problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--build", nargs="+", required=True)
    parser.add_argument("--machine", default=inventory.DEFAULT_MACHINE)
    parser.add_argument("--out", default=str(DEFAULT_OUT),
                        help="cache directory for the kernelcache")
    parser.add_argument("--local", action="append", default=[],
                        metavar="BUILD=PATH",
                        help="an already-sliced kernelcache member, for a build "
                             "Apple's CDN does not serve")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--require", action="store_true",
                        help="fail when a build's kernelcache is pinned by no "
                             "profile, which proves nothing")
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args(argv)
    if args.json:
        # stdout is the report; the per-profile lines would make it unparsable.
        args.quiet = True

    out_dir = pathlib.Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    local = {}
    for spec in args.local:
        try:
            build, path = spec.split("=", 1)
        except ValueError:
            raise SystemExit(f"--local wants BUILD=PATH, got {spec!r}")
        local[build] = path

    published = {}
    if any(build not in local for build in args.build):
        published = inventory.resolve_firmwares(args.machine)

    rows = []
    failures = 0
    for build in args.build:
        if build in local:
            data = pathlib.Path(local[build]).read_bytes()
            raw, codec = im4p.decode_payload(im4p.im4p_fields(data)["payload"])
            sys.stderr.write(f"{build}: decoded {len(raw)} bytes ({codec})\n")
        else:
            url = (published.get(build) or {}).get("url")
            if not url:
                sys.stderr.write(f"{build}: not published for {args.machine} "
                                 f"and not supplied with --local\n")
                continue
            raw = fetch(build, url, args.machine, out_dir, args.timeout)
        digest, cache, pinned, problems = check_build(build, raw, out_dir,
                                                      args.quiet)
        if args.require and not pinned:
            problems.append(f"{build}: no profile pins sha256 {digest[:16]}..., "
                            f"so nothing was checked")
        failures += len(problems)
        rows.append({"build": build, "sha256": digest,
                     "images": len(cache.images), "profiles": [
                         pathlib.Path(path).name for path in pinned],
                     "problems": problems})
        if problems:
            # A failure still has to be visible, but on stdout when the report
            # is JSON it would make the report unparsable.
            stream = sys.stderr if args.json else sys.stdout
            for problem in problems:
                print(f"FAIL {problem}", file=stream)
        elif not args.quiet:
            print(f"     {len(pinned)} profile(s) pin this kernelcache")

    if args.json:
        print(json.dumps(rows, indent=1))
    else:
        print(f"\n{len(rows)} build(s) checked, {failures} problem(s)")
        for row in rows:
            print(f"  {row['build']}: sha256 {row['sha256'][:16]}..., "
                  f"{row['images']} images, {len(row['profiles'])} profile(s)")
    return 1 if failures or not rows else 0


if __name__ == "__main__":
    sys.exit(main())
