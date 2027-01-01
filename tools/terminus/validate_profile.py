"""Check a device profile's numbers against the exact kernelcache it names.

A profile is a page of addresses, and a wrong one of them is not a failed read.
`scratch_base` is where the carrier parks the ANE's trace ring; the read and
write bases are where the firmware's descriptors live; `static_kernel_base` is
what every derived address in the kernel is an offset *from*. An address off by
a digit or by a page still resolves, still reads plausibly, and - where the
chain writes - writes. So the numbers are checked against the kernelcache they
claim to come from, not against each other.

Two classes of check, because they need different evidence:

  arithmetic  what the profile says about itself, no kernelcache needed. The
              trace ring is `graphics_data_base + offset`; a `trace-ring-tail`
              scratch region ends exactly where the trace counter begins; the
              ANE subtype is one the carrier code has a plan for. Every profile
              in the tree is subject to these on every run.

  kernelcache which image and segment each address lands in, whether
              `static_kernel_base` and `text_exec_base` are the `__TEXT` and
              `__TEXT_EXEC` of `com.apple.kernel`, whether `image_size` cuts the
              image at a segment boundary, and whether the words at
              `host_stats_signature` are the instruction `host_stats_variant`
              names. These need the exact kc.bin, so they run on demand:

    python tools/terminus/validate_profile.py --all
    python tools/terminus/validate_profile.py \\
        --profile tools/terminus/device_profiles/iphone13,2-24a446.json \\
        --kernelcache .work/kc-24A446/kc.bin
"""

import argparse
import glob
import hashlib
import importlib.util
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
PROFILES = os.path.join(HERE, "device_profiles")
MAP_TOOL = os.path.join(ROOT, "tools", "panic", "map.py")

KERNEL_IMAGE = "com.apple.kernel"

# Values under `addresses` that are a count of bytes, not a place.
SIZE_FIELDS = {"image_size", "text_exec_probe_size", "scratch_size",
               "host_vm_info64_size"}

# The ANE subtypes `KRWTargetConfigure()` has a plan for. A profile naming any
# other number is admitted by the manifest and then has no carrier at all.
PLANNED_SUBTYPES = {3, 4, 5, 6, 7, 9, 10, 11}

# `host_stats_variant` names the multiply the stats update is built on. The
# first word at `host_stats_signature` must be that instruction, so the mask is
# everything but Rd, Rn, Ra, Rm and the `o0` flag.
MULTIPLY_MASK = 0xFFE08000
MULTIPLY = {"umull": 0x9BA00000, "umaddl": 0x9BA00000,
            "smull": 0x9B200000, "smaddl": 0x9B200000}

# How many words from `host_stats_signature` the variant may be found in. The
# idiom starts with the bounds constant and multiplies by it next.
SIGNATURE_WINDOW = 4

LEADING = re.compile(r"^0x([0-9a-fA-F]+)")
RANGE = re.compile(r"^0x([0-9a-fA-F]+)\s*-\s*0x([0-9a-fA-F]+)")


def as_int(value):
    """A profile number.

    The values in a profile are prose with numbers in them - a range
    (`0x...-0x...`), an address with what was found there written next to it
    (`0x... (bf0318f8: STUR XZR, [X29,#-0x80])`), or `0x0` followed by how the
    real value is found at runtime. So the leading token is the number, and a
    leading `0x0` means the profile does not have one.
    """
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        return None
    match = LEADING.match(value.strip())
    if match is None:
        return None
    return int(match.group(1), 16)


def numbers_in(value):
    """Every address a profile value names: one, both ends of a range, or none."""
    if isinstance(value, int):
        return [value]
    if not isinstance(value, str):
        return []
    match = RANGE.match(value.strip())
    if match is not None:
        return [int(match.group(1), 16), int(match.group(2), 16)]
    number = as_int(value)
    return [] if number is None else [number]


def kernel_address(data, field):
    """`addresses.<field>` as an integer, or None when the profile omits it."""
    return as_int((data.get("addresses") or {}).get(field))


def evidence(data, field):
    return (data.get("evidence") or {}).get(field)


def raw_values(data):
    """(path, value) for every leaf under `addresses` and `evidence`."""
    found = [(f"addresses.{field}", value)
             for field, value in sorted((data.get("addresses") or {}).items())
             if field not in SIZE_FIELDS]
    return found + _raw_dict("evidence", data.get("evidence") or {})


def _raw_dict(prefix, mapping):
    found = []
    for field, value in sorted(mapping.items()):
        path = f"{prefix}.{field}"
        if isinstance(value, dict):
            found.extend(_raw_dict(path, value))
        else:
            found.append((path, value))
    return found


def walk_addresses(data):
    """(path, address) for every kernel VA a profile names.

    The evidence block nests - `socket_carrier` is a dict of struct offsets, not
    addresses - and its values are annotated, so a value contributes whatever
    canonical kernel addresses it names: one, both ends of a range, or none.
    """
    found = []
    for path, value in raw_values(data):
        found.extend(_places(path, value))
    return found


def _places(path, value):
    """The canonical kernel addresses in one profile value."""
    places = []
    for number in numbers_in(value):
        if number >= 0xFFFF000000000000:
            places.append((path, number))
    return places


def ane_subtype(data):
    """The ANE subtype, wherever the profile keeps it.

    The hand-written profiles put it at the top level; the imported ones put it
    in `evidence` with the rest of what the kernelcache supplied.
    """
    subtype = data.get("hwx_cpu_subtype")
    if subtype is None:
        subtype = as_int(evidence(data, "hwx_cpu_subtype"))
    return subtype


def check_arithmetic(data, name="profile"):
    """What the profile says about itself, checked against itself."""
    problems = []

    for path, value in raw_values(data):
        if isinstance(value, str) and value.lstrip().startswith("0x") \
                and not numbers_in(value):
            problems.append(f"{path} {value!r} names no address")

    graphics = as_int(evidence(data, "graphics_data_base"))
    graphics_size = as_int(evidence(data, "graphics_data_size"))

    if graphics is not None:
        for address_field, offset_field in (
                ("trace_ring_base", "trace_ring_offset"),
                ("trace_ring_counter", "trace_counter_offset")):
            address = kernel_address(data, address_field)
            offset = as_int(evidence(data, offset_field))
            if address is None or offset is None:
                continue
            if graphics + offset != address:
                problems.append(
                    f"{address_field} {address:#x} is not graphics_data_base "
                    f"{graphics:#x} + {offset_field} {offset:#x}")
            elif graphics_size is not None and offset + 8 > graphics_size:
                problems.append(
                    f"{offset_field} {offset:#x} runs past graphics_data_size "
                    f"{graphics_size:#x}")

    if evidence(data, "scratch_kind") == "trace-ring-tail":
        scratch = kernel_address(data, "scratch_base")
        counter = kernel_address(data, "trace_ring_counter")
        size = kernel_address(data, "scratch_size")
        if scratch is None or counter is None:
            problems.append("a trace-ring-tail scratch without its endpoints")
        else:
            if size is None:
                size = counter - scratch
            if scratch + size != counter:
                problems.append(
                    f"scratch_base {scratch:#x} + {size:#x} is not the trace "
                    f"counter {counter:#x}")
            if graphics is not None and graphics_size is not None:
                if scratch < graphics or scratch + size > graphics + graphics_size:
                    problems.append(
                        f"the scratch region {scratch:#x}..{scratch + size:#x} "
                        f"leaves the graphics data")

    # A profile that claims a carrier plan must name a subtype the carrier code
    # has a plan for. A profile that declares none is not making the claim - the
    # A12 rows say so in `terminus_plan.unsupported_reasons`.
    subtype = ane_subtype(data)
    plan = data.get("terminus_plan") or {}
    if plan.get("plan_supported") and subtype not in PLANNED_SUBTYPES:
        problems.append(f"a plan is claimed but ANE subtype {subtype} has no "
                        f"carrier plan")

    return problems


def notes(data):
    """Things that stop a check from running, rather than things that are wrong."""
    found = []
    if evidence(data, "host_stats_variant") and \
            as_int(evidence(data, "host_stats_signature")) is None:
        found.append("host_stats_variant without a host_stats_signature: the "
                     "variant cannot be checked against an instruction")
    return found


def load_kernelcache(path):
    """`tools/panic/map.py`'s reader, under a name of its own.

    It is imported by path rather than as `map`: the module would otherwise
    shadow the builtin for every other test in the process.
    """
    spec = importlib.util.spec_from_file_location("panic_map", MAP_TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.KernelCache(path)


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def kernel_image(cache):
    for image in cache.images:
        if image["name"] == KERNEL_IMAGE:
            return image
    return None


def check_kernelcache(data, cache, digest=None):
    """Which image and segment each number lands in, against the exact file."""
    problems = []
    image = kernel_image(cache)
    if image is None:
        return [f"the kernelcache has no {KERNEL_IMAGE} image"]
    segments = image["segments"]
    named = {segment["name"]: segment for segment in segments}

    # The digest is a bare hex string, not a `0x...` number.
    expected = str(data.get("kernel_sha256") or "").strip().lower()
    if expected and digest is not None and expected != digest:
        problems.append(f"kernel_sha256 {expected} is not this file's {digest}")

    base = kernel_address(data, "static_kernel_base")
    text = named.get("__TEXT")
    if text is None:
        problems.append("the kernel image has no __TEXT")
    elif base is not None and text["vmaddr"] != base:
        problems.append(f"static_kernel_base {base:#x} is not __TEXT "
                        f"{text['vmaddr']:#x}")

    exec_base = kernel_address(data, "text_exec_base")
    if exec_base is not None:
        starts = [segment for segment in segments
                  if segment["vmaddr"] == exec_base and segment["vmsize"]
                  and segment["initprot"] & 4 and segment["name"] != "__TEXT"]
        if not starts:
            problems.append(f"text_exec_base {exec_base:#x} does not start an "
                            f"executable segment")

    size = as_int((data.get("addresses") or {}).get("image_size"))
    if base is not None and size is not None:
        end = base + size
        if not any(segment["vmsize"] and segment["vmaddr"] == end
                   for segment in segments):
            problems.append(f"image_size {size:#x} ends at {end:#x}, which no "
                            f"segment starts at")
        over = [segment for segment in segments
                if segment["vmsize"] and base <= segment["vmaddr"] < end
                and segment["vmaddr"] + segment["vmsize"] > end]
        for segment in over:
            problems.append(f"{segment['name']} runs past image_size to "
                            f"{segment['vmaddr'] + segment['vmsize']:#x}")

    for path, address in walk_addresses(data):
        if address is None:
            continue
        owner, segment = cache.locate(address)
        if segment is None:
            problems.append(f"{path} {address:#x} is not in any mapped segment")

    variant = evidence(data, "host_stats_variant")
    signature = as_int(evidence(data, "host_stats_signature"))
    if variant in MULTIPLY and signature is not None:
        # The signature is where the idiom starts, not where the multiply is:
        # 24A446 holds `mov w8, #0x28` and the `umull x9, w23, w8` that uses it
        # is the next word. So the multiply has to be one of the first few.
        try:
            blob = cache.read(signature, 4 * SIGNATURE_WINDOW)
        except KeyError:
            blob = None
        if blob is None:
            problems.append(f"host_stats_signature {signature:#x} is unreadable")
        else:
            words = [int.from_bytes(blob[at:at + 4], "little")
                     for at in range(0, len(blob) - 3, 4)]
            if not any(word & MULTIPLY_MASK == MULTIPLY[variant]
                       for word in words):
                problems.append(
                    f"host_stats_signature {signature:#x} holds "
                    f"{' '.join(f'{word:#010x}' for word in words)}, none of "
                    f"which is the {variant} the profile names")

    return problems


def load(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def profile_paths():
    return sorted(glob.glob(os.path.join(PROFILES, "*.json")))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--profile", help="one profile to check")
    parser.add_argument("--kernelcache", help="the exact decoded kernelcache")
    parser.add_argument("--all", action="store_true",
                        help="every profile, arithmetic checks only")
    parser.add_argument("--quiet", action="store_true",
                        help="problems only")
    args = parser.parse_args(argv)

    if args.all and not args.profile:
        paths = profile_paths()
    elif args.profile:
        paths = [args.profile]
    else:
        parser.error("one of --profile or --all is required")

    cache = None
    digest = None
    if args.kernelcache:
        cache = load_kernelcache(args.kernelcache)
        digest = file_sha256(args.kernelcache)

    failures = 0
    for path in paths:
        data = load(path)
        name = os.path.basename(path)
        problems = check_arithmetic(data, name)
        if cache is not None:
            problems += check_kernelcache(data, cache, digest)
        if problems:
            failures += 1
            print(f"FAIL {name}")
            for problem in problems:
                print(f"     {problem}")
        elif not args.quiet:
            print(f"ok   {name}")

    if cache is None:
        print(f"{len(paths)} profile(s) checked, {failures} with problems")
    else:
        print(f"{len(paths)} profile(s) checked against {args.kernelcache}"
              f" ({len(cache.images)} images, sha256 {digest[:16]}...)"
              f", {failures} with problems")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
