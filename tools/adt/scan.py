"""Report which device-tree property names a payload actually contains.

The A14 CTRR question could not be settled by rebuilding nodes: the flat stream
pairs a few properties with the wrong neighbour in dense regions, so "the node
has no `aperture-count`" is a claim about a parse. This asks the payload
instead, which is not a parse at all - it counts the bytes of the name.

That distinction is what makes the negative usable: SPTM's `aperture-count`
string exists in the monitor and does not exist anywhere in the tree, so the
getter cannot succeed on this device, whatever the node structure turns out to
be.

Usage:

    python tools/adt/scan.py DeviceTree.d53gap.adt
    python tools/adt/scan.py DeviceTree.d53gap.adt aperture-count lock-type
"""

import argparse
import pathlib
import struct
import sys

# The names SPTM's CTRR getters ask the tree for, plus the node names that are
# expected to carry them. A count of 0 for a property and a count of 1 for a
# node is the signature of "named but unconfigured".
#
# Every name here is a literal argument in the decompilation of the function
# that reads it, not a guess from a nearby string:
#
#   kernel-ctrr-to-be-enabled   sptm_determine_kernel_ctrr
#   aperture-count .. cache-status
#                               ctrr_amcc_find_lock_group_data, on the `amcc`
#                               child of /chosen/lock-regs
#   page-size-shift .. write-disable
#                               the same function, on the `amcc-ctrr-a` child -
#                               this is the one group the monitor describes, and
#                               lower-limit/upper-limit are the region it would
#                               lock
#   early-memcache-enable       ctrr_dt_get_memcache_enable_status
#   force-flush-offset          ctrr_dt_get_force_flush_offset
#
# `lock-type`, `lock-group` and `memcache-enable` are not property names at all;
# they are parts of the *function* names `ctrr_dt_get_lock_type`,
# `ctrr_dt_get_lock_group` and `ctrr_dt_get_memcache_enable_status`, and an
# earlier pass mistook them for keys. Scanning for them returned zero for the
# trivial reason that SPTM never asks for them.
CTRR_PROPERTIES = (
    "aperture-count",
    "aperture-size",
    "plane-count",
    "plane-stride",
    "aperture-phys-addr",
    "cache-status",
    "page-size-shift",
    "lower-limit",
    "upper-limit",
    "lock",
    "enable",
    "write-disable",
    "early-memcache-enable",
    "force-flush-offset",
    "kernel-ctrr-to-be-enabled",
)

CTRR_NODES = ("lock-regs", "amcc", "amcc-ctrr-a", "amcc-ctrr-b", "amcc-ctrr-c",
              "amcc-ctrr-d")


def occurrences(data, needle):
    """Every offset of `needle`, searched as bytes so nothing is decoded."""
    found = []
    start = 0
    raw = needle.encode()
    while True:
        at = data.find(raw, start)
        if at < 0:
            return found
        found.append(at)
        start = at + 1


def elements(data, needle):
    """Offsets where `needle` is a whole name element, not a substring.

    A name element is `u32 length`, the string, then its NUL, and the length
    counts the NUL. So `lock` as a property name is `0x05 'lock' NUL` while
    `lock` inside `lock-regs` is preceded by `0x0a` and followed by `-`. That
    distinction is the difference between "the tree describes a lock" and "the
    tree has a node called lock-regs", and for short names the plain count is
    useless without it.
    """
    raw = needle.encode()
    want = struct.pack("<I", len(raw) + 1)
    found = []
    start = 0
    while True:
        at = data.find(raw, start)
        if at < 0:
            return found
        start = at + 1
        if at < 4 or data[at - 4:at] != want:
            continue
        if at + len(raw) >= len(data) or data[at + len(raw)] != 0:
            continue
        found.append(at)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("adt", help="decoded DeviceTree payload")
    parser.add_argument("names", nargs="*",
                        help="names to count (default: the CTRR sets)")
    parser.add_argument("--shown", type=int, default=6,
                        help="offsets to print per name")
    args = parser.parse_args(argv)

    path = pathlib.Path(args.adt)
    data = path.read_bytes()
    names = args.names or (list(CTRR_PROPERTIES) + list(CTRR_NODES))

    print(f"{path.name}  {len(data)} bytes")
    print(f"  {'name':<26s} {'bytes':<9s} whole-element")
    for name in names:
        hits = occurrences(data, name)
        as_element = elements(data, name)
        where = " ".join(f"0x{at:x}" for at in as_element[:args.shown])
        print(f"  {name:<26s} count={len(hits):<3d} element={len(as_element):<3d} {where}")

    missing = [n for n in names if not elements(data, n)]
    if missing:
        print(f"\n{len(missing)} of {len(names)} absent as an element in this payload")
    return 0


if __name__ == "__main__":
    sys.exit(main())
