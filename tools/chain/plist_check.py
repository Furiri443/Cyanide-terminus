#!/usr/bin/env python3
"""Validate a Dopamine exploit `Info.plist` against the rules `DOExploit` applies.

Every framework inside `Dopamine.app/Frameworks` whose `Info.plist` has a
`DPExploitType` key becomes an exploit, so a plist is a discovery contract, not
metadata. Three of the rules fail in ways the log does not explain:

  * an unknown `DPExploitType` makes `-initWithPath:info:flavorName:...` return
    nil, and `DOExploitManager` then adds nil to an `NSMutableSet` while
    scanning -- an exception during launch, not a skipped module;
  * a flavour without `DPSupportedRanges` is never supported, because
    `isSupported` only ever assigns `_supported` inside the range loop, so the
    module looks present and simply never runs;
  * `DPSupportInclude` is only consulted when the ranges already said *no*, and
    it flips the answer for the listed builds -- it is not an "allow only these"
    list, and reading it as one hides the builds it does not mention. It also
    runs *after* the device check, so a set with no `Devices` re-admits every CPU
    that `DPSupportedDevices` had just excluded: `[{Builds = (24A446)}]` beside
    `DPSupportedDevices = (A14)` means "every device, on 24A446". `check_plist`
    warns about that shape, and `supported_for` reproduces it.

    python tools/chain/plist_check.py Cyanide/kexploit/Terminus/Info.plist
    python tools/chain/plist_check.py --json Info.plist ...
    python tools/chain/plist_check.py --machine iPhone13,2 --ios 27.0.1 \
        --build 24A446 Info.plist        # also evaluate support for one target

Exit status is 0 when every file is well formed, 1 otherwise.
"""

import argparse
import json
import plistlib
import re
import sys

TYPES = ("Kernel", "PAC", "PPL")
CPU_LABELS = {"A8", "A9", "A10", "A11", "A12", "A13", "A14", "A15", "A16", "A17"}
# Only the machines that share a CPU label with a device this chain targets:
# the point of the table is to answer "would this plist run here", and an
# unknown machine must fall back to no label -- which makes the device check say
# no -- rather than to a guess.
DEVICE_LABELS = {
    "iPhone13,1": "A14", "iPhone13,2": "A14", "iPhone13,3": "A14",
    "iPhone13,4": "A14",
    "iPad13,1": "A14", "iPad13,2": "A14",
    "iPhone14,2": "A15", "iPhone14,3": "A15", "iPhone14,4": "A15",
    "iPhone14,5": "A15", "iPhone14,6": "A15", "iPhone14,7": "A15",
    "iPhone14,8": "A15",
    "iPhone15,2": "A16", "iPhone15,3": "A16", "iPhone15,4": "A16",
    "iPhone15,5": "A16",
    "iPhone16,1": "A17", "iPhone16,2": "A17",
}
DEVICE_RE = re.compile(r"^(iPhone|iPad|iPod|AppleTV|Watch|Mac|RealityDevice)\d+,\d+$")
VERSION_RE = re.compile(r"^\d+(\.\d+){0,2}$")
BUILD_RE = re.compile(r"^[0-9]{2}[A-Z][0-9a-z]{2,6}$")


def numeric_version(text):
    """"27.0.1" -> (27, 0, 1); comparison matches NSNumericSearch closely enough."""
    return tuple(int(part) for part in text.split("."))


def compare_versions(left, right):
    """-1, 0 or 1, padding the shorter version with zeros."""
    a, b = numeric_version(left), numeric_version(right)
    width = max(len(a), len(b))
    a += (0,) * (width - len(a))
    b += (0,) * (width - len(b))
    return (a > b) - (a < b)


def _string_list(value, where, problems, pattern=None, allowed=None):
    if not isinstance(value, list) or not value:
        problems.append(f"{where}: expected a non-empty array of strings")
        return
    for item in value:
        if not isinstance(item, str) or not item:
            problems.append(f"{where}: {item!r} is not a string")
            continue
        if allowed is not None and item not in allowed:
            problems.append(f"{where}: {item!r} is not one of {sorted(allowed)}")
        elif pattern is not None and not pattern.match(item):
            problems.append(f"{where}: {item!r} does not look like a "
                            f"{pattern.pattern}")


def check_sets(flavors, where, problems, warnings=None):
    for key in ("DPSupportInclude", "DPSupportExclude"):
        sets = flavors.get(key)
        if sets is None:
            continue
        if not isinstance(sets, list) or not sets:
            problems.append(f"{where}.{key}: expected a non-empty array")
            continue
        for index, entry in enumerate(sets):
            here = f"{where}.{key}[{index}]"
            if not isinstance(entry, dict):
                problems.append(f"{here}: expected a dictionary")
                continue
            if "Devices" not in entry and "Builds" not in entry:
                problems.append(f"{here}: needs Devices or Builds, otherwise it "
                                f"applies to every device and every build")
            if "Devices" in entry:
                devices = entry["Devices"]
                if not isinstance(devices, list) or not devices:
                    problems.append(f"{here}.Devices: expected a non-empty array")
                else:
                    for device in devices:
                        if not isinstance(device, str) or not device:
                            problems.append(f"{here}.Devices: {device!r} is not a string")
                        elif device in ("arm64", "arm64e"):
                            continue
                        elif device not in CPU_LABELS and not DEVICE_RE.match(device):
                            problems.append(f"{here}.Devices: {device!r} is neither a "
                                            f"CPU label, an architecture nor a "
                                            f"machine identifier")
            if "Builds" in entry:
                _string_list(entry["Builds"], f"{here}.Builds", problems, BUILD_RE)


def check_set_scope(flavor, where, warnings):
    """Warn about a support set that applies to every device.

    `-[DOExploit isSupported]` treats a set with no `Devices` as "all devices",
    and the loop stops at the first set that matches. So
    `DPSupportInclude = [{Builds = [24A446]}]` next to
    `DPSupportedDevices = [A14]` does not mean "A14 on these builds": it means
    "every device on these builds", because the include list is exactly what
    rescues a device that the device check had just excluded. That is how an
    A14-only module ends up running on an A15.
    """
    if warnings is None:
        return
    restricted = [device for device in (flavor.get("DPSupportedDevices") or [])
                  if isinstance(device, str) and device in CPU_LABELS]
    for key in ("DPSupportInclude", "DPSupportExclude"):
        for index, entry in enumerate(flavor.get(key) or []):
            if not isinstance(entry, dict) or entry.get("Devices"):
                continue
            here = f"{where}.{key}[{index}]"
            if restricted:
                warnings.append(
                    f"{here}: no Devices, so it applies to every device -- including "
                    f"the CPUs DPSupportedDevices excludes ({', '.join(restricted)}), "
                    f"because the include list runs after the device check; add "
                    f"Devices to keep the restriction")
            else:
                warnings.append(f"{here}: no Devices, so it applies to every device")


def check_plist(path):
    """Return (errors, warnings) for one plist; no errors means discoverable."""
    problems = []
    warnings = []
    try:
        with open(path, "rb") as handle:
            info = plistlib.load(handle)
    except (OSError, plistlib.InvalidFileException) as error:
        return [str(error)], warnings
    if not isinstance(info, dict):
        return ["the root is not a dictionary"], warnings

    kind = info.get("DPExploitType")
    if kind not in TYPES:
        problems.append(f"DPExploitType: {kind!r} is not one of {TYPES} -- DOExploit "
                        f"returns nil and the manager adds nil to a set")
    # A source plist in a framework target does not carry the CFBundle keys:
    # Xcode injects them into the built product. A plist that already has
    # CFBundlePackageType is a built one, and then they are load-bearing.
    missing = [key for key in ("CFBundleIdentifier", "CFBundleExecutable",
                               "CFBundleDisplayName")
               if not isinstance(info.get(key), str) or not info.get(key)]
    if info.get("CFBundlePackageType"):
        for key in missing:
            problems.append(f"{key}: missing from a built plist; DOExploit builds the "
                            f"dylib path and the display name from it")
    else:
        for key in missing:
            warnings.append(f"{key}: not in the source plist (Xcode injects it into the "
                            f"built product); check the target sets it")

    flavors = info.get("DPExploitFlavors")
    if not isinstance(flavors, dict) or not flavors:
        problems.append("DPExploitFlavors: missing or empty; a framework without "
                        "flavours produces no exploit at all")
        return problems, warnings

    for name, flavor in flavors.items():
        where = f"DPExploitFlavors.{name}"
        if not isinstance(flavor, dict):
            problems.append(f"{where}: expected a dictionary")
            continue

        priority = flavor.get("DPFlavorPriority")
        if not isinstance(priority, int) or isinstance(priority, bool):
            problems.append(f"{where}.DPFlavorPriority: missing or not an integer; "
                            f"the preferred exploit is the supported one with the "
                            f"highest priority")

        ranges = flavor.get("DPSupportedRanges")
        if not isinstance(ranges, list) or not ranges:
            problems.append(f"{where}.DPSupportedRanges: missing or empty -- such a "
                            f"flavour is never supported, because isSupported only "
                            f"assigns inside this loop")
        else:
            for index, entry in enumerate(ranges):
                here = f"{where}.DPSupportedRanges[{index}]"
                if not isinstance(entry, dict):
                    problems.append(f"{here}: expected a dictionary with Start/End")
                    continue
                start, end = entry.get("Start"), entry.get("End")
                if not isinstance(start, str) or not VERSION_RE.match(start):
                    problems.append(f"{here}.Start: {start!r} is not a version")
                if not isinstance(end, str) or not VERSION_RE.match(end):
                    problems.append(f"{here}.End: {end!r} is not a version")
                if isinstance(start, str) and isinstance(end, str) \
                        and VERSION_RE.match(start) and VERSION_RE.match(end) \
                        and compare_versions(start, end) > 0:
                    problems.append(f"{here}: Start {start} is after End {end}")

        devices = flavor.get("DPSupportedDevices")
        if devices is not None:
            for device in devices if isinstance(devices, list) else [devices]:
                if not isinstance(device, str) or not device:
                    problems.append(f"{where}.DPSupportedDevices: bad entry {device!r}")
                elif device not in CPU_LABELS and not DEVICE_RE.match(device):
                    problems.append(f"{where}.DPSupportedDevices: {device!r} matches "
                                    f"neither a CPU label nor a machine identifier")
            if isinstance(devices, list) and not devices:
                problems.append(f"{where}.DPSupportedDevices: empty array; omit the "
                                f"key instead of forbidding every device")

        check_sets(flavor, where, problems)
        check_set_scope(flavor, where, warnings)

    return problems, warnings


def supported_for(info, machine, ios, build, arm64e=True):
    """Evaluate one flavour the way `-[DOExploit isSupported]` does.

    The real implementation is asymmetric in a way that is easy to get wrong:
    `DPSupportInclude` is read only when the ranges already said *no*, the first
    set whose `Devices` match ends the loop whether or not its `Builds` did, and
    a set with no `Devices` matches everything.
    """
    out = {}
    label = DEVICE_LABELS.get(machine)
    for name, flavor in (info.get("DPExploitFlavors") or {}).items():
        supported = False
        for entry in flavor.get("DPSupportedRanges") or []:
            start, end = entry.get("Start", "0"), entry.get("End", "0")
            supported = (compare_versions(ios, start) >= 0
                         and compare_versions(ios, end) <= 0)
            if supported:
                break

        devices = flavor.get("DPSupportedDevices")
        if supported and devices is not None:
            supported = machine in devices or (label is not None and label in devices)

        key = "DPSupportExclude" if supported else "DPSupportInclude"
        for entry in flavor.get(key) or []:
            if entry.get("Devices"):
                affected = (machine in entry["Devices"]
                            or (label is not None and label in entry["Devices"])
                            or ("arm64e" in entry["Devices"] and arm64e)
                            or ("arm64" in entry["Devices"] and not arm64e))
            else:
                affected = True
            if not affected:
                continue
            builds = entry.get("Builds")
            if not builds or build in builds:
                supported = not supported
            break

        out[name] = supported
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="+")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--machine", default="iPhone13,2",
                        help="evaluate support for this machine identifier")
    parser.add_argument("--ios", default="27.0.1", help="evaluate support for this iOS version")
    parser.add_argument("--build", default="24A446", help="evaluate support for this build")
    args = parser.parse_args(argv)

    report = {}
    failures = 0
    for path in args.paths:
        problems, warnings = check_plist(path)
        entry = {"problems": list(problems), "warnings": list(warnings)}
        try:
            with open(path, "rb") as handle:
                info = plistlib.load(handle)
            entry["type"] = info.get("DPExploitType")
            entry["supported"] = supported_for(info, args.machine, args.ios, args.build)
        except (OSError, plistlib.InvalidFileException):
            pass
        if problems:
            failures += 1
        report[path] = entry

    if args.json:
        print(json.dumps(report, indent=1))
        return 1 if failures else 0

    for path, entry in report.items():
        supported = entry.get("supported")
        state = "ok" if not entry["problems"] else "INVALID"
        print(f"{path}: {state}"
              + (f" (type {entry['type']})" if entry.get("type") else ""))
        if supported is not None:
            for name, value in supported.items():
                print(f"  flavour {name!r}: supported on {args.machine} "
                      f"{args.ios} ({args.build}) = {value}")
        for problem in entry["problems"]:
            print(f"  - {problem}")
        for warning in entry["warnings"]:
            print(f"  ~ {warning}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
