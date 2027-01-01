#!/usr/bin/env python3
"""Find files the Cyanide app would ship twice, before xcodebuild does.

The app target uses Xcode's synchronized folder: everything under `Cyanide/`
becomes a member without being listed anywhere, and resources are copied into
`Cyanide.app/` with an empty destination path. So two files with the same base
name in different subdirectories produce

    error: Multiple commands produce '.../Cyanide.app/Info.plist'
    error: Multiple commands produce '.../Cyanide.app/README.md'

which names the *output* and not the pair of inputs, and which only appears on a
machine with Xcode. That is how `Cyanide/kexploit/Terminus/Info.plist` broke the
IPA build: the module keeps its discovery contract in a file called Info.plist,
as it must, and the app copies every member into its bundle root.

The model, which is what Xcode does with a synchronized group:

  * members are every file under the group, minus the group's
    `membershipExceptions` for this target;
  * `.m,.mm,.c,.cc,.cpp,.cxx,.swift,.metal,.s` are compiled, `.h` family files
    are headers, everything else is a resource;
  * resources land in the bundle root, so their base names must be unique.

    python tools/chain/bundle_collisions.py            # check
    python tools/chain/bundle_collisions.py --list     # what it thinks ships

Exit status is 1 when something would collide.
"""

import argparse
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
PROJECT = os.path.join(REPO, "Cyanide.xcodeproj", "project.pbxproj")
SOURCES = {".m", ".mm", ".c", ".cc", ".cpp", ".cxx", ".swift", ".metal", ".s"}
HEADERS = {".h", ".hh", ".hpp", ".hxx"}
# Xcode copies these as one opaque item and never flattens their contents into
# the bundle, so the three Contents.json inside Assets.xcassets cannot collide
# with each other -- nor can de.lproj/InfoPlist.strings with ar.lproj's.
OPAQUE = {".xcassets", ".lproj", ".bundle", ".atlas", ".spriteatlas", ".scnassets",
          ".xcdatamodeld", ".xcdatamodel", ".docc", ".appex", ".xpc", ".framework",
          ".playground", ".mlmodelc"}

OBJECT_RE = re.compile(r"^\t\t([0-9A-F]{24}) (?:/\*.*?\*/ )?= \{\n(.*?)^\t\t\};", re.M | re.S)


def section(text, name):
    """The body of one `/* Begin NAME section */` block, or ''."""
    start = text.find(f"/* Begin {name} section */")
    if start < 0:
        return ""
    end = text.find(f"/* End {name} section */", start)
    return text[start:end]


def objects(text, name):
    return {match.group(1): match.group(2) for match in OBJECT_RE.finditer(section(text, name))}


def field(body, key):
    match = re.search(rf"\b{key} = (\"?)([^;\n]*)\1;", body)
    return clean(match.group(2)) if match else None


def clean(item):
    """`5B7A... /* Cyanide */` -> `5B7A...`; strips the trailing quote/comment."""
    return item.split("/*")[0].strip().strip('"')


def list_field(body, key):
    match = re.search(rf"\b{key} = \((.*?)\);", body, re.S)
    if not match:
        return []
    return [clean(item) for item in match.group(1).split(",") if item.strip()]


def app_targets(text):
    """{target name: (group ids, {group id: [exceptions]})} for every app target.

    A target is one with a `fileSystemSynchronizedGroups` list: the model only
    applies to those, and a target without one lists its files explicitly.
    """
    out = {}
    groups = objects(text, "PBXFileSystemSynchronizedRootGroup")
    exceptions = objects(text, "PBXFileSystemSynchronizedBuildFileExceptionSet")
    for target_id, body in objects(text, "PBXNativeTarget").items():
        group_ids = list_field(body, "fileSystemSynchronizedGroups")
        if not group_ids:
            continue
        name = field(body, "name") or target_id
        excluded = {}
        for group_id in group_ids:
            group = groups.get(group_id)
            if group is None:
                continue
            for exception_id in list_field(group, "exceptions"):
                exception = exceptions.get(exception_id, "")
                if field(exception, "target") != target_id:
                    continue
                # Xcode keeps the base name from the comment and the path bare,
                # so read the list and strip the /* file */ decorations.
                raw = re.search(r"membershipExceptions = \((.*?)\);", exception, re.S)
                if not raw:
                    continue
                paths = [line.strip().rstrip(",") for line in raw.group(1).splitlines()
                         if line.strip()]
                excluded.setdefault(group_id, []).extend(
                    path.split(" /*")[0].strip().strip('"') for path in paths)
        out[name] = (group_ids, excluded)
    return out


def group_path(text, group_id):
    body = objects(text, "PBXFileSystemSynchronizedRootGroup").get(group_id, "")
    return field(body, "path")


def classify(name):
    suffix = os.path.splitext(name)[1].lower()
    if suffix in SOURCES:
        return "source"
    if suffix in HEADERS:
        return "header"
    return "resource"


def members(text, group_ids, excluded):
    """[(absolute path, relative path, kind)] for one target's groups."""
    found = []
    for group_id in group_ids:
        root = group_path(text, group_id)
        if not root:
            continue
        found.extend(walk(os.path.join(REPO, root), excluded.get(group_id, [])))
    return found


def skipped(skip, relative):
    return relative in skip or any(relative.startswith(prefix + "/") for prefix in skip)


def walk(base, excluded):
    """What Xcode sees in one synchronized folder, as (absolute, relative, kind)."""
    skip = {path.replace("\\", "/") for path in excluded}
    found = []
    for directory, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(name for name in dirnames
                             if name not in (".git", "build", "DerivedData"))
        parent = os.path.relpath(directory, base).replace("\\", "/")
        for name in list(dirnames):
            if os.path.splitext(name)[1].lower() not in OPAQUE:
                continue
            relative = name if parent == "." else f"{parent}/{name}"
            dirnames.remove(name)  # one item, not a directory to descend into
            if skipped(skip, relative):
                continue
            found.append((os.path.join(directory, name), relative, "resource"))
        for name in sorted(filenames):
            absolute = os.path.join(directory, name)
            relative = os.path.relpath(absolute, base).replace("\\", "/")
            if skipped(skip, relative):
                continue
            found.append((absolute, relative, classify(name)))
    return found


def collisions(entries, kind="resource"):
    """{base name: [relative paths]} for every base name shipped more than once.

    Only resources fail a build: their destination in the copy phase is the
    bundle root, so two `README.md` are one output with two commands. Two
    `krw.m` in different directories are two compiles with two object files, and
    Xcode has been building this target with exactly that pair for a year.
    """
    seen = {}
    for _, relative, entry_kind in entries:
        if entry_kind != kind:
            continue
        seen.setdefault(os.path.basename(relative), []).append(relative)
    return {name: paths for name, paths in seen.items() if len(paths) > 1}


def read_project(path=PROJECT):
    """The project as text with LF endings; the parser below anchors on LF."""
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return handle.read().replace("\r\n", "\n")


def check(text=None, project=PROJECT):
    """['target: ...'] for every resource base name the bundle would produce twice."""
    text = read_project(project) if text is None else text
    problems = []
    for target, (group_ids, excluded) in app_targets(text).items():
        entries = members(text, group_ids, excluded)
        for name, paths in sorted(collisions(entries).items()):
            problems.append(f"{target}: '{name}' would be shipped {len(paths)} times: "
                            + ", ".join(sorted(paths)))
        # The bundle root's Info.plist is the target's own processed one, so a
        # member of that name collides with a file Xcode produces rather than
        # with another member -- and the error names the output only.
        for _, relative, kind in entries:
            if kind == "resource" and os.path.basename(relative) == "Info.plist":
                problems.append(f"{target}: '{relative}' would be copied to the bundle "
                                "root, where the target's own processed Info.plist goes")
    return problems


def notes(text):
    """Duplicates that are not build errors, printed so they are not a surprise."""
    out = []
    for target, (group_ids, excluded) in app_targets(text).items():
        entries = members(text, group_ids, excluded)
        for kind in ("source", "header"):
            for name, paths in sorted(collisions(entries, kind).items()):
                out.append(f"{target}: {kind} '{name}' appears {len(paths)} times: "
                           + ", ".join(sorted(paths)))
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--list", action="store_true", help="print every member and its kind")
    parser.add_argument("--project", default=PROJECT)
    args = parser.parse_args(argv)

    text = read_project(args.project)

    targets = app_targets(text)
    if not targets:
        print("no synchronized target found; nothing to check")
        return 0

    if args.list:
        for target, (group_ids, excluded) in targets.items():
            print(f"{target}:")
            for _, relative, kind in members(text, group_ids, excluded):
                print(f"  {kind:<8} {relative}")
        return 0

    for target, (group_ids, excluded) in targets.items():
        entries = members(text, group_ids, excluded)
        resources = sum(1 for entry in entries if entry[2] == "resource")
        print(f"{target}: {len(entries)} member files, {resources} of them resources")
    problems = check(text)
    for problem in problems:
        print(f"  - {problem}")
    for note in notes(text):
        print(f"  note: {note}")
    if problems:
        print("\nthese would be one bundle output with two producers; exclude all but "
              "one in the project's membershipExceptions")
        return 1
    print("no bundle collisions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
