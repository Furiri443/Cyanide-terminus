#!/usr/bin/env python3
"""Add the `Terminus` framework target to Dopamine's Xcode project.

`Dopamine.app/Frameworks/Terminus.framework` is the `EXPLOIT_TYPE_KERNEL` stage of
the SPTM chain: Termius's krw core, the chain seam, and the kernelcache staging
that makes the framework usable inside Dopamine at all. It cannot live in the
Dopamine repository, because the sources it compiles are the Cyanide tree's, so
the target references them where they are: `$(SRCROOT)/../../Cyanide-terminus/...`.
A checkout with only the Dopamine repository cannot build the target, which is
exactly the point -- a second copy of those sources would drift away from the
real ones within a week.

The target is added by this script rather than by hand because the project file
is 200 KB of 40-character identifiers and a hand edit that drops one reference
produces a project that opens and then fails to link, which is far more
expensive than a script that can be re-run.

    python tools/chain/gen_terminus_target.py            # dry run, prints a diff
    python tools/chain/gen_terminus_target.py --write    # edits project.pbxproj
    python tools/chain/gen_terminus_target.py --check     # exit 1 if not added
    python tools/chain/gen_terminus_target.py --validate  # structure check only

The source list is derived from the directories it builds, not typed here:

    Cyanide/kexploit/terminus_dopamine.c        the seam
    Cyanide/kexploit/terminus_chain_backend.m   krw behind the seam
    Cyanide/terminus/sources/krw/*.m            the carrier (minus duo_*)
    Cyanide/terminus/sources/kaslr/*.c          KASLR / layout
    Cyanide/terminus/third_party/libgrabkernel2/src/*.m
    Cyanide/terminus/resources/*.hwx            the ANE templates

`duo_milestone.m` and `duo_worker_io.m` are excluded on purpose: they are the
SpringBoard target session and the socket worker Cyanide's app hosts, they are
the only files in the core that reach for `terminus_backend_*`, and the chain
needs kernel read/write only.
"""

import argparse
import difflib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CYANIDE = os.path.dirname(os.path.dirname(HERE))

DOPAMINE = os.path.join(os.path.dirname(CYANIDE), "Dopamine")
PROJECT = os.path.join(DOPAMINE, "Application", "Dopamine.xcodeproj", "project.pbxproj")
SRCROOT = os.path.dirname(os.path.dirname(PROJECT))

# Everything below is relative to SRCROOT (Dopamine/Application), because that
# is what a pbxproj path with sourceTree = SOURCE_ROOT means.
TARGET_NAME = "Terminus"
BUNDLE_ID = "com.opa334.Terminus"
DISPLAY_NAME = "Termius"
PLIST = "../../Cyanide-terminus/Cyanide/kexploit/Terminus/Info.plist"
# A target setting overrides the project's, so the project's
#   HEADER_SEARCH_PATHS = "$(SRCROOT)/../BaseBin/.include"
# -- which is how every other target here finds <libjailbreak/*.h> -- only
# survives if this list starts with $(inherited). Without it the target compiles
# Termius's sources and then cannot find a single libjailbreak header.
HEADER_SEARCH_PATHS = (
    "../../Cyanide-terminus/Cyanide/terminus/sources/kaslr",
    "../../Cyanide-terminus/Cyanide/terminus/third_party/libgrabkernel2/include",
)

SEAM = "Cyanide/kexploit/terminus_dopamine.c"
BACKEND = "Cyanide/kexploit/terminus_chain_backend.m"
BACKEND_HEADER = "Cyanide/kexploit/terminus_chain_backend.h"
KRW_DIR = "Cyanide/terminus/sources/krw"
KASLR_DIR = "Cyanide/terminus/sources/kaslr"
GRABKERNEL_DIR = "Cyanide/terminus/third_party/libgrabkernel2/src"
RESOURCE_DIR = "Cyanide/terminus/resources"

# The Duo SpringBoard session and its worker are the app's, not the chain's.
EXCLUDED_SOURCES = {"duo_milestone.m", "duo_worker_io.m"}


def rel(path):
    """A repo-relative Cyanide path as the pbxproj has to spell it."""
    return "../../Cyanide-terminus/" + path


def listing(directory, suffixes):
    path = os.path.join(CYANIDE, directory)
    if not os.path.isdir(path):
        raise SystemExit(f"missing directory: {path}")
    names = sorted(name for name in os.listdir(path) if name.endswith(suffixes))
    return [f"{directory}/{name}" for name in names if name not in EXCLUDED_SOURCES]


def sources():
    """Every translation unit the framework compiles, in a stable order."""
    return ([SEAM, BACKEND]
            + listing(KRW_DIR, (".m",))
            + listing(KASLR_DIR, (".c",))
            + listing(GRABKERNEL_DIR, (".m",)))


def resources():
    return listing(RESOURCE_DIR, (".hwx",))


FILE_TYPES = {
    ".c": "sourcecode.c.c",
    ".m": "sourcecode.c.objc",
    ".h": "sourcecode.c.h",
    ".hwx": "file",
    ".plist": "text.plist.xml",
}


def file_type(path):
    return FILE_TYPES.get(os.path.splitext(path)[1], "file")


class Ids:
    """Deterministic 24-hex object ids in a range nothing else in the file uses.

    The counter starts at 0x100 so the hand-written ids at the top of this file
    (B000..B00C) can never collide with a generated one.
    """

    def __init__(self, prefix="5B7AC000000000000000B", start=0x100):
        self.prefix = prefix
        self.next = start
        self.issued = []

    def __call__(self):
        value = f"{self.prefix}{self.next:03X}"
        self.next += 1
        self.issued.append(value)
        return value


PRODUCT_ID = "5B7AC000000000000000B000"
GROUP_ID = "5B7AC000000000000000B001"
SOURCES_PHASE_ID = "5B7AC000000000000000B002"
RESOURCES_PHASE_ID = "5B7AC000000000000000B003"
FRAMEWORKS_PHASE_ID = "5B7AC000000000000000B004"
TARGET_ID = "5B7AC000000000000000B005"
CONFIG_LIST_ID = "5B7AC000000000000000B006"
DEBUG_ID = "5B7AC000000000000000B007"
RELEASE_ID = "5B7AC000000000000000B008"
DEPENDENCY_ID = "5B7AC000000000000000B009"
PROXY_ID = "5B7AC000000000000000B00A"
EMBED_BUILD_FILE_ID = "5B7AC000000000000000B00B"
LIBJAILBREAK_BUILD_FILE_ID = "5B7AC000000000000000B00C"
SCRIPT_PHASE_ID = "5B7AC000000000000000B00D"

# `libjailbreak.dylib` is built with a load command of its own:
#
#     LC_ID_DYLIB  @loader_path/libjailbreak.dylib
#
# so anything that links it inherits that string. For a framework that is wrong:
# `@loader_path` is `Dopamine.app/Frameworks/Terminus.framework`, and no dylib
# lives there. The app keeps its copy at `Dopamine.app/libjailbreak.dylib`, so
# the name has to be rewritten to reach it -- which every other framework target
# in this project does with this exact phase, and which Terminus was missing,
# producing on device:
#
#     Library not loaded: @loader_path/libjailbreak.dylib
#     Reason: tried: '.../Terminus.framework/libjailbreak.dylib' (no such file)
LINK_PATCH = (
    'install_name_tool -change \\"@loader_path/libjailbreak.dylib\\" '
    '\\"@executable_path/libjailbreak.dylib\\" '
    '\\"$BUILT_PRODUCTS_DIR/$EXECUTABLE_PATH\\"'
)


def script_phase():
    """The load-path rewrite, as the sibling frameworks declare it."""
    return (f"\t\t{SCRIPT_PHASE_ID} /* ShellScript */ = {{\n"
            "\t\t\tisa = PBXShellScriptBuildPhase;\n"
            "\t\t\talwaysOutOfDate = 1;\n"
            "\t\t\tbuildActionMask = 2147483647;\n"
            "\t\t\tfiles = (\n"
            "\t\t\t);\n"
            "\t\t\tinputFileListPaths = (\n"
            "\t\t\t);\n"
            "\t\t\tinputPaths = (\n"
            "\t\t\t);\n"
            "\t\t\toutputFileListPaths = (\n"
            "\t\t\t);\n"
            "\t\t\toutputPaths = (\n"
            "\t\t\t);\n"
            "\t\t\trunOnlyForDeploymentPostprocessing = 0;\n"
            "\t\t\tshellPath = /bin/sh;\n"
            f'\t\t\tshellScript = "{LINK_PATCH}\\n";\n'
            "\t\t};\n")


def build_settings(configuration):
    identifier = DEBUG_ID if configuration == "Debug" else RELEASE_ID
    return f"""\t\t{identifier} /* {configuration} */ = {{
\t\t\tisa = XCBuildConfiguration;
\t\t\tbuildSettings = {{
\t\t\t\tCLANG_ENABLE_MODULES = YES;
\t\t\t\tCLANG_ENABLE_OBJC_ARC = YES;
\t\t\t\tCODE_SIGN_STYLE = Automatic;
\t\t\t\tCURRENT_PROJECT_VERSION = 1;
\t\t\t\tDEFINES_MODULE = YES;
\t\t\t\tDEVELOPMENT_TEAM = "";
\t\t\t\tDYLIB_COMPATIBILITY_VERSION = 1;
\t\t\t\tDYLIB_CURRENT_VERSION = 1;
\t\t\t\tDYLIB_INSTALL_NAME_BASE = "@rpath";
\t\t\t\tENABLE_USER_SCRIPT_SANDBOXING = NO;
\t\t\t\tGENERATE_INFOPLIST_FILE = YES;
\t\t\t\tHEADER_SEARCH_PATHS = (
\t\t\t\t\t"$(inherited)",
\t\t\t\t\t"$(SRCROOT)/{HEADER_SEARCH_PATHS[0]}",
\t\t\t\t\t"$(SRCROOT)/{HEADER_SEARCH_PATHS[1]}",
\t\t\t\t);
\t\t\t\tINFOPLIST_FILE = "$(SRCROOT)/{PLIST}";
\t\t\t\tINFOPLIST_KEY_CFBundleDisplayName = {DISPLAY_NAME};
\t\t\t\tINSTALL_PATH = "$(LOCAL_LIBRARY_DIR)/Frameworks";
\t\t\t\tIPHONEOS_DEPLOYMENT_TARGET = 15.0;
\t\t\t\tLD_RUNPATH_SEARCH_PATHS = (
\t\t\t\t\t"$(inherited)",
\t\t\t\t\t"@executable_path/Frameworks",
\t\t\t\t\t"@loader_path/Frameworks",
\t\t\t\t);
\t\t\t\tMARKETING_VERSION = 1.0;
\t\t\t\tMODULE_VERIFIER_SUPPORTED_LANGUAGES = "objective-c objective-c++";
\t\t\t\tPRODUCT_BUNDLE_IDENTIFIER = {BUNDLE_ID};
\t\t\t\tPRODUCT_NAME = "$(TARGET_NAME)";
\t\t\t\tSKIP_INSTALL = YES;
\t\t\t\tTARGETED_DEVICE_FAMILY = "1,2";
\t\t\t\tVERSIONING_SYSTEM = "apple-generic";
\t\t\t\tVERSION_INFO_PREFIX = "";
\t\t\t}};
\t\t\tname = {configuration};
\t\t}};
"""


def snippet():
    """Every block the target needs, keyed by the section it belongs in."""
    ids = Ids()
    compile_units = sources()
    resource_paths = resources()

    file_refs = {path: ids() for path in compile_units + resource_paths}
    backend_header_ref = ids()
    product_ref = PRODUCT_ID
    group_ref = GROUP_ID

    source_build_files = {path: ids() for path in compile_units}
    resource_build_files = {path: ids() for path in resource_paths}

    build_file_lines = []
    for path, build_id in source_build_files.items():
        name = os.path.basename(path)
        build_file_lines.append(
            f"\t\t{build_id} /* {name} in Sources */ = {{isa = PBXBuildFile; "
            f"fileRef = {file_refs[path]} /* {name} */; }};\n")
    for path, build_id in resource_build_files.items():
        name = os.path.basename(path)
        build_file_lines.append(
            f"\t\t{build_id} /* {name} in Resources */ = {{isa = PBXBuildFile; "
            f"fileRef = {file_refs[path]} /* {name} */; }};\n")
    build_file_lines.append(
        f"\t\t{EMBED_BUILD_FILE_ID} /* {TARGET_NAME}.framework in Embed Frameworks */ = "
        f"{{isa = PBXBuildFile; fileRef = {product_ref} /* {TARGET_NAME}.framework */; "
        f"settings = {{ATTRIBUTES = (CodeSignOnCopy, RemoveHeadersOnCopy, ); }}; }};\n")
    build_file_lines.append(
        f"\t\t{LIBJAILBREAK_BUILD_FILE_ID} /* libjailbreak.dylib in Frameworks */ = "
        f"{{isa = PBXBuildFile; fileRef = 8C3B2E03301BC1F400C979A6 /* libjailbreak.dylib */; "
        f"platformFilter = ios; }};\n")

    reference_lines = []
    for path in compile_units + resource_paths:
        name = os.path.basename(path)
        reference_lines.append(
            f"\t\t{file_refs[path]} /* {name} */ = {{isa = PBXFileReference; "
            f"lastKnownFileType = {file_type(path)}; name = {name}; "
            f"path = {rel(path)}; sourceTree = SOURCE_ROOT; }};\n")
    header_name = os.path.basename(BACKEND_HEADER)
    reference_lines.append(
        f"\t\t{backend_header_ref} /* {header_name} */ = {{isa = PBXFileReference; "
        f"lastKnownFileType = sourcecode.c.h; name = {header_name}; "
        f"path = {rel(BACKEND_HEADER)}; sourceTree = SOURCE_ROOT; }};\n")
    reference_lines.append(
        f"\t\t{product_ref} /* {TARGET_NAME}.framework */ = {{isa = PBXFileReference; "
        f"explicitFileType = wrapper.framework; includeInIndex = 0; "
        f"path = {TARGET_NAME}.framework; sourceTree = BUILT_PRODUCTS_DIR; }};\n")

    group_children = [product_ref, backend_header_ref] + [file_refs[p] for p in compile_units
                                                         + resource_paths]
    group_lines = [f"\t\t{group_ref} /* {TARGET_NAME} */ = {{\n", "\t\t\tisa = PBXGroup;\n",
                   "\t\t\tchildren = (\n"]
    group_lines += [f"\t\t\t\t{child},\n" for child in group_children]
    group_lines += ["\t\t\t);\n", f"\t\t\tname = {TARGET_NAME};\n", "\t\t\tsourceTree = \"<group>\";\n",
                    "\t\t};\n"]

    source_phase = (f"\t\t{SOURCES_PHASE_ID} /* Sources */ = {{\n"
                    "\t\t\tisa = PBXSourcesBuildPhase;\n"
                    "\t\t\tbuildActionMask = 2147483647;\n"
                    "\t\t\tfiles = (\n")
    source_phase += "".join(f"\t\t\t\t{source_build_files[p]} /* {os.path.basename(p)} */,\n"
                            for p in compile_units)
    source_phase += "\t\t\t);\n\t\t\trunOnlyForDeploymentPostprocessing = 0;\n\t\t};\n"

    resource_phase = (f"\t\t{RESOURCES_PHASE_ID} /* Resources */ = {{\n"
                      "\t\t\tisa = PBXResourcesBuildPhase;\n"
                      "\t\t\tbuildActionMask = 2147483647;\n"
                      "\t\t\tfiles = (\n")
    resource_phase += "".join(f"\t\t\t\t{resource_build_files[p]} /* {os.path.basename(p)} */,\n"
                              for p in resource_paths)
    resource_phase += "\t\t\t);\n\t\t\trunOnlyForDeploymentPostprocessing = 0;\n\t\t};\n"

    frameworks_phase = (f"\t\t{FRAMEWORKS_PHASE_ID} /* Frameworks */ = {{\n"
                        "\t\t\tisa = PBXFrameworksBuildPhase;\n"
                        "\t\t\tbuildActionMask = 2147483647;\n"
                        "\t\t\tfiles = (\n"
                        f"\t\t\t\t{LIBJAILBREAK_BUILD_FILE_ID} /* libjailbreak.dylib in Frameworks */,\n"
                        "\t\t\t);\n\t\t\trunOnlyForDeploymentPostprocessing = 0;\n\t\t};\n")

    target = f"""\t\t{TARGET_ID} /* {TARGET_NAME} */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = {CONFIG_LIST_ID} /* Build configuration list for PBXNativeTarget "{TARGET_NAME}" */;
			buildPhases = (
				{SOURCES_PHASE_ID} /* Sources */,
				{FRAMEWORKS_PHASE_ID} /* Frameworks */,
				{RESOURCES_PHASE_ID} /* Resources */,
				{SCRIPT_PHASE_ID} /* ShellScript */,
			);
			buildRules = (
			);
			dependencies = (
			);
			name = {TARGET_NAME};
			productName = {TARGET_NAME};
			productReference = {product_ref} /* {TARGET_NAME}.framework */;
			productType = "com.apple.product-type.framework";
		}};
"""
    dependency = (f"\t\t{DEPENDENCY_ID} /* PBXTargetDependency */ = {{\n"
                  "\t\t\tisa = PBXTargetDependency;\n"
                  f"\t\t\ttarget = {TARGET_ID} /* {TARGET_NAME} */;\n"
                  f"\t\t\ttargetProxy = {PROXY_ID} /* PBXContainerItemProxy */;\n\t\t}};\n")
    proxy = (f"\t\t{PROXY_ID} /* PBXContainerItemProxy */ = {{\n"
             "\t\t\tisa = PBXContainerItemProxy;\n"
             "\t\t\tcontainerPortal = 8C71980D2ABF0E82003C6658 /* Project object */;\n"
             "\t\t\tproxyType = 1;\n"
             "\t\t\tremoteGlobalIDString = "
             f"{TARGET_ID};\n\t\t\tremoteInfo = {TARGET_NAME};\n\t\t}};\n")
    config_list = (f"\t\t{CONFIG_LIST_ID} /* Build configuration list for PBXNativeTarget "
                   f"\"{TARGET_NAME}\" */ = {{\n"
                   "\t\t\tisa = XCConfigurationList;\n"
                   "\t\t\tbuildConfigurations = (\n"
                   f"\t\t\t\t{DEBUG_ID} /* Debug */,\n\t\t\t\t{RELEASE_ID} /* Release */,\n"
                   "\t\t\t);\n\t\t\tdefaultConfigurationIsVisible = 0;\n"
                   "\t\t\tdefaultConfigurationName = Release;\n\t\t};\n")

    return {
        "build_files": "".join(build_file_lines),
        "file_references": "".join(reference_lines),
        "group": "".join(group_lines),
        "sources_phase": source_phase,
        "resources_phase": resource_phase,
        "frameworks_phase": frameworks_phase,
        "script_phase": script_phase(),
        "target": target,
        "dependency": dependency,
        "proxy": proxy,
        "config_list": config_list,
        "configurations": build_settings("Debug") + build_settings("Release"),
        "compile_units": compile_units,
        "resources": resource_paths,
    }


ANCHORS = {
    "build_files": "/* Begin PBXBuildFile section */\n",
    "file_references": "/* Begin PBXFileReference section */\n",
    "group": "/* Begin PBXGroup section */\n",
    "sources_phase": "/* Begin PBXSourcesBuildPhase section */\n",
    "resources_phase": "/* Begin PBXResourcesBuildPhase section */\n",
    "frameworks_phase": "/* Begin PBXFrameworksBuildPhase section */\n",
    "script_phase": "/* Begin PBXShellScriptBuildPhase section */\n",
    "target": "/* Begin PBXNativeTarget section */\n",
    "dependency": "/* Begin PBXTargetDependency section */\n",
    "proxy": "/* Begin PBXContainerItemProxy section */\n",
    "config_list": "/* Begin XCConfigurationList section */\n",
    "configurations": "/* Begin XCBuildConfiguration section */\n",
}

# Where a child has to be appended inside an existing list.
LIST_ANCHORS = {
    "main_group": ("\t\t\t\t8C7198162ABF0E82003C6658 /* Products */,\n",
                   "\t\t\t\t{GROUP_ID} /* {TARGET_NAME} */,\n"),
    "products": ("\t\t\t\t5B7AC000000000000000A014 /* SPTMBypass.framework */,\n",
                 "\t\t\t\t{PRODUCT_ID} /* {TARGET_NAME}.framework */,\n"),
    "embed": ("\t\t\t\t5B7AC000000000000000A006 /* SPTMBypass.framework in Embed Frameworks */,\n",
              "\t\t\t\t{EMBED_BUILD_FILE_ID} /* {TARGET_NAME}.framework in Embed Frameworks */,\n"),
    "project_targets": ("\t\t\t\t5B7AC000000000000000A030 /* SPTMBypass */,\n",
                        "\t\t\t\t{TARGET_ID} /* {TARGET_NAME} */,\n"),
    "app_dependencies": ("\t\t\t\t5B7AC000000000000000A050 /* PBXTargetDependency */,\n",
                         "\t\t\t\t{DEPENDENCY_ID} /* PBXTargetDependency */,\n"),
}


def apply(original):
    """Insert every block after its anchor line, anchored on unique markers."""
    parts = snippet()
    out = original
    for key, anchor in ANCHORS.items():
        body = parts[key]
        if not body.strip():
            continue
        if out.count(anchor) != 1:
            raise SystemExit(f"anchor for {key} appears {out.count(anchor)} times: {anchor!r}")
        out = out.replace(anchor, anchor + body)
    for key, (anchor, addition) in LIST_ANCHORS.items():
        if out.count(anchor) != 1:
            raise SystemExit(f"list anchor for {key} appears {out.count(anchor)} times")
        out = out.replace(anchor, anchor + addition.format(
            GROUP_ID=GROUP_ID, PRODUCT_ID=PRODUCT_ID, TARGET_NAME=TARGET_NAME,
            EMBED_BUILD_FILE_ID=EMBED_BUILD_FILE_ID, TARGET_ID=TARGET_ID,
            DEPENDENCY_ID=DEPENDENCY_ID))
    return out


def already_added(original):
    return f"/* {TARGET_NAME} */ = {{\n\t\t\tisa = PBXNativeTarget;" in original


def with_script_phase(original):
    """Add the load-path rewrite to a project whose target predates it.

    The target was first generated with Sources, Frameworks and Resources only,
    which links libjailbreak.dylib and never rewrites the inherited
    `@loader_path` name. This is the repair, and it is applied by id so running
    it twice is a no-op rather than a duplicate object.
    """
    if SCRIPT_PHASE_ID in original:
        return original
    section = ANCHORS["script_phase"]
    if original.count(section) != 1:
        raise SystemExit("the project has no single PBXShellScriptBuildPhase section")
    out = original.replace(section, section + script_phase())
    listing_anchor = f"\t\t\t\t{RESOURCES_PHASE_ID} /* Resources */,\n"
    if out.count(listing_anchor) != 1:
        raise SystemExit("cannot find the target's buildPhases list")
    return out.replace(listing_anchor,
                       listing_anchor + f"\t\t\t\t{SCRIPT_PHASE_ID} /* ShellScript */,\n")


def validate(text):
    """Structural checks: ids defined exactly once, references resolvable, braces."""
    problems = []

    # A definition is an object at the start of a line followed by `= {`; a mere
    # mention of an id (a list member, a reference) is not one, and treating it
    # as one would hide every dangling reference in the file.
    definitions = re.findall(r"^\t\t([0-9A-F]{24}) (?:/\*[^\n]*\*/ )?= \{", text, re.MULTILINE)
    seen = set()
    for identifier in definitions:
        if identifier in seen:
            problems.append(f"duplicate object id {identifier}")
        seen.add(identifier)

    for match in re.finditer(r"\b([0-9A-F]{24})\b", text):
        identifier = match.group(1)
        if identifier not in seen:
            problems.append(f"reference to undefined object {identifier}")

    depth = 0
    for index, character in enumerate(text):
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth < 0:
                problems.append(f"unbalanced '}}' at offset {index}")
                depth = 0
    if depth != 0:
        problems.append(f"unbalanced braces: {depth} unclosed")

    if text.count("/* Begin ") != text.count("/* End "):
        problems.append("section begin/end markers do not match")

    return sorted(set(problems))


def read_project(path):
    """Read the project as LF text plus the line ending it used.

    Xcode writes CRLF on some machines; the anchors below are written with LF,
    so the text is normalised for editing and converted back on the way out.
    Anything else would turn a 400-line addition into a 200 KB diff.
    """
    with open(path, "rb") as handle:
        raw = handle.read()
    crlf = raw.count(b"\r\n") > 0
    text = raw.decode("utf-8").replace("\r\n", "\n")
    return text, crlf


def write_project(path, text, crlf):
    if crlf:
        text = text.replace("\n", "\r\n")
    with open(path, "wb") as handle:
        handle.write(text.encode("utf-8"))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="edit the project file")
    parser.add_argument("--check", action="store_true",
                        help="exit 1 when the target is not in the project")
    parser.add_argument("--validate", action="store_true",
                        help="only check the project's structure")
    parser.add_argument("--project", default=PROJECT)
    args = parser.parse_args(argv)

    if not os.path.exists(args.project):
        # The Dopamine tree is a sibling checkout, not a submodule: a clone of
        # this repository alone has no project to edit, and that is not a
        # failure -- nothing can drift if the file is not here.
        message = f"no project at {args.project}; nothing to check"
        print(message)
        return 0 if args.check else 1

    original, crlf = read_project(args.project)

    problems = validate(original)
    if problems:
        print("the project is already inconsistent:", *problems, sep="\n  ")
        return 1

    parts = snippet()
    print(f"{TARGET_NAME}.framework: {len(parts['compile_units'])} compile units, "
          f"{len(parts['resources'])} resources")
    for path in parts["compile_units"]:
        print(f"  build {path}")
    for path in parts["resources"]:
        print(f"  copy  {path}")

    if args.validate:
        print("\nstructure OK")
        return 0

    if already_added(original):
        if SCRIPT_PHASE_ID in original:
            print("\nthe target is already in the project")
            return 0
        print("\nthe target is in the project but does not rewrite libjailbreak's load path")
        if args.check:
            print("run with --write to add the script phase")
            return 1
        updated = with_script_phase(original)
        problems = validate(updated)
        if problems:
            print("\nrefusing to write, the result does not validate:", *problems, sep="\n  ")
            return 1
        if args.write:
            write_project(args.project, updated, crlf)
            print(f"added the load-path phase and wrote {args.project}")
            return 0
        diff = difflib.unified_diff(original.splitlines(True), updated.splitlines(True),
                                    "project.pbxproj", "project.pbxproj (with the phase)")
        sys.stdout.writelines(diff)
        print("\n(dry run; pass --write to apply)")
        return 0

    if args.check:
        print("\nthe target is missing from the project; run with --write")
        return 1

    updated = apply(original)
    problems = validate(updated)
    if problems:
        print("\nrefusing to write, the result does not validate:", *problems, sep="\n  ")
        return 1

    if args.write:
        write_project(args.project, updated, crlf)
        print(f"\nwrote {args.project}")
        return 0

    diff = difflib.unified_diff(original.splitlines(True), updated.splitlines(True),
                               "project.pbxproj", "project.pbxproj (with Terminus)")
    sys.stdout.writelines(diff)
    print("\n(dry run; pass --write to apply)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
