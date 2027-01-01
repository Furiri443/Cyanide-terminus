#!/usr/bin/env python3
"""Tests for tools/chain/bundle_collisions.py.

The failure this models is `error: Multiple commands produce
'.../Cyanide.app/Info.plist'`, which names the output and not the two inputs,
only happens on a machine with Xcode, and took the IPA build down when the
Terminus module brought a second Info.plist and a second README.md into a
synchronized folder.  So the tests are about the model, not the files: what
Xcode flattens into the bundle root, and what it copies whole.
"""

import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHAIN = os.path.join(REPO, "tools", "chain")
if CHAIN not in sys.path:
    sys.path.insert(0, CHAIN)

import bundle_collisions  # noqa: E402

GROUP_ID = "AAAAAAAAAAAAAAAAAAAAAAAA"
TARGET_ID = "BBBBBBBBBBBBBBBBBBBBBBBB"
EXCEPTION_ID = "CCCCCCCCCCCCCCCCCCCCCCCC"


def project_text(group="Cyanide", exceptions=(), target="Cyanide"):
    """A project with one synchronized target, as Xcode writes it."""
    out = ["/* Begin PBXFileSystemSynchronizedBuildFileExceptionSet section */"]
    if exceptions:
        out += [
            f'\t\t{EXCEPTION_ID} /* Exceptions for "{group}" folder in "{target}" '
            "target */ = {",
            "\t\t\tisa = PBXFileSystemSynchronizedBuildFileExceptionSet;",
            "\t\t\tmembershipExceptions = (",
        ]
        out += [f"\t\t\t\t{path}," for path in exceptions]
        out += [
            "\t\t\t);",
            f"\t\t\ttarget = {TARGET_ID} /* {target} */;",
            "\t\t};",
        ]
    out.append("/* End PBXFileSystemSynchronizedBuildFileExceptionSet section */")
    out.append("")
    out.append("/* Begin PBXFileSystemSynchronizedRootGroup section */")
    out.append(f"\t\t{GROUP_ID} /* {group} */ = {{")
    out.append("\t\t\tisa = PBXFileSystemSynchronizedRootGroup;")
    if exceptions:
        out.append("\t\t\texceptions = (")
        out.append(f"\t\t\t\t{EXCEPTION_ID} /* Exceptions for \"{group}\" folder in "
                   f"\"{target}\" target */,")
        out.append("\t\t\t);")
    out.append(f"\t\t\tpath = {group};")
    out.append('\t\t\tsourceTree = "<group>";')
    out.append("\t\t};")
    out.append("/* End PBXFileSystemSynchronizedRootGroup section */")
    out.append("")
    out.append("/* Begin PBXNativeTarget section */")
    out.append(f"\t\t{TARGET_ID} /* {target} */ = {{")
    out.append("\t\t\tisa = PBXNativeTarget;")
    out.append("\t\t\tfileSystemSynchronizedGroups = (")
    out.append(f"\t\t\t\t{GROUP_ID} /* {group} */,")
    out.append("\t\t\t);")
    out.append(f"\t\t\tname = {target};")
    out.append("\t\t};")
    out.append("/* End PBXNativeTarget section */")
    out.append("")
    return "\n".join(out)


class Profile:
    """A temporary tree that stands in for the app folder."""

    def __init__(self, test, files, group="Cyanide"):
        self.directory = tempfile.TemporaryDirectory()
        test.addCleanup(self.directory.cleanup)
        self.root = os.path.join(self.directory.name, group)
        for relative in files:
            path = os.path.join(self.root, *relative.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("x")
        self.patch = mock.patch.object(bundle_collisions, "REPO", self.directory.name)
        self.patch.start()
        test.addCleanup(self.patch.stop)


class CollisionTests(unittest.TestCase):
    def check(self, files, exceptions=()):
        Profile(self, files)
        return bundle_collisions.check(project_text(exceptions=exceptions))

    def test_two_resources_with_one_base_name_collide(self):
        problems = self.check(["a/README.md", "b/README.md"])
        self.assertEqual(1, len(problems), problems)
        self.assertIn("'README.md' would be shipped 2 times", problems[0])
        self.assertIn("a/README.md, b/README.md", problems[0])

    def test_a_second_readme_in_a_subfolder_is_enough_to_collide(self):
        # The shipped shape: tweaks/experimental/README.md already existed, so
        # kexploit/Terminus/README.md is the second one and the app has no place
        # to put either.
        self.assertEqual([], self.check(["tweaks/experimental/README.md"]))
        self.assertEqual(1, len(self.check(["tweaks/experimental/README.md",
                                           "kexploit/Terminus/README.md"])))

    def test_an_info_plist_member_collides_with_the_processed_one(self):
        problems = self.check(["kexploit/Terminus/Info.plist"])
        self.assertEqual(1, len(problems), problems)
        self.assertIn("kexploit/Terminus/Info.plist", problems[0])
        self.assertIn("processed Info.plist", problems[0])

    def test_the_app_own_info_plist_is_excluded_not_copied(self):
        # The real project carries `Info.plist` in membershipExceptions for
        # exactly this reason, so that shape must be clean.
        self.assertEqual([], self.check(["Info.plist"], exceptions=["Info.plist"]))
        self.assertEqual(1, len(self.check(["Info.plist"])))

    def test_asset_catalogs_and_localizations_are_opaque(self):
        # Xcode copies a .xcassets or a .lproj as one item; the fourteen
        # InfoPlist.strings it contains never meet in the bundle root.
        files = [
            "Assets.xcassets/Contents.json",
            "Assets.xcassets/AppIcon.appiconset/Contents.json",
            "Assets.xcassets/AccentColor.colorset/Contents.json",
            "ar.lproj/InfoPlist.strings",
            "de.lproj/InfoPlist.strings",
            "Base.lproj/Main.storyboard",
            "de.lproj/Main.storyboard",
        ]
        self.assertEqual([], self.check(files))

    def test_two_asset_catalogs_in_different_folders_still_collide(self):
        # Being opaque means the *contents* are one item, not that the item is
        # invisible: two folders with the same name are still two outputs.
        problems = self.check(["A/Assets.xcassets/Contents.json",
                               "B/Assets.xcassets/Contents.json"])
        self.assertEqual(1, len(problems), problems)
        self.assertIn("'Assets.xcassets'", problems[0])

    def test_an_excluded_folder_takes_its_contents_with_it(self):
        self.assertEqual([], self.check(["vendor/README.md", "other/README.md"],
                                        exceptions=['"vendor"']))
        self.assertEqual(1, len(self.check(["vendor/README.md", "other/README.md"])))

    def test_an_excluded_file_is_the_one_that_ships(self):
        self.assertEqual([], self.check(["a/README.md", "b/README.md"],
                                        exceptions=["b/README.md"]))

    def test_duplicate_sources_are_a_note_not_a_problem(self):
        # kexploit/krw.m and terminus/sources/krw/krw.m have built together for
        # a year: two sources are two compiles, and two object files.
        files = ["kexploit/krw.m", "terminus/sources/krw/krw.m",
                 "kexploit/krw.h", "terminus/sources/krw/krw.h"]
        self.assertEqual([], self.check(files))
        notes = bundle_collisions.notes(project_text())
        self.assertTrue(any("source 'krw.m'" in note for note in notes), notes)

    def test_headers_never_ship(self):
        self.assertEqual([], self.check(["a/notes.h", "b/notes.h"]))

    def test_a_target_without_a_synchronized_group_is_ignored(self):
        # Only synchronized folders have this failure mode; a target that lists
        # its files explicitly has them checked by Xcode at the point of use.
        text = project_text().replace("fileSystemSynchronizedGroups = (\n"
                                      f"\t\t\t\t{GROUP_ID} /* Cyanide */,\n\t\t\t);",
                                      "fileSystemSynchronizedGroups = (\n\t\t\t);")
        self.assertEqual({}, bundle_collisions.app_targets(text))
        self.assertEqual([], bundle_collisions.check(text))


class ParseTests(unittest.TestCase):
    def test_ids_carry_their_comment_out_of_a_list(self):
        self.assertEqual([GROUP_ID],
                         bundle_collisions.list_field(f"\t\t\tfileSystemSynchronizedGroups = ("
                                                      f"\n\t\t\t\t{GROUP_ID} /* Cyanide */,\n"
                                                      "\t\t\t);", "fileSystemSynchronizedGroups"))

    def test_crlf_project_parses(self):
        text = project_text().replace("\n", "\r\n")
        Profile(self, ["a/x.txt"])
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, "project.pbxproj")
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        parsed = bundle_collisions.read_project(path)
        self.assertEqual(["Cyanide"], list(bundle_collisions.app_targets(parsed)))
        self.assertEqual([], bundle_collisions.check(parsed))


class RealProjectTests(unittest.TestCase):
    def test_the_shipped_project_has_no_collisions(self):
        problems = bundle_collisions.check()
        self.assertEqual([], problems, "\n".join(problems))

    def test_the_terminus_module_files_are_excluded_from_the_app(self):
        # The regression: the module needs its own Info.plist and README, and the
        # app copies every member of the synchronized folder into its root.  The
        # plist the Terminus target builds against is read by path, so nothing in
        # the app needs either file.
        text = bundle_collisions.read_project()
        targets = bundle_collisions.app_targets(text)
        self.assertIn("Cyanide", targets)
        group_ids, excluded = targets["Cyanide"]
        paths = {path for paths in excluded.values() for path in paths}
        self.assertIn("kexploit/Terminus/Info.plist", paths)
        self.assertIn("kexploit/Terminus/README.md", paths)
        self.assertIn("Info.plist", paths)

    def test_the_real_walk_sees_the_app(self):
        text = bundle_collisions.read_project()
        group_ids, excluded = bundle_collisions.app_targets(text)["Cyanide"]
        entries = bundle_collisions.members(text, group_ids, excluded)
        names = {relative for _, relative, _ in entries}
        self.assertIn("AppDelegate.m", names)
        # The ANE templates are resources and ship; the asset catalog ships as
        # one item rather than as its Contents.json files.
        self.assertIn("terminus/resources/read_h12_template.hwx", names)
        self.assertIn("Assets.xcassets", names)
        self.assertFalse(any("/Assets.xcassets/" in name for name in names), names)
        self.assertNotIn("kexploit/Terminus/Info.plist", names)
        self.assertNotIn("kexploit/Terminus/README.md", names)


if __name__ == "__main__":
    unittest.main()
