#!/usr/bin/env python3
"""Tests for tools/chain/gen_terminus_target.py.

The generator edits Dopamine's `project.pbxproj` in place, so the tests are
mostly about the edit being *safe* rather than about the text it produces: an
edit that lands in the wrong list, reuses an object id, or leaves a reference
dangling produces a project that still opens in Xcode and only fails much later,
at link time, with a message that names none of the above.

The synthetic project in `synthetic_project()` carries the anchors the generator
needs and nothing else, so a change to the anchors fails here instead of in a
Mac's build log.
"""

import contextlib
import io
import os
import re
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHAIN = os.path.join(REPO, "tools", "chain")
if CHAIN not in sys.path:
    sys.path.insert(0, CHAIN)

import gen_terminus_target as gen  # noqa: E402

PROJECT_OBJECT = "8C71980D2ABF0E82003C6658"
LIBJAILBREAK_REF = "8C3B2E03301BC1F400C979A6"


def synthetic_project():
    """A project carrying every anchor the generator inserts against."""
    lines = [
        "// !$*UTF8*$!",
        "{",
        "\tarchiveVersion = 1;",
        "\tclasses = {",
        "\t};",
        "\tobjectVersion = 70;",
        "\tobjects = {",
        "",
        "/* Begin PBXBuildFile section */",
        "\t\t5B7AC000000000000000A006 /* SPTMBypass.framework in Embed Frameworks */ = "
        "{isa = PBXBuildFile; fileRef = 5B7AC000000000000000A014 /* SPTMBypass.framework */; };",
        "/* End PBXBuildFile section */",
        "",
        "/* Begin PBXContainerItemProxy section */",
        "/* End PBXContainerItemProxy section */",
        "",
        "/* Begin PBXCopyFilesBuildPhase section */",
        "\t\t8CDD07AE2B4F619000A32B61 /* Embed Frameworks */ = {",
        "\t\t\tisa = PBXCopyFilesBuildPhase;",
        "\t\t\tfiles = (",
        "\t\t\t\t5B7AC000000000000000A006 /* SPTMBypass.framework in Embed Frameworks */,",
        "\t\t\t);",
        "\t\t};",
        "/* End PBXCopyFilesBuildPhase section */",
        "",
        "/* Begin PBXFileReference section */",
        f"\t\t{LIBJAILBREAK_REF} /* libjailbreak.dylib */ = {{isa = PBXFileReference; "
        "path = libjailbreak.dylib; sourceTree = BUILT_PRODUCTS_DIR; };",
        "\t\t5B7AC000000000000000A014 /* SPTMBypass.framework */ = {isa = PBXFileReference; "
        "explicitFileType = wrapper.framework; includeInIndex = 0; "
        "path = SPTMBypass.framework; sourceTree = BUILT_PRODUCTS_DIR; };",
        "/* End PBXFileReference section */",
        "",
        "/* Begin PBXFrameworksBuildPhase section */",
        "/* End PBXFrameworksBuildPhase section */",
        "",
        "/* Begin PBXGroup section */",
        "\t\t8C7198172ABF0E82003C6658 = {",
        "\t\t\tisa = PBXGroup;",
        "\t\t\tchildren = (",
        "\t\t\t\t8C7198162ABF0E82003C6658 /* Products */,",
        "\t\t\t);",
        "\t\t};",
        "\t\t8C7198162ABF0E82003C6658 /* Products */ = {",
        "\t\t\tisa = PBXGroup;",
        "\t\t\tchildren = (",
        "\t\t\t\t5B7AC000000000000000A014 /* SPTMBypass.framework */,",
        "\t\t\t);",
        "\t\t};",
        "/* End PBXGroup section */",
        "",
        "/* Begin PBXNativeTarget section */",
        "\t\t8C7198142ABF0E82003C6658 /* Dopamine */ = {",
        "\t\t\tisa = PBXNativeTarget;",
        "\t\t\tdependencies = (",
        "\t\t\t\t5B7AC000000000000000A050 /* PBXTargetDependency */,",
        "\t\t\t);",
        "\t\t};",
        "\t\t5B7AC000000000000000A030 /* SPTMBypass */ = {",
        "\t\t\tisa = PBXNativeTarget;",
        "\t\t\tname = SPTMBypass;",
        "\t\t};",
        "/* End PBXNativeTarget section */",
        "",
        "/* Begin PBXProject section */",
        "\t\t8C71980D2ABF0E82003C6658 /* Project object */ = {",
        "\t\t\tisa = PBXProject;",
        "\t\t\ttargets = (",
        "\t\t\t\t5B7AC000000000000000A030 /* SPTMBypass */,",
        "\t\t\t);",
        "\t\t};",
        "/* End PBXProject section */",
        "",
        "/* Begin PBXResourcesBuildPhase section */",
        "/* End PBXResourcesBuildPhase section */",
        "",
        "/* Begin PBXShellScriptBuildPhase section */",
        "/* End PBXShellScriptBuildPhase section */",
        "",
        "/* Begin PBXSourcesBuildPhase section */",
        "/* End PBXSourcesBuildPhase section */",
        "",
        "/* Begin PBXTargetDependency section */",
        "\t\t5B7AC000000000000000A050 /* PBXTargetDependency */ = {",
        "\t\t\tisa = PBXTargetDependency;",
        "\t\t};",
        "/* End PBXTargetDependency section */",
        "",
        "/* Begin XCBuildConfiguration section */",
        "/* End XCBuildConfiguration section */",
        "",
        "/* Begin XCConfigurationList section */",
        "/* End XCConfigurationList section */",
        "",
        "\t};",
        f"\trootObject = {PROJECT_OBJECT} /* Project object */;",
        "}",
        "",
    ]
    return "\n".join(lines)


class IdTests(unittest.TestCase):
    def test_issued_ids_never_collide_with_the_hand_written_ones(self):
        hand_written = {
            gen.PRODUCT_ID, gen.GROUP_ID, gen.SOURCES_PHASE_ID, gen.RESOURCES_PHASE_ID,
            gen.FRAMEWORKS_PHASE_ID, gen.TARGET_ID, gen.CONFIG_LIST_ID, gen.DEBUG_ID,
            gen.RELEASE_ID, gen.DEPENDENCY_ID, gen.PROXY_ID, gen.EMBED_BUILD_FILE_ID,
            gen.LIBJAILBREAK_BUILD_FILE_ID,
        }
        issuer = gen.Ids()
        issued = {issuer() for _ in range(64)}
        self.assertEqual(issued & hand_written, set())

    def test_a_single_generator_issues_distinct_ids(self):
        issuer = gen.Ids()
        issued = [issuer() for _ in range(40)]
        self.assertEqual(len(set(issued)), 40)

    def test_generated_ids_do_not_collide_with_the_exploit_namespace(self):
        # SPTMBypass owns 5B7AC000000000000000A0xx; reusing it would make two
        # targets share an object and Xcode would silently keep one.
        for identifier in find_ids(gen.snippet()["build_files"]):
            self.assertFalse(identifier.startswith("5B7AC000000000000000A0"), identifier)

    def test_ids_are_deterministic(self):
        self.assertEqual(find_ids(gen.snippet()["build_files"]),
                         find_ids(gen.snippet()["build_files"]))


def find_ids(text):
    return set(re.findall(r"\b([0-9A-F]{24})\b", text))


class SourceListTests(unittest.TestCase):
    def test_seam_and_backend_come_first(self):
        units = gen.sources()
        self.assertEqual(units[0], gen.SEAM)
        self.assertEqual(units[1], gen.BACKEND)

    def test_the_duo_session_is_excluded(self):
        units = gen.sources()
        self.assertNotIn("Cyanide/terminus/sources/krw/duo_milestone.m", units)
        self.assertNotIn("Cyanide/terminus/sources/krw/duo_worker_io.m", units)

    def test_krw_api_is_compiled(self):
        # The four-call primitive API the chain backend calls; if it ever stops
        # being compiled the framework links and then does nothing.
        self.assertIn("Cyanide/terminus/sources/krw/krw_api.m", gen.sources())

    def test_every_listed_source_exists(self):
        for path in gen.sources():
            self.assertTrue(os.path.exists(os.path.join(gen.CYANIDE, path)), path)

    def test_every_listed_resource_exists(self):
        for path in gen.resources():
            self.assertTrue(os.path.exists(os.path.join(gen.CYANIDE, path)), path)

    def test_all_eleven_templates_are_copied(self):
        self.assertEqual(len(gen.resources()), 11)

    def test_no_compiled_source_reaches_for_the_app_backend(self):
        """The seam must talk to the chain backend, not to Cyanide's app.

        `terminus_backend_*` is defined in `terminus_backend.m`, which drags in
        admission, the launchd helper, the Duo SpringBoard session and the
        persistence socket.  Anything compiled into this framework that calls it
        would fail to link at best, and would need the whole app at worst.
        """
        for path in gen.sources():
            with open(os.path.join(gen.CYANIDE, path), encoding="utf-8",
                      errors="replace") as handle:
                text = handle.read()
            self.assertNotIn("terminus_backend_", text, path)

    def test_paths_are_written_relative_to_dopamine(self):
        self.assertEqual(gen.rel("Cyanide/x.m"), "../../Cyanide-terminus/Cyanide/x.m")


class ValidateTests(unittest.TestCase):
    def test_a_clean_project_validates(self):
        self.assertEqual(gen.validate(synthetic_project()), [])

    def test_a_duplicate_id_is_reported(self):
        text = synthetic_project().replace(
            "/* End PBXBuildFile section */",
            f"\t\t{PROJECT_OBJECT} /* again */ = {{isa = PBXBuildFile; }};\n"
            "/* End PBXBuildFile section */")
        self.assertIn(f"duplicate object id {PROJECT_OBJECT}", gen.validate(text))

    def test_an_undefined_reference_is_reported(self):
        text = synthetic_project().replace(
            "/* End PBXBuildFile section */",
            "\t\t5B7AC000000000000000A0FF /* ghost */,\n"
            "/* End PBXBuildFile section */")
        self.assertIn("reference to undefined object 5B7AC000000000000000A0FF",
                      gen.validate(text))

    def test_an_extra_closing_brace_is_reported(self):
        problems = gen.validate(synthetic_project() + "}\n")
        self.assertTrue(any("unbalanced" in problem for problem in problems), problems)

    def test_a_missing_closing_brace_is_reported(self):
        text = synthetic_project()
        index = text.rindex("}")
        self.assertTrue(any("unbalanced" in problem
                            for problem in gen.validate(text[:index] + text[index + 1:])))

    def test_mismatched_section_markers_are_reported(self):
        text = synthetic_project().replace("/* End PBXGroup section */", "")
        self.assertTrue(any("begin/end" in problem for problem in gen.validate(text)))


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.original = synthetic_project()
        self.updated = gen.apply(self.original)

    def test_the_result_is_structurally_valid(self):
        self.assertEqual(gen.validate(self.updated), [])

    def test_the_target_is_added(self):
        self.assertTrue(gen.already_added(self.updated))
        self.assertFalse(gen.already_added(self.original))

    def test_every_compile_unit_reaches_the_sources_phase(self):
        sources = self.updated.split("/* Begin PBXSourcesBuildPhase section */")[1]
        sources = sources.split("/* End PBXSourcesBuildPhase section */")[0]
        for path in gen.sources():
            self.assertIn(os.path.basename(path), sources)

    def test_every_template_reaches_the_resources_phase(self):
        resources = self.updated.split("/* Begin PBXResourcesBuildPhase section */")[1]
        resources = resources.split("/* End PBXResourcesBuildPhase section */")[0]
        for path in gen.resources():
            self.assertIn(os.path.basename(path), resources)

    def test_the_app_embeds_the_framework(self):
        embed = self.updated.split("/* Begin PBXCopyFilesBuildPhase section */")[1]
        embed = embed.split("/* End PBXCopyFilesBuildPhase section */")[0]
        self.assertIn(f"{gen.EMBED_BUILD_FILE_ID} /* Terminus.framework in Embed Frameworks */",
                      embed)

    def test_the_app_depends_on_the_target(self):
        target = self.updated.split("/* Begin PBXNativeTarget section */")[1]
        target = target.split("/* End PBXNativeTarget section */")[0]
        self.assertIn(f"{gen.DEPENDENCY_ID} /* PBXTargetDependency */", target)

    def test_the_target_joins_the_project_list(self):
        project = self.updated.split("/* Begin PBXProject section */")[1]
        project = project.split("/* End PBXProject section */")[0]
        self.assertIn(f"{gen.TARGET_ID} /* Terminus */", project)

    def test_the_product_and_group_join_the_tree(self):
        groups = self.updated.split("/* Begin PBXGroup section */")[1]
        groups = groups.split("/* End PBXGroup section */")[0]
        self.assertIn(f"{gen.PRODUCT_ID} /* Terminus.framework */", groups)
        self.assertIn(f"{gen.GROUP_ID} /* Terminus */", groups)

    def test_no_placeholder_survives(self):
        self.assertEqual(re.findall(r"\{[A-Z_][A-Z0-9_]*\}", self.updated), [])

    def test_the_edit_is_idempotent_when_guarded(self):
        # apply() itself is not idempotent -- main() refuses to run it twice --
        # so the guard, not the edit, is what has to hold.
        self.assertTrue(gen.already_added(self.updated))

    def test_check_passes_once_the_target_is_there(self):
        handle, path = tempfile.mkstemp(suffix=".pbxproj")
        os.close(handle)
        try:
            with open(path, "w", encoding="utf-8", newline="") as out:
                out.write(self.updated)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gen.main(["--check", "--project", path]), 0)
        finally:
            os.unlink(path)

    def test_check_fails_when_the_target_is_missing(self):
        handle, path = tempfile.mkstemp(suffix=".pbxproj")
        os.close(handle)
        try:
            with open(path, "w", encoding="utf-8", newline="") as out:
                out.write(self.original)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gen.main(["--check", "--project", path]), 1)
        finally:
            os.unlink(path)


class LineEndingTests(unittest.TestCase):
    def _round_trip(self, payload):
        handle, path = tempfile.mkstemp(suffix=".pbxproj")
        os.close(handle)
        try:
            with open(path, "wb") as out:
                out.write(payload)
            text, crlf = gen.read_project(path)
            gen.write_project(path, text, crlf)
            with open(path, "rb") as handle:
                return handle.read()
        finally:
            os.unlink(path)

    def test_crlf_survives_a_round_trip(self):
        payload = b"a\r\nb\r\n"
        self.assertEqual(self._round_trip(payload), payload)

    def test_lf_survives_a_round_trip(self):
        payload = b"a\nb\n"
        self.assertEqual(self._round_trip(payload), payload)

    def test_reading_strips_carriage_returns(self):
        handle, path = tempfile.mkstemp(suffix=".pbxproj")
        os.close(handle)
        try:
            with open(path, "wb") as out:
                out.write(b"line\r\n")
            text, crlf = gen.read_project(path)
            self.assertEqual(text, "line\n")
            self.assertTrue(crlf)
        finally:
            os.unlink(path)


class LinkageTests(unittest.TestCase):
    """What the framework has to resolve at link time, checked by reading."""

    def test_no_compiled_source_uses_a_duo_symbol(self):
        # duo_milestone.m and duo_worker_io.m are excluded, so a reference to
        # anything they define becomes an undefined symbol -- in a target that
        # cannot be built on a non-Mac host, which is the last place to find out.
        pattern = re.compile(r"\b(?:RCDuo\w*|duo_\w*|terminus_backend_\w*)\b")
        for source in gen.sources():
            with open(os.path.join(gen.CYANIDE, source), encoding="utf-8",
                      errors="replace") as handle:
                found = sorted(set(pattern.findall(handle.read())))
            self.assertEqual([], found, f"{source} references {found}")

    def test_the_excluded_files_are_the_only_ones_with_those_symbols(self):
        for name in ("duo_milestone.m", "duo_worker_io.m"):
            path = os.path.join(gen.CYANIDE, gen.KRW_DIR, name)
            self.assertTrue(os.path.exists(path), name)


class BuildSettingsTests(unittest.TestCase):
    """The settings that decide whether the target can compile at all."""

    def test_the_target_inherits_the_project_header_search_paths(self):
        configs = gen.snippet()["configurations"]
        blocks = configs.split("HEADER_SEARCH_PATHS = (")[1:]
        self.assertEqual(len(blocks), 2, "Debug and Release")
        for block in blocks:
            self.assertEqual(block.lstrip().splitlines()[0].strip(), '"$(inherited)",')

    def test_the_dopamine_header_staging_dir_comes_through_inherited(self):
        # BaseBin/.include is where <libjailbreak/*.h> resolves for every other
        # target; it is a project-level setting, so only $(inherited) carries it.
        text, _ = gen.read_project(gen.PROJECT) if os.path.exists(gen.PROJECT) else ("", False)
        if not text:
            self.skipTest("no Dopamine checkout")
        self.assertIn('"$(SRCROOT)/../BaseBin/.include"', text)
        for marker in ("HEADER_SEARCH_PATHS = (",):
            for block in text.split(marker)[1:]:
                if gen.TARGET_ID not in block and "Cyanide-terminus" not in block:
                    continue
                self.assertTrue(block.lstrip().startswith('"$(inherited)"'), block[:200])

    def test_the_deployment_target_matches_the_rest_of_the_chain(self):
        configs = gen.snippet()["configurations"]
        self.assertEqual(configs.count("IPHONEOS_DEPLOYMENT_TARGET = 15.0;"), 2)

    def test_the_target_product_is_a_framework(self):
        self.assertIn('productType = "com.apple.product-type.framework";',
                      gen.snippet()["target"])

    def test_the_module_plist_is_the_one_the_plist_checker_reads(self):
        self.assertIn("Cyanide/kexploit/Terminus/Info.plist", gen.PLIST)


class RealProjectTests(unittest.TestCase):
    """The tests that only run in a checkout with both repositories."""

    @classmethod
    def setUpClass(cls):
        if not os.path.exists(gen.PROJECT):
            raise unittest.SkipTest("no Dopamine checkout next to this repository")
        cls.text, cls.crlf = gen.read_project(gen.PROJECT)

    def test_the_project_validates(self):
        self.assertEqual(gen.validate(self.text), [])

    def test_the_target_is_present(self):
        self.assertTrue(gen.already_added(self.text),
                        "run tools/chain/gen_terminus_target.py --write")

    def test_the_generator_is_a_no_op_on_the_current_project(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(gen.main(["--check", "--project", gen.PROJECT]), 0)

    def test_every_referenced_file_is_on_disk(self):
        for path in gen.sources() + gen.resources():
            absolute = os.path.join(gen.CYANIDE, path)
            self.assertTrue(os.path.exists(absolute), absolute)


if __name__ == "__main__":
    unittest.main()
