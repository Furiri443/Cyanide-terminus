#!/usr/bin/env python3
"""The GitHub workflows keep doing what they claim.

Static checks only, so this runs on the Windows and the macOS job alike: the
build workflow has to stay an unsigned arm64e Release build of the exact
scripts/build.sh path, its artifact gates have to stay in place, and release
publishing has to stay behind a tag or an explicit opt-in.
"""
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
CI = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8", errors="replace")
BUILD = (WORKFLOWS / "build-ipa.yml").read_text(encoding="utf-8", errors="replace")
RUNNER = (ROOT / "tools/ci/run_windows_tests.py").read_text(encoding="utf-8",
                                                          errors="replace")

try:
    import yaml
except ImportError:  # pragma: no cover - the runners install PyYAML
    yaml = None


def job(text, name):
    """The YAML block of one job, from its name to the next two-space key."""
    start = text.index(f"\n  {name}:\n")
    rest = text[start + 1:]
    end = re.search(r"^  [a-z0-9-]+:\n", rest[1:], re.M)
    return rest if end is None else rest[:end.start() + 1]


class WorkflowFiles(unittest.TestCase):
    def test_both_workflows_exist_and_parse(self):
        for name in ("ci.yml", "build-ipa.yml"):
            path = WORKFLOWS / name
            self.assertTrue(path.is_file(), f"{name} is missing")
            if yaml is not None:
                parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
                self.assertIn("jobs", parsed)
                self.assertTrue(parsed["jobs"])

    def test_ci_runs_the_same_suite_on_windows_and_macos(self):
        windows = job(CI, "windows-tests")
        macos = job(CI, "macos-tests")
        self.assertIn("runs-on: windows-latest", windows)
        self.assertIn("run: python tools/ci/run_windows_tests.py", windows)
        self.assertIn("gen_kernel_manifest.py --check", windows)

        self.assertIn("runs-on: macos-latest", macos)
        self.assertIn("python tools/ci/run_windows_tests.py --all", macos)
        # The two generators the Windows runner cannot run.
        self.assertIn("gen_kernel_manifest.py --check", macos)
        self.assertIn("gen_support_matrix.py --check", macos)

    def test_the_runner_can_run_everything_on_macos(self):
        self.assertIn("run_all = \"--all\" in argv", RUNNER)
        self.assertIn("reason = None if run_all else skipped(path)", RUNNER)
        self.assertIn("--timeout", RUNNER)


class BuildWorkflow(unittest.TestCase):
    def test_builds_through_the_tested_wrapper(self):
        build = job(BUILD, "build")
        self.assertIn("runs-on: macos-latest", build)
        # Root build.sh is the only path every measured build used: Release,
        # arm64e, deployment target 17.0.
        self.assertIn("run: ./build.sh", build)
        self.assertIn('ARCHS: "arm64e"', BUILD)
        self.assertIn('CONFIG: "Release"', BUILD)
        self.assertIn('IPHONEOS_DEPLOYMENT_TARGET: "17.0"', BUILD)
        self.assertNotIn("CODE_SIGNING_ALLOWED=YES", BUILD)
        # The changelog generator walks tags and commit ranges.
        self.assertIn("fetch-depth: 0", build)
        self.assertIn("fetch-tags: true", build)

    def test_an_old_xcode_fails_loudly(self):
        build = job(BUILD, "build")
        self.assertIn("MIN_XCODE:", BUILD)
        self.assertIn('sudo xcode-select --switch "$best_path"', build)
        self.assertIn("is older than the required", build)
        self.assertIn("too old for the iOS 27 sources", build)

    def test_the_artifact_is_verified_before_it_is_uploaded(self):
        build = job(BUILD, "build")
        for check in ("lipo -archs", "the binary has no arm64e slice",
                      "fat build", "xcrun vtool -show-build",
                      "below the 27.1 stamp", "below iOS 17.0",
                      "_CodeSignature", "embedded.mobileprovision",
                      "panic dumps", "Changelog.plist starts at",
                      "CyanideControls.appex/CyanideControls",
                      "SHA256SUMS.txt", "build-info.txt"):
            self.assertIn(check, build, f"missing artifact gate: {check}")
        self.assertIn("actions/upload-artifact@v4", build)
        self.assertIn("if-no-files-found: error", build)

    def test_the_sdk_stamp_is_read_from_the_shipped_binary(self):
        self.assertIn("MINIMUM_SDK_STAMP=27.1",
                      (ROOT / "scripts/sdk-stamp.sh").read_text(encoding="utf-8"))
        self.assertIn("version_at_least 27.1", BUILD)

    def test_releases_need_a_tag_or_an_explicit_opt_in(self):
        release = job(BUILD, "release")
        self.assertIn("needs: build", release)
        self.assertIn("startsWith(github.ref, 'refs/tags/')", release)
        self.assertIn("github.event_name == 'workflow_dispatch' && inputs.release",
                      release)
        self.assertIn("permissions:", release)
        self.assertIn("contents: write", release)
        self.assertIn("default: false", BUILD)
        # Pull requests must never publish.
        self.assertNotIn("pull_request", job(BUILD, "release"))
        self.assertIn("contents: read", BUILD.split("jobs:")[0])

    def test_a_tag_push_builds_and_publishes(self):
        triggers = BUILD[:BUILD.index("\nconcurrency:")]
        self.assertIn("workflow_dispatch:", triggers)
        self.assertIn("push:", triggers)
        self.assertIn('- "v*"', triggers)
        self.assertIn('- "beta-*"', triggers)
        self.assertIn("branches:", triggers)
        self.assertIn("- main", triggers)
        self.assertIn("gh release create", BUILD)
        self.assertIn("gh release upload", BUILD)
        self.assertIn("--clobber", BUILD)


if __name__ == "__main__":
    unittest.main()
