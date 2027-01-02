#!/usr/bin/env python3
"""Contract tests for the SPTM bypass module's source.

`Dopamine/Application/Dopamine/Exploits/SPTMBypass/` cannot be built on this
host, and the fork's Actions do not run, so the only automatic check it gets is
`tools/syntaxcheck/check.py` - parse-only, against stub headers. That catches
typos and type errors and nothing about the design.

These tests cover the parts of the design that *are* decidable from the source,
because each of them fails silently in a way no compiler would report:

* an aperture the kernel refuses to map must never be mapped, and the one place
  that decides is `gfx_page_denied()`;
* the per-SoC table has to keep its own hint, window and deny spans consistent
  (the A14 hint is the `gfx-asc` aperture the device tree publishes, not the gap
  between the two denied spans - that gap is eight bytes wide in the platform's
  own table, and reading a page of it is what faulted the last run; the numbers
  here are what has to keep the two ends of that mistake from coming back);
* the primitive must not be published until the forged PTE has been read back
  after the first physical write, which is the only runtime evidence for the
  model in `SPTM-BYPASS-ANALYSIS.md` Â§7;
* teardown has to restore the firmware it patched;
* every system include the module uses must have a stub, or the compiler-free
  check silently stops covering the file.

Nothing here compiles or runs anything. It is a guard against edits that compile
and then behave differently from what the documents claim.
"""

import os
import re
import shutil
import sys
import unittest
import importlib.util

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MODULE = os.path.join(os.path.dirname(REPO), "Dopamine", "Application", "Dopamine",
                      "Exploits", "SPTMBypass")
STUBS = os.path.join(REPO, "tools", "syntaxcheck", "stubs")

GFX_H = os.path.join(MODULE, "gfx_g13.h")
GFX_C = os.path.join(MODULE, "gfx_g13.c")
BYPASS_C = os.path.join(MODULE, "sptm_bypass.c")

NUMBER = re.compile(r"0x[0-9A-Fa-f]+|\b\d+\b")


def read(path):
    if not os.path.exists(path):
        raise unittest.SkipTest(f"{path} is not in this checkout")
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def function_body(source, name):
    """The text of a function definition, from its signature to its closing brace."""
    match = re.search(r"\n[A-Za-z_][A-Za-z0-9_ \*]*\b" + re.escape(name) + r"\s*\([^;{]*\)\s*\n?\{",
                      source)
    if match is None:
        return None
    depth = 0
    for index in range(match.end() - 1, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[match.start():index + 1]
    return None


def number(text):
    text = text.strip().rstrip("ULL").rstrip("u")
    return int(text, 0)


def span_tables(source):
    """Every `static const gfx_span_t NAME[] = { {base, size}, ... };` in the file."""
    tables = {}
    for name, body in re.findall(r"gfx_span_t\s+(\w+)\[\]\s*=\s*\{(.*?)\};", source, re.S):
        spans = []
        for base, size in re.findall(r"\{\s*([^,{}]+?)\s*,\s*([^,{}]+?)\s*\}", body):
            spans.append((number(base), number(size)))
        tables[name] = spans
    return tables


def board_rows(source):
    """The rows of `kGfxBoards[]`, as dicts of their initialisers."""
    match = re.search(r"gfx_board_t\s+kGfxBoards\[\]\s*=\s*\{(.*?)\n\};", source, re.S)
    if match is None:
        return []
    rows = []
    for body in re.split(r"\n\t\},?\s*\n?\t?\{", "\n\t{" + match.group(1) + "\n\t}"):
        row = dict(re.findall(r"\.(\w+)\s*=\s*([^,\n]+)", body))
        if "soc" not in row:
            continue
        rows.append({key: value.strip().strip('"') for key, value in row.items()})
    return rows


class BoardTable(unittest.TestCase):
    """The per-SoC table is the only place a device constant may live."""

    def setUp(self):
        self.source = read(GFX_C)
        self.spans = span_tables(self.source)
        self.rows = board_rows(self.source)

    def test_both_boards_are_present(self):
        families = sorted(row["cpu_family"] for row in self.rows)
        self.assertEqual(families, ["CPUFAMILY_ARM_FIRESTORM_ICESTORM",
                                    "CPUFAMILY_ARM_LIGHTNING_THUNDER"])

    def test_a13_constants_are_gone(self):
        for stale in ("GFX_REGISTRY_KNOWN_PA", "GFX_SCAN_BASE", "GFX_SCAN_SIZE"):
            self.assertNotIn(stale, self.source)

    def test_a14_hint_is_the_eight_byte_window_the_tree_publishes(self):
        # The A14 device tree's `gfx-asc` node carries
        #     reg = {0x06400000, 0x6c000}, {0x06050000, 0x8}
        # and every address in this block is a device aperture, not memory. The
        # second window sits at 0x206050000 - the address A13 calls its registry
        # page - and it is eight bytes wide. Reading the 16 KB page around it is
        # what raised the SError in the 08:42 run.
        row = self.row_for("T8101/A14")
        spans = sorted(self.spans[row["deny"]])
        self.assertEqual(spans, [(0x206000000, 0x50000), (0x206110000, 0x2F0000)])

        hint = number(row["hint"])
        self.assertEqual(hint, 0x206050000)
        self.assertEqual(number(row["hint_size"]), 0x8)

        # The published window has to sit outside every denied span, or the
        # aperture filter would refuse the one address worth reading.
        hint_end = hint + number(row["hint_size"])
        for base, size in spans:
            self.assertTrue(base + size <= hint or base >= hint_end,
                            f"A14: deny span {base:#x} covers the published window")

    def test_a14_does_not_search_the_carveout_window(self):
        # The 32 MB family window is device space on this SoC and no part of it
        # has a source behind it. A board with nothing published declares its
        # window as its hint, so nothing else can be mapped.
        row = self.row_for("T8101/A14")
        self.assertEqual(number(row["window_size"]), 0)
        self.assertEqual(number(row["window"]), number(row["hint"]))

    def test_a14_does_not_carry_the_a13_registry_address(self):
        # The previous A14 row reused A13's *page size* as well as its address
        # and scanned forward; the two SoCs may agree again some day, but only
        # on evidence, so make the difference explicit.
        a14 = self.row_for("T8101/A14")
        a13 = self.row_for("T8030/A13")
        self.assertEqual(number(a14["hint"]), number(a13["hint"]))
        self.assertNotEqual(number(a14["hint_size"]), number(a13["hint_size"]))

    def test_no_deny_span_overlaps_its_hint_or_falls_outside_the_window(self):
        for row in self.rows:
            window = number(row["window"])
            window_size = number(row["window_size"])
            window_end = window + window_size
            hint = number(row["hint"])
            hint_end = hint + number(row["hint_size"])
            self.assertGreater(hint, 0, row["soc"])
            self.assertGreater(hint_end, hint, row["soc"])

            if window_size == 0:
                # A board with no carveout to search declares the hint *as* its
                # window: nothing outside the published aperture may be mapped.
                # The deny spans then name neighbours rather than holes, so they
                # are only required not to overlap it.
                self.assertEqual(window, hint, row["soc"])
                for base, size in self.spans.get(row["deny"], []):
                    self.assertTrue(base + size <= hint or base >= hint_end,
                                    f"{row['soc']}: deny span {base:#x} overlaps the hint")
                continue

            self.assertTrue(window <= hint and hint_end <= window_end, row["soc"])

            for base, size in self.spans.get(row["deny"], []):
                self.assertTrue(window <= base and base + size <= window_end,
                                f"{row['soc']}: deny span {base:#x} outside the window")
                self.assertTrue(base + size <= hint or base >= hint_end,
                                f"{row['soc']}: deny span {base:#x} overlaps the hint")

    def test_deny_count_matches_the_span_table(self):
        for row in self.rows:
            spans = self.spans.get(row["deny"], [])
            count = row["deny_count"]
            if count.startswith("sizeof("):
                self.assertIn(row["deny"], count, row["soc"])
                continue
            self.assertEqual(number(count), len(spans), row["soc"])

    def test_only_the_a14_row_declares_a_dart_requirement(self):
        required = [row["soc"] for row in self.rows
                    if row.get("dart_required", "").strip() == "true"]
        self.assertEqual(required, ["T8101/A14"])

    def row_for(self, soc):
        for row in self.rows:
            if row["soc"] == soc:
                return row
        self.fail(f"no board row for {soc}")


class DenyFiltering(unittest.TestCase):
    """A DENY aperture faults on access, so it must be refused before mapping."""

    def setUp(self):
        self.source = read(GFX_C)

    def test_every_mapping_path_consults_the_deny_list(self):
        for name in ("gfx_map_phys", "gfx_map_writeback"):
            body = function_body(self.source, name)
            self.assertIsNotNone(body, name)
            self.assertIn("gfx_page_denied", body, name)

    def test_the_registry_scan_goes_through_the_mapping_helper(self):
        body = function_body(self.source, "gfx_find_registry")
        self.assertIsNotNone(body)
        self.assertIn("gfx_try_registry_span", body)
        self.assertNotIn("IOSurface_map", body)

    def test_denied_is_never_checked_in_two_places(self):
        """One choke point: only gfx_page_denied() compares an address to a span."""
        body = function_body(self.source, "gfx_page_denied")
        self.assertIsNotNone(body)
        self.assertIn("board->deny[i].base", body)
        self.assertEqual(self.source.count("board->deny[i].base"), 1)


class PublishedSpans(unittest.TestCase):
    """A read past the extent the platform publishes is a bus error, not a miss.

    The 08:42 run mapped the 16 KB page that contains an eight-byte ASC window
    and read qwords across the whole page; the panic's level-2 cache error
    register names the first qword past the window. These tests keep the span
    the tree publishes from turning back into a page.
    """

    def setUp(self):
        self.source = read(GFX_C)

    def test_the_hint_is_read_only_as_far_as_it_is_published(self):
        body = function_body(self.source, "gfx_find_registry")
        self.assertIsNotNone(body)
        self.assertIn("hint_size", body)
        self.assertNotIn("pa += 0x4000", body)

    def test_the_registry_probe_is_bounded_by_its_span(self):
        body = function_body(self.source, "gfx_try_registry_span")
        self.assertIsNotNone(body)
        self.assertIn("off + 8 <= begin + span", body)
        self.assertNotIn("off + 8 <= 0x4000", body)
        self.assertIn("begin + span > 0x4000", body)
        self.assertIn("uint32_t begin = (uint32_t)(span_pa - page_pa);", body)


class DramWindow(unittest.TestCase):
    """A pointer candidate is only probed if the device has memory there."""

    def setUp(self):
        self.source = read(GFX_C)

    def test_no_candidate_is_accepted_past_measured_dram(self):
        body = function_body(self.source, "gfx_plausible_pa")
        self.assertIsNotNone(body)
        self.assertIn("gfx_pa_is_dram", body)
        self.assertNotIn("0x4000000000", body)

    def test_the_limit_comes_from_the_device(self):
        body = function_body(self.source, "gfx_g13_probe_environment")
        self.assertIsNotNone(body)
        self.assertIn("hw.memsize", body)
        self.assertIn("gGfxDramLimit = 0x800000000ULL", body)

    def test_the_firmware_fields_are_only_read_from_dram(self):
        """Both routes are bounded: the kernel map by its own index, else DRAM."""
        body = function_body(self.source, "gfx_read_pa64")
        self.assertIsNotNone(body)
        self.assertLess(body.index("gfx_kread_dram"), body.index("gfx_map_phys"))
        self.assertIn("if (!gfx_pa_is_dram(pa)) return false;", body)


class KernelMapReads(unittest.TestCase):
    """The arena is read through the kernel's own mapping first, and - only where
    it has none - through the aperture, and there only for a frame SPTM does not
    protect.

    The 20:04 run swept the arena with `IOSurface_map_withCacheMode` and touched
    a frame SPTM has decided is I/O; the kernel's fault path called
    pmap_force_pte_kernel_ro_if_protected_io on our user PTE, which has AP[1] set
    because a user mapping must be reachable from EL0, and that function only
    knows how to rewrite kernel PTEs - so it panicked with "Unsupported perms 7".

    Nothing about the cache mode or the accessibility flag makes such a map legal,
    and a sweep confined to the kernel's index cannot read the firmware at all on
    this device (the whole arena is outside it). So the gate is the one the panic
    itself applies: SPTM's frame type. `gfx_map_phys()` asks `gfx_page_mappable()`
    about every page it is about to map, and that reads the type byte out of
    `libsptm_frame_table` - the same record and the same test
    pmap_force_pte_kernel_ro_if_protected_io makes before it rewrites a PTE or
    panics. A protected frame is never mapped, and a frame whose type cannot be
    read is not mapped either.
    """

    def setUp(self):
        self.source = read(GFX_C)

    def test_the_index_is_built_before_the_first_search_reads_dram(self):
        body = function_body(self.source, "gfx_g13_diagnose")
        self.assertIsNotNone(body)
        self.assertLess(body.index("gfx_index_kernel_map()"),
                        body.index("gfx_find_registry("))

    def test_the_arena_sweep_has_one_read_path(self):
        """Neither scan maps a page of its own: both read through the block
        reader, which is where the frame-type gate is reached from."""
        for name in ("gfx_find_image_data", "gfx_scan_arena_for_root"):
            body = function_body(self.source, name)
            self.assertIsNotNone(body, name)
            self.assertNotIn("IOSurface_map", body, name)
            self.assertNotIn("gfx_map_phys", body, name)
            self.assertIn("gfx_read_arena_block", body, name)

    def test_the_block_read_starts_with_the_kernel_map(self):
        """The aperture is the fallback, not the route."""
        body = function_body(self.source, "gfx_read_arena_block")
        self.assertIsNotNone(body)
        self.assertLess(body.index("gfx_kread_dram(base, buf, len)"),
                        body.index("gfx_map_phys(base, len)"))
        self.assertIn("gfx_pa_is_dram(page)", body)

    def test_every_mapping_of_physical_memory_asks_the_frame_table(self):
        """One choke point for the gate, next to the one for DENY apertures."""
        body = function_body(self.source, "gfx_map_phys")
        self.assertIsNotNone(body)
        self.assertIn("gfx_page_mappable(page + off)", body)
        self.assertLess(body.index("gfx_page_denied(page)"),
                        body.index("gfx_page_mappable(page + off)"))

    def test_the_gate_is_a_covering_loop_not_a_first_page_test(self):
        """A 64 KB mapping is four frames, and one of them is enough to panic."""
        body = function_body(self.source, "gfx_map_phys")
        self.assertIsNotNone(body)
        self.assertIn("for (uint32_t off = 0; off < size; off += 0x4000)", body)
        self.assertIn("uint64_t page = gfx_trunc_page(pa);", body)
        self.assertIn("IOSurface_map_withCacheMode(page, size", body)

    def test_the_gate_is_the_test_the_panic_makes(self):
        """type == 0x1b is what 0xa304228 compares against, and it is read out of
        SPTM's own record at record+2, one 16-byte record per 16 KB frame."""
        body = function_body(self.source, "gfx_frame_type")
        self.assertIsNotNone(body)
        self.assertIn("ksymbol(libsptm_frame_table)", body)
        self.assertIn("kread64(table_symbol)", body)
        self.assertIn("koffsetof(sptm_frame, type)", body)
        self.assertIn("GFX_FRAME_RECORD", body)
        self.assertIn("ksymbol(vm_first_phys)", body)

        match = re.search(r"#define\s+GFX_FRAME_PROTECTED\s+(0x[0-9A-Fa-f]+)", self.source)
        self.assertIsNotNone(match)
        self.assertEqual(int(match.group(1), 16), 0x1B)
        match = re.search(r"#define\s+GFX_FRAME_RECORD\s+(0x[0-9A-Fa-f]+)", self.source)
        self.assertIsNotNone(match)
        self.assertEqual(int(match.group(1), 16), 0x10)

    def test_a_block_outside_the_kernel_map_is_counted_not_assumed(self):
        body = function_body(self.source, "gfx_find_image_data")
        self.assertIsNotNone(body)
        self.assertIn("uint32_t got = gfx_read_arena_block(base, block, 0x10000);", body)
        self.assertIn("if (got == 0) {", body)
        self.assertIn("not in the kernel map", body)

    def test_a_half_read_block_still_has_its_pages_checked(self):
        """A run boundary is not a reason to throw away the pages that came."""
        for name in ("gfx_find_image_data", "gfx_scan_arena_for_root"):
            body = function_body(self.source, name)
            self.assertIsNotNone(body, name)
            self.assertIn("off + 0x4000 <= got", body, name)

    def test_a_short_read_is_a_hole_and_not_an_error(self):
        body = function_body(self.source, "gfx_kread_dram")
        self.assertIsNotNone(body)
        self.assertIn("if (got == 0) return done;", body)

    def test_a_run_covers_only_contiguous_frames_on_both_sides(self):
        body = function_body(self.source, "gfx_kmap_add")
        self.assertIsNotNone(body)
        self.assertIn("last->pa + last->size == pa", body)
        self.assertIn("last->va + last->size == va", body)

    def test_a_32mb_block_is_one_run_and_not_one_16kb_leaf(self):
        """A block descriptor covers 0x2000000; recording only its first frame
        would make most of DRAM look unmapped."""
        body = function_body(self.source, "gfx_index_kernel_map")
        self.assertIsNotNone(body)
        self.assertIn("gfx_kmap_add(pa, span_va, 0x2000000", body)
        self.assertIn("gfx_kmap_add(pa, span_va + (uint64_t)k * 0x4000, 0x4000", body)

    def test_the_index_is_a_walk_of_the_kernels_own_root(self):
        body = function_body(self.source, "gfx_index_kernel_map")
        self.assertIsNotNone(body)
        self.assertIn("koffsetof(pmap, tte)", body)
        self.assertIn("phystokv(l1 & GFX_TTE_PA_MASK)", body)
        self.assertIn("gfx_pa_is_dram", body)

    def test_the_log_says_what_the_question_is(self):
        """Leaves, device-attributed leaves and holes are the next run's answer."""
        body = function_body(self.source, "gfx_index_kernel_map")
        self.assertIsNotNone(body)
        self.assertIn("level-3 tables", body)
        self.assertIn("device-attributed", body)
        self.assertIn("no DRAM mapping at all", body)

    def test_a_protected_page_can_no_longer_be_reached_by_guessing(self):
        """Every DRAM read in discovery goes through the two bounded readers."""
        for name, reader in (("gfx_root_shape", "gfx_read_pa64"),
                             ("gfx_span_is_zero", "gfx_read_page"),
                             ("gfx_decode_field", "gfx_read_pa64")):
            body = function_body(self.source, name)
            self.assertIsNotNone(body, name)
            self.assertNotIn("gfx_map_phys", body, name)
            self.assertIn(reader, body, name)


class SegmentTranslation(unittest.TestCase):
    """An offset past `__TEXT` belongs to another allocation, not to text_pa.

    The 18:16 run read an ISP firmware at `text_pa + 0x4c000`, so every offset
    the patch uses is translated by segment now - and an offset in a segment
    that was not found has no address, rather than the address of whatever else
    the loader put there.
    """

    def setUp(self):
        self.source = read(GFX_C)

    def test_the_translation_names_the_boundary(self):
        body = function_body(self.source, "gfx_image_pa")
        self.assertIsNotNone(body)
        self.assertIn("GFX_IMAGE_DATA_VA - GFX_IMAGE_VA", body)
        self.assertIn("info->data_pa + (offset - text_size)", body)

    def test_the_translation_uses_the_info_it_is_given(self):
        """The patch runs before gGfx.info is filled, so the caller's struct is
        the only one that has __DATA's address at that moment."""
        body = function_body(self.source, "gfx_image_pa")
        self.assertIsNotNone(body)
        self.assertIn("gfx_image_pa(const gfx_g13_info_t *info, uint32_t offset)", body)
        self.assertNotIn("gGfx", body)

    def test_a_segment_that_was_not_found_has_no_address(self):
        body = function_body(self.source, "gfx_image_pa")
        self.assertIsNotNone(body)
        self.assertIn("if (info->data_pa == 0) return 0;", body)

    def test_the_patch_does_not_add_an_offset_to_text(self):
        for name in ("gfx_save_firmware", "gfx_patch_firmware",
                     "gfx_restore_firmware", "gfx_find_spare_page"):
            body = function_body(self.source, name)
            self.assertIsNotNone(body, name)
            self.assertNotIn("text_pa + info->", body, name)
            self.assertNotIn("text_pa + regions", body, name)

    def test_the_shellcode_page_is_named_by_its_address(self):
        body = function_body(self.source, "gfx_run_patchfinder")
        self.assertIsNotNone(body)
        self.assertIn("gfx_image_pa(info, info->shc_offset)", body)

    def test_a_spare_page_in_a_missing_segment_is_skipped(self):
        body = function_body(self.source, "gfx_find_spare_page")
        self.assertIsNotNone(body)
        self.assertIn("is not reachable", body)
        self.assertIn("if (pa == 0) {", body)


class BuildIdentity(unittest.TestCase):
    """A hand-signed install can silently be an older build.

    The 10:59 run was byte-identical to the 09:49 one because the reinstalled
    app carried the previous app's binaries; nothing in the log said so. The
    first line of the diagnosis now names the commit and the compile time.
    """

    def setUp(self):
        self.source = read(GFX_C)

    def test_the_stamp_names_the_commit(self):
        self.assertIn('#define GFX_BUILD_ID COMMIT_HASH " built " __DATE__ " " __TIME__',
                      self.source)

    def test_a_build_without_the_define_still_compiles(self):
        self.assertIn('#ifndef COMMIT_HASH\n#define COMMIT_HASH "unknown"\n#endif', self.source)

    def test_the_stamp_is_the_first_thing_the_run_says(self):
        body = function_body(self.source, "gfx_g13_diagnose")
        self.assertIsNotNone(body)
        self.assertLess(body.index('gfx_log("build %s\\n"'),
                        body.index('gfx_log("board %s (%s)\\n"'))


class DeviceTreeProbe(unittest.TestCase):
    """The A14 report has to tell the tree's answer from the probe's limits."""

    def setUp(self):
        self.source = read(GFX_C)

    def test_the_mapper_is_looked_for_below_the_asc_node(self):
        body = function_body(self.source, "gfx_probe_device_tree")
        self.assertIsNotNone(body)
        self.assertIn("gfx_mapper_below(child, 3", body)

    def test_the_descent_is_bounded(self):
        body = function_body(self.source, "gfx_mapper_below")
        self.assertIsNotNone(body)
        self.assertIn("if (depth <= 0) return false;", body)

    def test_the_sandbox_is_named_rather_than_the_device_blamed(self):
        body = function_body(self.source, "gfx_g13_report_environment")
        self.assertIsNotNone(body)
        self.assertIn("not visible to this process (sandbox)", body)

    def test_the_node_that_carries_the_mapper_is_named(self):
        body = function_body(self.source, "gfx_g13_report_environment")
        self.assertIsNotNone(body)
        self.assertIn("gfx_mapper_node", body)


class InfoBlockLayout(unittest.TestCase):
    """The marker page is identified; the layout inside it is discovered.

    The A14 run of 09:49 found a DRAM page carrying the marker at
    0x8006d4000 but no info block at A13's offset, so the arithmetic that
    follows the marker has to be a search rather than a constant - and a page
    that decodes at no offset has to leave its bytes in the log.
    """

    def setUp(self):
        self.source = read(GFX_C)

    def test_the_a13_offset_is_tried_first(self):
        table = re.search(r"kGfxInfoDeltas\[\] = \{(.+?)\};", self.source, re.S)
        self.assertIsNotNone(table)
        values = [v.strip() for v in table.group(1).replace("\n", " ").split(",")]
        self.assertEqual(values[0], "0x8")

    def test_every_offset_is_eight_byte_aligned(self):
        table = re.search(r"kGfxInfoDeltas\[\] = \{(.+?)\};", self.source, re.S)
        values = [v.strip() for v in table.group(1).replace("\n", " ").split(",") if v.strip()]
        for value in values:
            self.assertEqual(int(value, 16) % 8, 0, value)

    def test_the_info_block_stays_inside_the_page(self):
        body = function_body(self.source, "gfx_decode_info")
        self.assertIsNotNone(body)
        self.assertIn("if (at < 0x28 || at + 0x40 > 0x4000) return -1;", body)

    def test_a_page_that_decodes_nowhere_is_dumped(self):
        body = function_body(self.source, "gfx_decode_window")
        self.assertIsNotNone(body)
        self.assertIn("gfx_dump_marker(mapping, marker_off, text_pa)", body)

    def test_the_dump_is_bounded_and_stays_in_the_page(self):
        body = function_body(self.source, "gfx_dump_marker")
        self.assertIsNotNone(body)
        self.assertIn("GFX_DUMP_PAGES", body)
        self.assertIn("if (to > 0x4000 - 0x8)", body)

    def test_the_layout_that_worked_is_named(self):
        body = function_body(self.source, "gfx_decode_window")
        self.assertIsNotNone(body)
        self.assertIn("info block is at marker %+#x on this build", body)


class HintWordFollowUp(unittest.TestCase):
    """The published word is followed into DRAM, never across device space.

    The A14 hint publishes eight bytes where the A13 port keeps a registry page.
    Whatever those eight bytes are - a firmware base, a page, or a doorbell that
    reads as a constant - the only safe way to act on them is to treat them as a
    place to start looking inside measured DRAM, where a wrong guess costs a
    mapping instead of a reboot.
    """

    def setUp(self):
        self.source = read(GFX_C)

    def test_the_follow_up_only_accepts_dram_anchors(self):
        body = function_body(self.source, "gfx_search_dram_near")
        self.assertIsNotNone(body)
        self.assertIn("if (!gfx_pa_is_dram(anchor)) return -1;", body)

    def test_the_search_is_bounded_by_measured_dram_on_both_ends(self):
        body = function_body(self.source, "gfx_search_dram_near")
        self.assertIsNotNone(body)
        self.assertIn("if (first < 0x800000000ULL) first = 0x800000000ULL;", body)
        self.assertIn("if (last > gGfxDramLimit) last = gGfxDramLimit;", body)

    def test_a_non_dram_hint_word_is_not_followed(self):
        body = function_body(self.source, "gfx_find_registry")
        self.assertIsNotNone(body)
        self.assertIn("if (!gfx_pa_is_dram(readings[i])) continue;", body)
        self.assertIn("nothing to follow", body)

    def test_both_readings_of_the_eight_bytes_are_tried(self):
        body = function_body(self.source, "gfx_find_registry")
        self.assertIsNotNone(body)
        self.assertIn("readings[0] = gGfx.hint_word & 0xFFFFFFFFEULL;", body)
        self.assertIn("readings[1] = gGfx.hint_word;", body)

    def test_the_marker_decides_which_page_is_the_registry(self):
        body = function_body(self.source, "gfx_search_dram_near")
        self.assertIsNotNone(body)
        self.assertIn("gfx_decode_window", body)
        self.assertNotIn("gfx_map_physread64", body)

    def test_the_anchor_page_is_searched_first(self):
        """The platform named this page; it should not be the 129th guess."""
        body = function_body(self.source, "gfx_search_dram_near")
        self.assertIsNotNone(body)
        self.assertIn("for (uint64_t step = 0; step <= GFX_HINT_REACH; step += 0x4000)", body)
        self.assertIn("uint64_t up = anchor + step;", body)
        self.assertLess(body.index("uint64_t up = anchor + step;"), body.index("uint64_t down"))


class StructuralDerivation(unittest.TestCase):
    """A14's tables are derived from the image, not searched for in DRAM.

    The 11:33 run settled the question the earlier runs were circling: the page
    that carries the marker at 0x8006d4a80 has no info block behind it, because
    the marker there is an instruction literal and the words around it are the
    firmware's own MMU stack. So the A13 arithmetic cannot be made to work by
    trying more offsets - there is nothing to read at any of them.

    What the image does carry is its own root: the TTBR1 install in the first
    text page loads eight stamped bytes out of `__TEXT._rtk_patchbay` and stores
    them straight into TTBR1_EL1, and the eight level-2 tables those bytes point
    at are `_rtk_page_tables`. Both are in the file, so both are in the log, and
    the model that connects them is a prediction the run can falsify rather than
    an offset another device's build supplied.
    """

    def setUp(self):
        self.source = read(GFX_C)

    def test_the_constants_are_the_ones_the_image_has(self):
        """Every value here is read off armfw_g13p.im4p, not inherited."""
        expected = {
            "GFX_IMAGE_VA": 0xFFFFFF8000000000,
            "GFX_IMAGE_MARKER_VA": 0xFFFFFF8000000A80,
            "GFX_IMAGE_DATA_VA": 0xFFFFFF800004C000,
            "GFX_ROOT_SLOT_VA": 0xFFFFFF8000047FAE,
            "GFX_PAGE_TABLES_VA": 0xFFFFFF8000074000,
            "GFX_PAGE_TABLES_SIZE": 0x20000,
        }
        for name, value in expected.items():
            match = re.search(r"#define\s+" + name + r"\s+(0x[0-9A-Fa-f]+)", self.source)
            self.assertIsNotNone(match, name)
            self.assertEqual(int(match.group(1), 16), value, name)

    def test_the_derivation_runs_before_the_dram_sweep(self):
        """Three reads on a page already named beat 256 mappings of a guess."""
        body = function_body(self.source, "gfx_find_registry")
        self.assertIsNotNone(body)
        self.assertLess(body.index("gfx_derive_from_text("),
                        body.index("gfx_search_dram_near("))

    def test_the_root_is_read_from_the_slot_the_firmware_reads(self):
        body = function_body(self.source, "gfx_derive_from_text")
        self.assertIsNotNone(body)
        self.assertIn("GFX_ROOT_SLOT_VA - GFX_IMAGE_VA", body)
        self.assertIn("gfx_read_pa64(root_at, &slot)", body)

    def test_the_slot_is_read_the_way_ttbr1_reads_it(self):
        """TTBR1 masks the ASID above bit 47 and the bits below the base."""
        body = function_body(self.source, "gfx_derive_from_text")
        self.assertIsNotNone(body)
        self.assertIn("slot & GFX_TTE_PA_MASK & ~0x3fffULL", body)
        self.assertIn("gfx_pa_is_dram(candidate)", body)

    def test_a_slot_stamped_with_a_firmware_address_is_translated(self):
        """`_rtk_boot_l1` sits at image 0x61590, and `msr ttbr1_el1` truncates
        rather than refusing, so the slot's encodings are still tried."""
        body = function_body(self.source, "gfx_derive_from_text")
        self.assertIsNotNone(body)
        self.assertIn("slot - GFX_IMAGE_VA", body)
        self.assertIn("the slot as one of the image's addresses", body)
        self.assertIn("the slot as an image offset", body)

    def test_the_section_table_names_the_root_before_the_slot_does(self):
        """The slot is consumed at boot: the 16:57 run read it and found 0x8,
        while `__DATA._rtk_boot_l1` is a named 0x40-byte section of eight
        entries. A candidate built from the section table has to be tried
        first, and `_rtk_page_tables` is exactly eight 16 KB tables, which is
        the arithmetic that makes the claim testable."""
        body = function_body(self.source, "gfx_derive_from_text")
        self.assertIsNotNone(body)
        self.assertLess(body.index("GFX_BOOT_L1_VA - GFX_IMAGE_VA"),
                        body.index("slot & GFX_TTE_PA_MASK"))
        self.assertIn("the section table's _rtk_boot_l1", body)

    def test_the_boot_l1_is_eight_entries_at_a_named_address(self):
        for name, value in {"GFX_BOOT_L1_VA": 0xFFFFFF8000061590,
                            "GFX_BOOT_L1_ENTRIES": 8}.items():
            match = re.search(r"#define\s+" + name + r"\s+(0x[0-9A-Fa-f]+|\d+)",
                              self.source)
            self.assertIsNotNone(match, name)
            self.assertEqual(int(match.group(1), 0), value, name)

    def test_the_page_tables_section_is_eight_tables_of_one_stride(self):
        """0x20000 / 0x40 = 0x800, and each level-1 entry covers 64 GB through
        a 16 KB level-2 table: eight tables of 0x4000 fill the section, so
        entry *i* of the root is `_rtk_page_tables + i * 0x4000`."""
        values = {}
        for name in ("GFX_PAGE_TABLES_VA", "GFX_PAGE_TABLES_SIZE",
                     "GFX_BOOT_L1_VA", "GFX_ROOT_ENTRIES"):
            match = re.search(r"#define\s+" + name + r"\s+(0x[0-9A-Fa-f]+|\d+)",
                              self.source)
            self.assertIsNotNone(match, name)
            values[name] = int(match.group(1), 0)
        self.assertEqual(values["GFX_PAGE_TABLES_SIZE"], 8 * 0x4000)
        self.assertEqual(values["GFX_ROOT_ENTRIES"], 8)
        self.assertLess(values["GFX_BOOT_L1_VA"], values["GFX_PAGE_TABLES_VA"])

    def test_the_marker_identifies_the_image(self):
        body = function_body(self.source, "gfx_derive_from_text")
        self.assertIsNotNone(body)
        self.assertIn("marker != GFX_REGISTRY_MARKER", body)

    def test_the_root_has_to_be_eight_distinct_tables(self):
        body = function_body(self.source, "gfx_root_shape")
        self.assertIsNotNone(body)
        self.assertIn("if (valid != GFX_ROOT_ENTRIES)", body)
        self.assertIn("duplicate", body)
        self.assertIn("gfx_pa_is_dram(target)", body)

    def test_the_window_entry_is_read_before_it_is_used(self):
        body = function_body(self.source, "gfx_root_shape")
        self.assertIsNotNone(body)
        self.assertIn("entries[7] & GFX_TTE_PA_MASK", body)
        self.assertIn("(*window_entry & 0x3) == 0", body)

    def test_a_rejected_shape_costs_a_fallback_not_a_reboot(self):
        """The gate returns a verdict; it does not stop the run by itself."""
        body = function_body(self.source, "gfx_derive_from_text")
        self.assertIsNotNone(body)
        self.assertIn("if (gfx_root_shape(", body)
        self.assertIn("root_pa == 0", body)

    def test_where_the_tables_sit_is_recorded_not_required(self):
        """A firmware whose tables moved still has a usable root."""
        body = function_body(self.source, "gfx_root_shape")
        self.assertIsNotNone(body)
        self.assertIn("(*predicted)++", body)
        self.assertNotIn("if (predicted != GFX_ROOT_ENTRIES)", body)
        self.assertIn("(%u of %d there)", function_body(self.source, "gfx_derive_from_text"))

    def test_a_rejected_derivation_still_uses_the_old_search(self):
        body = function_body(self.source, "gfx_find_registry")
        self.assertIsNotNone(body)
        self.assertLess(body.index("gfx_derive_from_text("),
                        body.index("gfx_search_dram_near("))
        self.assertIn("if (gfx_derive_from_text(", body)

    def test_the_window_write_cannot_leave_the_block_it_mapped(self):
        """`target_gfx_addr` is the window VA of the leaf entry, and the only
        block in the window that maps anything of ours is entry 0. If the mask
        and the offset did not reconstruct the physical address, the store would
        land in one of the firmware's remaining blocks instead - so the identity
        is checked here, over the whole measured DRAM range."""
        body = function_body(self.source, "gfx_build_tables")
        self.assertIsNotNone(body)
        self.assertIn("0xFFFFFFF000000000ULL |", body)
        self.assertIn("& 0x1FFC000ULL", body)
        self.assertIn("& 0xFFFFFE000000ULL", body)

        mask, offset, low = 0xFFFFFE000000, 0x1FFC000, 0x3FFF
        self.assertLess(offset + low, 0x2000000,
                        "the entry offset has to stay inside one 32 MB block")
        for pa in (0x800000000, 0x8006D4000, 0x800DD8000, 0x8E63D4000):
            self.assertEqual((pa & mask) | (pa & offset) | (pa & low), pa)

    def test_the_failure_to_find_a_root_dumps_the_section_table_s_tables(self):
        """One question is left when every candidate is rejected: did the loader
        build `_rtk_page_tables` at all? Eight frames, four words each, DRAM
        only, and only on the path that found nothing."""
        body = function_body(self.source, "gfx_derive_from_text")
        self.assertIsNotNone(body)
        self.assertIn("gfx_dump_page_tables(text_pa, data_pa)", body)
        self.assertLess(body.index("gfx_root_shape("),
                        body.index("gfx_dump_page_tables(text_pa, data_pa)"))

        dump = function_body(self.source, "gfx_dump_page_tables")
        self.assertIsNotNone(dump)
        self.assertIn("gfx_pa_is_dram(frame)", dump)
        self.assertIn("GFX_PAGE_TABLES_VA - GFX_IMAGE_VA", dump)
        self.assertIn("GFX_ROOT_ENTRIES", dump)

    def test_the_data_segment_is_found_rather_than_assumed(self):
        """`text_pa + 0x4c000` is another image's text: the 18:16 run read that
        address and matched ISP firmware. So `__DATA` is located before any of
        its sections is named, and a run that cannot find it says so instead of
        reading a page that belongs to something else."""
        body = function_body(self.source, "gfx_derive_from_text")
        self.assertIsNotNone(body)
        self.assertIn("uint64_t data_pa = gfx_find_image_data(text_pa);", body)
        # Offsets from that segment, not from `__TEXT`.
        self.assertIn("GFX_BOOT_L1_VA - GFX_IMAGE_DATA_VA", body)
        self.assertIn("GFX_PAGE_TABLES_VA - GFX_IMAGE_DATA_VA", body)
        # The text-relative reading survives only as the fallback arm.
        self.assertNotIn("info->data_pa = text_pa +", body)

    def test_the_data_signature_is_the_mtab_head(self):
        """`_rtk_mtab` is the one run of qwords in the firmware set that occurs
        once; if the constant in the source were not those bytes, the search
        would be looking for the wrong thing and would still be believable."""
        match = re.search(r"kGfxMtabHead\[4\]\s*=\s*\{(.*?)\};", self.source, re.S)
        self.assertIsNotNone(match)
        values = [number(v) for v in re.findall(r"0x[0-9A-Fa-f]+ULL", match.group(1))]
        self.assertEqual(values, [0x803000000002FCCC, 0x0, 0x0, 0x802000000002FCB0])

        # And it is looked for where `_rtk_mtab` starts: a page boundary.
        match = re.search(r"#define\s+GFX_DATA_MTAB_OFF\s+(0x[0-9A-Fa-f]+)", self.source)
        self.assertIsNotNone(match)
        self.assertEqual(int(match.group(1), 16) % 0x4000, 0)

    def test_a_signature_hit_is_confirmed_by_the_stack_fill(self):
        """A qword can match by luck; a page of "RTKSTACK" cannot. The section
        after `_rtk_mtab` is that fill, and the search only accepts a hit whose
        next page holds it."""
        body = function_body(self.source, "gfx_find_image_data")
        self.assertIsNotNone(body)
        self.assertIn("GFX_DATA_STACK_OFF", body)
        self.assertIn("GFX_RTK_STACK_FILL", body)
        self.assertIn("data_pa = hit - GFX_DATA_MTAB_OFF", body)

        match = re.search(r"#define\s+GFX_RTK_STACK_FILL\s+(0x[0-9A-Fa-f]+)", self.source)
        self.assertIsNotNone(match)
        # "RTKSTACK", little endian.
        self.assertEqual(int(match.group(1), 16).to_bytes(8, "little"), b"RTKSTACK")

    def test_the_arena_scans_stay_inside_measured_dram(self):
        """Every page either scan touches is DRAM, so a wrong guess costs a
        read that returns nothing and not a bus error - the same rule the rest
        of the search follows. And since the 20:04 panic the read is bounded on
        both sides: the kernel map where it covers a page, the aperture where it
        does not, and there only for a frame SPTM's table does not protect."""
        bounds = function_body(self.source, "gfx_arena_bounds")
        self.assertIsNotNone(bounds)
        self.assertIn("0x800000000ULL", bounds)
        self.assertIn("gGfxDramLimit", bounds)

        for name in ("gfx_find_image_data", "gfx_scan_arena_for_root"):
            body = function_body(self.source, name)
            self.assertIsNotNone(body, name)
            self.assertIn("gfx_read_arena_block(base, block, 0x10000)", body)
            if name == "gfx_scan_arena_for_root":
                self.assertIn("gfx_pa_is_dram(page)", body)
            else:
                self.assertIn("gfx_pa_is_dram(data_pa)", body)

    def test_the_arena_scan_accepts_nothing_but_the_root_shape(self):
        """Without the section table there is still one question a page can
        answer: are its eight qwords level-2 descriptors into DRAM, distinct and
        adjacent, with entry 7 mapping the window? That is the gate, and the
        scan only proposes pages to it."""
        body = function_body(self.source, "gfx_scan_arena_for_root")
        self.assertIsNotNone(body)
        self.assertIn("GFX_ROOT_ENTRIES", body)
        self.assertIn("(entry & 0x3) != 0x3", body)
        self.assertIn("GFX_TABLE_LOCALITY", body)
        self.assertIn("high - low > GFX_TABLE_LOCALITY", body)
        self.assertIn("gfx_pa_is_dram(target)", body)
        self.assertIn("gfx_root_shape(page, tables_pa, entries, window_table,", body)
        # The gate is asked silently: dozens of pages are proposed per run.
        self.assertIn("&predicted, false)", body)

    def test_the_scan_prefers_the_image_s_own_table_layout(self):
        """An ISP image sits in the same arena and has a root of its own; taking
        that one would put every write through the wrong firmware. The image's
        `_rtk_page_tables` is one 0x20000 run, so `T + i*0x4000` is tried first
        and the looser locality test only after it."""
        body = function_body(self.source, "gfx_scan_arena_for_root")
        self.assertIsNotNone(body)
        self.assertIn("for (uint32_t pass = 0; pass < 2; pass++)", body)
        self.assertIn("contiguous_only", body)
        self.assertIn("target != first_table + (uint64_t)i * 0x4000", body)
        self.assertLess(body.index("target != first_table + (uint64_t)i * 0x4000"),
                        body.index("high - low > GFX_TABLE_LOCALITY"))
        # And once the segment is known, the search is confined to it.
        self.assertIn("hi = data_pa + GFX_IMAGE_DATA_SIZE;", body)
        self.assertIn("gfx_arena_bounds(text_pa, &lo, &hi);", body)

    def test_the_arena_scan_runs_only_after_the_named_candidates(self):
        """The scan costs hundreds of mappings. A named candidate costs eight
        reads, so every one of them has to be tried first, and the scan has to
        be able to fail without stopping the run."""
        body = function_body(self.source, "gfx_derive_from_text")
        self.assertIsNotNone(body)
        self.assertLess(body.index("for (uint32_t c = 0; c < n_candidates"),
                        body.index("gfx_scan_arena_for_root("))
        self.assertLess(body.index("if (root_pa == 0)"),
                        body.index("gfx_scan_arena_for_root("))
        # And its refusal is not the end: the dump still runs.
        self.assertLess(body.index("gfx_scan_arena_for_root("),
                        body.index("gfx_dump_page_tables(text_pa, data_pa)"))

    def test_the_scan_hands_back_where_the_tables_were(self):
        """`predicted` counts the root's tables that fell inside the section the
        image names. A scan that found the root and reported none would say the
        tables are somewhere else, and that line is exactly what the next run is
        read for."""
        scan = function_body(self.source, "gfx_scan_arena_for_root")
        self.assertIsNotNone(scan)
        self.assertIn("*predicted_out = predicted;", scan)

        body = function_body(self.source, "gfx_derive_from_text")
        self.assertIn("&window_entry, &predicted))", body)

    def test_the_arena_reach_clears_the_isp_image(self):
        """The segment lives past whatever the loader placed first, and on this
        device that is an ISP firmware image measured at 22 MB. A reach that
        stopped short of it would never see `__DATA` and would blame the
        signature."""
        match = re.search(r"#define\s+GFX_ARENA_ABOVE\s+(0x[0-9A-Fa-f]+)", self.source)
        self.assertIsNotNone(match)
        self.assertGreaterEqual(int(match.group(1), 16), 0x1600000)

        match = re.search(r"#define\s+GFX_ARENA_BELOW\s+(0x[0-9A-Fa-f]+)", self.source)
        self.assertIsNotNone(match)
        self.assertGreater(int(match.group(1), 16), 0)

    def test_the_shellcode_goes_where_the_image_says_it_is_free(self):
        body = function_body(self.source, "gfx_find_spare_page")
        self.assertIsNotNone(body)
        self.assertIn("kGfxSparePages", body)
        self.assertIn("gfx_span_is_zero", body)

    def test_the_spare_span_is_checked_in_live_memory(self):
        """A page that is zero in the file can be filled by the loader, so the
        check reads the page as it is now, not as the file has it."""
        body = function_body(self.source, "gfx_span_is_zero")
        self.assertIsNotNone(body)
        self.assertIn("gfx_read_page(page, pagebuf)", body)
        self.assertIn("!= 0) return false;", body)

    def test_the_a13_shellcode_page_is_not_reused(self):
        body = function_body(self.source, "gfx_run_patchfinder")
        self.assertIsNotNone(body)
        self.assertNotIn("shc_offset = 0x2000", body)

    def test_the_ttbr1_install_takes_the_value_from_the_call(self):
        """A14 has no bfxil to hook: the call that produces the root is the site."""
        body = function_body(self.source, "gfx_patchfinder_msr")
        self.assertIsNotNone(body)
        self.assertIn("0xD5182020", body)
        self.assertIn("(call & 0xFC000000) != 0x94000000", body)
        self.assertIn("0xD5033F9F", body)

    def test_the_hook_carries_the_whole_patch_and_returns_past_the_dsb(self):
        """A countdown branches straight to the dsb, so the hook cannot assume the
        firmware just installed the root: it installs one, invalidates, stores."""
        body = function_body(self.source, "gfx_gen_shellcode")
        self.assertIsNotNone(body)
        self.assertIn("info->firmware_method == 3", body)
        self.assertIn("info->hook_offset + 0x4", body)
        install = body.index("0xD5182020")            # msr ttbr1_el1, x0
        invalidate = body.index("0xD508871F")         # tlbi vmalle1
        store = body.index("0xF9000128")              # str x8, [x9]
        self.assertLess(install, invalidate)
        self.assertLess(invalidate, store)

    def test_the_one_site_patch_does_not_write_the_load_site(self):
        """Writing there would be a branch that mostly does not execute."""
        patchfinder = function_body(self.source, "gfx_patchfinder_msr")
        self.assertIsNotNone(patchfinder)
        self.assertIn("info->patch_load_site = false;", patchfinder)
        save = function_body(self.source, "gfx_save_firmware")
        self.assertIsNotNone(save)
        self.assertIn("if (info->patch_load_site)", save)
        patch = function_body(self.source, "gfx_patch_firmware")
        self.assertIsNotNone(patch)
        self.assertIn("skip_ttbr1 = !info->patch_load_site;", patch)
        restore = function_body(self.source, "gfx_restore_firmware")
        self.assertIsNotNone(restore)
        self.assertIn("gGfx.saved_ttbr1_size", restore)

    def test_the_window_table_is_copied_rather_than_emptied(self):
        """The firmware keeps running on the new root; its other window entries
        have to survive the patch, and a table that cannot be read is a refusal
        rather than an empty page."""
        body = function_body(self.source, "gfx_build_tables")
        self.assertIsNotNone(body)
        self.assertIn("gfx_mem_copy(l2, (void *)window_src, 0x4000)", body)
        self.assertIn("data[0x38]", body)
        self.assertIn("refusing to", body)
        self.assertIn("gfx_pa_is_dram(window_table_pa)", body)

    def test_the_a13_shape_still_keeps_the_branch_it_returns_to(self):
        body = function_body(self.source, "gfx_gen_shellcode")
        self.assertIsNotNone(body)
        self.assertIn("info->ttbr1_keep_word", body)
        patchfinder = function_body(self.source, "gfx_run_patchfinder")
        self.assertIn("info->ttbr1_keep_word = next;", patchfinder)

    def test_the_root_does_not_need_a_kernel_mapping(self):
        """The firmware lives in DRAM the kernel never mapped, so the entries
        come from the aperture and `gfx_phystokv` is allowed to fail."""
        body = function_body(self.source, "gfx_build_tables")
        self.assertIsNotNone(body)
        self.assertIn("info->root_entries[i]", body)
        self.assertIn("using the eight entries read from the image", body)
        self.assertIn("if (info->ttbr_kva == 0 || kreadbuf(", body)

    def test_the_specific_install_is_tried_before_the_generic_pattern(self):
        """`cmp x0, #0` + b.cond occurs thousands of times; the bl+msr pair does
        not, so a wrong-but-plausible A13 match must not be able to pre-empt it."""
        body = function_body(self.source, "gfx_run_patchfinder")
        self.assertIsNotNone(body)
        self.assertLess(body.index("gfx_patchfinder_msr("),
                        body.index("0xF100001F /* cmp x0, #0 */"))

    def test_the_dsb_hook_is_restored_as_a_dsb(self):
        body = function_body(self.source, "gfx_wait_for_pte")
        self.assertIsNotNone(body)
        self.assertIn("gGfx.info.hook_clear_word", body)
        self.assertNotIn("0xF100003F", body)


class PersistenceGate(unittest.TestCase):
    """The PTE the GPU installs is verified, not trusted (Â§7.4, prediction 3)."""

    def setUp(self):
        self.source = read(BYPASS_C)


    def test_the_pte_is_checked_after_install_and_after_the_first_write(self):
        install = self.source.index("gfx_g13_install(&gInfo)")
        publish = self.source.index("gPrimitives.physwritebuf = sptm_pplwrite_buf")

        checks = [match.start() for match in re.finditer(r"gfx_g13_pte_live\(\)", self.source)]
        self.assertGreaterEqual(len(checks), 2)
        for check in checks:
            self.assertLess(install, check)
            self.assertLess(check, publish)

    def test_the_primary_check_still_runs_first(self):
        """A PAPT write is the real proof; persistence is the additional one."""
        verify = self.source.index("sptm_bypass_verify_papt()")
        publish = self.source.index("gPrimitives.physwritebuf = sptm_pplwrite_buf")
        self.assertLess(verify, publish)


class WindowIdentity(unittest.TestCase):
    """The window must be proven to expose *this* mapping, not a descriptor.

    A page table is made of level-3 descriptors, so "the value read back looks
    like a PTE" is satisfied by every page table on the device. The panic on
    24A446 is what that costs: an address that was computed, believed, and used
    as a write target. The window is now proven by identity - the same qword,
    read through the kernel's direct map on one side and through the alias on
    the other - and the adoption path proves it describes the mapping instead of
    proving its shape.
    """

    def setUp(self):
        self.source = read(GFX_C)

    def test_the_entry_is_read_through_the_direct_map_before_the_patch(self):
        body = function_body(self.source, "gfx_build_tables")
        self.assertIsNotNone(body)
        self.assertIn("info->window_entry = kread64(phystokv(mapping_pte))", body)

    def test_the_entry_has_to_describe_the_mapping(self):
        body = function_body(self.source, "gfx_build_tables")
        self.assertIsNotNone(body)
        self.assertIn("kvtophys(info->target_rw_mapping)", body)
        self.assertIn("GFX_TTE_PA_MASK", body)

    def test_install_compares_the_window_with_that_value(self):
        body = function_body(self.source, "gfx_g13_install")
        self.assertIsNotNone(body)
        self.assertIn("gGfx.orig_pte != gGfx.info.window_entry", body)
        # The old shape test is gone: a live descriptor is not evidence.
        self.assertNotIn("pa_bits", body)

    def test_adoption_requires_the_descriptor_to_describe_the_mapping(self):
        body = function_body(self.source, "gfx_g13_write")
        self.assertIsNotNone(body)
        self.assertIn("describes", body)
        self.assertIn("kvtophys(gGfx.info.target_rw_mapping)", body)


class NamedGiveUps(unittest.TestCase):
    """Every way the install path can give up has to say which read failed.

    The run that reaches a phone has one job: name the assumption that was
    wrong. A bare `return -1` costs a reboot-and-retry cycle, and after a panic
    it costs the whole run, because the process's stderr goes with it. So each
    give-up in the functions the install path runs has to be preceded by a
    gfx_log() that names the value it read - seven different kernel walks can
    each return nothing on a build whose offsets moved, and the log has to say
    which one did.
    """

    FUNCTIONS = ("gfx_build_tables", "gfx_patch_firmware", "gfx_g13_install",
                 "gfx_g13_write")

    def unnamed(self, name, source):
        body = function_body(source, name)
        self.assertIsNotNone(body, name)
        lines = body.splitlines()
        found = []
        for index, line in enumerate(lines):
            if "return -1;" not in line:
                continue
            window = "\n".join(lines[max(0, index - 6):index + 1])
            if "gfx_log(" not in window:
                found.append(f"{name}:{index + 1}: {line.strip()}")
        return found

    def test_every_give_up_in_the_install_path_names_a_value(self):
        source = read(GFX_C)
        problems = []
        for name in self.FUNCTIONS:
            problems += self.unnamed(name, source)
        self.assertEqual(problems, [])

    def test_the_check_sees_a_silent_give_up(self):
        """The rule is only worth having if it fails on the shape it forbids."""
        sample = ("\nstatic int f(void)\n{\n\tif (x) return -1;\n\tgfx_log(\"a\");\n"
                  "\treturn -1;\n\treturn 0;\n}\n")
        found = self.unnamed("f", sample)
        self.assertEqual(len(found), 1, found)
        self.assertIn("if (x) return -1;", found[0])


class ImageEvidence(unittest.TestCase):
    """The constants against the image they claim to come from.

    Every other test in this file compares the source with itself. This one opens
    `armfw_g13p.im4p` and checks the bytes: the marker, the spent slot, the
    `_rtk_mtab` signature, the "RTKSTACK" fill that confirms it, and the empty
    `_rtk_boot_l1` section that is why the root has to be searched for rather
    than read. It skips where the IPSW is not extracted - the point is that on
    the machine that derives these numbers, they are checked, not remembered.
    """

    PAYLOAD = 0x60          # image a000 inside the rkosftab container
    TEXT_FILE = PAYLOAD + 0x4000
    DATA_FILE = PAYLOAD + 0x50000

    def image(self):
        roots = [os.environ.get("TERMINUS_IPSW"),
                 r"D:\TermiusEX\iPhone13,2,iPhone13,3_27.0.1_24A446_Restore"]
        for root in roots:
            if not root:
                continue
            path = os.path.join(root, "Firmware", "agx", "armfw_g13p.im4p")
            if os.path.exists(path):
                return path
        raise unittest.SkipTest("the 24A446 IPSW is not extracted here")

    def setUp(self):
        self.source = read(GFX_C)
        path = self.image()
        sptm_tools = os.path.join(REPO, "tools", "sptm")
        if sptm_tools not in sys.path:
            sys.path.insert(0, sptm_tools)
        import im4p  # noqa: E402  (after the path is set)

        fields = im4p.load(path)
        self.payload, _codec = im4p.decode_payload(fields["payload"])

    def qword(self, offset):
        raw = self.payload[offset:offset + 8]
        self.assertEqual(len(raw), 8, f"payload ends before {offset:#x}")
        return int.from_bytes(raw, "little")

    def defines(self):
        values = {}
        for name in ("GFX_IMAGE_VA", "GFX_IMAGE_MARKER_VA", "GFX_ROOT_SLOT_VA",
                     "GFX_IMAGE_DATA_VA", "GFX_IMAGE_DATA_SIZE",
                     "GFX_BOOT_L1_VA", "GFX_PAGE_TABLES_VA", "GFX_DATA_STACK_OFF",
                     "GFX_DATA_MTAB_OFF", "GFX_DATA_BOOT_L1_OFF",
                     "GFX_DATA_TABLES_OFF"):
            match = re.search(r"#define\s+" + name + r"\s+(0x[0-9A-Fa-f]+)", self.source)
            self.assertIsNotNone(match, name)
            values[name] = int(match.group(1), 16)
        return values

    def test_the_marker_is_at_the_va_the_module_reads(self):

        values = self.defines()
        offset = self.TEXT_FILE + (values["GFX_IMAGE_MARKER_VA"] - values["GFX_IMAGE_VA"])
        self.assertEqual(offset, 0x4AE0)
        self.assertEqual(self.qword(offset), 0x7777777777777700)

    def test_the_stamped_slot_is_zero_in_the_file(self):

        values = self.defines()
        offset = self.TEXT_FILE + (values["GFX_ROOT_SLOT_VA"] - values["GFX_IMAGE_VA"])
        self.assertEqual(offset, 0x4C00E)
        self.assertEqual(self.qword(offset), 0)

    def test_the_data_offsets_are_where_the_sections_are(self):

        values = self.defines()
        data_va = values["GFX_IMAGE_DATA_VA"] - values["GFX_IMAGE_VA"]
        self.assertEqual(data_va, 0x4C000)
        expected = {
            "GFX_DATA_STACK_OFF": (0x59060, 0x4B434154534B5452),
            "GFX_DATA_MTAB_OFF": (0x74060, 0x803000000002FCCC),
            "GFX_DATA_BOOT_L1_OFF": (0x655F0, 0),
            "GFX_DATA_TABLES_OFF": (0x78060, None),
        }
        for name, (offset, first) in expected.items():
            self.assertEqual(self.DATA_FILE + values[name], offset, name)
            if first is not None:
                self.assertEqual(self.qword(offset), first, name)

    def test_the_root_is_empty_in_the_file_so_it_has_to_be_found(self):
        """`_rtk_boot_l1` is eight zero qwords on disk: the loader writes them at
        boot. That is the reason no amount of reading the file can place the
        root, and the reason the shape gate exists."""

        values = self.defines()
        offset = self.DATA_FILE + values["GFX_DATA_BOOT_L1_OFF"]
        zeros = self.payload[offset:offset + 0x40]
        self.assertEqual(len(zeros), 0x40)
        self.assertEqual(zeros, b"\x00" * 0x40)

    def test_the_file_is_linear_which_is_why_the_arithmetic_looked_right(self):
        """`__DATA`'s file data begins exactly where `__TEXT`'s ends, so
        `file = VA + 0x4060` holds across the whole image and `text_pa + 0x4c000`
        reads as the obvious place for the segment. The 18:16 run found ISP
        firmware there: a linear file says nothing about where the loader
        allocated the two segments in DRAM, and that gap is the mistake this
        test pins down."""
        self.assertEqual(self.TEXT_FILE + 0x4C000, self.DATA_FILE)
        # Every section offset agrees with that linear map.
        self.assertEqual(self.DATA_FILE + self.defines()["GFX_DATA_MTAB_OFF"],
                         0x4060 + 0x70000)
        # `__DATA` is 0x9c000 of virtual space, and its signature is 0x24000 in.
        self.assertEqual(self.defines()["GFX_IMAGE_DATA_SIZE"], 0x9C000)
        self.assertLess(self.defines()["GFX_DATA_MTAB_OFF"],
                        self.defines()["GFX_IMAGE_DATA_SIZE"])


class Teardown(unittest.TestCase):
    def setUp(self):
        self.source = read(GFX_C)

    def test_deinit_restores_the_firmware_after_stopping_the_copier(self):
        body = function_body(self.source, "gfx_g13_deinit")
        self.assertIsNotNone(body)
        self.assertIn("stop_write = true", body)
        self.assertLess(body.index("stop_write = true"), body.index("gfx_restore_firmware()"))

    def test_deinit_restores_the_original_pte(self):
        body = function_body(self.source, "gfx_g13_deinit")
        self.assertIn("orig_pte", body)

    def test_the_firmware_is_saved_before_the_first_write(self):
        body = function_body(self.source, "gfx_patch_firmware")
        self.assertIsNotNone(body)
        self.assertIn("gfx_save_firmware()", body)
        self.assertLess(body.index("gfx_save_firmware()"), body.index("pthread_create"))

    def test_the_hook_is_restored_before_the_shellcode(self):
        body = function_body(self.source, "gfx_restore_firmware")
        self.assertIsNotNone(body)
        self.assertLess(body.index("saved_hook"), body.index("saved_shc"))


class BoundedWait(unittest.TestCase):
    def test_the_pte_wait_cannot_hang_forever(self):
        source = read(GFX_C)
        self.assertIn("#define GFX_PTE_WAIT_TICKS", source)
        body = function_body(source, "gfx_wait_for_pte")
        self.assertIsNotNone(body)
        self.assertIn("GFX_PTE_WAIT_TICKS", body)
        self.assertIn("wait_result = -1", body)

    def test_a_failed_wait_fails_the_patch(self):
        source = read(GFX_C)
        body = function_body(source, "gfx_patch_firmware")
        self.assertIn("wait_result", body)
        self.assertIn("return -1", body)


class DeclaredApi(unittest.TestCase):
    """The header is the module's contract; every entry point has to be in it."""

    ENTRIES = (
        "gfx_g13_diagnose",
        "gfx_g13_probe_environment",
        "gfx_g13_report_environment",
        "gfx_g13_install",
        "gfx_g13_write",
        "gfx_g13_installed_pte",
        "gfx_g13_pte_live",
        "gfx_g13_repair",
        "gfx_g13_ready",
        "gfx_g13_window_va",
        "gfx_g13_deinit",
        "gfx_g13_report",
    )

    def test_every_entry_point_is_declared_and_defined(self):
        header = read(GFX_H)
        source = read(GFX_C)
        for entry in self.ENTRIES:
            self.assertRegex(header, r"\b" + entry + r"\s*\(", entry)
            self.assertRegex(source, r"\n[A-Za-z_][A-Za-z0-9_ \*]*\b" + entry + r"\s*\(",
                             entry)

    def test_nothing_is_defined_without_a_declaration(self):
        header = read(GFX_H)
        source = read(GFX_C)
        defined = re.findall(r"\n(?:int|bool|uint64_t|void)\s+(gfx_g13_\w+)\s*\(", source)
        self.assertTrue(defined)
        for name in defined:
            self.assertIn(name, header)


class RealHeaders(unittest.TestCase):
    """The stub declarations are hand-written, so they can disagree with the fork.

    `check.py` therefore parses the module a second time against libjailbreak's
    real headers. These tests cover the discovery and the overlay, which are the
    parts that silently stop happening (a walk that misses the Dopamine tree just
    skips the pass, and the check quietly goes back to stubs only).
    """

    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            "syntaxcheck_check", os.path.join(REPO, "tools", "syntaxcheck", "check.py"))
        self.check = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.check)
        self.module = self.check.MODULE_DEFAULT
        if not os.path.isdir(self.module):
            raise unittest.SkipTest("the Dopamine checkout is not next to this one")

    def test_the_forks_headers_are_found_from_the_module_directory(self):
        found = self.check.libjailbreak_headers(self.module)
        if found is None:
            raise unittest.SkipTest("Dopamine is present but libjailbreak is not")
        self.assertTrue(found.replace("\\", "/").endswith("BaseBin/libjailbreak/src"))
        # The three the module's contract rests on.
        for header in ("primitives_external.h", "info.h", "kernel.h"):
            self.assertTrue(os.path.exists(os.path.join(found, header)), header)

    def test_the_overlay_carries_every_header_but_short_circuits_util(self):
        found = self.check.libjailbreak_headers(self.module)
        if found is None:
            raise unittest.SkipTest("Dopamine is present but libjailbreak is not")

        overlay = self.check.real_header_overlay(found)
        try:
            names = set(os.listdir(os.path.join(overlay, "libjailbreak")))
            real = {name for name in os.listdir(found) if name.endswith(".h")}
            self.assertEqual(names, real)
            with open(os.path.join(overlay, "libjailbreak", "util.h"),
                      encoding="utf-8") as handle:
                util = handle.read()
            self.assertIn("proc_self", util)
            self.assertNotIn("jbroot", util, "the overlay must not pull ChOma back in")
        finally:
            shutil.rmtree(overlay, ignore_errors=True)


class StubCoverage(unittest.TestCase):
    """`tools/syntaxcheck` cannot check a file whose includes it cannot resolve."""

    def test_every_system_include_has_a_stub(self):
        """Every include in the module, headers included.

        Only the two `.c` files were scanned at first, which left the headers
        uncovered - and a header is where an include is most likely to be added
        without anyone noticing that the compiler-free check has stopped
        reaching the file that uses it.
        """
        if not os.path.isdir(MODULE):
            raise unittest.SkipTest("the Dopamine checkout is not next to this one")
        missing = []
        for name in sorted(os.listdir(MODULE)):
            if not name.endswith((".c", ".h")):
                continue
            for include in re.findall(r"#include\s+<([^>]+)>", read(os.path.join(MODULE, name))):
                if not os.path.exists(os.path.join(STUBS, include)):
                    missing.append(f"{name}: <{include}>")
        self.assertEqual(missing, [], "add the stub file, or the check stops covering these sources")

    def test_the_module_does_not_include_the_wide_util_header_unused(self):
        """util.h is needed for proc_self in gfx_g13.c and nothing in sptm_bypass.c."""
        self.assertIn("libjailbreak/util.h", read(GFX_C))
        self.assertNotIn("libjailbreak/util.h", read(BYPASS_C))


if __name__ == "__main__":
    unittest.main()
