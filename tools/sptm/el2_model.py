#!/usr/bin/env python3
"""Static model of SPTM's enforcement surface, derived from the monitor binary.

The chain in SPTM-JAILBREAK-CHAIN.md rests on a picture of what SPTM actually
enforces.  This tool derives that picture from the binary instead of asserting
it, and prints a verdict per proposition:

  Q1  Does SPTM walk EL1 page tables in the fault path?
      Mechanism would be an `at` operation or an HPFAR_EL2 read.  A monitor
      that validated mappings per access would have both in the exception
      path; a monitor that validates only when called has neither.

  Q2  Does SPTM hold XNU under a second-stage mapping?
      Decided by what it writes to VTTBR_EL2/VTCR_EL2 on the XNU path.

  Q3  Does SPTM maintain TLBs, and for which regime?

  Q4  Are the EL1 translation roots installed from EL2?
      TTBR0_EL1/TTBR1_EL1/TCR_EL1 writes plus TLB invalidation, executed by
      the monitor, make it authoritative over the top of the walk while
      leaving the leaves to XNU.

  Q5  Which DMA (DART) implementation is compiled in, so the device's own
      device tree can be checked against it.

Access direction is tracked for every system register: an `msr hpfar_el2` is
not evidence of reading fault information, and treating it as such inverts the
conclusion.

Usage:
    el2_model.py model <sptm.bin> [--json out.json]
    el2_model.py check <sptm.bin> <expect.json>
    el2_model.py dt <DeviceTree.adt> [--json out.json]
    el2_model.py sweep                    # every sliced binary under .work

`check` exits non-zero when the binary no longer matches the recorded model,
so a firmware update that changes any of this fails CI loudly instead of
silently invalidating the design documents.
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import analyze  # noqa: E402

try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
except ImportError:  # pragma: no cover - the sptm-analysis job installs it
    Cs = None

S_ATTR_PURE_INSTRUCTIONS = 0x80000400

WATCHED = (
    "far_el2", "esr_el2", "hpfar_el2", "elr_el2", "spsr_el2",
    "far_el1", "esr_el1",
    "vttbr_el2", "vtcr_el2",
    "ttbr0_el2", "ttbr1_el2",
    "ttbr0_el1", "ttbr1_el1",
    "tcr_el1", "tcr_el2",
    "sctlr_el1", "sctlr_el2",
    "hcr_el2",
)

# Calls that can add, remove or restate a mapping.
MAPPING_CALLS = (
    "SPTM_FUNCTIONID_MAP_PAGE",
    "SPTM_FUNCTIONID_MAP_TABLE",
    "SPTM_FUNCTIONID_UNMAP_TABLE",
    "SPTM_FUNCTIONID_UPDATE_REGION",
    "SPTM_FUNCTIONID_UPDATE_DISJOINT",
    "SPTM_FUNCTIONID_UPDATE_DISJOINT_MULTIPAGE",
    "SPTM_FUNCTIONID_UNMAP_REGION",
    "SPTM_FUNCTIONID_UNMAP_DISJOINT",
    "SPTM_FUNCTIONID_SLIDE_REGION",
    "SPTM_FUNCTIONID_NEST_REGION",
    "SPTM_FUNCTIONID_UNNEST_REGION",
    "SPTM_FUNCTIONID_CONFIGURE_SHAREDREGION",
    "SPTM_FUNCTIONID_SET_SHARED_REGION",
    "SPTM_FUNCTIONID_CONFIGURE_ROOT",
    "SPTM_FUNCTIONID_SWITCH_ROOT",
    "SPTM_FUNCTIONID_CONDEMN_LEAF_TABLE",
    "SPTM_FUNCTIONID_UNCONDEMN_LEAF_TABLE",
)

# Boot-only: usable until LOCKDOWN, not part of the runtime map API.
BOOT_CALLS = (
    "SPTM_FUNCTIONID_LOCKDOWN",
    "SPTM_FUNCTIONID_RETYPE",
    "SPTM_FUNCTIONID_REGISTER_CPU",
    "SPTM_FUNCTIONID_FIXUPS_COMPLETE",
    "SPTM_FUNCTIONID_REGISTER_EXC_RETURN",
    "SPTM_FUNCTIONID_SPTM_SERIAL_PUTC",
    "SPTM_FUNCTIONID_SPTM_SERIAL_DISABLE",
    "SPTM_FUNCTIONID_OUTPUT_AREA",
)


def insn_sections(macho):
    for section in macho.sections:
        if section.flags & S_ATTR_PURE_INSTRUCTIONS and section.size:
            yield section


def parse_and_mask(op):
    """The immediate of `and Xd, Xn, #imm`, or None for any other form."""
    if op.count(",") != 2:
        return None
    match = re.search(r"#(0x[0-9a-fA-F]+|\d+)", op)
    return int(match.group(1), 0) if match else None


def scan_code(macho):
    """Collect per-register accesses (with direction), AT/TLBI ops, HCR masks.

    ``skipdata`` is mandatory, not cosmetic: without it capstone stops
    iterating at the first word it cannot decode, and the monitor's text has
    inline jump tables, so a plain linear sweep silently returns a fraction of
    the section -- it reported no HPFAR_EL2 access at all for a binary that has
    one.  The undecodable byte count is returned so the caller can judge
    coverage.
    """
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.skipdata = True
    regs = {name: {"read": [], "write": [], "zero_write": []} for name in WATCHED}
    at_sites = []
    tlbi_sites = []
    smc_sites = []
    branch_tables = []
    hcr_masks = []
    decoded = 0
    skipped = 0
    ret_sites = set()
    bti_sites = set()

    for section in insn_sections(macho):
        blob = macho.data[section.offset:section.offset + section.size]
        pending_hcr = None
        for insn in md.disasm(blob, section.addr):
            mnemonic = insn.mnemonic
            op = insn.op_str
            if mnemonic == ".byte":
                skipped += insn.size
                if pending_hcr is not None and insn.address - pending_hcr > 0x40:
                    pending_hcr = None
                continue
            decoded += 1
            if mnemonic in ("mrs", "msr"):
                # mrs reads its system register last (`mrs x0, sreg`); msr
                # writes it first (`msr sreg, x0`).  Taking `.split()[-1]` for
                # both silently drops every write in the binary.
                fields = [part.strip() for part in op.split(",")]
                token = fields[-1] if mnemonic == "mrs" else fields[0]
                if token in regs:
                    regs[token]["read" if mnemonic == "mrs" else "write"].append(insn.address)
                    if mnemonic == "msr" and len(fields) > 1 and fields[1] == "xzr":
                        regs[token]["zero_write"].append(insn.address)
                if token == "hcr_el2":
                    pending_hcr = insn.address if mnemonic == "mrs" else None
                elif pending_hcr is not None and insn.address - pending_hcr > 0x40:
                    pending_hcr = None
                continue
            if mnemonic == "and" and pending_hcr is not None:
                mask = parse_and_mask(op)
                if mask is not None:
                    hcr_masks.append({
                        "at": pending_hcr,
                        "mask": mask,
                        # Which HCR_EL2 bits the check looks at.  SPTM tells
                        # its XNU context apart from its guest context by
                        # masking with this value, so these three bits are the
                        # whole distinction it draws.
                        "inspects_vm": bool(mask & 1),
                        "inspects_tge": bool(mask & (1 << 27)),
                        "inspects_rw": bool(mask & (1 << 31)),
                    })
                continue
            if mnemonic == "at":
                at_sites.append({"at": insn.address, "op": op})
            elif mnemonic.startswith("tlbi"):
                tlbi_sites.append({"at": insn.address, "op": f"{mnemonic} {op}".strip()})
            elif mnemonic == "smc":
                smc_sites.append({"at": insn.address, "op": op})
            elif mnemonic in ("br", "braa", "braaz", "brab", "brabz"):
                branch_tables.append({"at": insn.address, "op": op})
            elif mnemonic in ("ret", "retab"):
                ret_sites.add(insn.address)
            elif mnemonic == "bti":
                bti_sites.add(insn.address)
    return {
        "regs": regs,
        "at": at_sites,
        "tlbi": tlbi_sites,
        "smc": smc_sites,
        "indirect_branch": branch_tables,
        "hcr_masks": hcr_masks,
        "decoded": decoded,
        "skipped_bytes": skipped,
        "ret_sites": ret_sites,
        "bti_sites": bti_sites,
    }


def is_leaf_accessor(address, code):
    """`bti c ; <one instruction> ; ret` -- a register getter or setter.

    SPTM keeps its system-register writes behind such stubs, so a write found
    there is a capability being handed to another routine, not a decision.
    """
    return (address - 4) in code["bti_sites"] and (address + 4) in code["ret_sites"]


def read_sites(regs, name):
    return regs[name]["read"]


def write_sites(regs, name):
    return regs[name]["write"]


def string_families(macho):
    strings = list(macho.strings())
    return {
        "strings": strings,
        "function_ids": [(va, s) for va, s in strings if s.startswith("SPTM_FUNCTIONID_")],
        "dart_tokens": sorted({m.group(1) for _va, s in strings
                               for m in [re.search(r"SPTM_(T[0-9A-Fa-f]{4})_DART_", s)] if m}),
        "dart_endpoints": [s for _va, s in strings
                           if re.search(r"SPTM_T[0-9A-Fa-f]{4}_DART_", s)],
        "dart_violations": [s for _va, s in strings
                            if re.search(r"VIOLATION_T[0-9A-Fa-f]{4}_DART_", s)],
        "uat_endpoints": [s for _va, s in strings if s.startswith("SPTM_UAT_ENDPOINT_")],
        "dispatch_tables": [s for _va, s in strings if s.startswith("SPTM_DISPATCH_TABLE_")],
        "ctrr": [s for _va, s in strings if "ctrr" in s.lower() and len(s) < 64],
    }


def build_model(macho):
    code = scan_code(macho)
    fam = string_families(macho)
    regs = code["regs"]

    fault_reads = sorted(read_sites(regs, "far_el2") + read_sites(regs, "esr_el2")
                         + read_sites(regs, "hpfar_el2"))
    fault_window = None
    if fault_reads:
        fault_window = {"lo": min(fault_reads), "hi": max(fault_reads),
                        "span": max(fault_reads) - min(fault_reads)}

    # Q1: a fault-path walk needs `at` or an HPFAR_EL2 read in the fault path.
    # An `at s1e1r` in a VA->PA helper is not that, so an `at` only counts when
    # it sits inside the fault frame's neighbourhood; HPFAR_EL2 must be read.
    fault_walk = "present"
    if not read_sites(regs, "hpfar_el2"):
        fault_walk = "absent"
        if fault_window:
            centre = fault_window["lo"]
            if any(abs(site["at"] - centre) <= 0x800 for site in code["at"]):
                fault_walk = "present"

    # Q2: what the XNU path does with VTTBR_EL2.  A write inside a
    # `bti c ; msr ; ret` accessor hands the register to another routine; it is
    # not a stage-2 table the monitor walks.
    vttbr_writes = write_sites(regs, "vttbr_el2")

    def role(address, reg, kind):
        if is_leaf_accessor(address, code):
            return "accessor"
        if kind == "write" and address in regs[reg]["zero_write"]:
            return "clear"
        return "install"

    stage2_sites = (
        [{"address": a, "reg": "vttbr_el2", "kind": "read", "role": role(a, "vttbr_el2", "read")}
         for a in read_sites(regs, "vttbr_el2")]
        + [{"address": a, "reg": "vttbr_el2", "kind": "write", "role": role(a, "vttbr_el2", "write")}
           for a in vttbr_writes]
        + [{"address": a, "reg": "vtcr_el2", "kind": kind, "role": role(a, "vtcr_el2", kind)}
           for kind, sites in (("read", read_sites(regs, "vtcr_el2")),
                               ("write", write_sites(regs, "vtcr_el2")))
           for a in sites]
    )
    if not stage2_sites:
        stage2 = "absent"
    elif all(site["role"] in ("accessor", "clear") for site in stage2_sites):
        # Nothing in the monitor walks a stage-2 tree; the register is only
        # handed to another routine or cleared on the way back to EL1.
        stage2 = "not-walked"
    else:
        stage2 = "walks-tables"

    function_names = sorted(s for _va, s in fam["function_ids"])
    mapping = [n for n in function_names if n in MAPPING_CALLS]
    boot_only = [n for n in function_names if n in BOOT_CALLS]
    unclassified = [n for n in function_names
                    if n not in MAPPING_CALLS and n not in BOOT_CALLS]

    roots_installed = bool(write_sites(regs, "ttbr0_el1")
                           or write_sites(regs, "ttbr1_el1")) and bool(code["tlbi"])

    return {
        "verdict": {
            "q1_fault_time_stage1_walk": fault_walk,
            "q2_second_stage_for_xnu": stage2,
            "q3_tlb_maintenance": "present" if code["tlbi"] else "absent",
            "q4_el1_roots_installed_from_el2": roots_installed,
            "q5_dma_implementation": fam["dart_tokens"],
        },
        "evidence": {
            "at_ops": code["at"],
            "at_sites": len(code["at"]),
            "tlbi_ops": sorted({s["op"] for s in code["tlbi"]}),
            "tlbi_sites": len(code["tlbi"]),
            "fault_register_reads": len(fault_reads),
            "fault_register_window": fault_window,
            "far_el2_reads": [{"address": a} for a in read_sites(regs, "far_el2")],
            "esr_el2_reads": [{"address": a} for a in read_sites(regs, "esr_el2")],
            "hpfar_el2_reads": len(read_sites(regs, "hpfar_el2")),
            "hpfar_el2_writes": len(write_sites(regs, "hpfar_el2")),
            "vttbr_el2_reads": len(read_sites(regs, "vttbr_el2")),
            "vttbr_el2_writes": len(vttbr_writes),
            "vtcr_el2_reads": len(read_sites(regs, "vtcr_el2")),
            "vtcr_el2_writes": len(write_sites(regs, "vtcr_el2")),
            "stage2_sites": stage2_sites,
            "hcr_reads": len(read_sites(regs, "hcr_el2")),
            "hcr_writes": len(write_sites(regs, "hcr_el2")),
            "hcr_masks": code["hcr_masks"],
            "el1_table_registers": {
                "ttbr0_el1_reads": len(read_sites(regs, "ttbr0_el1")),
                "ttbr0_el1_writes": len(write_sites(regs, "ttbr0_el1")),
                "ttbr1_el1_reads": len(read_sites(regs, "ttbr1_el1")),
                "ttbr1_el1_writes": len(write_sites(regs, "ttbr1_el1")),
                "tcr_el1_writes": len(write_sites(regs, "tcr_el1")),
                "sctlr_el1_writes": len(write_sites(regs, "sctlr_el1")),
            },
            "smc_sites": len(code["smc"]),
            "indirect_branches": len(code["indirect_branch"]),
            "instructions_decoded": code["decoded"],
            "bytes_not_decoded": code["skipped_bytes"],
        },
        "surface": {
            "function_ids": function_names,
            "mapping_calls": mapping,
            "boot_only_calls": boot_only,
            "unclassified_calls": unclassified,
            "uat_endpoints": sorted(fam["uat_endpoints"]),
            "dispatch_tables": sorted(fam["dispatch_tables"]),
            "dart_tokens": fam["dart_tokens"],
            "dart_endpoint_names": len(fam["dart_endpoints"]),
            "dart_violation_names": len(fam["dart_violations"]),
            "dart_violations": sorted(fam["dart_violations"]),
            "ctrr_symbols": sorted(fam["ctrr"]),
        },
        "binary": {
            "uuid": macho.uuid,
            "source_version": macho.describe()["source_version"],
            "sptm_version": macho.sptm_version(),
            "text_bytes": macho.section("__text").size,
        },
    }


def render(model):
    v, e, s, b = (model["verdict"], model["evidence"], model["surface"], model["binary"])
    out = [f"{b['uuid']}  {b['sptm_version']}  (source {b['source_version']})  "
           f"__text {b['text_bytes']} bytes",
           f"decoded {e['instructions_decoded']} instructions, "
           f"{e['bytes_not_decoded']} bytes not decoded", "", "verdict"]
    out.append(f"  Q1 fault-time stage-1 walk      {v['q1_fault_time_stage1_walk']}")
    out.append(f"     `at` ops {e['at_sites']}, HPFAR_EL2 reads {e['hpfar_el2_reads']} "
               f"(writes {e['hpfar_el2_writes']}), FAR/ESR_EL2 reads "
               f"{e['fault_register_reads']}")
    for site in e["at_ops"]:
        out.append(f"     at {site['op']} at 0x{site['at']:016x}")
    for site in e["far_el2_reads"] + e["esr_el2_reads"]:
        out.append(f"     fault register read at 0x{site['address']:016x}")
    out.append(f"  Q2 second-stage for XNU         {v['q2_second_stage_for_xnu']}")
    out.append(f"     VTTBR_EL2 {e['vttbr_el2_reads']}r/{e['vttbr_el2_writes']}w, "
               f"VTCR_EL2 {e['vtcr_el2_reads']}r/{e['vtcr_el2_writes']}w, "
               f"HCR_EL2 {e['hcr_reads']}r/{e['hcr_writes']}w, "
               f"leaf accessors "
               f"{sum(1 for site in e['stage2_sites'] if site['role'] == 'accessor')}"
               f"/{len(e['stage2_sites'])}, sites "
               f"{[hex(site['address']) for site in e['stage2_sites']]}")
    out.append(f"  Q3 TLB maintenance              {v['q3_tlb_maintenance']} "
               f"({e['tlbi_sites']} ops)")
    out.append(f"  Q4 EL1 roots installed from EL2 {v['q4_el1_roots_installed_from_el2']}")
    regs = e["el1_table_registers"]
    out.append(f"     TTBR0_EL1 {regs['ttbr0_el1_reads']}r/{regs['ttbr0_el1_writes']}w, "
               f"TTBR1_EL1 {regs['ttbr1_el1_reads']}r/{regs['ttbr1_el1_writes']}w, "
               f"TCR_EL1 {regs['tcr_el1_writes']}w, SCTLR_EL1 {regs['sctlr_el1_writes']}w")
    out.append(f"  Q5 DMA implementation           {', '.join(v['q5_dma_implementation']) or 'none'}")
    out.append(f"     endpoints {s['dart_endpoint_names']}, "
               f"violation names {s['dart_violation_names']}")
    out.append(f"     CTRR symbols {len(s['ctrr_symbols'])}")
    out.append("")
    out.append(f"  EL1-callable surface            {len(s['function_ids'])} function ids")
    out.append(f"     mapping-changing            {len(s['mapping_calls'])}")
    out.append(f"     boot-only                   {len(s['boot_only_calls'])}")
    out.append(f"     unmapped by this model      {len(s['unclassified_calls'])}")
    for name in s["unclassified_calls"]:
        out.append(f"       {name}")
    out.append(f"     UAT endpoints               {len(s['uat_endpoints'])}")
    out.append(f"     dispatch tables             {len(s['dispatch_tables'])}")
    return "\n".join(out)


def probe_devicetree(path):
    """Which DART/IOMMU models the device declares, and the CTRR lock groups."""
    blob = open(path, "rb").read()
    tokens = [t.decode("ascii") for t in re.findall(rb"[\x20-\x7e]{4,}", blob)]
    return {
        "path": os.path.basename(path),
        "bytes": len(blob),
        "dart_compatible": sorted({t for t in tokens if re.fullmatch(r"dart,t[0-9a-f]{4}", t)}),
        "dart_nodes": sorted({t for t in tokens if re.fullmatch(r"dart(-[a-z0-9]+)?", t)}),
        "iommu_mappers": sorted({t for t in tokens if "iommu-mapper" in t}),
        "ctrr_lock_groups": sorted({t for t in tokens if re.fullmatch(r"amcc-ctrr-[a-d]", t)}),
        "sart_keys": sorted({t for t in tokens if t.startswith("sart")}),
    }


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_model = sub.add_parser("model", help="derive the model from an SPTM Mach-O")
    p_model.add_argument("binary")
    p_model.add_argument("--json")

    p_check = sub.add_parser("check", help="compare an SPTM Mach-O to a recorded model")
    p_check.add_argument("binary")
    p_check.add_argument("expect")

    p_dt = sub.add_parser("dt", help="report the DMA/CTRR nodes of a device tree")
    p_dt.add_argument("adt")
    p_dt.add_argument("--json")

    p_cmp = sub.add_parser("compare", help="field-level diff between two models")
    p_cmp.add_argument("before")
    p_cmp.add_argument("after")
    p_cmp.add_argument("--all", action="store_true",
                       help="include per-site address lists, which move every build")

    args = parser.parse_args(argv)

    if args.cmd in ("model", "check") and Cs is None:
        sys.stderr.write("el2_model needs capstone: "
                         "python -m pip install capstone\n")
        return 2

    if args.cmd == "compare":
        before = json.load(open(args.before, encoding="utf-8"))
        after = json.load(open(args.after, encoding="utf-8"))
        print(f"{before['binary']['sptm_version']} -> {after['binary']['sptm_version']}")
        changed = 0
        for key in ("verdict", "surface", "evidence"):
            for field in sorted(set(before.get(key, {})) | set(after.get(key, {}))):
                was, now = before.get(key, {}).get(field), after.get(key, {}).get(field)
                if was == now:
                    continue
                # Site lists move with every rebuild; they are checked by
                # `check`, not by a cross-build diff.
                if isinstance(was, (list, dict)) and not args.all:
                    continue
                changed += 1
                print(f"  {key}.{field}: {was!r} -> {now!r}")
        if not changed:
            print("  no differences")
        return 0

    if args.cmd == "dt":
        facts = probe_devicetree(args.adt)
        print(f"{facts['path']}: {facts['bytes']} bytes")
        print(f"  dart compatible  {', '.join(facts['dart_compatible']) or 'none'}")
        print(f"  dart nodes       {len(facts['dart_nodes'])}: "
              f"{', '.join(facts['dart_nodes'][:10])}")
        print(f"  iommu mappers    {', '.join(facts['iommu_mappers']) or 'none'}")
        print(f"  amcc lock groups {', '.join(facts['ctrr_lock_groups']) or 'none'}")
        print(f"  sart keys        {', '.join(facts['sart_keys']) or 'none'}")
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(facts, fh, indent=2, sort_keys=True)
                fh.write("\n")
            print(f"\nwrote {args.json}")
        return 0

    macho = analyze.MachO(analyze.load_bytes(args.binary))
    model = build_model(macho)
    print(render(model))

    if args.cmd == "model":
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(model, fh, indent=2, sort_keys=True)
                fh.write("\n")
            print(f"\nwrote {args.json}")
        return 0

    expect = json.load(open(args.expect, encoding="utf-8"))
    diffs = []
    for key in ("verdict", "surface"):
        recorded, derived = expect.get(key, {}), model[key]
        for field in sorted(set(recorded) | set(derived)):
            if recorded.get(field) != derived.get(field):
                diffs.append(f"{key}.{field}: recorded {recorded.get(field)!r} "
                             f"!= derived {derived.get(field)!r}")
    if diffs:
        print("\nmodel changed:")
        for line in diffs:
            print(f"  {line}")
        return 1
    print(f"\nmodel matches {args.expect}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
