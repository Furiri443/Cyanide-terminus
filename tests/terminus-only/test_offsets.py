#!/usr/bin/env python3
"""Every captured iOS 27 device/build produces the same shared offsets.

A pair that gains a Duo RemoteCall target takes its thread/task layout from
that table, because offsets.m reads the same target ("so the two cannot
disagree"). iPhone13,1-13,4 on 24A5390f therefore record the verified A14
values (thread_ctid 0x4e0, task_exc_guard 0x5f4) that 24A435/24A437/24A446
already used, not the A13 fallback placeholder (0x4d8 / 0x5ec).
"""
import json
import tempfile
from offset_harness import ROOT, compile_offsets, values

fixture = json.loads((ROOT / 'tests/terminus-only/offsets-before-removal.json').read_text())
with tempfile.TemporaryDirectory() as tmp:
    exe = compile_offsets((ROOT / 'Cyanide/kexploit/offsets.m').read_text(), tmp)
    for machine, build, family, beta, state in fixture['cases']:
        got = values(exe, machine, build, family, beta)
        expected = fixture['states'][state]
        expected = {k:v for k,v in expected.items() if k not in fixture['retired_fields']}
        assert got == expected, (machine, build, family, beta, {k:(v, expected.get(k)) for k,v in got.items() if v != expected.get(k)})
print(f"ok {len(fixture['cases'])} captured iOS 27 offset cases")
