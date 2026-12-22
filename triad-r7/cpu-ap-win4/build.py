#!/usr/bin/python3 -B
"""Offline link of the four-CPU Windows candidate (PLAN-HALEXT.md, stage B). Never packs an image; nothing
here runs on a device.

Baseline: ../cpu-ap-psci03g (image 976cf5e6..., ran on the board on 2026-12-20 20:07: CPU1, CPU2 and CPU3
launch=1 gate=0; Windows was not started). Its build() runs first, without the mutations, and must equal
its receipt. The candidate is that image's AP link (same call, trampoline, power-on, resident code v1,
witness gate v1, ap-board.c and ap-retain.c as psci03g staged them) with:

  1. witness-fill.c: root entry 2 is a CSRT (NVDA / 0x000A, five timer descriptors; the bytes of
     ../timer-halext-board, which booted with one CPU on 2026-12-21 00:15). No GTDT is published.
  2. witness-fill.c: the MADT header's Local Interrupt Controller Address is the GICC base. With 0 there,
     HAL 15035 stops when the second secondary initialises its GIC interface
     (../qemu-halext-timer/README.md, section 7.3; a QEMU and disassembly finding, not a board one).
  3. acpi-4cpu-defs.inc (the definitions cut from ../cpu-mp-madt/passive-acpi-4cpu.c): the CSRT bytes and a
     last member of struct winacpi_tables to hold the table.
  4. the launcher is the control link's own object (diagnostic.o), as in every image that started Windows:
     psci03g's observer ("Windows will not start") and facts reader are not linked. do_bootefi_exec is
     reached.

Checks: link inputs and objects against psci03g's AP link; ../cpu-ap-board's linked checks on both;
launcher call chain equal to the control link's; psci03g's publisher replay (27 scenarios) on both links,
the results must be equal; in every scenario that publishes tables, every table of the two links is
compared; mutations (each relinked) must be rejected.
--write creates receipt.json and the output directory once; --verify compares a fresh run with them.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent
G3DIR = TRIAD / 'cpu-ap-psci03g'
R7 = ROOT / 'build/windows-triad-r7'
MEDIA = R7 / 'media/pe1-tegratimer-1'
OUT = R7 / 'ap-win4-halext-1'
RECEIPT = HERE / 'receipt.json'

PINNED = {
    G3DIR / 'build.py': 'fc76a04b7b93d8cd1c84f7340eb5eda07505fdb8db473f3789e6fd586e4150f4',
    G3DIR / 'replay.py': '9188d3c74f24eda7a6fad85398681cf70c2e1881bcd5c263fe6bc2d6f5fda067',
    G3DIR / 'receipt.json': '500ab74677a2069315fccd78b715cc1c5c589ecbd3b353d7d2728769e7c9eacc',
    TRIAD / 'cpu-witness-gate/witness-fill.c': 'ee539faac55b51274f2a5a5149028a4a46c98d55b83e6c10eb77ac626671f819',
    TRIAD / 'cpu-mp-madt/passive-acpi-4cpu.c': 'd63b28bd8deda95d9f2634a01084962ca4d4ba388a991d0a1ade24de8940429a',
    TRIAD / 'timer-halext-board/receipt.json': 'a4a0fbcfd944097cd2407a6f93de292292ef2948f553c4d0f54267bc7dfa902a',
    MEDIA / 'media.json': '8e76ef104b49ead40b3648787b2bbd2a47d0cb21dd70f7557a7eb9ddfa0d67c6',
    TRIAD / 'EXPERIMENT-HOLDS.md': 'e0f0b2567e7ac744abc382cc20c817c542fdb85f7905388c16ad4815b6011380',
}
MEDIA_GPT = '40946db4ebdba0f64a78cf0101ff8cce8ce57be5aa2f64f0f48668b7a46c274e'
for _path, _digest in PINNED.items():
    if hashlib.sha256(_path.read_bytes()).hexdigest() != _digest:
        raise SystemExit(f'FAIL: pinned file changed: {_path}')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


g3 = load('mocha_ap_psci03g_build_for_win4', G3DIR / 'build.py')
g1, ib, qr = g3.g1, g3.ib, g3.qr
sb, af, ab, mp = g3.sb, g3.af, g3.ab, g3.mp
fw, pfx = mp.fw, mp.pfx
require, sha = g3.require, g3.sha


# ---- the source changes ---------------------------------------------------------------------------
def csrt_body():
    desc = b''.join(struct.pack('<IHHI', 12, 2, 0, uid) for uid in range(5))        # type 2 = timer
    return struct.pack('<I4sIHHHHI', 24 + len(desc), b'NVDA', 0, 0x000a, 0, 0, 0, 0) + desc


CSRT_HEX = json.loads((TRIAD / 'timer-halext-board/receipt.json').read_text())['firmware']['csrt_body_hex']
require(csrt_body().hex() == CSRT_HEX, 'CSRT body is not the one of ../timer-halext-board')

DEFS_EDITS = [
    ('struct winacpi_tables {',
     'static const u8 csrt_body[] = { %s };\n\nstruct winacpi_tables {' % ', '.join(f'0x{b:02x}' for b in csrt_body())),
    # Last member: every existing table keeps its address inside the page.
    ('\tu8 gpu_table[sizeof(gpu_ssdt)] __aligned(16);\n',
     '\tu8 gpu_table[sizeof(gpu_ssdt)] __aligned(16);\n'
     '\tu8 csrt[sizeof(struct acpi_table_header) + sizeof(csrt_body)] __aligned(16);\n'),
]
ROOT_OLD = '\ttables->rsdt.entry[2] = nomap_to_sysmem(&tables->gtdt);\n'
ROOT_NEW = ('\tmemcpy(tables->csrt + sizeof(struct acpi_table_header), csrt_body, sizeof(csrt_body));\n'
            '\twinacpi_header((struct acpi_table_header *)tables->csrt, "CSRT", sizeof(tables->csrt), 0);\n'
            '\ttables->rsdt.entry[2] = nomap_to_sysmem(tables->csrt);\t/* no GTDT is published */\n')
GICC_OLD = '\tgicd_ptr->type = ACPI_APIC_GICD;\n'
GICC_NEW = ('\ttables->madt.header.lapic_addr = res->gicc;\t/* the GICC base shared by all CPUs */\n'
            '\tgicd_ptr->type = ACPI_APIC_GICD;\n')
FILL_EDITS = [(ROOT_OLD, ROOT_NEW), (GICC_OLD, GICC_NEW)]


def edit(text, edits, what):
    for old, new in edits:
        require(text.count(old) == 1, f'{what}: anchor not found exactly once: {old!r}')
        text = text.replace(old, new)
    return text


def fill_text(edits=None):
    return edit((TRIAD / 'cpu-witness-gate/witness-fill.c').read_text(), FILL_EDITS if edits is None else edits,
                'witness-fill.c')


@contextlib.contextmanager
def patched_defs(edits):
    """ab.stage() writes acpi-4cpu-defs.inc from the pinned file; inside this block the edits are applied."""
    stage = ab.stage

    def staged(work, img, texts=None):
        out = stage(work, img, texts)
        path = work / 'acpi-4cpu-defs.inc'
        path.write_text(edit(path.read_text(), edits, 'acpi-4cpu-defs.inc'))
        return dict(out, defs_edited_sha256=sha(path))

    ab.stage = staged
    try:
        yield
    finally:
        ab.stage = stage


# ---- replay with the tables kept -------------------------------------------------------------------
def replay(folder, nm, dt, img, one, want_cases, field):
    """psci03g's publisher replay of the link in folder; also every table set a scenario published.

    The replay ends each scenario by running psci03g's observer on the record and judging its screen. The AP
    links here have no observer, so psci03g's own observer link (field) is used for that part: it shows what
    psci03g's screen would have shown for the record this publisher left."""
    R = ab.replay
    seen = []
    published = R.Session.published

    def keep(self):
        cpus = published(self)
        rsdp = bytes(self.m.mem_read(self.table, 36))
        xsdt = self.sdt(struct.unpack_from('<Q', rsdp, 24)[0])
        root = struct.unpack_from(f'<{(len(xsdt) - 36) // 8}Q', xsdt, 36)
        rsdt = self.sdt(struct.unpack_from('<I', rsdp, 16)[0])
        require(struct.unpack_from(f'<{(len(rsdt) - 36) // 4}I', rsdt, 36) == root, 'RSDT and XSDT differ')
        tables = [self.sdt(pa) for pa in root]
        fadt = tables[0]
        dsdt = self.sdt(struct.unpack_from('<Q', fadt, 140)[0] or struct.unpack_from('<I', fadt, 40)[0])
        seen.append(dict(cpus=cpus, offsets=[pa - self.table for pa in root], tables=tables, dsdt=dsdt,
                         rsdp=rsdp))
        return cpus

    run = qr.Run
    qr.Run = lambda _p, *a, **k: run(field, *a, **k)
    R.Session.published = keep
    try:
        p = qr.fr.Linked((folder / 'firmware.bin').read_bytes(), nm)
        out = qr.publisher_replay(R, ab.replay_linked(folder, nm, dt, img, one), p, want_cases)
    finally:
        R.Session.published, qr.Run = published, run
    return out, seen


def compare_tables(base, cand):
    """Same scenarios publish in the same order; only root entry 2 and the MADT header field differ."""
    require(len(base) == len(cand) and len(base) > 0, 'the two links publish a different number of times')
    counts, sample = {}, None
    for a, b in zip(base, cand):
        require(a['cpus'] == b['cpus'], 'published CPUs differ')
        sig_a, sig_b = [t[:4] for t in a['tables']], [t[:4] for t in b['tables']]
        require(sig_a == [b'FACP', b'APIC', b'GTDT', b'SSDT'] and sig_b == [b'FACP', b'APIC', b'CSRT', b'SSDT'],
                f'root tables {sig_a} {sig_b}')
        require(a['offsets'][:2] == b['offsets'][:2] and a['offsets'][3] == b['offsets'][3] and
                a['rsdp'][:8] == b['rsdp'][:8], 'a table that both links publish moved')
        require(a['tables'][0] == b['tables'][0] and a['tables'][3] == b['tables'][3] and a['dsdt'] == b['dsdt'],
                'FADT, SSDT or DSDT differ')
        ma, mb = a['tables'][1], b['tables'][1]
        diff = [i for i in range(len(ma)) if ma[i] != mb[i]] if len(ma) == len(mb) else None
        require(diff is not None and set(diff) <= {9, 36, 37, 38, 39} and ma[36:40] == bytes(4) and
                struct.unpack_from('<I', mb, 36)[0] == 0x50042000, f'MADT differs elsewhere: {diff}')
        rows_a, rows_b = ab.wc.madt_rows(ma), ab.wc.madt_rows(mb)
        require(rows_a == rows_b and len(rows_b) == len(b['cpus']), 'GICC rows differ')
        # madt_rows() requires every GICC entry's own base to be 0x50042000 as well
        csrt = b['tables'][2]
        require(len(csrt) == 36 + len(csrt_body()) and csrt[36:] == csrt_body() and csrt[8] == 0 and
                csrt[10:16] == mb[10:16] and csrt[16:24] == mb[16:24], 'CSRT bytes')
        n = len(b['cpus'])
        counts[n] = counts.get(n, 0) + 1
        if n == 4 and sample is None:
            sample = dict(cpus=b['cpus'], table_page_offsets=b['offsets'],
                          madt_sha256=hashlib.sha256(mb).hexdigest(), madt_bytes=len(mb),
                          csrt_sha256=hashlib.sha256(csrt).hexdigest(), csrt_bytes=len(csrt),
                          dsdt_sha256=hashlib.sha256(b['dsdt']).hexdigest(),
                          gicc_rows=[list(r) for r in rows_b])
    require(sample is not None, 'no scenario published four CPUs')
    return dict(publications=len(cand), by_cpu_count={str(k): v for k, v in sorted(counts.items())},
                root=['FACP', 'APIC', 'CSRT', 'SSDT'], baseline_root=['FACP', 'APIC', 'GTDT', 'SSDT'],
                gtdt_reachable_from_root=False, fadt_dsdt_ssdt_identical=True,
                madt_bytes_that_differ='36-39 (Local Interrupt Controller Address: 0 -> 0x50042000) and the checksum',
                gicc_rows_identical=True, csrt_body_sha256=hashlib.sha256(csrt_body()).hexdigest(),
                four_cpu_sample=sample)


# ---- the two links ----------------------------------------------------------------------------------
def baseline(work):
    """psci03g's build() without the mutations; keeps the control parts and its AP link (before the observer)."""
    kept = {}
    prepare, link, link_field = mp.prepare_control, ab.link, af.link_field

    def keep_control(w):
        kept['control'] = out = prepare(w)
        return out

    def keep_link(w, control_inputs, wrappers, img, texts=None, tag='firmware'):
        out = link(w, control_inputs, wrappers, img, texts, tag)
        if tag == 'psci03g':
            side = w / 'base-ap'
            side.mkdir()
            for name in ('firmware.bin', 'firmware.elf'):
                shutil.copyfile(w / name, side / name)
            kept['ap'] = dict(out=out, args=(control_inputs, wrappers, img, dict(texts)), side=side)
        return out

    def keep_field(w, ap_inputs, wrappers, texts, tag):
        out = link_field(w, ap_inputs, wrappers, texts, tag)
        if tag == 'psci03g':
            kept['field'] = qr.fr.Linked((out[0] / 'firmware.bin').read_bytes(), out[4])
        return out

    mp.prepare_control, ab.link, af.link_field = keep_control, keep_link, keep_field
    try:
        result = json.loads(json.dumps(g3.build(work, mutate=False)))
    finally:
        mp.prepare_control, ab.link, af.link_field = prepare, link, link_field
    want = json.loads((G3DIR / 'receipt.json').read_text())
    require(result == {k: v for k, v in want.items() if k != 'mutations'},
            '../cpu-ap-psci03g does not reproduce its receipt')
    require(set(kept) == {'control', 'ap', 'field'}, 'psci03g link calls changed')
    return want, kept


def nm_of(elf):
    return fw.run([pfx + 'nm', '-n', '--defined-only', elf])


def candidate(work, control_inputs, wrappers, img, texts, tag, fill_edits=None, defs_edits=None):
    with patched_defs(DEFS_EDITS if defs_edits is None else defs_edits):
        staged, (obj, early), inputs, sym = ab.link(work, control_inputs, wrappers, img,
                                                    dict(texts, **{'witness-fill.c': fill_text(fill_edits)}), tag)
    return staged, obj, early, inputs, sym


LAUNCH_TEXT = (b'Starting signed Windows diagnostics from %s (%lu bytes RAM)\n\0',)
OBSERVER_TEXT = (b'Windows will not start', b'not starting it', b'board-facts/1')
LINKED_SAME = ('smc_functions', 'mcr_functions', 'actlr_write_in', 'callers', 'sctlr_write_in', 'before_mach_cpu_init',
               'glue_callers', 'embedded_images_exact')

MUTATIONS = [
    ('root entry 2 is the GTDT again', [(GICC_OLD, GICC_NEW)], None),
    ('MADT header field left 0', [(ROOT_OLD, ROOT_NEW)], None),
    ('MADT header field is the GICD base', [(ROOT_OLD, ROOT_NEW),
                                            (GICC_OLD, GICC_NEW.replace('res->gicc', 'res->gicd'))], None),
    ('CSRT built but the header never written', [(ROOT_OLD, ROOT_NEW.replace(
        '\twinacpi_header((struct acpi_table_header *)tables->csrt, "CSRT", sizeof(tables->csrt), 0);\n', '')),
        (GICC_OLD, GICC_NEW)], None),
    ('CSRT with four descriptors', None,
     [(DEFS_EDITS[0][0], DEFS_EDITS[0][1].replace('0x78, 0x00, 0x00, 0x00', '0x6c, 0x00, 0x00, 0x00', 1)
       .replace(', 0x0c, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00 }', ' }')), DEFS_EDITS[1]]),
]

LIMITS = [
    'Host link, object, symbol and Unicorn checks only. No boot image was packed; nothing ran on a device.',
    'On the board this image would be an active AP-start experiment that also starts Windows with the witnessed '
    'cores in the MADT (../EXPERIMENT-HOLDS.md). Packing and any use need the owner\'s consent, each on its own.',
    'The call, trampoline, power-on order, resident code v1 and witness gate v1 are ../cpu-ap-psci03g\'s, '
    'unchanged: the publisher replay gives the same result for both links in all 27 scenarios. The call is a '
    'model in that replay (see psci03g\'s limits).',
    'On the board CPU1-3 were witnessed once (2026-12-20 20:07) and then left in their parking pages. Windows '
    'waking them through the parking protocol (mailbox write and SGI) has never run on the board.',
    'That 15035 brings up four CPUs with a CSRT, the Tegra timer extension and CNTFRQ = 0 on the secondaries, '
    'and that the MADT header field is needed, are QEMU results (../qemu-halext-timer/README.md, section 7). '
    'QEMU\'s secondaries were in the secure state and were placed in their pages by QEMU, not by this code.',
    'The replay does not run Windows. Interrupt delivery, the timer interrupt reaching one core and the others '
    'being driven by inter-processor interrupts, supply and temperature with four cores running are not modelled.',
    'A core that was not witnessed is not published (no GICC row, no processor device); CNTFRQ is not compared.',
]


def build(work, mutate=True):
    want3, kept = baseline(work)
    control_inputs, wrappers, dt, _ = kept['control']
    base = kept['ap']
    _, (base_obj, base_early), base_inputs, base_sym = base['out']
    args_inputs, args_wrappers, img, texts = base['args']
    require(args_inputs == control_inputs and set(texts) == {'ap-board.c', 'ap-retain.c'}, 'psci03g AP link arguments')
    require(sha(base_obj) == want3['ap_link']['publisher_object_sha256'] and
            sha(base_early) == want3['ap_link']['early_object_sha256'], 'psci03g AP objects')
    side = base['side']
    base_nm = nm_of(side / 'firmware.elf')
    base_linked, base_one = ab.linked_checks(side, img, work / 'control.elf')
    control_funcs = ab.objdump_functions(work / 'control.elf')
    control_callers = ab.callers_of(control_funcs, 'do_bootefi_exec')

    staged, obj, early, inputs, sym = candidate(work, control_inputs, wrappers, img, texts, 'win4')
    raw = (work / 'firmware.bin').read_bytes()
    nm = nm_of(work / 'firmware.elf')
    # link inputs: only the publisher object differs from psci03g's AP link
    require(len(inputs) == len(base_inputs) and
            [i for i, (a, b) in enumerate(zip(base_inputs, inputs)) if a != b] ==
            [base_inputs.index(str(base_obj)), base_inputs.index(str(base_early))]
            and inputs[base_inputs.index(str(base_obj))] == str(obj)
            and inputs[base_inputs.index(str(base_early))] == str(early) and sha(early) == sha(base_early),
            'more than the publisher object differs from the psci03g AP link')
    require(str(work / 'diagnostic.o') in inputs and
            not any(x.endswith(('diagnostic-ap-field.o', 'facts.o')) for x in inputs),
            'the launcher is not the control link\'s object, or the observer is linked')
    diff = sb.object_diff(base_obj, obj)
    require(diff['changed_sections'] == ['.text.winprobe_install_acpi'] and not diff['removed_sections'] and
            not diff['removed_symbols'] and diff['added_symbols'] == ['csrt_body'] and
            diff['added_sections'] == ['.rodata.csrt_body'], f'ap-publisher.o differs in more than expected: {diff}')
    names_a = sorted(line.split()[2] for line in base_nm.splitlines() if len(line.split()) == 3)
    names_b = sorted(line.split()[2] for line in nm.splitlines() if len(line.split()) == 3)
    extra = list(names_b)
    for n in names_a:
        require(n in extra, 'symbol lost: ' + n)
        extra.remove(n)
    require(extra == ['csrt_body'], f'defined symbols differ by more than csrt_body: {extra}')
    # ../cpu-ap-board's whole-image checks, and the launcher
    linked, one = ab.linked_checks(work, img, work / 'control.elf')
    require(all(linked[k] == base_linked[k] for k in LINKED_SAME), 'linked checks differ from the psci03g AP link')
    funcs = ab.objdump_functions(work / 'firmware.elf')
    callers = ab.callers_of(funcs, 'do_bootefi_exec')
    require(callers == control_callers and callers, f'do_bootefi_exec callers {callers}, control {control_callers}')
    require(all(raw.count(x) == 1 for x in LAUNCH_TEXT) and not any(x in raw for x in OBSERVER_TEXT) and
            'mocha_show_ap_facts' not in sym and 'mocha_board_facts' not in sym,
            'launcher text missing or observer text present')
    smc_ops = [i for i in funcs['mab_smc'] if i[2] == 'smc']
    require(len(smc_ops) == 1 and linked['smc_functions'] == base_linked['smc_functions'], 'call instructions')
    guards = {}
    for name in ('__wrap_blk_dwrite', '__wrap_blk_derase'):
        off = sym[name] - sym['_start']
        guards[name] = raw[off:off + 8].hex()
        require(raw[off:off + 8] == bytes.fromhex('0000a0e31eff2fe1'), 'physical block guard differs')
    # replays
    cases = want3['publisher_replay'] and json.loads((ab.HERE / 'receipt.json').read_text())['replay']
    field = kept['field']
    rep_a, seen_a = replay(side, base_nm, dt, img, base_one, cases, field)
    rep_b, seen_b = replay(work, nm, dt, img, one, cases, field)
    rep_a, rep_b = json.loads(json.dumps(rep_a)), json.loads(json.dumps(rep_b))
    require(rep_a == want3['publisher_replay'], 'the psci03g AP link replays differently from psci03g\'s receipt')
    require(rep_a == rep_b, 'the candidate\'s publisher replay differs from psci03g\'s')
    rows = [s['row'] for s in rep_b['scenarios']]
    tables = compare_tables(seen_a, seen_b)
    # exterior of the RAM disk (not an image)
    parts = fw.package_parts(mp.BASE / 'firmware-prefix.bin', work / 'firmware.bin', sym, dt, 'winpe')
    media = json.loads((MEDIA / 'media.json').read_text())
    require(media['gpt_sha256'] == MEDIA_GPT, 'media.json is not the Tegra-timer disk')
    keep = ('_start', '_end', 'diagnostic_media', 'diagnostic_media_end', '__wrap_main_loop', 'winprobe_install_acpi',
            'winprobe_remove_acpi', 'mach_cpu_init', 'mab_smc', qr.RECORD, ib.TRAMP_SYMBOL, 'do_bootefi_exec',
            'csrt_body', 'cpu_aml', 'cpu_extra_aml')
    result = dict(
        schema='mocha-ap-win4-halext-link/1',
        status='Host link and replay only. No boot image was packed by this script; nothing ran on a device.',
        sources={str((HERE / 'build.py').relative_to(ROOT)): sha(HERE / 'build.py')},
        pinned_inputs={str(p.relative_to(ROOT)): d for p, d in sorted(PINNED.items(), key=lambda x: str(x[0]))},
        baseline=dict(receipt=str((G3DIR / 'receipt.json').relative_to(ROOT)), reproduced_without_mutations=True,
                      field_raw_sha256=want3['link']['raw_sha256'],
                      note='the link inside the image that ran on the board at 20:07 on 2026-12-20',
                      ap_link_raw_sha256=sha(side / 'firmware.bin'),
                      ap_link_note='the same AP link before psci03g replaces the launcher with its observer',
                      publisher_object_sha256=sha(base_obj), early_object_sha256=sha(base_early)),
        edits=dict(witness_fill_c=[dict(old=o, new=n) for o, n in FILL_EDITS],
                   acpi_4cpu_defs_inc=[dict(old=o, new=n) for o, n in DEFS_EDITS],
                   witness_fill_staged_sha256=hashlib.sha256(fill_text().encode()).hexdigest(),
                   ap_board_c='as ../cpu-ap-psci03g staged it', ap_retain_c='as ../cpu-ap-psci03g staged it',
                   launcher='the control link\'s diagnostic.o, unchanged'),
        csrt_body_hex=CSRT_HEX, staged=staged,
        link=dict(inputs=len(inputs), changed_inputs=['ap-publisher-psci03g.o -> ap-publisher-win4.o'],
                  early_object='ap-early-win4.o, byte-identical to psci03g\'s',
                  publisher_object_sha256=sha(obj), early_object_sha256=sha(early),
                  launcher_object_sha256=sha(work / 'diagnostic.o'),
                  raw_sha256=hashlib.sha256(raw).hexdigest(), raw_bytes=len(raw),
                  map_sha256=hashlib.sha256(nm.encode()).hexdigest(), added_symbols=['csrt_body']),
        object_comparison=diff,
        linked_checks=linked, launcher=dict(do_bootefi_exec_callers=callers, same_as_control_link=True,
                                            launch_text_once=True, observer_text_absent=True),
        call=dict(want3['call'], smc_instructions_in_mab_smc=len(smc_ops)),
        physical_block_guards=guards,
        publisher_replay=dict(equal_to_psci03g=True, base_scenarios=rep_b['base_scenarios'],
                              extra_scenarios=rep_b['extra_scenarios'],
                              rows={r: rows.count(r) for r in sorted(set(rows))},
                              sha256=hashlib.sha256(json.dumps(rep_b, sort_keys=True).encode()).hexdigest()),
        acpi=tables,
        exterior=dict(prefix=dict(bytes=len(parts[0]), sha256=fw.digest(parts[0])),
                      suffix=dict(bytes=len(parts[1]), sha256=fw.digest(parts[1]))),
        media=dict(gpt=str((MEDIA / media['gpt']).relative_to(ROOT)), gpt_sha256=MEDIA_GPT,
                   note='the RAM disk of ../timer-halext-board (booted 2026-12-21 00:15); not read or changed here'),
        symbols={k: hex(sym[k]) for k in keep},
        limits=LIMITS)
    files = {'firmware-prefix.bin': parts[0], 'firmware-suffix.bin': parts[1], 'firmware.nm': nm.encode(),
             'witness-fill.c': fill_text().encode(),
             'acpi-4cpu-defs.inc': (work / 'acpi-4cpu-defs.inc').read_bytes()}
    result['outputs'] = {k: hashlib.sha256(v).hexdigest() for k, v in sorted(files.items())}
    if mutate:
        result['mutations'] = mutations(work, control_inputs, wrappers, img, texts, dt, cases, seen_a, rep_a, field)
    return result, files


def mutations(work, control_inputs, wrappers, img, texts, dt, cases, seen_a, rep_a, field):
    out = []
    for i, (label, fill_edits, defs_edits) in enumerate(MUTATIONS):
        why = None
        try:
            with contextlib.redirect_stderr(open(os.devnull, 'w')):
                candidate(work, control_inputs, wrappers, img, texts, f'mut{i}', fill_edits, defs_edits)
            nm = nm_of(work / 'firmware.elf')
            _, one = ab.linked_checks(work, img, work / 'control.elf')
            rep, seen = replay(work, nm, dt, img, one, cases, field)
            require(json.loads(json.dumps(rep)) == rep_a, 'publisher replay differs')
            compare_tables(seen_a, seen)
        except SystemExit as e:
            why = str(e)
        except Exception as e:                                                  # compile or replay failure
            why = type(e).__name__ + ': ' + str(e).splitlines()[0][:160]
        require(why is not None, f'mutation accepted: {label}')
        out.append(dict(mutation=label, rejected=why[:200]))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--no-mutations', action='store_true')
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-ap-win4-', dir='/var/tmp') as tmp, \
            contextlib.redirect_stdout(sys.stderr):           # the firmware helpers print progress
        result, files = build(Path(tmp), mutate=not args.no_mutations)
    text = json.dumps(result, indent=2) + '\n'
    if args.verify:
        require(not args.no_mutations, '--verify runs the mutations')
        require(RECEIPT.is_file() and RECEIPT.read_text() == text, 'receipt.json differs')
        require(OUT.is_dir() and {p.name: p.read_bytes() for p in OUT.iterdir()} == files, 'output directory differs')
        print('OK: psci03g reproduced; %d scenarios replay as psci03g; %d table sets compared; %d mutations '
              'rejected; raw %s' % (result['publisher_replay']['base_scenarios'] +
                                    result['publisher_replay']['extra_scenarios'], result['acpi']['publications'],
                                    len(result['mutations']), result['link']['raw_sha256'][:16]))
    elif args.write:
        require(not args.no_mutations and not RECEIPT.exists() and not os.path.lexists(OUT),
                'receipt.json or the output directory exists, or mutations skipped')
        OUT.mkdir()
        for name, data in files.items():
            (OUT / name).open('xb').write(data)
        RECEIPT.open('x').write(text)
        print('wrote', RECEIPT, 'and', OUT)
    else:
        sys.stdout.write(text)


if __name__ == '__main__':
    main()
