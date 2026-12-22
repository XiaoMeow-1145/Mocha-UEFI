#!/usr/bin/python3 -B
"""Compile a temporary AUD0 split, then run the linked parsers on its descriptors."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
import map_replay as m

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BUILDS = ROOT / 'build/windows-triad-r7'
FIELD = BUILDS / 'passive-board'
RECEIPT = HERE / 'table-pair.json'
PINS = {
    'asl': (ROOT / 'audio-speaker/AUD0.asl', 'b57791b68e8f5148c2f7a108f17d15ecccfd275f9be4e17174a531974acd406b'),
    'dsdt': (FIELD / 'dsdt-1cpu.aml', 'ed1aa7b1f329c4bd16636b6cd4df8bb22220eb79ea17274b38e4237945e11aa5'),
    'gpu': (FIELD / 'gpu.aml', 'b1eb27d826af58bc55201a698061c3aab806900ac4be76798ea5cf82a9c084fc'),
    'iasl': (ROOT / '.deps/acpica/usr/bin/iasl', '07f0c8166ff1a65f3d11484fc7597dd6f24a22befe77f1bde81d871367a08327'),
    'decoder': (HERE.parent / 'gpu-acpi-providers/check.py', 'ce6a5484685edaf1f36688f96fd11c4298de6b5f16962f1b1900e1c250541469'),
    'driver_receipt': (HERE / 'verification.json', '618841a27916e91b5b00f4940778b5f813cfbc1409ae34ed06c9d880817e4f25'),
}
OLD = b'                Memory32Fixed (ReadWrite, 0x60006000, 0x00000500) // CAR'
LOW = b'                Memory32Fixed (ReadWrite, 0x60006000, 0x00000280) // CAR low'
HIGH = b'                Memory32Fixed (ReadWrite, 0x60006298, 0x00000268) // CAR high'
CAR, START, END = 0x60006000, 0x298, 0x500


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def pinned(path, pin):
    data = path.read_bytes()
    need(digest(data) == pin, 'Changed input: ' + str(path))
    return data


def body(table, signature):
    need(len(table) >= 36 and table[:4] == signature and struct.unpack_from('<I', table, 4)[0] == len(table)
         and sum(table) % 256 == 0, 'ACPI header, size or checksum')
    return table[36:]


def compile_audio(work, label, source, iasl):
    dest = work / label
    dest.mkdir()
    (dest / 'audio.asl').write_bytes(source)
    result = subprocess.run([iasl, '-we', '-p', 'audio', 'audio.asl'], cwd=dest,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
    need(result.returncode == 0, result.stdout.decode(errors='replace'))
    table = (dest / 'audio.aml').read_bytes()
    body(table, b'SSDT')
    return table


def dsdt_fixture(old, prefix, audio):
    data = bytearray(old[:36] + prefix + body(audio, b'SSDT'))
    struct.pack_into('<I', data, 4, len(data))
    data[9] = 0
    data[9] = -sum(data) & 255
    body(data, b'DSDT')
    return bytes(data)


def wire_resources(audio, scope):
    mems = scope['fixed_rw_base_length']
    need(scope['level_high_exclusive_gsi'] == [136], 'AUD0 IRQ attributes or GSI changed')
    data = body(audio, b'SSDT')
    # The source-anchored AUD0 ResourceTemplate ends the table. Independently
    # consume every fixed-memory/IRQ descriptor; compare with the iASL namespace.
    size = 12 * len(mems) + 11
    need(len(data) >= size, 'Truncated AUD0 resource template')
    wire = data[-size:]
    spans = []
    for i, text in enumerate(mems):
        tag, payload, rw, addr, length = struct.unpack_from('<BHBII', wire, i*12)
        need((tag, payload, rw) == (0x86, 9, 1) and length > 0 and
             [hex(addr), hex(length)] == text, 'Binary versus disassembled resource mismatch')
        spans.append((addr, length))
    irq = struct.unpack_from('<BHBBI', wire, 12*len(mems))
    need(irq == (0x89, 6, 1, 1, 136) and wire[-2:] == bytes((0x79,0)), 'Malformed IRQ/EndTag')
    return spans, irq[-1], digest(wire)


def translated(addr):
    if addr == CAR:
        return 0x243000000
    if addr == CAR + START:
        return 0x143000298
    for i, (_, base, _) in enumerate(m.OTHER):
        if addr == base:
            return 0x32100000 + (i+1)*4096
    raise ValueError(f'Unrecognized board resource {addr:#x}')


def run_parser(folder, split, frozen, sets):
    blob, raw_map, raw_layout = [pinned(folder / key, frozen[key]) for key in
                                  ('unsigned/MochaAud.sys','MochaAud.map','arm-layout.json')]
    image = m.DriverImage(blob)
    try:
        text = raw_map.decode('ascii').replace('\r\n', '\n')
        entries = {name:m.symbol(text, image, name, 'board.obj') for name in
                   ('MochaBoardOpen','MapResources','MochaBoardClose','PeriodDpc')}
        imports = {}
        for lib in image.pe.DIRECTORY_ENTRY_IMPORT:
            for imp in lib.imports:
                name = imp.name.decode('ascii') if imp.name else None
                use = name in m.KERNEL and lib.dll.lower() == b'ntoskrnl.exe'
                if use:
                    need(imp.address == m.symbol(text, image, '__imp_'+name, 'ntoskrnl:ntoskrnl.exe'), 'IAT mismatch')
                imports[imp.address] = name if use else None
        need(Counter(n for n in imports.values() if n) == Counter({n:1 for n in m.KERNEL}), 'Kernel boundary changed')
        names = {addr:name for name,addr,_ in m.OTHER}
        names.update({CAR:'low' if split else 'Car', CAR+START:'high'})
        result = {}
        for label, (spans, gsi) in sets.items():
            if not split and label not in ('original','split'):
                continue
            accept = label == ('split' if split else 'original')
            raw = m.cm([m.mem(a,n) for a,n in spans]+[m.irq(gsi,level=gsi)])
            mapped = m.cm([m.mem(translated(a),n) for a,n in spans]+[m.irq(0x6a)])
            expected = tuple((names[a],translated(a),n) for a,n in spans) if accept else ()
            case = m.Case(raw, mapped, expected, status=0 if accept else m.CONFIG, detail=True)
            result[label] = m.BoardRun(image, entries, imports, json.loads(raw_layout), case, split).run()
        return result
    finally:
        image.pe.close()


def measure():
    inputs = {name:pinned(path,pin) for name,(path,pin) in PINS.items()}
    source, original_dsdt, gpu = (inputs[k] for k in ('asl','dsdt','gpu'))
    old_body = body(original_dsdt, b'DSDT'); body(gpu, b'SSDT')
    need(source.count(OLD) == 1, 'Ambiguous original CAR declaration')
    split_src = source.replace(OLD, LOW+b'\n'+HIGH)
    variants = {'original':source, 'split':split_src,
                'low_claims_one_gpu_word':split_src.replace(b'0x00000280)', b'0x00000284)'),
                'missing_high':source.replace(OLD, LOW)}
    api = runpy.run_path(str(PINS['decoder'][0])); iasl = PINS['iasl'][0]
    need(api['IASL'] == iasl, 'Different ACPI disassembler')
    artifacts, sets = {}, {}
    with tempfile.TemporaryDirectory(prefix='mocha-aud0-descriptors-') as tmp:
        work = Path(tmp)
        old = compile_audio(work, 'control', source, iasl)
        audio_body = body(old, b'SSDT')
        need(len(audio_body) == 227 and old_body.endswith(audio_body) and old_body.count(audio_body) == 1,
             'Field DSDT is not anchored to the compiled original speaker source')
        prefix = old_body[:-len(audio_body)]
        base_ns = None
        for label, src in variants.items():
            table = compile_audio(work,label,src,iasl)
            full = dsdt_fixture(original_dsdt,prefix,table)
            ns = api['decode']('DSDT', full, work/label)
            need(list(ns) == ['CPU0','SDC3','MTCH','AUD0'], 'Namespace changed')
            audio = ns['AUD0']; spans, irq, wire_hash = wire_resources(table,audio)
            if label == 'original':
                need(table == old and full == original_dsdt, 'Field control not reproduced byte for byte')
                base_ns = ns
                need(spans == [(CAR, END)] + [(a,n) for _,a,n in m.OTHER], 'Board identities or ordering changed')
            else:
                need({**ns,'AUD0':dict(audio,fixed_rw_base_length=base_ns['AUD0']['fixed_rw_base_length'])} == base_ns,
                     'Non-resource namespace difference')
                first = [(CAR,0x284 if label=='low_claims_one_gpu_word' else 0x280)]
                high = [] if label=='missing_high' else [(CAR+START,END-START)]
                need(spans == first + high + sets['original'][0][1:], 'Unexpected audio descriptor change')
            sets[label] = spans, irq
            artifacts[label] = dict(asl_sha256=digest(src), audio_ssdt_bytes=len(table), audio_ssdt_sha256=digest(table),
                                    reference_dsdt_fixture_bytes=len(full), reference_dsdt_fixture_sha256=digest(full),
                                    raw_resource_bytes_sha256=wire_hash, spans=[[hex(a),hex(n)] for a,n in spans],
                                    gsi=irq, gpu_words_in_audio=[hex(o) for o in range(0x280,0x298,4)
                                    if any(a < CAR+o+4 and CAR+o < a+n for a,n in spans)])
        clean = compile_audio(work,'rebuild',split_src,iasl)
        need(digest(clean) == artifacts['split']['audio_ssdt_sha256'], 'Candidate did not rebuild')
    need([len(artifacts[k]['gpu_words_in_audio']) for k in ('original','split','low_claims_one_gpu_word')] == [6,0,1],
         'Unexpected retained X-bank words')
    prev = json.loads(inputs['driver_receipt'])
    matrix = {label:run_parser(BUILDS/name, split, prev['driver_artifacts'][label],sets) for label,name,split in
              [('latch','audio-buffer-latch-1',False),('split','audio-car-split-1',True)]}
    # The independently measured positive and negative controls used these exact CM bytes.
    for arm, target in [('latch','old'),('split','new')]:
        for table in ('original','split'):
            case = 'ordinary_500' if table=='original' else ('split_low_first' if arm=='latch' else 'split_noncontiguous_above_4GiB')
            cross = prev['resource_replay'][target]['cases'][case]
            got = matrix[arm][table]
            need(all(got[k] == cross[k] for k in ('cm_sha256','parser_status','attempted_maps','exact_unmaps')), 'Prior CM replay differs')
    return dict(schema='mocha-aud0-compiled-table-pair-v1', input_sha256={k:v[1] for k,v in PINS.items()},
                verifier_sha256=digest(Path(__file__).read_bytes()), tables=artifacts, linked_parser_matrix=matrix,
                field_audio_body_matches=True, unchanged_dsdt_body_prefix_bytes=len(prefix), distinct_gpu_table_sha256=digest(gpu),
                scope='Temporary ASL/AML and checksummed DSDT fixtures only. Compiled resource bytes are converted to synthetic CM lists. '
                      'ARMNT parser/cleanup run, with a simulated event allocation failure after each parser success. '
                      'No firmware linked, no Windows PnP assignment, boot image, hardware, signing, or device access.')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--record',action='store_true'); g.add_argument('--verify',action='store_true')
    args=p.parse_args(); report=measure()
    data=(json.dumps(report,sort_keys=True,indent=2)+'\n').encode('ascii')
    if args.record:
        with RECEIPT.open('xb') as out:
            out.write(data)
    else:
        need(RECEIPT.read_bytes()==data, 'Recompiled table / ARMNT pairing differs from the receipt')
    print('Recorded' if args.record else 'Verified',digest(data),
          {d:{t:(v['parser_status'],v['exact_unmaps']) for t,v in c.items()} for d,c in report['linked_parser_matrix'].items()})


if __name__ == '__main__':
    main()
