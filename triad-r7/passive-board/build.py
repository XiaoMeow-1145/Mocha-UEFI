#!/usr/bin/env python3
"""Build a CPU0-only Mocha RAM exterior. Never build a disk or run target code."""
import argparse
import difflib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TRIAD = ROOT / 'triad-r7/board'
sys.path.insert(0, str(ROOT / 'windows-desktop/touch-board'))
import build_firmware as fw
from board_namespace import IASL, body
from build_sd_diagnostic import require, run, sha
from release_inputs import release_source

R6 = fw.RELEASE_ROOTS[6]
PE = R6 / 'pe-firmware'
REF = R6 / 'board/mocha-pe-r6.img'
ART = ROOT / 'build/windows-triad-r7'
EXPECTED = ART / 'board'
MEDIA = ART / 'media/pe1'
DEST = ART / 'passive-board'
GUARD = ROOT / 'av-pe-r6/board/board_guard.h'
AUD = ROOT / 'audio-speaker/AUD0.asl'
GPU = ROOT / 'gpu-r6/board-acpi/Gk20aPresent.asl'
DESKTOP = R6 / 'desktop/dsdt-no-wifi.aml'
REPLAY = ROOT / 'build/windows-avwifi-15035-r6-delta/signed-replay/speaker-armnt.json'
PINS = {
    REF: 'b89e6d015c1087e8614abe8317c105366a0b28f9cad2b7dca8bdb24157bb62fa',
    PE/'firmware-prefix.bin': 'af633b6e9a016c11b4edd82e0fd5c2994b239150efe0e9f5a0f93b060f6d271f',
    PE/'firmware-suffix.bin': '56784c1d54d45048cb5293b0eb594b58f8aa5cdbcfff9ad1269dd5b72bfc5d70',
    PE/'layout.json': '9fc41db64c081b9a757f76393b3427ae04c1fb341a17ecff2a10ce255be25863',
    PE/'board-touch.dtb': '319a56983e1e3a3f7d1847f199becb19c38a8e78bbfda9d8d620032c69949063',
    PE/'board-touch.aml': 'd39d4d7ed29412e0994e4d780008345e101344c372a922606746f3d01299cd23',
    PE/'installed-dsdt.aml': '571833514514882eda18873a82b2971ed7374236c9a122760c52427bf7c59c69',
    PE/'firmware.nm': '62eda96d9d07f7796ad3c0926a3d0a999f7da256f895db0a276652222f0eadca',
    PE/'verification.json': 'e03d3c922d3799e05946c95f75fbc8b8eee21cb32f02434ce8fa1d364dadbc61',
    DESKTOP: '1b46b15b22976faec878dc1e363ac159f10befc387f52024ec853663486ecca2',
    EXPECTED/'dsdt-1cpu.aml': 'ed1aa7b1f329c4bd16636b6cd4df8bb22220eb79ea17274b38e4237945e11aa5',
    EXPECTED/'gpu.aml': 'b1eb27d826af58bc55201a698061c3aab806900ac4be76798ea5cf82a9c084fc',
    # Inert negative signatures only, never linked or executed.
    EXPECTED/'firmware-prefix.bin': '823f70a2f49b2e5795fbd1c22a217670f4d06c8f665919cecb0bfd2e3c7d0205',
    EXPECTED/'firmware.nm': '10691b58cd724f034d0c3953da5629c39b32d50215f7176fb9faee2d5b640482',
    GUARD: 'a9d1df42f2ed49b3d6e15c0f90aaebfcf19fd98bfb615d78c66d463e62e2fcce',
    AUD: 'b57791b68e8f5148c2f7a108f17d15ecccfd275f9be4e17174a531974acd406b',
    GPU: '887300a0c566fe83ad7a3c1da437d176015d03734cee767d1e2538a3bebbeebb',
    fw.OBJECTS/'sd-windows.o': fw.CARD_SHA, fw.BASE/'mocha-sdmmc3.dtb': fw.DTB_SHA,
    fw.OBJECTS/'sd-windows.map': '8f490682a217b5e8e642398e19b3bdc9c84eab7fcab317dd32a2d577a2b74280',
    fw.OBJECTS/'acpi.c': '429bdbc8ad7e951dbfaf37b3dddef6738a0ef4f45448118ebdbda7dde503f9b7',
    fw.OBJECTS/'profile.h': '65398483269c79e07c7ae89254800e8e9f220a620d55525237b1d6c75fa49cfd',
    ROOT/'windows-desktop/sd_diagnostic.c': '9b49c2902e2f5924508bce025ada892cb5f82fcddfe124843e0e2fa5dc64ced5',
    ROOT/'windows-desktop/touch-board/build_firmware.py': '8dc352302b9e34be34dacbf54570437d63040f0c6088714c1f77e4956d7393de',
    ROOT/'windows-desktop/touch-board/board_namespace.py': '7e81d2961d44a20af3ef2972ef30239d1ae89018479a0938ec63de1e8844728a',
    ROOT/'windows-desktop/build_sd_diagnostic.py': '9474b305f3885e7b68debaa14244b806f28a5ab59ce78e630bb61852ed083985',
    ROOT/'windows-desktop/build_sdport_firmware.py': '89390ae39a278c93d383091cbc0a496069b1c95f6a50533bfafe990055f6e974',
    ROOT/'windows-desktop/touch-board/release_inputs.py': '485376f9526b8aed260070f121540fd76aedabc0da62d00c757319a21b7097db',
    TRIAD/'guard_checks.py': '350507ab1c8a725476e392541c5c36ef0e9bfe9a8f0b2dccfa2ec40718154b0f',
    TRIAD/'host_gates.py': '63b9a020e5be0ffabce3a950f2bc828209fce75246dc619863d919d525b20d4e',
    TRIAD/'checks.py': 'f3aef3146c7c5f00f381ad9e42763fc9771fe0cccd1128beab59c95f860a9a2b',
    REPLAY: '146fa671014ef2eec1a4470f2b2f151e2dd96e813d73fe7ffbe50420efb762ae',
    MEDIA/'media.json': '078aa79e45e8fbf9e6b539f9ec27ac38867dc95654f03cbb555ac3f85c8d272e',
    MEDIA/'mocha-triad-r7.gpt': '46a957c57fb3a4c712ee184f548271616b32ccd8a4419d09fdda0878f107cfa0',
}


def once(text, old, new):
    require(text.count(old) == 1, 'Non-unique source anchor: '+old[:64])
    return text.replace(old, new)


def r6_select(text):
    """Select the three *absent* release options, preserving every other directive."""
    disabled = {'CONFIG_MOCHA_R7', 'CONFIG_MOCHA_WINPROBE_USB1', 'CONFIG_MOCHA_TOUCH_ACPI_SOURCE'}
    stack, result = [], []
    for line in text.splitlines(True):
        m = re.match(r'^\s*#\s*(ifdef|ifndef|if|elif|else|endif)\b(.*)', line)
        if m:
            op, expr = m[1], m[2].strip()
            if op in ('if', 'ifdef', 'ifndef'):
                known = op == 'ifdef' and expr in disabled
                if not known and all(v is not False for v in stack):
                    result.append(line)
                stack.append(False if known else None)
            elif op == 'else' and stack[-1] is not None:
                stack[-1] = not stack[-1]
            elif op == 'endif':
                selected = stack.pop()
                if selected is None and all(v is not False for v in stack):
                    result.append(line)
            else:
                require(op != 'elif' or stack[-1] is None, 'Unexpected elif on selected option')
                if all(v is not False for v in stack):
                    result.append(line)
        elif all(v is not False for v in stack):
            result.append(line)
    require(not stack, 'Unbalanced publisher directives')
    return ''.join(result)


def candidate(plain, base, speaker, gpu):
    text = r6_select(plain)
    decl = lambda array: 'static const u8 cpu_aml[] = {\n'+','.join(map(hex, array))+'\n};'
    text = once(text, decl(base), decl(base+speaker))
    blob = re.search(r'^static const u8 gpu_ssdt\[\] = \{[^{}]+^\};', plain, re.M)
    require(blob and bytes(int(b,16) for b in re.findall(r'0x[0-9a-f]+',blob[0])) == gpu, 'Frozen GPU literal differs')
    text = once(text, 'struct winacpi_tables {', blob[0]+'\n\nstruct winacpi_tables {')
    text = once(text, '} dsdt __aligned(16);', '} dsdt __aligned(16);\n\tu8 gpu_table[sizeof(gpu_ssdt)] __aligned(16);')
    anchor = 'tables->rsdt.entry[2] = nomap_to_sysmem(&tables->gtdt);'
    text = once(text, anchor, anchor+'\n\tmemcpy(tables->gpu_table, gpu_ssdt, sizeof(gpu_ssdt));\n\ttables->rsdt.entry[3] = nomap_to_sysmem(tables->gpu_table);')
    # R6's static roots now contain one extra data entry; its GICC layout never changes.
    old = text[text.index('#define MADT_HEADER_SIZE'):text.index('#define GTDT_VIRTUAL_TIMER')]
    text = once(text, old, '#define WINACPI_ENTRIES 4\n')
    dead = text[text.index('\tunsigned int entries = WINACPI_BASE_ENTRIES;'):text.index('\tstruct acpi_madt_gicc gicc = {')]
    require(dead.count('struct acpi_madt_gicd gicd =') == 1, 'R6 unused R7 declarations changed')
    text = once(text, dead, '')
    text = once(text, '#include "mocha_winacpi.h"', '#include "mocha_winacpi.h"\n#include "board_guard.h"')
    text = once(text, 'if (!ofnode_device_is_compatible(root, "xiaomi,mocha") &&\n\t    !ofnode_device_is_compatible(root, "linux,dummy-virt"))',
                'if (!mocha_av_board_matches(root))')
    anchor = 'res->mpidr = read_mpidr() & CPU_AFFINITY_MASK;'
    text = once(text, anchor, anchor+'\n\tif (res->mpidr != 0)\n\t\treturn false;')
    require(not re.search(r'cpu_extra_aml|mocha_ap_|parking_v1|CONFIG_MOCHA_R7|MOCHA_IRAM|MOCHA_SB_|MOCHA_SMC|powergate|writel\s*\(|\bsmc\b|cpu_count|pmu_gsiv_all',text,re.I), 'Non-passive source in candidate')
    return text


def records(inputs, work):
    result=[]
    for name in inputs:
        obj=(fw.BOARD/name).resolve(strict=True)
        require(obj.is_file(), 'Not a regular link input: '+str(obj))
        rel=('$WORK/'+str(obj.relative_to(work))) if obj.is_relative_to(work) else str(obj.relative_to(ROOT))
        result.append(dict(path=rel, bytes=obj.stat().st_size, sha256=sha(obj)))
    return result


def link(work, out):
    for path, expected in PINS.items():
        require(path.is_file() and not path.is_symlink() and sha(path) == expected, 'Changed input: '+str(path))
    cfg=(fw.BOARD/'.config').read_text()+(fw.OBJECTS/'profile.h').read_text()
    require(not re.search(r'^(?:#define |)(?:CONFIG_MOCHA_R7|CONFIG_MOCHA_TOUCH_ACPI_SOURCE|CONFIG_MOCHA_WINPROBE_USB1)(?:\s|=)',cfg,re.M), 'Unsafe release flags')
    inputs, wrap, sd=fw.inputs_for(work,'winpe')
    require(not wrap and fw.digest(sd)==fw.BOARD_DSDT_SHA and not any(re.search(r'(?:ap_entry|parking_v1)[.]o',s) for s in inputs), 'Unexpected RAM recipe')
    touch=fw.compile_namespace(work,inputs,sd,'winpe',True)
    dt,staged=fw.compile_efi(work,inputs)
    stage_pin=release_source(6,staged)
    require(stage_pin=='2e79fff1c97ca717e49722c6ca8b6862dd3377d7cc6aec961328a9777963205b' and staged==json.loads((PE/'verification.json').read_bytes())['staged_source_sha256'] and
            touch==(PE/'board-touch.aml').read_bytes() and dt.read_bytes()==(PE/'board-touch.dtb').read_bytes(),'Touch/DT baseline differs')
    # The cached publisher gained an R7 UID assignment even in its R6 branch.
    # Recover the original zero-initialized CPU0 UID and prove both released extents below.
    original=(work/'board-namespace.c').read_text()
    uid='\t\t/* ACPI Processor UID must match DSDT CPU0 _UID (Zero). */\n\t\t.processor_id = res->mpidr & 0xff,\n'
    original=once(original,uid,'')
    restored=work/'control-acpi.c'; restored.write_text(original)
    fw.compile_object('common/.main.o.cmd',restored,work/'acpi.o')
    ctl=fw.link(work,inputs,'control',wrap)
    p,s=fw.package_parts(REF,work/'control.bin',ctl,dt,'winpe')
    nm=fw.USR/'bin/arm-linux-gnueabihf-nm'
    require(run([nm,'-n','--defined-only',work/'control.elf'])==(PE/'firmware.nm').read_text(), 'R6 control nm differs')
    require(p==(PE/'firmware-prefix.bin').read_bytes() and s==(PE/'firmware-suffix.bin').read_bytes(),'R6 control exterior mismatch')
    with REF.open('rb') as f:
        require(f.read(len(p))==p,'R6 image prefix differs')
        f.seek(fw.DISK_SIZE,os.SEEK_CUR)
        require(f.read()==s,'R6 image suffix differs')
    print('Original one-CPU R6 prefix, suffix, DT, namespace and nm reproduced.',flush=True)
    before=records(inputs,work)
    base=body(touch,b'DSDT')
    run([IASL,'-we','-p',work/'speaker',AUD]); run([IASL,'-we','-p',work/'gpu',GPU])
    speaker=body((work/'speaker.aml').read_bytes(),b'SSDT'); gpu=(work/'gpu.aml').read_bytes()
    require(len(speaker)==227 and base+speaker==body((EXPECTED/'dsdt-1cpu.aml').read_bytes(),b'DSDT') and
            base.count(b'XCID')==1 and base.replace(b'XCID',b'_CID')+speaker==body(DESKTOP.read_bytes(),b'DSDT') and
            gpu==(EXPECTED/'gpu.aml').read_bytes(),'Independent AML references differ')
    source=candidate(original,base,speaker,gpu)
    generated=work/'passive-acpi.c'; generated.write_text(source)
    (out/'passive-acpi.c').write_text(source)
    (out/'r6-to-passive.diff').write_text(''.join(difflib.unified_diff(r6_select(original).splitlines(True),source.splitlines(True),fromfile='R6-options-off.c',tofile='passive-acpi.c')))
    flags=('-I'+str(GUARD.parent),'-I'+str(work/'src'/fw.EFI),'-Werror')
    obj=work/'passive-acpi.o'; fw.compile_object('common/.main.o.cmd',generated,obj,flags)
    idx=inputs.index(str(work/'acpi.o')); inputs[idx]=str(obj)
    after=records(inputs,work)
    require(len(after)==len(before) and [i for i,x in enumerate(after) if x!=before[i]]==[idx],'Extra object added or changed')
    fw.write_json(out/'link-inputs.json',dict(control_publisher=before[idx],candidate_publisher=after[idx],changed_indices=[idx],inputs=after))
    sym=fw.link(work,inputs,'firmware',wrap)
    prefix,suffix=fw.package_parts(REF,work/'firmware.bin',sym,dt,'winpe')
    layout=dict(format='mocha-winpe-touch-parts-v1',page_bytes=fw.PAGE,disk_offset=len(prefix),disk_bytes=fw.DISK_SIZE,
        suffix_offset=len(prefix)+fw.DISK_SIZE,suffix_bytes=len(suffix),prefix_sha256=fw.digest(prefix),suffix_sha256=fw.digest(suffix),image_bytes=len(prefix)+fw.DISK_SIZE+len(suffix))
    (out/'firmware-prefix.bin').write_bytes(prefix); (out/'firmware-suffix.bin').write_bytes(suffix)
    fw.write_json(out/'layout.json',layout); fw.record_symbols(work,out,work/'firmware.bin',sym)
    shutil.copyfile(dt,out/'board-touch.dtb')
    meta=dict(format='mocha-triad-r7-passive-board-v1',layout=layout,nm_sha256=sha(out/'firmware.nm'),
              qualified_control=dict(image=PINS[REF],prefix=PINS[PE/'firmware-prefix.bin'],suffix=PINS[PE/'firmware-suffix.bin'],nm=PINS[PE/'firmware.nm'],
                  binary_sha256=sha(work/'control.bin'),qualified_control_aml_sha256=PINS[PE/'installed-dsdt.aml'],exteriors_and_symbol_map_identical=True),
              input_sha256={str(k.relative_to(ROOT)):v for k,v in PINS.items()},touch_source_sha256=staged,touch_source_list_sha256=stage_pin,
              generated_c_sha256=sha(generated),linked_binary_sha256=sha(work/'firmware.bin'),linked_elf_sha256=sha(work/'firmware.elf'),
              link_input_count=len(after),changed_link_input=after[idx],link_inputs_sha256=sha(out/'link-inputs.json'))
    fw.write_json(work/'link-stage.json',meta)
    print('Passive ARM firmware linked; separate object, envelope and table checks pending.',flush=True)


def finalize(work, out):
    from verify import verify
    meta=json.loads((work/'link-stage.json').read_bytes()); meta.update(verify(work,out))
    meta['wrapper_sha256']={p.name:sha(p) for p in sorted(HERE.glob('*.py'))}
    meta['output_sha256']={p.name:sha(p) for p in sorted(out.iterdir()) if p.name not in ('verification.json','SHA256SUMS')}
    fw.write_json(out/'verification.json',meta)
    (out/'SHA256SUMS').write_text(''.join(sha(p)+'  '+p.name+'\n' for p in sorted(out.iterdir()) if p.name!='SHA256SUMS'))


def main():
    opt=argparse.ArgumentParser(description=__doc__)
    opt.add_argument('--keep-work',type=Path,help='New private directory strictly under /var/tmp')
    opt.add_argument('--out',type=Path,default=DEST,help='Default release directory or a new directory strictly under /var/tmp')
    a=opt.parse_args(); dest=a.out.absolute()
    require(dest==DEST or (dest.parent.resolve(strict=True).is_relative_to('/var/tmp') and dest!=Path('/var/tmp')),'Unsafe output location')
    require(not os.path.lexists(dest),'Refusing existing output: '+str(dest))
    with tempfile.TemporaryDirectory(prefix='mocha-passive-',dir='/var/tmp') as tmp:
        work=Path(tmp)
        if a.keep_work:
            path=a.keep_work.absolute(); require(path.parent.resolve(strict=True).is_relative_to('/var/tmp') and not os.path.lexists(path),'Require new private work under /var/tmp')
            path.mkdir(mode=0o700); work=path.resolve(strict=True)
        out=work/'parts'; out.mkdir()
        link(work,out); finalize(work,out)
        dest.mkdir(mode=0o755)  # exclusive publication; all heavy scratch remains in /var/tmp
        files=sorted(out.iterdir(),key=lambda p:p.name=='SHA256SUMS')
        for p in files:
            require(p.is_file() and not p.is_symlink(),'Non-regular output')
            with (dest/p.name).open('xb') as dst, p.open('rb') as src:
                shutil.copyfileobj(src,dst)
            require(sha(dest/p.name)==sha(p),'Published byte mismatch: '+p.name)
        print(dest,sha(dest/'verification.json'),flush=True)


if __name__=='__main__':
    main()
