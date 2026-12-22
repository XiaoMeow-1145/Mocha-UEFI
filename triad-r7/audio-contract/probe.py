#!/usr/bin/env python3
"""Run the linked filter-test executable with only the six imported functions modeled."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from types import SimpleNamespace

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE

from compare import verified_artifact
from replay import ROOT, require
sys.path.insert(0, str(ROOT / 'cpu-gpu-check'))
from test_arm import Machine, PAGE, RET, STACK, SP, LR


def run(build):
    verified_artifact(build/'unsigned/MochaAud.sys', build/'MochaAud.map', build/'build.json')
    report = json.loads((build/'build.json').read_text())['filter_probe']
    raw = (build/'FILTERS.EXE').read_bytes()
    src = (ROOT/'audio-windows/verify_filters.cpp').read_bytes()
    for blob, key in ((raw, 'sha256'), (src, 'source_sha256'),
                      ((build/'objects/filters.obj').read_bytes(), 'shared_filter_object_sha256')):
        require(sha256(blob).hexdigest() == report[key], 'mismatched ' + key)
    with pefile.PE(data=raw) as pe:
        opt = pe.OPTIONAL_HEADER
        require((pe.FILE_HEADER.Machine, opt.Magic, opt.Subsystem, opt.AddressOfEntryPoint & 1) == (0x1c4, 0x10b, 3, 1), 'not ARMNT console Thumb')
        required = {'kernel32.dll': {'GetStdHandle', 'WriteFile', 'ExitProcess'}, 'ntdll.dll': {'memcpy', 'memset', 'memcmp'}}
        actual = {d.dll.decode().lower(): {i.name.decode() for i in d.imports} for d in pe.DIRECTORY_ENTRY_IMPORT}
        require(actual == required, 'unexpected probe imports')
        sections = [(opt.ImageBase+s.VirtualAddress, (s.Misc_VirtualSize + PAGE-1) & -PAGE,
                     sum(f for bit, f in ((0x40000000, UC_PROT_READ), (0x80000000, UC_PROT_WRITE), (0x20000000, UC_PROT_EXEC))
                         if s.Characteristics & bit)) for s in pe.sections]
        require(not any(prot & UC_PROT_WRITE and prot & UC_PROT_EXEC for _, _, prot in sections), 'unexpected writable code')
        b = SimpleNamespace(base=opt.ImageBase, size=opt.SizeOfImage, mem=pe.get_memory_mapped_image(), sections=sections,
                            imports=[(i.name.decode(), i.address) for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports])
        entry = opt.ImageBase + opt.AddressOfEntryPoint
    m = Machine(b)
    output, rc = bytearray(), []

    def buffers(a, b, n):
        require(n <= 4096, 'unbounded CRT read')
        return m.read(a, n), m.read(b, n)

    def compare(a, b, n):
        x, y = buffers(a, b, n)
        return (x > y) - (x < y)

    def copy(dst, src, n):
        require(n <= 4096, 'unbounded CRT copy')
        m.write(dst, m.read(src, n))
        return dst

    def write(h, ptr, n, done, overlap):
        require(h == 0xabc and overlap == 0 and done and len(output)+n <= 8192, 'not bounded synchronous stdout')
        output.extend(m.read(ptr, n))
        m.setword(done, n)
        return 1

    def finish(code):
        rc.append(code)
        m.u.emu_stop()

    m.api('memcpy', 3, copy)
    m.api('memcmp', 3, compare)
    m.api('WriteFile', 5, write)
    m.api('ExitProcess', 1, finish)
    m.u.reg_write(SP, STACK + 8*PAGE)
    m.u.reg_write(LR, RET|1)
    m.u.emu_start(entry, RET, count=400000)
    lines = output.decode('ascii').splitlines()
    labels = re.findall(r',\s*"([^"\n]+)"\);', src.decode().split('void FilterMain() {', 1)[1])
    require(len(labels) == len(set(labels)) == 15, 'inspect changed filter test suite')
    require(rc == [0] and lines == ['PASS '+s for s in labels], f'filter probe failed: exit={rc}, stdout={lines}')
    return dict(scope='linked ARMNT user-mode probe; CRT and stdout modeled; no device or Windows runtime',
                exe_sha256=report['sha256'], shared_filter_object_sha256=report['shared_filter_object_sha256'],
                exit_code=rc[0], groups=labels)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('build', type=Path)
    print(json.dumps(run(ap.parse_args().build), indent=2))
