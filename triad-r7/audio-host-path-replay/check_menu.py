#!/usr/bin/python3
"""Pass the actual reader stdout and exit to the release's menu 9 capture path."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
RELEASE = HERE.parents[1] / 'build/windows-triad-r7/ram-passive-audio-host-path-1'
PACKAGE = HERE.parent / 'audio-host-path-field'
PROOF = '51fdcde07dfb28f33e1e8229276262014a5610e5cadf8037184f930219378f87'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    with path.open('rb') as stream:
        h = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            h.update(chunk)
        return h.hexdigest()


def equal(actual, expected, what):
    if actual != expected:
        raise AssertionError(f'{what}: expected {expected!r}, got {actual!r}')


class Visit(C.Structure):
    _fields_ = [(k, C.c_uint) for k in ('created', 'launched', 'opened', 'committed')]

    def counts(self):
        return self.created, self.launched, self.opened, self.committed


def measure():
    raw_proof = (RELEASE/'verification.json').read_bytes()
    equal(digest(raw_proof), PROOF, 'release receipt')
    release = json.loads(raw_proof)
    equal(file_digest(RELEASE/release['image']), release['sha256'], 'released image')
    equal(file_digest(PACKAGE/'menu.h'), release['package_source_sha256']['menu.h'], 'packaged menu source')
    replay = runpy.run_path(str(HERE/'check.py'))
    equal(replay['EXE_SHA'], release['programs']['AUPATH.EXE']['sha256'], 'packaged reader')
    samples = []
    with tempfile.TemporaryDirectory(prefix='mocha-aupath-transcript-') as work:
        sys.path.insert(0, str(HERE.parents[1]/'windows-desktop/touch-pe'))
        from media import copy_wim, fat_volume, wim_file

        wim = Path(work)/'boot.wim'
        copy_wim(fat_volume(RELEASE/release['image'], 968704), wim)
        equal(wim.stat().st_size, release['wim_bytes'], 'embedded WIM size')
        equal(file_digest(wim), release['wim_sha256'], 'embedded WIM SHA-256')
        for program in ('TRIAD.EXE', 'AUPATH.EXE'):
            data = wim_file(wim, 'MochaTriad/'+program)
            equal(digest(data), release['programs'][program]['sha256'], 'embedded '+program)
        lib = Path(work)/'capture.so'
        subprocess.run(['cc','-std=c11','-O1','-Wall','-Wextra','-Werror','-fPIC','-shared',
                        str(HERE/'menu_capture.c'),'-o',str(lib)], check=True)
        capture = C.CDLL(str(lib)).capture_twice
        capture.argtypes = [C.c_uint, C.c_char_p, C.POINTER(Visit)]
        capture.restype = C.c_char_p

        def run(stdout, code, should_display):
            equal(b'\0' in stdout, False, 'native stdout is text')
            visits = (Visit * 2)()
            displayed = capture(code, stdout, visits)
            n = int(should_display)
            equal([s.counts() for s in visits], [(1,1,n,n),(1,1,n*2,n)], 'two menu selections')
            footer = f'\r\n[triad] native_exit={code}\r\n'.encode('ascii')
            equal(displayed, stdout + footer if should_display else None, 'displayed report')
            return displayed

        def observe(image, case, code, stdout):
            displayed = run(stdout, code, True)
            other = 21 if code == 20 else 20
            run(stdout, other, False)
            missing = []
            if code == 20:
                lines = stdout.splitlines(keepends=True)
                for label in ('PCM-capability-64', 'PCM-stereo-48000-104'):
                    rest = [s for s in lines if not s.startswith(f'  {label} '.encode('ascii'))]
                    equal(len(lines)-len(rest), 1, 'single format row')
                    run(b''.join(rest), code, False)
                    missing.append(label)
                    row, = [s for s in lines if s not in rest]
                    run(stdout.replace(row, row + row, 1), code, False)
                    failed = row.replace(b'HR=0x00000000', b'HR=0x80004005', 1)
                    equal(failed != row, True, 'format row HRESULT changed')
                    run(stdout.replace(row, failed, 1), code, False)
                path_row = b'  path_result=FORMAT_PAIR_SAMPLED\r\n'
                equal(stdout.count(path_row), 1, 'single completed path row')
                run(stdout.replace(path_row, b'', 1), code, False)
            samples.append({'image':image,'case':case,'native_exit':code,'stdout_sha256':digest(stdout),
                            'visible_report_sha256':digest(displayed),'mismatched_exit_withheld':other,
                            'missing_row_withheld':missing})

        native = replay['measure'](observe)
    native_proof = (HERE/'receipt.json').read_bytes()
    equal(native, json.loads(native_proof), 'independently saved native replay')
    fields = ('image','case','stdout_sha256')
    equal([tuple(c[k] for k in fields) for c in samples],
          [tuple(c[k] for k in fields) for c in native['cases']], 'actual bytes in every capture')
    equal(len(samples), 12, 'native cases')
    equal(sum(len(c['missing_row_withheld']) for c in samples), 8, 'missing format row controls')
    return {'experiment':'ARM32 reader WriteFile bytes and exit through menu 9 capture',
            'release_sha256':release['sha256'],'release_receipt_sha256':PROOF,
            'menu_exe_sha256':release['programs']['TRIAD.EXE']['sha256'],
            'menu_source_sha256':release['package_source_sha256']['menu.h'],
            'reader_exe_sha256':native['reader_sha256'],'native_receipt_sha256':digest(native_proof),
            'menu_host_compiled':True,'file_and_viewer_calls_modeled':True,'board_measured':False,
            'cases':samples}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--verify', action='store_true')
    mode.add_argument('--record-new', action='store_true')
    args = p.parse_args()
    data = json.dumps(measure(), indent=2) + '\n'
    dest = HERE/'menu-receipt.json'
    if args.verify:
        equal(data, dest.read_text(), 'menu receipt')
    elif args.record_new:
        with dest.open('x') as f:
            f.write(data)
    else:
        print(data, end='')
        return
    print('PASS: 12 native reports preserved; 12 mismatched exits and 28 invalid format/path controls withheld; second selection never relaunched.')


if __name__ == '__main__':
    main()
