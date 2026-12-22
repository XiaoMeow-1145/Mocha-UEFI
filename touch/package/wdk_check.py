#!/usr/bin/python3
"""Read final SYS headers with the original Microsoft ARM cross-linker from the RS5 EWDK."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'touch-platform'))
import verify_wdk as compiler


def windows_path(path):
    return 'Z:' + str(path.resolve()).replace('/', chr(92))


def run_wdk(image):
    compiler.verified_inputs()
    linker = compiler.KIT/'VC/14.15.26726/bin/Hostx64/arm/link.exe'
    with tempfile.TemporaryDirectory(prefix='mocha-link-check-') as tmp:
        work = Path(tmp)
        data = work/'xdg-data'
        (data/'applications').mkdir(parents=True)
        env = dict(os.environ, WINEPREFIX=str(work/'wine'), WINEARCH='win64', WINEDEBUG='-all',
                   WINEPATH=windows_path(linker.parent)+';'+windows_path(linker.parent.parent/'x64'),
                   VSLANG='1033', WINEESYNC='0', WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=',
                   XDG_DATA_HOME=str(data), XDG_CACHE_HOME=str(work/'cache'), XDG_CONFIG_HOME=str(work/'config'))

        def execute(command, timeout):
            with tempfile.TemporaryFile() as log:
                proc = subprocess.run(command, env=env, cwd=work, stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
                log.seek(0)
                text = log.read().decode('utf-8', errors='replace').strip()
                if proc.returncode:
                    raise ValueError(f'{command[1]} exited {proc.returncode}: '+text[-1800:])
                return text

        try:
            execute(['wine', 'cmd', '/d', '/c', 'exit /b 0'], 600)
            headers = execute(['wine', str(linker), '/dump', '/headers', windows_path(image)], 120)
        finally:
            subprocess.run(['wineserver','-k'],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
    lines = [line.strip() for line in headers.splitlines()
             if 'machine (' in line or 'subsystem (' in line or 'magic #' in line]
    if lines != ['1C4 machine (ARM)', '10B magic # (PE32)', '1 subsystem (Native)']:
        raise ValueError('Microsoft LINK /DUMP ARMNT header mismatch: '+str(lines))
    return dict(command='link.exe /dump /headers '+image.name,
                tool_sha256=hashlib.sha256(linker.read_bytes()).hexdigest(),
                file_sha256=hashlib.sha256(image.read_bytes()).hexdigest(),
                microsoft_link_headers=lines, exit=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',type=Path,default=HERE/'release-0.2.0.0/driver/MochaTouchVhf.sys')
    parser.add_argument('--output',type=Path,help='optional new JSON evidence file')
    args = parser.parse_args()
    result = run_wdk(args.image)
    raw = json.dumps(result,indent=2)+chr(10)
    if args.output:
        with args.output.open('x') as f:
            f.write(raw)
    print(raw,end='')

if __name__ == '__main__':
    main()
