#!/usr/bin/env python3
"""Run production checker logic with Win32 results supplied by host stubs."""
import argparse
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cc', default='cc')
    args = parser.parse_args()
    output = HERE / '.build/test-diagnostics'
    output.parent.mkdir(exist_ok=True)
    # The ARMNT build independently enforces the pointer sizes and offsets.
    subprocess.run([args.cc, '-std=c11', '-Wall', '-Wextra', '-Werror', '-g', '-O1',
                    '-fshort-wchar', '-fno-builtin', '-fsanitize=address,undefined', '-no-pie',
                    '-D_Static_assert(...)=', '-D__stdcall=', '-D__cdecl=', '-D__declspec(x)=',
                    'tests/test_diagnostics.c', '-o', output], cwd=HERE, check=True)
    subprocess.run([output], check=True)
