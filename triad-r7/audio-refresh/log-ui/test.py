#!/usr/bin/python3
"""Replay the production log GUI with host fakes, never executing the WinPE image."""
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
sdk = (HERE.parents[2] / 'desktop/win32.h').read_text()
# Keep the actual constants, structs, callback prototypes and UTF-16. The test
# runner is LP64; only pointer-sized fields and the ARM-only size asserts differ.
def swap(old, new):
    global sdk
    if sdk.count(old) != 1:
        raise ValueError('Review host ABI adapter after SDK change: ' + old)
    sdk = sdk.replace(old, new)

swap('UINT, DWORD, ULONG, UINT_PTR, WPARAM, SIZE_T;', 'UINT, DWORD, ULONG; typedef uintptr_t UINT_PTR, WPARAM; typedef size_t SIZE_T;')
swap('BOOL, LONG, INT, LONG_PTR, LPARAM, LRESULT;', 'BOOL, LONG, INT; typedef intptr_t LONG_PTR, LPARAM, LRESULT;')
sdk = '\n'.join(line for line in sdk.splitlines() if not line.startswith('_Static_assert') or
                'sizeof(WCHAR)' in line or 'sizeof(WIN32_FIND_DATAW)' in line)
pre = '#include <stdint.h>\n#include <stddef.h>\n#define __stdcall\n#define __declspec(x)\n'
with tempfile.TemporaryDirectory(prefix='mocha-touch-log-ui-') as tmp:
    work = Path(tmp)
    (work/'host_sdk.h').write_text(pre + sdk + '\n')
    exe = work/'log-ui-test'
    subprocess.run(['cc', '-std=c11', '-O1', '-g', '-fshort-wchar', '-no-pie', '-fno-omit-frame-pointer',
                    '-fsanitize=address,undefined', '-Wall', '-Wextra', '-Werror', '-Wno-error=misleading-indentation', '-I', work,
                    HERE/'test_window.c', '-o', exe], check=True)
    subprocess.run([exe], check=True)
