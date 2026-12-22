#!/usr/bin/python3
"""Run the integration and header fixtures with host sanitizers. Nothing runs on Windows."""
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REFRESH = HERE.parent / 'audio-refresh'
flags = ['cc','-std=c11','-O1','-g','-no-pie','-fno-omit-frame-pointer','-fsanitize=address,undefined','-Wall','-Wextra','-Werror']
with tempfile.TemporaryDirectory(prefix='mocha-aupres-tests-') as tmp:
    work = Path(tmp)
    def check(name, sources, extra=()):
        out = work / name
        subprocess.run([*flags,*extra,*sources,'-o',out], check=True)
        subprocess.run([out], check=True)
    check('integration',[HERE/'test_integration.c'])
    check('helper',[HERE.parent/'audio-presence/test_presence.c'])
    check('strict-trial',[REFRESH/'test_trial.c'])
    # The same LP64 -> Win32 host adapter as the existing viewer fixture, no change to target types.
    sdk = (HERE.parents[1]/'desktop/win32.h').read_text()
    for old, new in [('UINT, DWORD, ULONG, UINT_PTR, WPARAM, SIZE_T;', 'UINT, DWORD, ULONG; typedef uintptr_t UINT_PTR, WPARAM; typedef size_t SIZE_T;'),
                     ('BOOL, LONG, INT, LONG_PTR, LPARAM, LRESULT;', 'BOOL, LONG, INT; typedef intptr_t LONG_PTR, LPARAM, LRESULT;')]:
        if sdk.count(old) != 1: raise ValueError('SDK changed; review the host ABI')
        sdk = sdk.replace(old,new)
    sdk = '\n'.join(l for l in sdk.splitlines() if not l.startswith('_Static_assert') or 'sizeof(WCHAR)' in l or 'sizeof(WIN32_FIND_DATAW)' in l)
    (work/'host_sdk.h').write_text('#include <stdint.h>\n#include <stddef.h>\n#define __stdcall\n#define __declspec(x)\n'+sdk+'\n')
    check('viewer',[HERE/'test_viewer.c'],['-fshort-wchar','-Wno-error=misleading-indentation','-I',work])
