#!/usr/bin/python3
"""Host-only ASan/UBSan replay for the staged viewer, production menu and legacy tools."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
sys.dont_write_bytecode=True
import overlay

HERE=Path(__file__).resolve().parent
TRIAD=HERE.parent
flags=['cc','-std=c11','-O1','-g','-no-pie','-fno-omit-frame-pointer','-fsanitize=address,undefined','-Wall','-Wextra','-Werror']
with tempfile.TemporaryDirectory(prefix='mocha-aupath-tests-') as temp:
    work=Path(temp); stage=overlay.stage(work/'stage'); ui=stage.parent/'audio-refresh/log-ui'
    def check(name,sources,extra=()):
        out=work/name
        subprocess.run([*flags,*extra,*sources,'-o',out],check=True); subprocess.run([out],check=True)
    check('capture',[HERE/'test_capture.c'])
    # The frozen presence suite exercises menu 8, its parser, the service trial and legacy UI.
    subprocess.run([sys.executable,'-B',TRIAD/'audio-presence-field/test.py'],check=True)
    check('walk',[TRIAD/'audio-host-path/test_walk.c',TRIAD/'audio-host-path/walk.c'])
    sdk=(overlay.ROOT/'desktop/win32.h').read_text()
    for old,new in [('UINT, DWORD, ULONG, UINT_PTR, WPARAM, SIZE_T;', 'UINT, DWORD, ULONG; typedef uintptr_t UINT_PTR, WPARAM; typedef size_t SIZE_T;'),
                    ('BOOL, LONG, INT, LONG_PTR, LPARAM, LRESULT;', 'BOOL, LONG, INT; typedef intptr_t LONG_PTR, LPARAM, LRESULT;')]:
        sdk=overlay.once(sdk,old,new)
    sdk='\n'.join(l for l in sdk.splitlines() if not l.startswith('_Static_assert') or 'sizeof(WCHAR)' in l or 'sizeof(WIN32_FIND_DATAW)' in l)
    (work/'host_sdk.h').write_text('#include <stdint.h>\n#include <stddef.h>\n#define __stdcall\n#define __declspec(x)\n'+sdk+'\n')
    shutil.copyfile(TRIAD/'audio-refresh/log-ui/test_window.c',ui/'test_window.c')
    check('viewer',[HERE/'test_viewer.c'],['-fshort-wchar','-Wno-error=misleading-indentation','-I',ui,'-I',work])
    # Outside the added dispatch and prompt, the console startup, old services and stdout routing are byte-for-byte source text.
    before=(TRIAD/'media/triad.c').read_text(); after=(stage/'triad.c').read_text()
    for section,end in [('static Result run(','static void native('),('static void native(','static BOOL begins('),('void mainCRTStartup(void)',' for(;;)')]:
        assert before.split(section,1)[1].split(end,1)[0]==after.split(section,1)[1].split(end,1)[0]
    assert after.count('hp_field_run();')==1 and "else if(k=='9')hp_field_run();" in after
    for bad in ['absent','dup dup']:
        try: overlay.once(bad,'dup','new')
        except ValueError: pass
        else: raise AssertionError('Missing/duplicate overlay context accepted')
    print('PASS unchanged startup + inherited stdout/stderr and legacy menu bodies; context drift fails closed')
