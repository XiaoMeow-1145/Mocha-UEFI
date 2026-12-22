"""Stage only the reviewed launcher files. Never write into the shared source tree."""
import ast
import hashlib
from pathlib import Path
import shutil

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PINS = {
    'desktop/win32.h':'cd152bee0424d12531b4f50cb81731bcf3b1553909fdccd6e2c0a47d0b1dd0cb',
    'triad-r7/media/build.py':'6fdf7caf0aa7df860fda0ec55bca5d117cc7244ce22ea92a712d341e2777f139',
    'triad-r7/media/triad.c':'47c2691dba0f2a8226a49a42facd7549ed32505c5d0761059e0b96aebba496c9',
    'triad-r7/audio-presence-field/menu.h':'1500b6153f79d8e651129d2b0f03b10b76ee19af81116cd51b5d7b6266ea0f95',
    'triad-r7/audio-field/menu.h':'e92575a04ff25866b0dd65f7cd9aafb461f73c0c88ea3e5f4863c5daf45f20c4',
    'triad-r7/audio-refresh/menu.h':'2a758b5f8e8ae80fa059d5eed5a9a9d836825e5eeb613373395a900020f11f9b',
    'triad-r7/audio-refresh/owner-report.h':'75c201e13b5d338202219dc55dd73622fd990d97d0b82c8bb6ea587e79321418',
    'triad-r7/audio-refresh/scm/scm.h':'c63bf1064feee00fa10289447263273e92fcdbc9736f0307b7161ef07712bbf4',
    'triad-r7/audio-refresh/log-ui/data.h':'6a55725b2248342942bdf1bccbf66812b535977e01c13051b12c791fc5158717',
    'triad-r7/audio-refresh/log-ui/window.h':'efab6a640e47947c03ef6d0297898a6fd389e37b41b302c2c37713c3dcb78658',
}


def once(text, old, new):
    if text.count(old)!=1:
        raise ValueError('Overlay context absent or non-unique: '+old)
    return text.replace(old,new)


def stage(root):
    root.mkdir()
    for rel, pin in PINS.items():
        data=(ROOT/rel).read_bytes()
        if hashlib.sha256(data).hexdigest()!=pin:
            raise ValueError('Frozen overlay input changed: '+rel)
        path=root/rel; path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(data)
    triad=root/'triad-r7'; media=triad/'media'; ui=triad/'audio-refresh/log-ui'
    dest=triad/HERE.name; dest.mkdir(); shutil.copyfile(HERE/'menu.h',dest/'menu.h')
    def patch(path,*pairs):
        s=path.read_text()
        for old,new in pairs: s=once(s,old,new)
        path.write_text(s)
    macro='HAVE_AUDIO_HOST_PATH'
    original=(media/'triad.c').read_text()
    prompt=next(l for l in original.splitlines() if l.startswith('#define MAIN_PROMPT') and '8 Speaker presence' in l)
    choice='#define CHOICES "Choose 1-8.\\r\\n"'.replace('\\\\','\\')
    old=prompt+'\n'+choice
    patch(media/'triad.c', (old,'#ifdef '+macro+'\n#include "../audio-host-path-field/menu.h"\n'+
          prompt.replace(' | Number','  9 Host path (read only) | Number')+'\n'+choice.replace('1-8','1-9')+'\n#else\n'+old+'\n#endif'),
          ("else if(k=='8')ap_field_run();", "else if(k=='8')ap_field_run();\n#ifdef "+macro+"\n  else if(k=='9')hp_field_run();\n#endif"))
    # Legacy file views still accept only regular .TXT entries. Suppress this one
    # case-insensitively at BOTH directory enumeration and actual snapshot/open.
    patch(ui/'data.h', ('static BOOL lu_name_ok(LPCWSTR s) {', '#ifdef '+macro+'\nstatic unsigned hp_committed;\n#endif\nstatic BOOL lu_name_ok(LPCWSTR s) {'),
          ("    while (stem < n", '#ifdef '+macro+'\n    if (lu_prefix_eq(s,n,L"aupath.txt") && !__atomic_load_n(&hp_committed,__ATOMIC_ACQUIRE)) return FALSE;\n#endif\n    while (stem < n'))
    patch(ui/'window.h',('#define AP_OPEN_REPORT 2','#define AP_OPEN_REPORT 2\n#ifdef '+macro+'\n#define HP_OPEN_REPORT 3\n#endif'),
          ('    if (__atomic_load_n(&lu_presence_request, __ATOMIC_ACQUIRE)) {', '#ifdef '+macro+'''
    unsigned target=__atomic_load_n(&lu_presence_request,__ATOMIC_ACQUIRE);
    if (target==HP_OPEN_REPORT && __atomic_load_n(&hp_committed,__ATOMIC_ACQUIRE)) {
        wcopy(lu_file, COUNT(lu_file), L"AUPATH.TXT"); lu_mode(TRUE);
    } else if (target==AP_OPEN_REPORT) {
#else
    if (__atomic_load_n(&lu_presence_request, __ATOMIC_ACQUIRE)) {
#endif'''),
          ('    __atomic_store_n(&lu_presence_request, startup == AP_OPEN_REPORT, __ATOMIC_RELEASE);','#ifdef '+macro+'''
    __atomic_store_n(&lu_presence_request, startup==HP_OPEN_REPORT || startup==AP_OPEN_REPORT ? (unsigned)startup : 0u, __ATOMIC_RELEASE);
#else
    __atomic_store_n(&lu_presence_request, startup == AP_OPEN_REPORT, __ATOMIC_RELEASE);
#endif'''))
    patch(media/'build.py',('audio_presence=False):','audio_presence=False,audio_host_path=False):'),
          ('    pins=sorted(groups);','''    if audio_host_path:
        require(audio_presence and groups.get('AUPATH.EXE')==28 and list(groups.values()).count(28)==1, 'Wrong host-path menu or group')
        optional += '#define HAVE_AUDIO_HOST_PATH 1\\n'
    pins=sorted(groups);'''))
    return media


def loader(root, existing):
    media=stage(root); path=media/'build.py'
    # Only execute the reviewed compile_loader function; all imports, compiler,
    # linker and target export resolver are those of the existing offline builder.
    tree=ast.parse(path.read_text()); funcs=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='compile_loader']
    if len(funcs)!=1: raise ValueError('Missing unique staged compile_loader')
    env=dict(vars(existing),HERE=media)
    exec(compile(ast.Module(body=funcs,type_ignores=[]),str(path),'exec'),env)
    return env['compile_loader']
