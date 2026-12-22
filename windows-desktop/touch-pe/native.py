"""Build the bounded ARM console helper against DLLs from the chosen PE."""
import argparse
from pathlib import Path
import runpy
import subprocess
import tempfile
from media import GUI, GUI_SHA, HERE, OUT, ROOT, require, sha, wim_file, publish

PE = runpy.run_path(str(ROOT / 'desktop/build.py'))['PE']
LLVM = ROOT / 'desktop/.build/tools/usr'


def build(wim, output, gui=GUI, gui_sha=GUI_SHA):
    require(sha(gui) == gui_sha, 'TouchCheck does not match the release')
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        work = Path(temp)
        link = LLVM / 'lib/llvm-18/bin/lld-link'
        libraries, exports = [], {}
        for dll in ('kernel32', 'cfgmgr32', 'user32', 'gdi32', 'advapi32'):
            name = dll + '.dll'
            binary = work / name
            binary.write_bytes(wim_file(wim, 'Windows/System32/' + name))
            reference = PE(binary)
            require(reference.machine == 0x1c4, f'Non-ARMNT {name}')
            exports[name] = reference.exports()
            if dll in ('kernel32', 'cfgmgr32'):
                definition, library = work / (dll + '.def'), work / (dll + '.lib')
                definition.write_text('LIBRARY ' + name + '\nEXPORTS\n' + '\n'.join(sorted(exports[name])) + '\n')
                subprocess.run([link, '/lib', '/machine:arm', '/def:'+str(definition), '/out:'+str(library)], check=True)
                libraries.append(library)
        obj = work / 'stage.obj'
        subprocess.run([LLVM / 'bin/clang-18', '--target=armv7-pc-windows-msvc', '-mthumb', '-mcpu=cortex-a15',
                        '-std=c11', '-Os', '-ffreestanding', '-fno-builtin', '-fno-stack-protector',
                        '-mno-stack-arg-probe', '-Wall', '-Wextra', '-Werror', '-c', HERE/'stage.c', '-o', obj], check=True)
        subprocess.run([link, '/machine:arm', '/nodefaultlib', '/entry:mainCRTStartup', '/subsystem:console,6.02',
                        '/dynamicbase', '/nxcompat', '/opt:ref', '/timestamp:0', '/out:'+str(output), obj, *libraries], check=True)
        result = {}
        for path, subsystem in ((output, 3), (gui, 2)):
            exe = PE(path)
            require(exe.machine == 0x1c4 and exe.entry & 1 and exe.subsystem == subsystem, f'Wrong ARM PE32 {path.name}')
            for name, symbols in exe.imports().items():
                require(set(symbols) <= exports[name], f'{path.name}: missing imports in {name}')
            result[path.name] = dict(sha256=sha(path), imports=exe.imports(), subsystem=subsystem)
        return result


if __name__ == '__main__':
    from media import save, WIM_SHA
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--wim', type=Path, default=OUT/'touch-pe-base/base.wim')
    ap.add_argument('--out', type=Path, default=OUT/'touch-pe-native')
    args = ap.parse_args()
    require(sha(args.wim) == WIM_SHA, 'Wrong base WIM')
    with publish(args.out) as dest:
        save(dest/'native.json', build(args.wim, dest/'TouchStage.exe'))
