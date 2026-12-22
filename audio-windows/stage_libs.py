#!/usr/bin/python3
"""Stage only the missing RS5 ARM PortCls runtime link inputs, by ISO extent."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'touch-platform'))
from stage_wdk_rs5 import KIT, KIT_VERSION, ISO, Volume, stage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--direct', action='store_true')
    args = parser.parse_args()
    dest = ROOT / 'build/windows-avwifi-15035/audio-windows/kit'
    volume = Volume(args.direct)
    directory = f'{KIT}/Lib/{KIT_VERSION}/km/arm'
    names = volume.directory(volume.locate(directory))
    files = []
    for filename in ('portcls.lib', 'ks.lib'):
        name = next(name for name in names if name.lower() == filename)
        kind, length, segments = volume.entry(names[name])
        if kind != 5 or len(segments) != 1:
            raise RuntimeError('unexpected ISO member ' + name)
        files.append((segments[0][0], length, filename, directory + '/' + name))
    tool = 'Program Files/Microsoft Visual Studio/2017/BuildTools/VC/Tools/MSVC/14.15.26726/bin/Hostx64/arm/c1xx.dll'
    kind, length, segments = volume.entry(volume.locate(tool))
    if kind != 5 or len(segments) != 1:
        raise RuntimeError('unexpected C++ frontend extent')
    files.append((segments[0][0], length, 'c1xx.dll', tool))
    manifest = stage(volume, files, dest)
    (dest / 'provenance.json').write_text(json.dumps({'iso': ISO, 'files': manifest}, indent=2) + chr(10))
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__':
    main()
