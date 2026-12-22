#!/usr/bin/python3
"""Stage the genuine ARMNT SignTool from the project's Microsoft RS5 EWDK ISO."""
import hashlib
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'touch-platform'))
from stage_wdk_rs5 import KIT, KIT_VERSION, Volume, stage

ISO_PATH = f'{KIT}/bin/{KIT_VERSION}/arm/signtool.exe'
EXE = HERE/'.cache/arm-wdk/signtool.exe'
SIZE = 348624
SHA = '2f91c9a160249c322d2ecdfea20cc67684a1d4c53ae63e769b8820048ec94caa'


def executable():
    data = EXE.read_bytes()
    if len(data) != SIZE or hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('Microsoft ARM SignTool differs from the pinned original')
    return data


def main():
    if not EXE.exists():
        volume = Volume(direct=True)
        kind, size, extents = volume.entry(volume.locate(ISO_PATH))
        if kind != 5 or size != SIZE or len(extents) != 1 or extents[0][0] != 1035001856:
            raise ValueError('unexpected EWDK file extent for ARM SignTool')
        stage(volume, [(extents[0][0], size, EXE.name, ISO_PATH)], EXE.parent)
    executable()
    print(SHA, ISO_PATH)

if __name__ == '__main__':
    main()
