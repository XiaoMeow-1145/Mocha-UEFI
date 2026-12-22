#!/usr/bin/python3
"""Recheck the private-property OS build against DLLs from the published RAM image."""
from contextlib import contextmanager
from pathlib import Path
import runpy
import sys
import tempfile

sys.dont_write_bytecode = True
b = runpy.run_path(str(Path(__file__).with_name('build.py')))
r, media, sha, require = (b[k] for k in ('r','media','sha','require'))
IMAGE_SHA = '1e5bb8737d974a9605e78ad81b6ef26588799779839699d1f22ca2f2799c981d'
PROOF_SHA = '76a29ca8f7bb53d071e7732ae58f4d731def27dceb191f6888a0e3034fc26aed'
DLLS = {'MMDevAPI.dll':'ee1d4210077c5c624668c3902fe2ab4e407c9e450ce88cc7f6a2e67097611257',
        'AudioEndpointBuilder.dll':'0bdcec6adf59e367db2fcd578c7db91e93972cde4493b86334c798c8a8e67f48'}


@contextmanager
def field_wim():
    proof = r.pinned_json(b['OUT']/'verification.json', PROOF_SHA)
    layout = r.pinned_json(r.passive.BOARD/'verification.json',r.field.BOARD_SHA)['layout']
    with tempfile.TemporaryDirectory(prefix='mocha-aupres-version-', dir='/var/tmp') as d:
        work = Path(d)
        actual = r.unpack(b['OUT']/b['NAME'], layout, work/'packed')
        require(actual.sha256 == proof['sha256'] == IMAGE_SHA and actual.disk_sha256 == proof['gpt_sha256'], 'Wrong published image/GPT')
        wim = work/'embedded.wim'; b['image'].copy_wim(media.volume(actual.disk),wim)
        require(sha(wim) == proof['wim_sha256'] and media.wim_index(wim) == b['INDEX'], 'Wrong packed WIM/version')
        names = media.ref.names(wim)
        yield work, wim, names, proof


def main():
    with field_wim() as (_, wim, names, _):
        for name, pin in DLLS.items():
            dll = media.ref.file_in(wim,names,'Windows/System32/'+name)
            require(b['digest'](dll) == pin, 'Unexpected embedded '+name)
            with media.pefile.PE(data=dll) as pe:
                vs = pe.VS_FIXEDFILEINFO[0]
                require((pe.FILE_HEADER.Machine,pe.OPTIONAL_HEADER.Magic) == (0x1c4,0x10b), 'Not ARMNT PE32')
                require((vs.FileVersionMS,vs.FileVersionLS) == (10 << 16,15035 << 16), 'Not 10.0.15035.0')
            print(name, 'ARMNT PE32 10.0.15035.0', pin)


if __name__ == '__main__': main()
