"""Identities shared by the two release firmware links and the RAM PE packer."""
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
BASE_OUTPUT = ROOT/'build/windows-touch-15035-0.2.1.0'
RELEASE_ROOTS = {3: BASE_OUTPUT, 4: BASE_OUTPUT.with_name(BASE_OUTPUT.name + '-r4'),
                 5: BASE_OUTPUT.with_name(BASE_OUTPUT.name + '-r5'),
                 6: BASE_OUTPUT.with_name(BASE_OUTPUT.name + '-r6')}
SOURCE_LIST = {
    3: 'b53fb5a60d3dad6eec34e642e1445a685d615e9e340316cd3e033ac0dce0783e',
    4: '4267a63fa4039909bdb8b4b121b9b97d2c3bde0d214f26b6b3b63c632878e7d2',
    5: '74cbb7a356515903c2f9c5a98e42ec3d8d935ad3a7f5036684a22c19c3c9ee56',
    6: '2e79fff1c97ca717e49722c6ca8b6862dd3377d7cc6aec961328a9777963205b',
}


@dataclass(frozen=True)
class WindowsPayload:
    revision: int
    wim_sha256: str
    service_sha256: str
    gui_sha256: str
    wim_bytes: int


# These pins are set only when the corresponding release inputs are frozen.
R6_GUI_SHA = 'ebcd830f033de37896300920e924ae2137cc6a1ed3e402dd058594b7537b0e77'
R6_WINDOWS = WindowsPayload(6, 'c40746ec7567dddfeafeddf2c19f0cf9356f38039b06323a79f709a49c1fdad4',
                            'fe71b3c5ded1e8d603a6653e97b9bc9ef85b021561885951b7160e5cc4912306', R6_GUI_SHA, 225965372)
MTIB = {'name': 'MochaTouchI2cBoot', 'guid': '885735a1-b302-48d0-8920-4d4f43485450',
        'magic': 'MTIB', 'version': 1, 'bytes': 56}
MTIB_HEADER = MTIB['magic'].encode('ascii') + bytes((MTIB['version'], MTIB['bytes']))


def windows_payload(serviced=None):
    identity = asdict(R6_WINDOWS)
    if serviced is None:
        return identity
    wim = serviced / 'boot-r6.wim'
    receipt = serviced / 'service.json'
    for path, expected in [(wim, R6_WINDOWS.wim_sha256), (receipt, R6_WINDOWS.service_sha256)]:
        if path.is_symlink() or not path.is_file():
            raise ValueError(f'Missing regular revision 6 payload file: {path}')
        with path.open('rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != expected:
                raise ValueError(f'Wrong revision 6 payload SHA-256: {path.name}')
    manifest = json.loads(receipt.read_bytes())
    if (manifest['revision'] != 6 or manifest['wim_file'] != wim.name or
            manifest['wim_sha256'] != R6_WINDOWS.wim_sha256 or
            manifest['wim_bytes'] != wim.stat().st_size or manifest['wim_bytes'] != R6_WINDOWS.wim_bytes or
            {manifest['gui_sha256'], manifest['native']['TouchCheck.exe']['sha256'],
             manifest['files']['MochaTouch/TouchCheck.exe']} != {R6_GUI_SHA}):
        raise ValueError('Revision 6 receipt does not match the selected WIM and GUI')
    return identity


def source_digest(sources):
    encoded = json.dumps(sources, sort_keys=True, separators=(',', ':')).encode('ascii')
    return hashlib.sha256(encoded).hexdigest()


def frozen_source(revision):
    if revision not in SOURCE_LIST:
        raise ValueError(f'Revision {revision} is waiting for its frozen board source SHA-256')
    return SOURCE_LIST[revision]


def release_source(revision, sources):
    expected = frozen_source(revision)
    actual = source_digest(sources)
    if actual != expected:
        raise ValueError(f'Revision {revision} staged source list SHA-256 {actual}, expected {expected}')
    return actual
