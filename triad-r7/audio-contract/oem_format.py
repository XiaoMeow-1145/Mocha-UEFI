#!/usr/bin/env python3
"""Build/verify a private OEM shared-mode format declaration; no catalog, registry or device I/O."""
import argparse
import codecs
import csv
import hashlib
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from compare import map_address, verified_artifact
from formats import NO_MATCH, PCM, SET, binding, ks_format
from replay import BASIC, Frozen, GET, INVALID_DEVICE_REQUEST, RELEASE, ROOT, SYS_SHA, require

BUILD = ROOT/'build/windows-triad-r7/audio-format-fix-1'
OUT = BUILD.parent/'audio-oem-format-1'
INF = 'MochaAud.inf'
SYS = 'MochaAud.sys'
BASE_INF = '90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d'
FIXED_SYS = '0f787c34766696451c4ad033de3990024ff99f62b137dd4b73b5775ded240464'
KEY = '{E4870E26-3CC5-4CD2-BA46-CA0A9A70ED04},3'
# Microsoft's serialized VT_BLOB for a 40-byte WAVEFORMATEXTENSIBLE (not a KS header).
EXAMPLE = bytes.fromhex('41 00 00 00 28 00 00 00 fe ff 02 00 80 bb 00 00 00 ee 02 00 '
                        '04 00 10 00 16 00 10 00 03 00 00 00 01 00 00 00 00 00 10 00 '
                        '80 00 00 aa 00 38 9b 71')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def generate_inf(original):
    require(sha(original) == BASE_INF and original.startswith(codecs.BOM_UTF16_LE), 'wrong frozen INF')
    text = original[2:].decode('utf-16-le')
    event = r'HKR,"EP\0",%EventDriven%,0x00010001,1' + '\r\n'
    require(text.count(event) == 1 and text.count('[Strings]\r\n') == 1 and 'OEMFormat' not in text,
            'unexpected release INF layout')
    entry = r'HKR,"EP\0",%OEMFormat%,0x00000001,' + ','.join(f'{b:02X}' for b in EXAMPLE)
    text = text.replace(event, event + entry + '\r\n')
    text = text.replace('[Strings]\r\n', '[Strings]\r\nOEMFormat="' + KEY + '"\r\n')
    return codecs.BOM_UTF16_LE + text.encode('utf-16-le')


def read_default(inf):
    sections = {}
    section = None
    for line in inf.decode('utf-16').splitlines():
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1]
            require(section not in sections, 'duplicate INF section')
            sections[section] = []
        elif line.strip() and not line.lstrip().startswith(';'):
            sections[section].append(line)
    require('AddInterface=%Topology%,Topology,Topology.Interface' in sections['Render.NT.Interfaces'] and
            'AddReg=Topology.Properties' in sections['Topology.Interface'], 'unreachable topology properties')
    require('OEMFormat="' + KEY + '"' in sections['Strings'], 'wrong OEM endpoint property key')
    rows = list(csv.reader(sections['Topology.Properties'], strict=True))
    require(['HKR', r'EP\0', '%Association%', '', '%Speaker%'] in rows and
            'Speaker="{DFF21CE1-F70F-11D0-B917-00A0C9223196}"' in sections['Strings'], 'wrong endpoint category')
    hits = [row for row in rows if len(row) >= 4 and row[2] == '%OEMFormat%']
    require(len(hits) == 1 and hits[0][:4] == ['HKR', r'EP\0', '%OEMFormat%', '0x00000001'],
            'wrong AddReg type, location or count')
    fields = hits[0][4:]
    require(all(len(x) == 2 for x in fields), 'non-byte INF field')
    return bytes(int(x, 16) for x in fields)


def decode(blob):
    require(len(blob) == 48 and struct.unpack_from('<II', blob) == (65, 40), 'invalid serialized VT_BLOB')
    require(struct.unpack('<HHIIHHHHI16s', blob[8:]) == (0xfffe, 2, 48000, 192000, 4, 16, 22, 16, 3, PCM.bytes_le),
            'not the declared stereo 48 kHz S16 PCM format')
    return blob[8:]


def run_checks(inf, new, text):
    raw = read_default(inf)
    wfx = decode(raw)
    for bad in (raw[:-1], b'\x03' + raw[1:], raw[:4] + struct.pack('<I', 39) + raw[8:]):
        try:
            decode(bad)
        except ValueError:
            continue
        raise ValueError('accepted invalid serialized property')
    old = Frozen()
    old_item = binding(old, old.base + 0x8000, old.base + 0x22a0, BASIC | SET)
    new_item = binding(new, map_address(text, '?WaveFilter@@3UPCFILTER_DESCRIPTOR@@A', new),
                       map_address(text, '?ProposeFormat@@YAJPAU_PCPROPERTY_REQUEST@@@Z', new), BASIC | GET | SET)
    rc, size, fmt = new.call(*new_item, 0, GET, 104)
    require((rc, size, fmt) == (0, 104, ks_format()) and fmt[64:] == wfx, 'default INF differs from driver GET')
    packet_from_inf = fmt[:64] + wfx
    mono = bytearray(ks_format(channels=1))
    struct.pack_into('<I', mono, 84, 4)  # SPEAKER_FRONT_CENTER; one 2-byte sample per frame.
    cases = []
    for label, pin, packet, expected in (
            ('speaker format on host', 0, packet_from_inf, 0), ('44.1 kHz', 0, ks_format(rate=44100), NO_MATCH),
            ('mono', 0, bytes(mono), NO_MATCH), ('wrong pin', 1, packet_from_inf, INVALID_DEVICE_REQUEST)):
        for name, driver, item in (('signed', old, old_item), ('private', new, new_item)):
            status, count, unchanged = driver.call(*item, pin, SET, len(packet), initial=packet)
            require((status, count, unchanged) == (expected, len(packet), packet), name + ': ' + label)
            cases.append(dict(driver=name, case=label, status=hex(status)))
    return dict(bytes=len(raw), property_key=KEY, serialized_sha256=sha(raw), payload_bytes=len(wfx),
                candidate_get_matches_inf=True, invalid_envelopes_rejected=3, arm_set_cases=cases)


def artifacts():
    with ZipFile(RELEASE) as z:
        original = z.read('drivers/audio/' + INF)
    require((BUILD/'unsigned'/INF).read_bytes() == original, 'private input INF is not the frozen signed INF')
    sys = (BUILD/'unsigned'/SYS).read_bytes()
    new, text, digest = verified_artifact(BUILD/'unsigned'/SYS, BUILD/'MochaAud.map', BUILD/'build.json')
    require(digest == sha(sys) == FIXED_SYS, 'wrong private SYS')
    inf = generate_inf(original)
    result = dict(scope='Private setup declaration and offline ARM format callbacks; not installed',
                  signed_inf_sha256=BASE_INF, signed_sys_sha256=SYS_SHA, unsigned_sys_sha256=digest,
                  private_inf_sha256=sha(inf), check=run_checks(inf, new, text), signed=False,
                  in_boot_image=False, endpoint_activated=False, hardware_tested=False)
    return {Path('unsigned')/INF: inf, Path('unsigned')/SYS: sys,
            Path('verification.json'): (json.dumps(result, indent=2) + '\n').encode()}


def verify(root, expected):
    roster = {p.relative_to(root) for p in root.rglob('*')}
    require(roster == set(expected) | {Path('unsigned')} and not root.is_symlink() and
            all(not p.is_symlink() for p in root.rglob('*')), 'unexpected files in private output')
    for rel, data in expected.items():
        require((root/rel).read_bytes() == data, 'private readback mismatch: ' + str(rel))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--verify', action='store_true', help='replay and verify existing files without writing them')
    args = ap.parse_args()
    expected = artifacts()
    if not args.verify:
        require(not OUT.exists() and not OUT.is_symlink(), 'output exists; use --verify')
        with TemporaryDirectory(prefix='.oem-format-', dir=OUT.parent) as tmp:
            stage = Path(tmp)/'staged'
            (stage/'unsigned').mkdir(parents=True)
            for rel, data in expected.items():
                (stage/rel).write_bytes(data)
            verify(stage, expected)
            stage.rename(OUT)
    verify(OUT, expected)
    print(expected[Path('verification.json')].decode(), end='')


if __name__ == '__main__':
    main()
