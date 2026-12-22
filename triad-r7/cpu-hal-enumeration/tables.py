"""Checksum-valid Mocha MADT inputs for offline HAL discovery, not live ACPI.

load_cases() reads receipts; it never executes firmware or creates a file. The
field table has archived wire bytes. For the two four-CPU cases the archives
retained output hashes, so the byte strings below are the reproduced outputs
of the original table formatters. test_tables.py repeats both captures.
"""
from hashlib import sha256
import json
from pathlib import Path
import struct
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[2]
FIELD_BYTES = 'cpu-r6/firmware/r6-final-cpu.json'
FIELD_AUDIT = 'build/windows-triad-r7/ram-passive-cpu-mp-channel-1/verification.json'
FIELD_PHOTO_RECORD = 'triad-r7/2026-12-02-passive-pe1-run2.json'
BOARD_AUDIT = 'build/windows-triad-r7/board/verification.json'
HELD_AUDIT = 'build/windows-triad-r7/ram-pe1/verification.json'
HOST_AUDIT = 'cpu-r6/topology/result.json'
HOST_WITNESSES = 'cpu-r6/firmware/virt-protocol.json'

_FIELD_SHA = '0fee1b37d823d2b66321bbf59129d49cf68d3a3a2b1d448d69684d4cb0fbc6df'
_CANDIDATE_SHA = '160d7bf1462f6af310cdb5391380004610bb778e28138448b3b7a2d7a9a190b2'
_HOST_SHA = '4c8d5c4a5d20c20e9c517382ad9265849813f91991de90ad3cfd7e1e3a3b5b60'
_DISABLED_SHA = 'c11050440eff27a3e349c54cb47a4338be69582694002f7a2e61af43a316606f'

# Captured from the held publisher's host-native winacpi_fill() fixture.
_CANDIDATE = bytes.fromhex('''
    41504943740100000351552d424f4f544d4f4348415344330100000055424f54
    0100000000000000000000000b4c000000000000000000000100000001000000
    b000000000008080000000000020045000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000b4c000001000000
    010000000100000001000000b100000000108080000000000020045000000000
    0000000000000000000000000000000000000000000000000000000001000000
    000000000b4c000002000000020000000100000001000000b200000000208080
    0000000000200450000000000000000000000000000000000000000000000000
    000000000000000002000000000000000b4c0000030000000300000001000000
    01000000b3000000003080800000000000200450000000000000000000000000
    000000000000000000000000000000000000000003000000000000000c180000
    0000000000100450000000000000000002000000
''')
# Captured from mocha_model_madt() with the original archived witness rows.
_HOST = bytes.fromhex('''
    41504943740100000341552d424f4f544d4f4348415344330100000055424f54
    0100000000000000000000000b4c000000000000000000000100000001000000
    b000000000700020000000000020045000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000b4c000001000000
    010000000100000001000000b100000000302040000000000020045000000000
    0000000000000000000000000000000000000000000000000000000001000000
    000000000b4c000002000000020000000100000001000000b200000000402040
    0000000000200450000000000000000000000000000000000000000000000000
    000000000000000002000000000000000b4c0000030000000300000001000000
    01000000b3000000005020400000000000200450000000000000000000000000
    000000000000000000000000000000000000000003000000000000000c180000
    0000000000100450000000000000000002000000
''')


class Table(NamedTuple):
    data: bytes
    sha256: str
    provenance: str
    sources: tuple[str, ...]  # Paths relative to the Mocha root.


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _table(data, count, pin, provenance, *sources):
    # These inputs specifically use rev 3, 76-byte GICCs and a final GICD.
    end = 44 + count * 76
    _require(len(data) == end + 24 and data[:4] == b'APIC' and data[8] == 3
             and struct.unpack_from('<I', data, 4)[0] == len(data) and sum(data) % 256 == 0,
             'invalid archived MADT header, length or checksum')
    _require(all(data[i:i+2] == bytes((11, 76)) for i in range(44, end, 76))
             and data[end:end+2] == bytes((12, 24)), 'unexpected MADT record layout')
    digest = sha256(data).hexdigest()
    _require(digest == pin, 'archived MADT digest mismatch: ' + digest)
    return Table(data, digest, provenance, sources)


def load_cases(root=ROOT) -> dict[str, Table]:
    """Return immutable table bytes plus SHA-256, origin and source paths per case."""
    root = Path(root)
    def record(path):
        return json.loads((root / path).read_bytes())

    modes = record(FIELD_BYTES)['modes']
    field = bytes.fromhex(modes['wifi_ready']['madt_hex'])
    _require(field == bytes.fromhex(modes['wifi_failed']['madt_hex']), 'R6 MADT modes differ')
    audit = record(FIELD_AUDIT)
    installed = {r['case']: r['madt_sha256'] for r in audit['passive_acpi_control_replay'] if r['installed']}
    _require(audit['sha256'] == '07d8a7bbfd6de3d1ec0172dac561866150d31f88289d7c2ffa73091859238f5b'
             and installed == dict.fromkeys(('no-resident', 'two-unowned-residents', 'three-unowned-residents'),
                                            _FIELD_SHA), 'passive field image replay differs')
    board_bytes = (root / BOARD_AUDIT).read_bytes()
    branch = json.loads(board_bytes)['tables']['branches']['4']
    held = record(HELD_AUDIT)
    _require(held['board_receipt_sha256'] == sha256(board_bytes).hexdigest()
             and held['sha256'] == 'd99bde1c65a0ee6c12fe3a846c27fc406b0e19f13cd9271096fbe8025196919e'
             and branch['madt_fixture_sha256'] == _CANDIDATE_SHA, 'held candidate receipt mismatch')
    host = record(HOST_AUDIT)
    _require(host['madt_baseline_sha256'] == _FIELD_SHA and host['model_madt_sha256'] == _HOST_SHA,
             'host composer receipt mismatch')

    # On a private copy clear only the standard GICC Enabled bit for UID 1..3.
    disabled = bytearray(_CANDIDATE)
    for offset in (44 + 76 * uid + 12 for uid in (1, 2, 3)):
        disabled[offset] &= 0xfe
    disabled[9] = 0
    disabled[9] = (-sum(disabled)) & 0xff

    return {
        'field_single': _table(field, 1, _FIELD_SHA,
            'Serialized R6 firmware output; exact digest also emitted by the passive field image in a host '
            'replay. CPU0 parking address 0x20007000 is from its modeled allocator. The December 2 tablet '
            'observation records one enabled GICC and CPU0 work, not the table bytes or address.',
            FIELD_BYTES, FIELD_AUDIT, FIELD_PHOTO_RECORD),
        'candidate_four': _table(_CANDIDATE, 4, _CANDIDATE_SHA,
            'Held experimental Triad R7 PE1 publisher, host-native table formatting branch with '
            'four CPUs and synthetic resources/pages. Not an extracted runtime table or an AP witness.',
            BOARD_AUDIT, HELD_AUDIT, 'triad-r7/board/host_gates.py', 'mocha_winacpi.c'),
        'host_four': _table(_HOST, 4, _HOST_SHA,
            'Offline R6 topology composer with archived QEMU virt AP samples and a modeled BSP page. '
            'Matches the archived A32 composer digest. Not a four-CPU board or Windows observation.',
            HOST_AUDIT, 'cpu-r6/topology/model_madt.c', HOST_WITNESSES, FIELD_BYTES),
        'disabled_secondaries': _table(bytes(disabled), 4, _DISABLED_SHA,
            'Synthetic control derived from candidate_four: three secondary Enabled bits cleared; '
            'ACPI checksum repaired. All four GICC records, interfaces, UIDs and page addresses remain.',
            BOARD_AUDIT),
    }
