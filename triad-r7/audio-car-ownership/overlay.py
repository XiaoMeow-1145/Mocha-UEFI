"""Build a narrow, fail-closed source overlay. Never modify the audio package."""
import hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
INPUTS = {
    'audio-speaker/tegra.c':'f20b8a6065b7d64d1ec661bb6b1eed8819174ab4eefb971a31bdf42357fc1f8c',
    'audio-speaker/board.c':'448a1e64501ecc7dbba9105bd7a0dab34421e9e1cf0717f689f4cd5a0acbe3af',
    'audio-speaker/mocha_speaker.h':'2d6df821e8ca7a3438c0c292349144116dac3d5e56e1a73c320134eb6b1523ce',
    'audio-windows/board.h':'aae405c12371fe3a4d2169d50f354d4983ac7ba72a12f6e57b6b2fca9bdb043a',
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read(p, expected):
    b = p.read_bytes()
    if sha(b) != expected:
        raise ValueError('source pin changed: '+str(p))
    return b.decode('utf-8')


def once(s, old, new):
    if s.count(old) != 1:
        raise ValueError('nonunique overlay anchor: '+old)
    return s.replace(old, new)


def project():
    files = {p:read(ROOT/p, h) for p,h in INPUTS.items()}
    header = once(files['audio-speaker/mocha_speaker.h'], '#pragma once', '#pragma once\n#include "apbdma.h"')
    header = once(header, '} MOCHA_BOARD;', '    MOCHA_DMA_ROUTE DmaRoute; /* supplied by the board owner in D0 */\n} MOCHA_BOARD;')
    old = files['audio-speaker/tegra.c']
    new = old
    wrapping = ''
    for public, body in [('MochaSocAvailable','AudioAvailableHeld'),('MochaSocOn','AudioOnHeld')]:
        sig = 'NTSTATUS '+public+'(MOCHA_BOARD *b)'
        new = once(new, sig+'\n{', 'static int '+body+'(void *client, const MOCHA_DMA_HELD *held)\n{\n    MOCHA_BOARD *b=(MOCHA_BOARD *)client;')
        wrapping += sig+'\n{\n    return b ? (NTSTATUS)MochaWithAudioDma(&b->DmaRoute,b,'+body+') : STATUS_DEVICE_NOT_READY;\n}\n\n'
    new = once(new, 'TRY_IO(MochaSocAvailable(b));', 'TRY_IO(AudioAvailableHeld(b,held));')
    new = once(new, '(Reg(b,Car,0x14) & ~Reg(b,Car,0x08) & 4)', 'MochaAudioDmaOutOfReset(held)')
    new = once(new, 'Put(b, Car, 0x328, 1u << 2);', 'MochaAudioDmaClockOn(held);')
    new = once(new, 'Put(b, Car, 0x30c, 1u << 2);', 'MochaAudioDmaResetOut(held);')
    new = once(new, 'VOID MochaSocOff(MOCHA_BOARD *b)', wrapping+'VOID MochaSocOff(MOCHA_BOARD *b)')
    return old,new,header
