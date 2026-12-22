#!/usr/bin/python3 -B
"""Verify resource buffer overlap rejection on the linked ARMNT object."""
from pathlib import Path
from tempfile import TemporaryDirectory

from check import audit, board, compile_obj
from replay import INVALID, OUT, P32, PAGE, SUCCESS, Thumb, irq, memory, packet


def run(image, evidence):
    m = Thumb(image)
    bars = evidence['memory']
    data = packet([memory(*row) for row in bars] + [irq(0x52, 7, 1), irq(0xc5, 9, 2)])
    good = P32(bars[0][0], 0, bars[0][1], 0, bars[1][0], 0, bars[1][1], 1,
               0x52, 7, 1, 2, 0xc5, 9, 2, 3)
    for name, payload, args, width, success in (
            ('DecodeTranslatedCopy', data, lambda p, out: [p, len(data), out], 64, good),
            ('DescribeSpan', good, lambda p, out: [p, 0, 0, 4, out], 16,
             P32(bars[0][0], 0, 4, 0))):
        for delta, status in ((0, INVALID), (-8, INVALID), (8, INVALID),
                              (-width, SUCCESS), (len(payload), SUCCESS)):
            out = OUT + 256
            origin = out - delta
            m.u.mem_write(OUT, bytes([0xa5]) * PAGE)
            m.u.mem_write(origin, payload)
            m.invoke(name, args(origin, out), status, None if status else success, out, prime=False)


if __name__ == '__main__':
    with TemporaryDirectory(prefix='mocha-gpu-overlap-') as scratch:
        work = Path(scratch)
        evidence = board(work)
        compile_obj(work)
        audit(work)
        run(work / 'replay.dll', evidence)
    print('PASS: six overlap rejections and four exactly adjacent input/output pairs')
