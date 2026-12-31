#!/usr/bin/python3 -B
"""What must not go wrong when a system package is made out of the user's own image.  make.py FOLDER [names …]

FOLDER is one of mini.py --make. Each test works in a copy of its own, in memory; all of them run at the same time."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fake_card
w = fake_card.writer


def expect(ok, what):
    if not ok:
        raise AssertionError(what)


def run(folder, image='install.wim', *more, stop_at=None):
    """[what the maker says]; standard input stays open, or it would stop"""
    p = subprocess.Popen([sys.executable, '-IB', str(folder / '程序/maker.py'), '--package', str(folder), '--image', str(folder / '原版' / image), *more], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
    said = []
    for line in p.stdout:
        said.append(json.loads(line))
        if stop_at is not None and said[-1].get('step') == stop_at and p.stdin:
            p.stdin.write('stop\n')
            p.stdin.close()
            p.stdin, stop_at = None, None
    if p.stdin:
        p.stdin.close()
    expect(p.wait() == (0 if 'done' in said[-1] else 1), f'exit code {p.returncode}: {said[-1:]}')
    return said


def refused(folder, words, *a, **kw):
    said = run(folder, *a, **kw)[-1]
    expect(words in said.get('error', ''), f'another answer than "{words}": {said}')
    expect(not (folder / '系统.制作中').exists(), 'something half made is left over')


def written(folder, wlan, uac_off):
    p = w.package(folder)
    expect(p['format'] == 3 and p['wlan'] == wlan and p['uac_off'] == uac_off, 'the description of the package')
    with tempfile.TemporaryDirectory(prefix='mocha-flash-make-', dir='/dev/shm') as tmp:
        card = Path(tmp) / 'card.raw'
        with open(card, 'wb') as f:
            f.truncate(62_534_975_488)
        w.flash(folder, fake_card.FakeCard(card), 32, True)             # reads everything back and compares it


def plain(folder):
    expect('done' in run(folder)[-1], 'not made')
    written(folder, False, False)


def everything(folder):
    expect('done' in run(folder, 'install.wim', '--firmware', str(folder / '原版/小米.zip'), '--no-uac')[-1], 'not made')
    written(folder, True, True)


def twice(folder):
    """The second package takes the place of the first; one that cannot be made leaves the first alone."""
    run(folder)
    refused(folder, '10.0.15063', 'newer.wim')
    expect(not w.package(folder)['wlan'], 'the first package is gone')
    run(folder, 'install.wim', '--firmware', str(folder / '原版/固件'))
    expect(w.package(folder)['wlan'], 'the second package is not there')


def images(folder):
    for name, words in {'x64.wim': '64 位电脑版', 'newer.wim': '10.0.15063', 'changed.wim': '被别人改过', 'missing.wim': '少了 1 个文件', 'half.wim': '不完整', 'part.swm': '.swm',
                        'text.wim': '不是 Windows 映像'}.items():
        refused(folder, words, name)
    expect(not (folder / '系统').exists(), 'there is a package')


def firmware(folder):
    refused(folder, '没有找到无线固件', 'install.wim', '--firmware', str(folder / '原版/别的.zip'))
    bad = folder / '原版/固件/nvram.txt'
    bad.write_bytes(b'x' + bad.read_bytes()[1:])
    refused(folder, '不是同一版', 'install.wim', '--firmware', str(bad.parent))


def damaged_tool(folder):
    ours = folder / '制作/ours.bin.gz'
    data = bytearray(ours.read_bytes())
    data[len(data) // 2] ^= 1
    ours.write_bytes(data)
    refused(folder, '重新解压')
    ours.unlink()
    refused(folder, '工具不完整')


def stopped(folder):
    refused(folder, '已经停止', stop_at=0)


def damaged_package(folder):
    """Two WIMs make the system: a mistake in either is noticed before the card is touched."""
    run(folder)
    for name in ('install.wim', 'windows.wim'):
        path = folder / '系统' / name
        old = path.read_bytes()
        path.write_bytes(old[:5000] + bytes([old[5000] ^ 1]) + old[5001:])
        with tempfile.NamedTemporaryFile(dir='/dev/shm') as f:
            f.truncate(62_534_975_488)
            try:
                w.flash(folder, fake_card.FakeCard(f.name), 32, False)
                raise AssertionError('not noticed: ' + name)
            except w.Stop as e:
                expect('坏了' in str(e), str(e))
        path.write_bytes(old)


def old_package(folder):
    """What the versions before made stops Windows at every start: it must not get onto a card again."""
    run(folder)
    path = folder / '系统/package.json'
    good = json.loads(path.read_text())
    for listing in sorted(w.BROKEN):
        path.write_text(json.dumps({**good, 'windows': {**good['windows'], 'listing_sha256': listing}}))
        try:
            w.package(folder)
            raise AssertionError('an old package is taken')
        except w.Stop as e:
            expect('旧版工具' in str(e), str(e))
    path.write_text(json.dumps(good))
    w.package(folder)


TESTS = [plain, everything, twice, images, firmware, damaged_tool, stopped, damaged_package, old_package]


def main():
    source, names = Path(sys.argv[1]).resolve(), sys.argv[2:] or [t.__name__ for t in TESTS]
    if len(names) > 1:
        begun = time.time()
        todo = {n: subprocess.Popen([sys.executable, '-B', __file__, str(source), n], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) for n in names}
        out = {n: (p.communicate()[0], p.returncode) for n, p in todo.items()}
        for n, (text, code) in out.items():
            print('FAIL' if code else 'ok  ', n, '' if not code else '\n' + text[-1500:])
        print(f'{sum(not c for _, c in out.values())} of {len(out)} in {time.time() - begun:.0f} s')
        sys.exit(any(c for _, c in out.values()))
    with tempfile.TemporaryDirectory(prefix='mocha-flash-make-', dir='/dev/shm') as tmp:
        folder = Path(tmp) / '工具 文件夹'                                # a blank and Chinese in the path
        shutil.copytree(source, folder)
        next(t for t in TESTS if t.__name__ == names[0])(folder)


main()
