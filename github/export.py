#!/usr/bin/python3 -B
"""Copies the project's own source text into a checkout of the GitHub repository.   export.py CHECKOUT [--list]

What goes: text sources by their ending, from the folders of this project. What stays here, always:
  programs, images, drivers, pictures; records of the tablet and of the card (JSON, logs, transcriptions); working notes;
  copies of other people's sources (Linux, Mesa, QEMU, …); anything with firmware of NVIDIA or Broadcom or files of Microsoft;
  the studies of the tablet maker's own firmware.
Names of this computer and of the tablet become placeholders. If something private is left over, nothing is written.
"""
import argparse
import gzip
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
HOME = str(Path.home())
SERIAL = re.search(r"SERIAL = '(\w+)'", (ROOT / 'launcher/mocha_boot.py').read_text())[1]
ENDINGS = {'py', 'c', 'h', 'md', 'patch', 'S', 'asl', 'inf', 'ld', 'config', 'cmd', 'sh', 'cpp', 'def', 'cs', 'ps1', 'manifest', 'xaml', 'cmake', 'dtsi', 'asm', 'rc', 'ini', 'cdf', 'inc', 'desktop', 'java', 'xml'}
ALSO = {'Makefile', 'flash-tool/刷系统', 'flash-tool/app/words.json', 'cpu-gpu-check/README.txt', 'x86run/src/setup/说明.txt'}
BINARY = {'control-center/assets/app.ico': 'control-center/assets/app.ico',                    # drawn by tools/icon.py
          # what the flash tool needs to make a system package (flash-tool/additions.py check looks for foreign bytes and private words in it) ...
          'flash-tool/made/additions.json': 'build/flash-tool/additions/additions.json', 'flash-tool/made/ours.bin.gz': 'build/flash-tool/additions/ours.bin.gz',
          # ... and the boot firmware, U-Boot with the sources that are in this repository (triad-r7/wifi-desk4, boot-logo-2, touch-any-1)
          'flash-tool/made/boot.img': 'build/windows-triad-r7/tf-ap-desk4-touch-any-1/mocha-tf-ap-desk4-touch-any-1.img',
          # ... and the timer extension of triad-r7/timer-ext-2 once more, for the patch of cards that were written before
          'flash-tool/made/mochatmr.dll': 'build/windows-triad-r7/timer-ext-2-release/mochatmr.dll'}
NOT_FOLDERS = {'.deps', 'build', '.build', '刷机包', '__pycache__', '.claude', '.hidden', 'media', 'stage', 'configs',
               '驱动', '软件', '系统', '测试', '说明', 'UEFI'}      # the last six: links that 整理.py makes
NOT_FILES = {r'HANDOFF.*|CURRENT\.md|CLEANUP.*|看这里\.md|EXPERIMENT-HOLDS\.md|PASSIVE-FIELD\.md': 'working notes',
             r'README\.md': 'the repository has its own'}
LEFT_OUT = {}
exec((Path(__file__).with_name('left_out.py')).read_text(), LEFT_OUT)
LEFT_OUT = LEFT_OUT['LEFT_OUT']
ACCOUNT = re.compile(r'\\Users\\(?!Public|Default|defaultuser0|All Users)[A-Za-z]\w*(?=\\)')
PRIVATE = {
    'name of the user or a home folder': re.compile(re.escape(Path.home().name) + r'(?!-1145)|/home/(?!user\b|runner\b)\w+|' + ACCOUNT.pattern, re.I),
    'serial number': re.compile(SERIAL, re.I),
    'e-mail address': re.compile(r'[\w.+-]+@(?!example\.|users\.noreply\.github\.com)[\w-]+\.(?:com|org|net|cn|de|io)\b'),
    'hardware address': re.compile(r'(?<![0-9a-f:-])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f:-])', re.I),
    'secret of the tablet': re.compile(r'(?:otf_key|cpuid|serialno)\s*=\s*(?!(\w)\1+\b)[0-9a-fx]{6,}', re.I),
    'certificate or key': re.compile(r'-----BEGIN [A-Z0-9 ]+-----\s+[A-Za-z0-9+/]{40}'),
}
# made up in tests, or the one that stands in every firmware file of this maker
HARMLESS = re.compile(r'00:90:4c:16:70:01|(?:a4|01)[:-]50[:-]46[:-]12[:-]34[:-]56|(?:00[:-]){5}|(?:ff[:-]){5}|(?:([0-9a-f]{2})[:-])(?:\1[:-]){4}|02:|01:02:03|00:11:22|aa:bb:cc|de:ad:be|11:22:33', re.I)


def public(text):
    for a, b in ((str(ROOT.parent), '<workspace>'), (HOME, '<home>'), (SERIAL, 'YOUR_SERIAL')):
        text = text.replace(a, b)
    return ACCOUNT.sub(lambda _: r'\Users\<user>', text)


def files():
    """(name, None or why it stays here)"""
    for d, folders, names in os.walk(ROOT):
        at = Path(d).relative_to(ROOT)
        folders[:] = sorted(f for f in folders if f not in NOT_FOLDERS and not (Path(d) / f).is_symlink())
        for n in sorted(names):
            name = (at / n).as_posix()
            if (ROOT / name).is_symlink() or not (n.rsplit('.', 1)[-1] in ENDINGS and '.' in n or name in ALSO):
                continue
            why = next((w for p, w in NOT_FILES.items() if re.fullmatch(p, name)), None)
            why = why or next((w for p, w in LEFT_OUT.items() if re.fullmatch(p, name)), None)
            yield name, why


JOINTS = re.compile(r'''['"]\s*\+?\s*[rRbBuUfFL]{0,2}['"]''')                 # 'ab' 'cd' and 'ab' + b'cd'
WORDS = ROOT / 'build/private-words.txt'                                    # more words that must not go out, one a line; stays here


def look(name, text):
    whole = JOINTS.sub('', text)
    words = [re.escape(SERIAL)] + [re.escape(w) for w in WORDS.read_text().split()]
    if re.search('|'.join(words), whole, re.I):
        return [f'{name}: a private word, perhaps in pieces']
    return [f'{name}:{text[:m.start()].count(chr(10)) + 1}: {what}' for what, p in PRIVATE.items() for m in p.finditer(text)
            if not (what == 'hardware address' and HARMLESS.match(m[0]))]


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument('checkout', type=Path)
    cli.add_argument('--list', action='store_true')
    a = cli.parse_args()
    out, problems, stays = {}, [], {}
    for name, why in files():
        if why:
            stays.setdefault(why, []).append(name)
            continue
        raw = (ROOT / name).read_bytes()
        try:
            text = raw.decode()
        except UnicodeDecodeError:
            problems.append(f'{name}: not text')
            continue
        text = public(text)
        problems += look(name, text)
        out[name] = (text.replace('\r\n', '\n').encode(), os.access(ROOT / name, os.X_OK))
    for why, names in stays.items():
        print(f'stays here ({why}): {len(names)}')
    if a.list:
        print('\n'.join(f'{len(d):8} {n}' for n, (d, _) in out.items()))
    print(len(out), 'files,', sum(len(d) for d, _ in out.values()) >> 10, 'KiB')
    if problems:
        sys.exit('nothing written:\n' + '\n'.join(problems) + f'\n{len(problems)} problems')
    if a.list:
        return
    for n, place in BINARY.items():
        out[n] = ((ROOT / place).read_bytes(), False)
        raw = gzip.decompress(out[n][0]) if n.endswith('.gz') else out[n][0]
        for w in (SERIAL, *WORDS.read_text().split(), Path.home().name):
            if any(w.lower().encode(form) in raw.lower() for form in ('utf-8', 'utf-16-le')):
                sys.exit(f'nothing written: a private word in {n}')
    extra = Path(__file__).with_name('repo')                                # the files that are only for the repository
    for p in sorted(extra.rglob('*')):
        if p.is_file():
            n = p.relative_to(extra).as_posix()
            if p.suffix == '.png':
                out[n] = (p.read_bytes(), False)
                continue
            text = public(p.read_text())
            problems = look(n, text)
            if problems:
                sys.exit('nothing written:\n' + '\n'.join(problems))
            out[n] = (text.encode(), False)
    there = subprocess.run(['git', '-C', str(a.checkout), 'ls-files', '-z'], capture_output=True, check=True).stdout.decode().split('\0')
    new = [n for n in out if n not in there]
    for n, (data, program) in out.items():
        p = a.checkout / n
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        p.chmod(0o755 if program and data[:2] == b'#!' else 0o644)
    print(len(new), 'new')


if __name__ == '__main__':
    main()
