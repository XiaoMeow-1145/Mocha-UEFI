#!/usr/bin/python3 -IB
"""Writes the system package to one memory card. Runs as root (pkexec), started by 刷系统.py; one file, standard library only.

  writer.py --package DIR --disk sdX --diskseq N --bytes N --c-gib N [--data] --owner-agreed

Output: one JSON object per line. {"step": n, "text": …, "part": 0…1}, {"log": …}, at the end {"done": …} or {"error": …}.
A line "stop" on standard input, or its end, stops the work.

Only a removable USB disk or an SD card in a card slot is accepted, never one that carries the running system. The number that the kernel
gave the card when it was put in (diskseq) must still be the one that the user has seen, so a card changed meanwhile is refused.
The order of the work: the old partition table goes first and the new one comes last. So the desktop mounts nothing meanwhile, and a card
whose writing broke off is an empty card, not half a system.
A package that was made here out of the user's own image (maker.py, format 3) has two WIMs: a small one with the list of all files and with ours,
and the image as it was (windows.base), in which wimlib finds the rest.
In the end every file is read back from the card: wimlib reads the whole volume and keeps what differs from the package; nothing may be left.
"""
import argparse
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

MIB, GIB, SECTOR = 1 << 20, 1 << 30, 512
ESP_AT, ESP_SIZE, MSR_SIZE = MIB, 200 * MIB, 128 * MIB
WINDOWS_AT = ESP_AT + ESP_SIZE + MSR_SIZE                               # 329 MiB: sector 673792, as on the card that has always worked
EDGE = MIB                                                              # for the second partition table at the end
SMALLEST, C_MIN, C_DEFAULT, DATA_MIN = 14 * GIB, 13, 32, GIB            # smallest card; C: in GiB; smallest D:
ESP_TYPE, MSR_TYPE, BASIC_TYPE = ('C12A7328-F81F-11D2-BA4B-00A0C93EC93B', 'E3C9E316-0B5C-4DB8-817D-F92DF00215AE',
                                  'EBD0A0A2-B9E5-4433-87C0-68B6B72699C7')
BLKRRPART, BLKFLSBUF = 0x125f, 0x1261
TOOLS = ('sfdisk', 'mkntfs', 'losetup', 'mkfs.vfat')
PATH = '/usr/sbin:/usr/bin:/sbin:/bin'
stopped = threading.Event()
running = []


class Stop(Exception):
    """What the user reads. Nothing else is raised on purpose."""


def need(ok, why):
    if not ok:
        raise Stop(why)


def say(**what):
    print(json.dumps(what, ensure_ascii=False), flush=True)


# ---- cards ----------------------------------------------------------------------------------------------
def attr(path, default=''):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return default


def mounts(devices):
    """[(device number, mount point)] of these device numbers"""
    out = []
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        f = line.split()
        if f[2] in devices:
            out.append((f[2], f[4].encode().decode('unicode_escape').encode('latin-1', 'replace').decode('utf-8', 'replace')))
    return out


def look(name, sys_block=Path('/sys/class/block')):
    """What the kernel says about one disk, and why it cannot be used (None: it can)."""
    at = sys_block / name
    d = dict(name=name, bytes=int(attr(at / 'size', '0')) * SECTOR, diskseq=attr(at / 'diskseq'), removable=attr(at / 'removable') == '1',
             model=' '.join((attr(at / 'device/vendor') + ' ' + (attr(at / 'device/model') or attr(at / 'device/name'))).split()))
    real = os.path.realpath(at)
    d['bus'] = 'usb' if re.search(r'/usb\d+/', real) else 'sd' if name.startswith('mmcblk') and attr(at / 'device/type') == 'SD' else ''
    parts = [p for p in at.iterdir() if (p / 'partition').is_file()] if at.is_dir() else []
    d['parts'] = [dict(name=p.name, bytes=int(attr(p / 'size', '0')) * SECTOR) for p in sorted(parts, key=lambda p: int(attr(p / 'partition', '0')))]
    nodes = [at, *parts]
    d['mounted'] = [m for _, m in mounts({attr(p / 'dev') for p in nodes} - {''})]
    swaps = {os.path.realpath(s.split()[0]) for s in attr('/proc/swaps').splitlines()[1:]}
    why = None
    if not re.fullmatch(r'sd[a-z]+|mmcblk\d+', name) or (at / 'partition').exists():
        why = '这不是一整张卡'
    elif not d['bus'] or (d['bus'] == 'usb' and not d['removable']):
        why = '这不是内存卡或读卡器'
    elif not d['bytes']:
        why = '读卡器里没有卡'
    elif any(any((p / 'holders').iterdir()) for p in nodes if (p / 'holders').is_dir()) or any(os.path.realpath('/dev/' + p.name) in swaps for p in nodes):
        why = '电脑正在用这个盘'
    elif any(m == '/' or m.split('/')[1] in ('boot', 'home', 'usr', 'var', 'opt', 'srv', 'root', 'etc') for m in d['mounted']):
        why = '电脑的系统在这个盘上'
    elif attr(at / 'ro') == '1':
        why = '卡是写保护的，请把卡套侧面的小开关拨到解锁'
    elif attr(at / 'queue/logical_block_size') != '512':
        why = '这种卡的格式不支持'
    elif d['bytes'] < SMALLEST:
        why = '卡太小，至少要 16 GB'
    d['why_not'] = why
    return d


def cards():
    """Everything that might be a card in a reader, also what cannot be used, for the list on the screen."""
    out = [look(p.name) for p in sorted(Path('/sys/class/block').iterdir()) if re.fullmatch(r'sd[a-z]+|mmcblk\d+', p.name)]
    return [d for d in out if d['bus'] and d['bytes'] and (d['removable'] or d['bus'] == 'sd') and d['why_not'] != '电脑的系统在这个盘上']


def layout(size, c_gib, data):
    """Where the partitions go: {name: (first byte, bytes)}. c_gib counts only if there is a D:."""
    end = (size - EDGE) // MIB * MIB
    room = end - WINDOWS_AT
    windows = min(c_gib * GIB, room) if data else room
    need(windows >= C_MIN * GIB - WINDOWS_AT, 'C 盘太小，装不下系统')
    out = dict(esp=(ESP_AT, ESP_SIZE), msr=(ESP_AT + ESP_SIZE, MSR_SIZE), windows=(WINDOWS_AT, windows))
    if data:
        need(room - windows >= DATA_MIN, '分给 C 盘以后，剩下的不够做 D 盘')
        out['data'] = (WINDOWS_AT + windows, room - windows)
    return out


def table(ids, parts, data_id):
    kinds = dict(esp=(ESP_TYPE, 'EFI System Partition'), msr=(MSR_TYPE, 'Microsoft Reserved Partition'), windows=(BASIC_TYPE, 'Windows'),
                 data=(BASIC_TYPE, 'Data'))
    rows = [f'start={a // SECTOR}, size={n // SECTOR}, type={kinds[k][0]}, uuid={ids.get(k) or data_id}, name="{kinds[k][1]}"' for k, (a, n) in parts.items()]
    return '\n'.join([f'label: gpt', f'label-id: {ids["disk"]}', 'first-lba: 34', *rows, '']).encode()


# ---- the package ----------------------------------------------------------------------------------------
# What v0.2.0 to v0.2.2 made (listing_sha256 of the four kinds): their timer extension stops Windows at every start with a blue screen (../triad-r7/timer-ext-2)
BROKEN = {'9bae54649000820555db64d6a664d418fa4cf232d86e20d41feaa736f41b9c6e',
          '7252ebaae00f63c7c4ceffa97aa1fc16621d64bade1080132dfde904e230d4a1',
          '93baa35ecfa2ad55b7a79b04b5ef211f77f55d8609a258efb4f5799ccce8a8cf',
          'f75a8b8da4dcb0f90faba21f22dc36a61e4df7d292a84e69a15d78d96f4171fc'}


def package(folder):
    folder = Path(folder)
    try:
        p = json.loads((folder / '系统/package.json').read_text())
    except (OSError, ValueError):
        raise Stop('系统包不完整：找不到 系统/package.json。请重新复制整个刷机包')
    need(p.get('format') in (2, 3), '这个系统包是给别的版本的工具用的')
    need(p.get('windows', {}).get('listing_sha256') not in BROKEN, '这个系统包是旧版工具做的，刷进去一开机就会蓝屏。请删掉“系统”文件夹，再打开这个工具重新做一次')
    return p


def check_package(folder, p, progress):
    files = {n: x for n, x in p['files'].items() if n.startswith('系统/') or (Path(folder) / '程序/tools').is_dir()}
    total, done = sum(x['bytes'] for x in files.values()), 0
    for name, x in files.items():
        path = Path(folder) / name
        need(path.is_file() and path.stat().st_size == x['bytes'], f'系统包不完整：{name}。请重新复制整个刷机包')
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            while block := f.read(4 * MIB):
                h.update(block)
                done += len(block)
                progress(done / total)
        need(h.hexdigest() == x['sha256'], f'系统包里的 {name} 坏了。请重新复制整个刷机包')


# ---- programs -------------------------------------------------------------------------------------------
def run(*cmd, input=None, env=None):
    p = subprocess.run([str(c) for c in cmd], input=input, capture_output=True, env={'PATH': PATH, 'LC_ALL': 'C.UTF-8', **(env or {})})
    say(log=f"{' '.join(str(c) for c in cmd)[:300]} -> {p.returncode}")
    if p.returncode:
        raise Stop(f'{Path(str(cmd[0])).name} 没有成功：' + (p.stderr or p.stdout).decode('utf-8', 'replace').strip()[-400:])
    return p.stdout


def wim_tool(folder):
    """(program, environment): the wimlib of the package, or without one that of the computer (package wimtools)"""
    tools = Path(folder) / '程序/tools'
    if (tools / 'wimlib-imagex').is_file():
        return str(tools / 'wimlib-imagex'), {'PATH': PATH, 'LC_ALL': 'C.UTF-8', 'LD_LIBRARY_PATH': str(tools)}
    return next((f'{d}/wimlib-imagex' for d in PATH.split(':') if os.access(f'{d}/wimlib-imagex', os.X_OK)), 'wimlib-imagex'), {'PATH': PATH, 'LC_ALL': 'C.UTF-8'}


def wimlib(folder, *args, progress):
    """wimlib tells how far it is with lines that end in \\r."""
    program, env = wim_tool(folder)
    p = subprocess.Popen([program, *map(str, args)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    running.append(p)
    text, last, first = bytearray(), b'', b''                              # first: what it says before the thousands of lines of progress
    while block := os.read(p.stdout.fileno(), 4096):
        first = (first + block)[:4000]
        text = (text + block)[-20000:]
        for line in re.split(rb'[\r\n]', bytes(text[-600:])):
            if m := re.search(rb'(\w+)[^\r\n]*\((\d+)%\)', line):
                last = m
        if last:
            progress(last[1].decode(), int(last[2]) / 100)
    code = p.wait()
    running.remove(p)
    need(not stopped.is_set(), '已经停止')
    said = bytes(text).decode('utf-8', 'replace').replace('\r', '\n').strip()
    say(log=f'wimlib-imagex {args[0]} -> {code}\n' + '\n'.join(said.splitlines()[-12:]))
    need(code == 0, 'wimlib 没有成功：' + said[-400:])
    return first.decode('utf-8', 'replace') + '\n' + said


# ---- the target -----------------------------------------------------------------------------------------
class Card:
    """A whole disk; a partition is reached through a loop device before there is a partition table."""

    def __init__(self, name, diskseq, size):
        self.name, self.diskseq, self.size, self.path, self.loops = name, diskseq, size, '/dev/' + name, []

    def check(self):
        d = look(self.name)
        need(d['diskseq'] == self.diskseq and d['bytes'] == self.size, '卡换过了，或者松动过。请回去重新选卡')
        need(not d['why_not'], d['why_not'] or '')
        return d

    def release(self):
        """Unmount what the desktop has mounted; nothing is forced."""
        for _ in range(3):
            for point in sorted(self.check()['mounted'], key=len, reverse=True):
                p = subprocess.run(['umount', '--', point], capture_output=True, text=True, env={'PATH': PATH, 'LC_ALL': 'C.UTF-8'})
                need(p.returncode == 0, f'有程序正在用这张卡（{point}）。请关掉打开着卡的窗口，再试一次')
            if not self.check()['mounted']:
                return
            time.sleep(1)
        raise Stop('卡一直被电脑占用，请拔下来重新插一次')

    def open(self):
        self.fd = os.open(self.path, os.O_RDWR | os.O_EXCL | os.O_CLOEXEC)      # refused while anything has it mounted
        need(os.lseek(self.fd, 0, os.SEEK_END) == self.size, '卡的大小不对')

    def let_go(self):
        """The programs below need the disk too; O_EXCL would shut them out."""
        os.fsync(self.fd)
        os.close(self.fd)
        self.fd = os.open(self.path, os.O_RDWR | os.O_CLOEXEC)

    def reread(self):
        for _ in range(20):
            try:
                return fcntl.ioctl(self.fd, BLKRRPART)
            except OSError:
                time.sleep(.5)
        raise Stop('电脑没有认出新的分区，请拔下卡重新插一次再试')

    def part(self, at, size, readonly=False):
        path = run('losetup', '--find', '--show', '--offset', at, '--sizelimit', size, *(['--read-only'] if readonly else []), self.path).decode().strip()
        need(re.fullmatch(r'/dev/loop\d+', path), 'losetup 没有给出设备')
        self.loops.append(path)
        return path

    def done_with(self, path):
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        run('losetup', '--detach', path)
        self.loops.remove(path)
        os.fsync(self.fd)

    def forget(self):
        """What is read from now on comes from the card, not from memory."""
        os.fsync(self.fd)
        fcntl.ioctl(self.fd, BLKFLSBUF)

    def close(self):
        for path in self.loops[:]:
            subprocess.run(['losetup', '--detach', path], capture_output=True, env={'PATH': PATH})
        if getattr(self, 'fd', None) is not None:
            os.close(self.fd)
            self.fd = None


def put(fd, data, at):
    view = memoryview(data)
    while view:
        n = os.pwrite(fd, view, at)
        view, at = view[n:], at + n


# ---- the work -------------------------------------------------------------------------------------------
STEPS = ('检查系统包', '清掉旧的分区', '写启动分区', '格式化 C 盘', '写入 Windows', '做 D 盘', '等数据全部写进卡里', '从卡上读回来核对', '写分区表')


def flash(folder, card, c_gib, data, tools_check=True):
    step = {'n': 0}

    def at(n, part=None, text=None):
        need(not stopped.is_set(), '已经停止')
        step['n'] = n
        say(step=n, text=text or STEPS[n], part=part)
    p, begun = package(folder), time.time()
    at(0, 0)
    if tools_check:
        missing = [t for t in (*TOOLS, *([] if (Path(folder) / '程序/tools').is_dir() else ['wimlib-imagex'])) if not any(os.access(f'{d}/{t}', os.X_OK) for d in PATH.split(':'))]
        need(not missing, '电脑上缺少这些程序：' + '、'.join(missing))
    seen = [0]

    def every(n):                                                       # not more lines than the eye can follow
        def progress(x):
            if time.time() - seen[0] > .2 or x >= 1:
                seen[0] = time.time()
                at(n, x)
        return progress
    check_package(folder, p, every(0))
    parts = layout(card.size, c_gib, data)
    card.check()
    card.release()
    card.open()
    touched = False
    try:
        at(1)
        touched = True
        for where, n in ((0, MIB), (card.size - EDGE, EDGE), (ESP_AT, MIB), (WINDOWS_AT, MIB), *([(parts['data'][0], 4 * MIB)] if data else [])):
            put(card.fd, bytes(n), where)
        os.fsync(card.fd)
        card.reread()
        card.let_go()

        at(2, 0)
        h, where, total = hashlib.sha256(), 0, p['esp']['bytes']
        need(total == ESP_SIZE, '系统包里的启动分区大小不对')
        esp = Path(folder) / p['esp']['file']
        with gzip.open(esp) if esp.suffix == '.gz' else open(esp, 'rb') as f:
            while block := f.read(4 * MIB):
                h.update(block)
                put(card.fd, block, ESP_AT + where)
                where += len(block)
                every(2)(where / total)
        need(where == total and h.hexdigest() == p['esp']['sha256'], '系统包里的启动分区坏了')

        at(3)
        volume = card.part(*parts['windows'])
        run('mkntfs', '-Q', '-F', '-q', '-s', SECTOR, '-c', 4096, '-H', 255, '-S', 63, '-p', WINDOWS_AT // SECTOR, '-L', 'Windows', volume)
        at(4, 0)
        wim = Path(folder) / p['windows']['file']
        said = wimlib(folder, 'apply', wim, p['windows']['index'], volume, '--strict-acls', *(['--ref=' + str(Path(folder) / p['windows']['base'])] if 'base' in p['windows'] else []),
                      progress=lambda what, x: every(4)(x) if what == 'Extracting' else None)
        need('to NTFS volume' in said, 'wimlib 没有按 NTFS 卷写入')
        if data:
            at(5)
            drive = card.part(*parts['data'])
            fmt = next((f'{d}/mkfs.exfat' for d in PATH.split(':') if os.access(f'{d}/mkfs.exfat', os.X_OK)), None)
            run(*([fmt, '-L', 'DATA'] if fmt else ['mkfs.vfat', '-F', 32, '-n', 'DATA', '-h', parts['data'][0] // SECTOR]), drive)
            card.done_with(drive)
        at(6)
        card.done_with(volume)
        card.forget()

        at(7, 0)
        h = hashlib.sha256()
        for off in range(0, ESP_SIZE, 4 * MIB):
            h.update(os.pread(card.fd, 4 * MIB, ESP_AT + off))
        need(h.hexdigest() == p['esp']['sha256'], '读回来的启动分区和系统包不一样，这张卡可能是坏的')
        volume = card.part(*parts['windows'], readonly=True)
        same = compare(folder, p, volume, every(7))
        card.done_with(volume)

        at(8)
        data_id = uuid.uuid4()
        card.write_table(table(p['ids'], parts, data_id))
        card.check()
        ok = dict(files=same, seconds=round(time.time() - begun), c_bytes=parts['windows'][1], d_bytes=parts['data'][1] if data else 0)
        return ok
    except BaseException:
        say(card_is_empty=touched)
        raise
    finally:
        card.close()


def write_table(card, text):
    """The new table; its first sectors come from sfdisk, and they are read back."""
    run('sfdisk', '--quiet', '--no-reread', '--no-tell-kernel', '--wipe', 'never', '--wipe-partitions', 'never', card.path, input=text)
    os.fsync(card.fd)
    want = [tuple(int(x) for x in re.search(r'start=(\d+), size=(\d+)', line).groups()) for line in text.decode().splitlines() if line.startswith('start=')]
    info = json.loads(run('sfdisk', '--json', card.path))['partitiontable']
    need([(q['start'], q['size']) for q in info['partitions']] == want, '读回来的分区表不对')
    card.reread()


Card.write_table = write_table


def compare(folder, p, volume, progress):
    """Read the whole volume. wimlib keeps whatever is not in the package: there must be nothing, and the list of the files, with sizes,
    contents, attributes and access rights, must be the one of the package. Returns the number of files."""
    with tempfile.TemporaryDirectory(prefix='mocha-flash-', dir='/dev/shm' if os.path.isdir('/dev/shm') else None) as tmp:
        kept = Path(tmp) / 'read-back.wim'
        try:
            wimlib(folder, 'capture', volume, kept, 'read-back', '--delta-from=' + str(Path(folder) / p['windows']['file']), '--compress=none', '--no-check',
                   *(['--delta-from=' + str(Path(folder) / p['windows']['base'])] if 'base' in p['windows'] else []), '--config=' + str(Path(folder) / p['windows']['capture']), '--strict-acls', progress=lambda what, x: progress(min(x, .99)))
        except Stop as e:
            if stopped.is_set():
                raise
            raise Stop(f'写进去的东西读不回来，这张卡可能是坏的，请换一张卡。（{e}）') from e
        files, there = listing(folder, kept, 1)
        need(there == p['windows']['listing_sha256'] and files == p['windows']['entries'], '从卡上读回来的内容和系统包不一样，这张卡可能是坏的，请换一张卡')
        info = blobs(kept)
        need(info == 1, f'从卡上读回来的文件有 {info - 1} 处和系统包不一样，这张卡可能是坏的，请换一张卡')
    progress(1)
    return files


# Flags that say how NTFS keeps a file, not what it is: sparse, compressed, has extended attributes, has an index. wimlib reads them and does not
# write them, so a volume that Windows has used comes back without them.
NOT_WRITTEN = 0x200 | 0x800 | 0x40000 | 0x10000000


def listing(folder, wim, index):
    """(number of entries, SHA-256 over what `dir --detailed` says of every one of them: name, attributes, access rights, times, links and the
    hash of the content; not where a WIM keeps it, and not NOT_WRITTEN)"""
    program, env = wim_tool(folder)
    q = subprocess.Popen([program, 'dir', str(wim), str(index), '--detailed'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
    h, n, entry = hashlib.sha256(), 0, []
    records = []

    def end():
        if entry:
            records.append('\n'.join(entry))
    for line in q.stdout:
        line = line.decode('utf-8', 'surrogateescape').rstrip('\n')
        if re.match(r'-{20,}$', line):
            end()
            entry = []
        elif re.match(r'\s+FILE_ATTRIBUTE_(COMPRESSED|SPARSE_FILE|SPARSE) is set', line):
            continue
        elif line.startswith('Attributes'):
            entry.append(re.sub(r'0x([0-9a-f]+)', lambda m: f'0x{int(m[1], 16) & ~NOT_WRITTEN:08x}', line))
        elif not re.match(r'\s*(Last Access Time|Link Group ID|Uncompressed size|Compressed size|Offset in WIM|Part Number|Reference Count|Flags)\s*=', line):
            entry.append(line)
    end()
    need(q.wait() == 0, 'wimlib 不能列出文件')
    for r in sorted(records):
        h.update(r.encode('utf-8', 'surrogateescape') + b'\0')
    return len(records), h.hexdigest()


def blobs(wim):
    """Entries in the lookup table of a WIM: 1 is only the metadata of its one image."""
    with open(wim, 'rb') as f:
        head = f.read(208)
        need(head[:8] == b'MSWIM\0\0\0', '核对用的文件不对')
        size, at = struct.unpack_from('<QQ', head, 48)
        need(not size >> 56 & 4, '核对用的文件是压缩的')
        n = size & (1 << 56) - 1
        f.seek(at)
        lookup = f.read(n)
    need(len(lookup) == n and n % 50 == 0, '核对用的文件不对')
    return n // 50


def watch_stdin():
    for line in sys.stdin:
        if line.strip() == 'stop':
            break
    stopped.set()                                                       # the window is gone, or the user wants to stop
    for p in running[:]:
        p.send_signal(signal.SIGTERM)


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument('--package', required=True)
    cli.add_argument('--disk', required=True)
    cli.add_argument('--diskseq', required=True)
    cli.add_argument('--bytes', type=int, required=True)
    cli.add_argument('--c-gib', type=int, default=C_DEFAULT)
    cli.add_argument('--data', action='store_true')
    cli.add_argument('--owner-agreed', action='store_true', required=True)
    a = cli.parse_args()
    threading.Thread(target=watch_stdin, daemon=True).start()
    try:
        need(os.geteuid() == 0, '没有得到写卡的权限')
        say(done=flash(a.package, Card(a.disk, a.diskseq, a.bytes), a.c_gib, a.data))
    except Stop as e:
        say(error=str(e))
        sys.exit(1)
    except OSError as e:
        say(error=f'读写卡的时候出错：{e.strerror}。卡可能松了，或者坏了' if e.errno in (5, 6, 19, 28, 30) else f'出错了：{e}')
        sys.exit(1)


if __name__ == '__main__':
    main()
