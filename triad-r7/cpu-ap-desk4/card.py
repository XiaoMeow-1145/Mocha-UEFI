#!/usr/bin/python3 -B
"""The TF card side of the four-CPU desktop: backup, inspection, and the two additions Windows 15035 needs to
run without a GTDT (the Tegra timer HAL extension and its OSExtensionDatabase key).

Nothing here touches the tablet. Every subcommand that writes names its target and refuses unless the
owner's flag for that step is given. Subcommands:

  find                         list block devices that look like the 62,534,975,488-byte system card (read-only)
  backup --device /dev/sdX     whole-card read into a .zst file plus a receipt (needs read access to the raw
                               device: run it with sudo); never writes to the card
  inspect --device /dev/sdX    mount the Windows partition read-only (udisks), report, unmount
  apply --device /dev/sdX (--backup RECEIPT | --owner-said-no-backup) --owner-said-change-the-card
                               add \\Windows\\System32\\HalExtTegra2.dll and the key; create-only receipt
  revert --device /dev/sdX --owner-said-change-the-card
                               delete the key and the file again
  rehearse HIVE                run the hive edit and its checks on a copy of a hive file (no card)

The additions are the ones ../timer-halext-board put into the RAM PE (booted 2026-12-21 00:15 and 16:45):
the unmodified, Microsoft-signed HalExtTegra2.dll from Windows RT 8.0 and
  SYSTEM\\ControlSetNNN\\Control\\OSExtensionDatabase\\VEN_NVDA&DEV_000A : HALExtension = "HalExtTegra2.dll"
in every control set that Select names. No boot configuration, policy, certificate or driver is changed.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent
sys.path.insert(0, str(ROOT / 'windows-desktop'))
import deploy_media as dm  # noqa: E402  (hivex wrapper)

CARD_BYTES = 62_534_975_488
EXT = ROOT / 'build/qemu-rt8-timer/reference/stock-HalExtTegra2.dll'
EXT_SHA = '9235e4b3886ee1ed0314274a622fe3e25f6991537da9f3b14abef06bc1cc7331'
KEY, VALUE, DATA = 'VEN_NVDA&DEV_000A', 'HALExtension', 'HalExtTegra2.dll'
PRIVATE = ROOT / 'build/windows-triad-r7/card-desk4'
MIN_FREE = 3 << 30


def need(ok, why):
    if not ok:
        raise SystemExit('FAIL: ' + why)


def sha_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def now():
    return datetime.datetime.now().astimezone().strftime('%Y-%m-%dT%H%M%S%z')


# ---- hive ---------------------------------------------------------------------------------------------
def hive_header(data):
    need(len(data) >= 4096 and data[:4] == b'regf', 'not a registry hive')
    seq1, seq2 = struct.unpack_from('<II', data, 4)
    x = 0
    for word in struct.unpack_from('<127I', data, 0):
        x ^= word
    x = {0xffffffff: 0xfffffffe, 0: 1}.get(x, x)
    return dict(sequence1=seq1, sequence2=seq2, clean=seq1 == seq2,
                checksum_ok=x == struct.unpack_from('<I', data, 508)[0],
                hive_bins_bytes=struct.unpack_from('<I', data, 40)[0], file_bytes=len(data))


def control_sets(hive):
    select = dm.hive_node(hive, 'Select')
    need(select, 'no Select key')
    named = {}
    for v in hive.node_values(select):
        t, data = hive.value_value(v)
        if hive.value_key(v) in ('Current', 'Default', 'LastKnownGood') and t == 4:
            named[hive.value_key(v)] = int.from_bytes(data, 'little')
    need(named.get('Current') and named.get('Default'), f'Select values {named}')
    return named, sorted({f'ControlSet{n:03}' for n in named.values() if n})


def key_state(path):
    hx = dm.hivex_module()
    hive = hx.Hivex(str(path))
    named, sets = control_sets(hive)
    out = {}
    for cs in sets:
        db = dm.hive_node(hive, cs + '\\Control\\OSExtensionDatabase')
        need(db, f'{cs}: no OSExtensionDatabase')
        node = hive.node_get_child(db, KEY)
        values = None
        if node:
            values = {hive.value_key(v): [hive.value_value(v)[0], hive.value_value(v)[1].hex()]
                      for v in hive.node_values(node)}
        out[cs] = dict(entries=sorted(hive.node_name(c) for c in hive.node_children(db)), key=values)
    return named, out


WANT_VALUES = {VALUE: [1, (DATA + '\0').encode('utf-16le').hex()]}


def edit_hive(path, remove=False):
    """Add (or remove) the key in every control set Select names. Returns the control sets changed."""
    before = hive_header(Path(path).read_bytes())
    need(before['clean'] and before['checksum_ok'],
         'the SYSTEM hive is not clean (sequence numbers differ): start Windows once and shut it down normally')
    hx = dm.hivex_module()
    hive = hx.Hivex(str(path), write=True)
    _, sets = control_sets(hive)
    changed = []
    for cs in sets:
        db = dm.hive_node(hive, cs + '\\Control\\OSExtensionDatabase')
        need(db, f'{cs}: no OSExtensionDatabase')
        node = hive.node_get_child(db, KEY)
        if remove:
            if node:
                hive.node_delete_child(node)
                changed.append(cs)
        elif node is None:
            node = hive.node_add_child(db, KEY)
            hive.node_set_value(node, dict(key=VALUE, t=1, value=(DATA + '\0').encode('utf-16le')))
            changed.append(cs)
    hive.commit(str(path))
    del hive
    after = hive_header(Path(path).read_bytes())
    need(after['clean'] and after['checksum_ok'] and after['file_bytes'] % 4096 == 0 and
         after['file_bytes'] >= 4096 + after['hive_bins_bytes'], f'hive header after the edit: {after}')
    _, state = key_state(path)
    for cs, s in state.items():
        need((s['key'] is None) if remove else (s['key'] == WANT_VALUES), f'{cs}: key state {s["key"]}')
    return before, after, changed, state


def hive_map(path):
    hx = dm.hivex_module()
    hive = hx.Hivex(str(path))
    out = {}

    def walk(node, where):
        out[where] = {hive.value_key(v): (hive.value_value(v)[0], hashlib.sha256(hive.value_value(v)[1]).hexdigest())
                      for v in hive.node_values(node)}
        for child in hive.node_children(node):
            walk(child, where + '\\' + hive.node_name(child))
    walk(hive.root(), '')
    return out


def rehearse(source):
    with tempfile.TemporaryDirectory(prefix='mocha-desk4-hive-', dir='/var/tmp') as tmp:
        work = Path(tmp) / 'SYSTEM'
        shutil.copyfile(source, work)
        a = hive_map(work)
        before, after, changed, state = edit_hive(work)
        b = hive_map(work)
        added = sorted(set(b) - set(a))
        need(not set(a) - set(b) and all(a[k] == b[k] for k in a) and len(added) == len(changed) and
             all(k.endswith('\\Control\\OSExtensionDatabase\\' + KEY) and b[k].keys() == {VALUE} for k in added),
             'the edit changed more than the new key')
        again = edit_hive(work)[2]
        need(again == [], 'a second run changed the hive again')
        _, _, removed, _ = edit_hive(work, remove=True)
        c = hive_map(work)
        need(removed == changed and c == a, 'revert did not restore every key and value')
        return dict(source=str(source), source_sha256=sha_file(source), header_before=before, header_after=after,
                    control_sets_changed=changed, keys_before=len(a), keys_after=len(b), keys_added=added,
                    every_other_key_and_value_identical=True, second_run_changes_nothing=True,
                    revert_restores_all_keys_and_values=True)


# ---- devices ------------------------------------------------------------------------------------------
def lsblk(device=None):
    cmd = ['lsblk', '-b', '-J', '-o', 'PATH,SIZE,TYPE,RM,TRAN,RO,FSTYPE,PARTTYPENAME,PTUUID,PARTUUID,MOUNTPOINT']
    out = json.loads(subprocess.run(cmd + ([device] if device else []), check=True, capture_output=True,
                                    text=True).stdout)
    return out['blockdevices']


def card(device):
    rows = [r for r in lsblk(device) if r['type'] == 'disk']
    need(len(rows) == 1 and rows[0]['path'] == device, f'{device} is not one whole disk')
    disk = rows[0]
    need(int(disk['size']) == CARD_BYTES, f'{device} is {disk["size"]} bytes, the system card is {CARD_BYTES}')
    need(disk.get('tran') in ('usb', 'mmc') or disk.get('rm'), f'{device} is not a removable or USB device')
    parts = [r for r in lsblk(device) if r['type'] == 'part']
    ntfs = [p for p in parts if p.get('fstype') == 'ntfs']
    esp = [p for p in parts if p.get('fstype') == 'vfat']
    need(len(ntfs) == 1 and len(esp) >= 1, f'expected one NTFS volume and an ESP, found {[p["fstype"] for p in parts]}')
    return disk, parts, ntfs[0]


def find():
    rows = []
    for d in lsblk():
        if d['type'] == 'disk' and int(d['size']) == CARD_BYTES:
            rows.append(dict(device=d['path'], transport=d.get('tran'), removable=bool(d.get('rm')),
                             read_only=bool(d.get('ro')),
                             partitions=[dict(path=p['path'], bytes=int(p['size']), fs=p.get('fstype'),
                                              type=p.get('parttypename'), mounted=p.get('mountpoint'))
                                         for p in lsblk(d['path']) if p['type'] == 'part']))
    return rows


class Mounted:
    """The Windows partition through udisks, as the desktop session would mount it."""

    def __init__(self, part, readonly):
        self.part, self.readonly, self.point = part, readonly, None

    def __enter__(self):
        need(not [p for p in lsblk(self.part) if p.get('mountpoint')], f'{self.part} is already mounted: unmount it')
        cmd = ['udisksctl', 'mount', '-b', self.part, '--no-user-interaction']
        if self.readonly:
            cmd += ['-o', 'ro']
        r = subprocess.run(cmd, capture_output=True, text=True)
        need(r.returncode == 0, f'udisksctl mount: {(r.stderr or r.stdout).strip()}')
        self.point = Path([p for p in lsblk(self.part) if p.get('mountpoint')][0]['mountpoint'])
        return self.point

    def __exit__(self, *exc):
        os.sync()
        r = subprocess.run(['udisksctl', 'unmount', '-b', self.part, '--no-user-interaction'],
                           capture_output=True, text=True)
        if r.returncode:
            print('WARNING: unmount failed: ' + (r.stderr or r.stdout).strip(), file=sys.stderr)
        return False


def child(folder, name):
    """Case-insensitive lookup; the driver may be case-sensitive."""
    hits = [p for p in folder.iterdir() if p.name.casefold() == name.casefold()]
    need(len(hits) <= 1, f'ambiguous name {name} in {folder}')
    return hits[0] if hits else None


def resolve(root, *names):
    p = root
    for n in names:
        p = child(p, n)
        need(p is not None, f'missing {n} under {root}')
    return p


WATCH = (('Windows', 'System32', 'hal.dll'), ('Windows', 'System32', 'ntoskrnl.exe'),
         ('Windows', 'System32', 'winload.efi'), ('Windows', 'System32', 'ci.dll'),
         ('Windows', 'System32', 'config', 'SYSTEM.LOG1'), ('Windows', 'System32', 'config', 'SYSTEM.LOG2'))


def volume_report(root):
    sys32 = resolve(root, 'Windows', 'System32')
    hive = resolve(sys32, 'config', 'SYSTEM')
    data = hive.read_bytes()
    with tempfile.TemporaryDirectory(prefix='mocha-desk4-read-', dir='/var/tmp') as tmp:
        copy = Path(tmp) / 'SYSTEM'
        copy.write_bytes(data)
        named, state = key_state(copy)
    ext = child(sys32, DATA)
    hiber = child(root, 'hiberfil.sys')
    files = {}
    for names in WATCH:
        p = root
        for n in names:
            p = child(p, n) if p else None
        files['\\'.join(names)] = dict(bytes=p.stat().st_size, sha256=sha_file(p)) if p else None
    return dict(system_hive=dict(sha256=hashlib.sha256(data).hexdigest(), header=hive_header(data)),
                select=named, extension_database=state,
                extension_file=dict(bytes=ext.stat().st_size, sha256=sha_file(ext)) if ext else None,
                hibernated=bool(hiber and hiber.stat().st_size and hiber.open('rb').read(4).lower() == b'hibr'),
                files=files, free_bytes=shutil.disk_usage(root).free)


# ---- subcommands --------------------------------------------------------------------------------------
def backup(device, folder):
    disk, parts, _ = card(device)
    need(not [p for p in parts if p.get('mountpoint')], 'a partition of the card is mounted: unmount it first')
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    stamp = now()
    out = folder / f'mocha-tf-card-{stamp}.raw.zst'
    receipt = folder / f'mocha-tf-card-{stamp}.json'
    need(shutil.disk_usage(folder).free > MIN_FREE * 2, f'less than {MIN_FREE * 2 >> 30} GiB free in {folder}')
    fd = os.open(device, os.O_RDONLY)                       # never opened for writing
    try:
        need(os.lseek(fd, 0, os.SEEK_END) == CARD_BYTES, 'device size differs from lsblk')
        os.lseek(fd, 0, os.SEEK_SET)
        z = subprocess.Popen(['zstd', '-q', '-T0', '-3', '-o', str(out)], stdin=subprocess.PIPE)
        h, done, step = hashlib.sha256(), 0, 0
        try:
            while True:
                block = os.read(fd, 4 << 20)
                if not block:
                    break
                h.update(block)
                z.stdin.write(block)
                done += len(block)
                if done >> 30 != step:
                    step = done >> 30
                    free = shutil.disk_usage(folder).free
                    print(f'  {step} / {CARD_BYTES >> 30} GiB read, {out.stat().st_size >> 20} MiB written, '
                          f'{free >> 30} GiB free', file=sys.stderr, flush=True)
                    if free < MIN_FREE:
                        raise SystemExit(f'FAIL: under {MIN_FREE >> 30} GiB free; backup stopped and removed')
            z.stdin.close()
            need(z.wait() == 0 and done == CARD_BYTES, f'read {done} bytes, zstd exit {z.returncode}')
        except BaseException:
            z.kill()
            out.unlink(missing_ok=True)
            raise
    finally:
        os.close(fd)
    check = subprocess.Popen(['zstd', '-q', '-d', '-c', str(out)], stdout=subprocess.PIPE)
    h2, n2 = hashlib.sha256(), 0
    for block in iter(lambda: check.stdout.read(4 << 20), b''):
        h2.update(block)
        n2 += len(block)
    need(check.wait() == 0 and n2 == CARD_BYTES and h2.hexdigest() == h.hexdigest(),
         'the compressed file does not decompress to what was read')
    result = dict(schema='mocha-tf-card-backup/1', complete=True, when=stamp, device=device,
                  transport=disk.get('tran'), card_bytes=CARD_BYTES, raw_sha256=h.hexdigest(),
                  file=out.name, file_bytes=out.stat().st_size, file_sha256=sha_file(out),
                  decompressed_and_compared=True,
                  partitions=[dict(bytes=int(p['size']), fs=p.get('fstype'), partuuid=p.get('partuuid'))
                              for p in parts], ptuuid=disk.get('ptuuid'),
                  restore='zstd -d -c FILE | sudo dd of=/dev/sdX bs=4M conv=fsync   (overwrites the whole card)')
    receipt.open('x').write(json.dumps(result, indent=2) + '\n')
    for p in (out, receipt):
        os.chmod(p, 0o600)
        if os.environ.get('SUDO_UID'):
            os.chown(p, int(os.environ['SUDO_UID']), int(os.environ.get('SUDO_GID', -1)))
    return dict(result, receipt=str(receipt))


def inspect(device):
    disk, parts, ntfs = card(device)
    with Mounted(ntfs['path'], readonly=True) as root:
        report = volume_report(root)
    return dict(device=device, ptuuid=disk.get('ptuuid'), windows_partition=ntfs['path'],
                windows_partuuid=ntfs.get('partuuid'), volume=report)


def change(device, backup_receipt, remove):
    need(sha_file(EXT) == EXT_SHA, 'the extension file is not the pinned Windows RT 8.0 one')
    disk, parts, ntfs = card(device)
    if not remove and backup_receipt is not None:
        b = json.loads(Path(backup_receipt).read_text())
        need(b.get('schema') == 'mocha-tf-card-backup/1' and b.get('complete') is True and
             b.get('card_bytes') == CARD_BYTES and b.get('ptuuid') == disk.get('ptuuid') and
             (Path(backup_receipt).parent / b['file']).is_file() and
             (Path(backup_receipt).parent / b['file']).stat().st_size == b['file_bytes'],
             'the backup receipt is not a complete backup of this card, or its file is gone')
    with Mounted(ntfs['path'], readonly=True) as root:
        before = volume_report(root)
    need(not before['hibernated'], 'Windows is hibernated on this card: start it and shut it down normally')
    need(before['system_hive']['header']['clean'] and before['system_hive']['header']['checksum_ok'],
         'the SYSTEM hive is not clean: start Windows once and shut it down normally')
    need(before['free_bytes'] > 64 << 20, 'under 64 MiB free on the Windows volume')
    PRIVATE.mkdir(parents=True, exist_ok=True)
    os.chmod(PRIVATE, 0o700)
    stamp = now()
    with Mounted(ntfs['path'], readonly=False) as root:
        need(not os.statvfs(root).f_flag & os.ST_RDONLY, 'the volume was mounted read-only (dirty or hibernated)')
        sys32 = resolve(root, 'Windows', 'System32')
        hive = resolve(sys32, 'config', 'SYSTEM')
        original = hive.read_bytes()
        need(hashlib.sha256(original).hexdigest() == before['system_hive']['sha256'], 'the hive changed between mounts')
        keep = PRIVATE / f'SYSTEM.before-{stamp}'
        with open(os.open(keep, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as f:
            f.write(original)
        with tempfile.TemporaryDirectory(prefix='mocha-desk4-edit-', dir='/var/tmp') as tmp:
            work = Path(tmp) / 'SYSTEM'
            work.write_bytes(original)
            maps = [hive_map(work)]
            h_before, h_after, changed, _ = edit_hive(work, remove=remove)
            maps.append(hive_map(work))
            new = work.read_bytes()
        a, b2 = maps
        diff = sorted(set(a) ^ set(b2))
        need(all(a[k] == b2[k] for k in set(a) & set(b2)) and len(diff) == len(changed) and
             all(k.endswith('\\Control\\OSExtensionDatabase\\' + KEY) for k in diff),
             'the edit would change more than the one key per control set')
        if changed:
            with hive.open('r+b') as f:                     # same file record, attributes and security
                f.write(new)
                f.truncate(len(new))
                f.flush()
                os.fsync(f.fileno())
        ext = child(sys32, DATA)
        if remove:
            if ext is not None:
                need(sha_file(ext) == EXT_SHA, 'the extension file on the card is not the pinned one; not deleting')
                ext.unlink()
        elif ext is None:
            with (sys32 / DATA).open('xb') as f:
                f.write(EXT.read_bytes())
                f.flush()
                os.fsync(f.fileno())
        else:
            need(sha_file(ext) == EXT_SHA, 'a different HalExtTegra2.dll is already on the card')
        os.sync()
    with Mounted(ntfs['path'], readonly=True) as root:      # read back after a real unmount
        after = volume_report(root)
    want_key = None if remove else WANT_VALUES
    need(after['system_hive']['sha256'] == hashlib.sha256(new if changed else original).hexdigest() and
         all(s['key'] == want_key for s in after['extension_database'].values()) and
         (after['extension_file'] is None if remove else after['extension_file'] ==
          dict(bytes=EXT.stat().st_size, sha256=EXT_SHA)) and
         after['files'] == before['files'] and after['system_hive']['header']['clean'],
         'readback after unmount differs from what was written')
    result = dict(schema='mocha-tf-card-halext/1', action='revert' if remove else 'apply', when=stamp, device=device,
                  ptuuid=disk.get('ptuuid'), windows_partuuid=ntfs.get('partuuid'),
                  backup_receipt=None if remove or backup_receipt is None else str(backup_receipt),
                  no_new_backup='owner decision in chat, 2026-12-21: "先不备份", "我说不备份，但不代表不写"'
                                if not remove and backup_receipt is None else None,
                  control_sets_changed=changed, hive_header_before=h_before, hive_header_after=h_after,
                  original_hive_copy=str(keep.relative_to(ROOT)), original_hive_sha256=before['system_hive']['sha256'],
                  before=before, after=after, readback_after_unmount=True,
                  untouched='boot manager, BCD, policies, certificates, drivers, every other file and registry key')
    path = TRIAD / f'{stamp}-card-halext-{result["action"]}.json'
    path.open('x').write(json.dumps(result, indent=2) + '\n')
    return dict(result, receipt=str(path))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('find')
    p = sub.add_parser('backup')
    p.add_argument('--device', required=True)
    p.add_argument('--out', default='/var/tmp/mocha-card-backup')
    p = sub.add_parser('inspect')
    p.add_argument('--device', required=True)
    p = sub.add_parser('apply')
    p.add_argument('--device', required=True)
    p.add_argument('--backup')
    p.add_argument('--owner-said-no-backup', action='store_true',
                   help='the owner decided in chat to change the card without a new backup')
    p.add_argument('--owner-said-change-the-card', action='store_true')
    p = sub.add_parser('revert')
    p.add_argument('--device', required=True)
    p.add_argument('--owner-said-change-the-card', action='store_true')
    p = sub.add_parser('rehearse')
    p.add_argument('hive')
    a = ap.parse_args()
    if a.cmd == 'find':
        out = find()
    elif a.cmd == 'backup':
        out = backup(a.device, a.out)
    elif a.cmd == 'inspect':
        out = inspect(a.device)
    elif a.cmd == 'rehearse':
        out = rehearse(Path(a.hive))
    else:
        need(a.owner_said_change_the_card, 'this writes to the card: it needs --owner-said-change-the-card')
        need(a.cmd == 'revert' or bool(a.backup) != a.owner_said_no_backup,
             'apply needs either --backup RECEIPT or --owner-said-no-backup')
        out = change(a.device, getattr(a, 'backup', None), remove=a.cmd == 'revert')
    print(json.dumps(out, indent=2))


if __name__ == '__main__':
    main()
