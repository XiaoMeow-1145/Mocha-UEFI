"""Read RT recovery containers, WIM metadata, and native NTFS volumes offline."""
import contextlib
import ctypes
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile


HERE = Path(__file__).resolve().parent
DEPS = HERE.parent / '.deps/windows-tools'
WIM_USR = DEPS / 'wimlib-noble-1.14.4/sysroot/usr'
HIVE_USR = DEPS / 'winpe-offline-tools/sysroot/usr'
MTOOLS_BIN = DEPS / 'sysroot/usr/bin'
MIB = 1 << 20
GIB = 1 << 30


def program(name):
    directories = (WIM_USR / 'bin', MTOOLS_BIN, Path('/usr/sbin'))
    for directory in directories:
        candidate = directory / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)  # preserve argv[0] for mtools multicall symlinks
    found = shutil.which(name)
    if found is None:
        raise ValueError(f'Missing required tool {name}')
    return found


def run(name, *args, input=None, check=True, stdout=subprocess.PIPE):
    env = dict(os.environ, LC_ALL='C.UTF-8', MTOOLSRC=os.devnull)
    env['LD_LIBRARY_PATH'] = ':'.join(filter(None, [str(WIM_USR / 'lib/x86_64-linux-gnu'), env.get('LD_LIBRARY_PATH')]))
    result = subprocess.run([program(name), *map(str, args)], input=input, env=env,
                            stdout=stdout, stderr=subprocess.PIPE)
    if check and result.returncode:
        detail = (result.stderr or result.stdout or b'').decode(errors='replace').strip()[-3000:]
        raise ValueError(f'{name} {args[0] if args else ""} exited {result.returncode}: {detail}')
    return result


def hivex_module():
    try:
        import hivex
    except ImportError:
        lib = HIVE_USR / 'lib/x86_64-linux-gnu/libhivex.so.0'
        if not lib.is_file():
            raise ValueError('Install python3-hivex and libhivex0 for the system Python')
        ctypes.CDLL(str(lib))
        sys.path.insert(0, str(HIVE_USR / 'lib/python3/dist-packages'))
        import hivex
    return hivex


def hive_node(hive, path):
    node = hive.root()
    for key in path.strip('\\').split('\\'):
        node = hive.node_get_child(node, key)
        if not node:
            return None
    return node


def hive_value(hive, path, name, default=None):
    node = hive_node(hive, path)
    if not node:
        return default
    # Some hivex Python builds raise RuntimeError when a value is absent.
    # Registry value names are case-insensitive, including in offline hives.
    wanted = name.casefold()
    val = next((item for item in hive.node_values(node)
                if hive.value_key(item).casefold() == wanted), None)
    if val is None:
        return default
    ty, data = hive.value_value(val)
    if ty in (1, 2):
        return data.decode('utf-16le').rstrip('\0')
    if ty == 4:
        return int.from_bytes(data, 'little')
    return data


def hashes(path, algorithms=('sha256',)):
    digests = {name: hashlib.new(name) for name in algorithms}
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(4 * MIB), b''):
            for digest in digests.values():
                digest.update(chunk)
    return {name: digest.hexdigest() for name, digest in digests.items()}


def family(path):
    name = path.name.casefold()
    if name.endswith('.swm'):
        first = re.fullmatch(r'(.+?)(\d*)\.swm', name).group(1)
        return str(path.parent / (first + '.swm'))
    return str(path)


def image_candidate(path):
    return path.suffix.casefold() in {'.wim', '.swm', '.esd'} and path.stem.casefold() not in {
        'boot', 'winre', 'winpe', 'safeos', 'factoryrecovery', 'setupprep'}


def select_family(entries):
    groups = {}
    for entry in entries:
        if image_candidate(entry):
            groups.setdefault(family(entry), []).append(entry)
    install = [grp for key, grp in groups.items() if Path(key).stem.casefold() == 'install']
    options = install or list(groups.values())
    if len(options) != 1:
        raise ValueError(f'Expected one OS image family, found {list(groups)}. Supply its first WIM/SWM/ESD explicitly.')
    return options[0]


@contextlib.contextmanager
def recovery_input(source, scratch, expected_sha1=None):
    source = source.resolve(strict=True)
    info = {'source': str(source), 'oem_layout_files': []}
    if source.is_file() and expected_sha1:
        actual = hashes(source, ('sha1', 'sha256'))
        if actual['sha1'] != expected_sha1.casefold():
            raise ValueError(f'Media SHA1 mismatch: {actual["sha1"]} != {expected_sha1}')
        info.update(actual)
    elif expected_sha1:
        raise ValueError('--sha1 identifies a single container file, not a directory')
    if source.is_file() and zipfile.is_zipfile(source):
        # Extract only selected WIM pieces. OEM repartition scripts and PE stay in the archive.
        with zipfile.ZipFile(source) as archive:
            members = {}
            for item in archive.infolist():
                path = PurePosixPath(item.filename.replace('\\', '/'))
                if item.is_dir():
                    continue
                if image_candidate(path):
                    if path in members:
                        raise ValueError(f'Duplicate archive entry {path}')
                    members[path] = item
                if layout_file(path):
                    info['oem_layout_files'].append(str(path))
            group = select_family(members)
            if sum(members[p].file_size for p in group) > shutil.disk_usage(scratch).free:
                raise ValueError('Insufficient space for the selected recovery image pieces')
            parts = []
            for path in group:
                target = scratch / path.name  # never honor directories supplied by a ZIP
                with archive.open(members[path]) as rd, target.open('xb') as wr:
                    shutil.copyfileobj(rd, wr, MIB)
                parts.append(target)
            info['members'] = list(map(str, group))
    elif source.is_dir():
        files = [path for path in source.rglob('*') if path.is_file()]
        parts = select_family(files)
        info['oem_layout_files'] = [str(p.relative_to(source)) for p in files if layout_file(p)]
    elif source.suffix.casefold() == '.swm':
        key = family(source)
        parts = [p for p in source.parent.iterdir() if p.is_file() and family(p) == key]
    elif source.is_file() and source.suffix.casefold() in {'.wim', '.esd'}:
        parts = [source]
    else:
        raise ValueError('Supply a WIM / ESD / split SWM, a recovery ZIP, or its extracted directory')
    parts = ordered_parts(parts)
    info['image_parts'] = [{'name': p.name, 'size': p.stat().st_size} for p in parts]
    yield parts, info


def layout_file(path):
    return path.name.casefold() in {'resetconfig.xml', 'reagent.xml', 'createpartitions-uefi.txt',
                                     'diskpart.txt', 'pbrdiskpart.txt', 'createpartitions.txt'}


def ordered_parts(parts):
    # WIMHEADER GUID, PartNumber and TotalParts identify the real family. Names alone are insufficient.
    seen = {}
    families = set()
    for path in parts:
        with path.open('rb') as source:
            header = source.read(48)
        if len(header) != 48 or header[:8] != b'MSWIM\0\0\0':
            raise ValueError(f'{path.name} has no readable Microsoft WIM header')
        number, total = struct.unpack_from('<HH', header, 40)
        if number in seen or not 1 <= number <= total:
            raise ValueError(f'Invalid or duplicate WIM piece {number}/{total}: {path}')
        families.add((header[24:40], total))
        seen[number] = path
    if len(families) != 1:
        raise ValueError('Split WIM GUID or total part count differs between supplied files')
    _, total = families.pop()
    missing = set(range(1, total + 1)) - seen.keys()
    if missing:
        raise ValueError(f'Missing WIM parts: {sorted(missing)} of {total}')
    return [seen[n] for n in range(1, total + 1)]


def refs(parts):
    # --ref itself expands globs, escape metacharacters in literal paths.
    import glob
    return ['--ref=' + glob.escape(str(path)) for path in parts[1:]]


def image_info(parts):
    data = run('wimlib-imagex', 'info', parts[0], '--xml').stdout
    images = []
    for node in ET.fromstring(data).findall('IMAGE'):
        def get(tag):
            return node.findtext(tag) or ''
        images.append({'index': int(node.get('INDEX')), 'name': get('NAME'), 'arch': get('WINDOWS/ARCH'),
                       'edition': get('WINDOWS/EDITIONID'), 'installation': get('WINDOWS/INSTALLATIONTYPE'),
                       'product': get('WINDOWS/PRODUCTNAME'), 'locale': get('WINDOWS/LANGUAGES/DEFAULT'),
                       'version': '.'.join(get('WINDOWS/VERSION/' + field) for field in ('MAJOR','MINOR','BUILD','SPBUILD')),
                       'bytes': int(get('TOTALBYTES') or 0), 'hardlink_bytes': int(get('HARDLINKBYTES') or 0)})
    return images


def choose_image(parts, images, requested):
    matches = []
    for image in images:
        if requested is not None and image['index'] != requested:
            continue
        metadata = ' '.join(image[k] for k in ('name','edition','installation')).casefold()
        if image['arch'] not in ('', '5') or ('windowspe' in metadata or 'windows pe' in metadata):
            continue
        if image['version'].strip('.') and not image['version'].startswith(('6.2.', '6.3.', '10.0.15035.')):
            continue
        # Multi-index Store ESDs include Setup media and WinRE before the full OS index.
        if all(run('wimlib-imagex', 'dir', parts[0], image['index'], '--path=' + p, check=False).returncode == 0
               for p in ('/Windows/explorer.exe', '/Windows/System32/winlogon.exe', '/Windows/System32/config/SOFTWARE')):
            matches.append(image)
    if len(matches) != 1:
        raise ValueError(f'Expected one ARM32 Windows desktop index, found {[m["index"] for m in matches]}. Available: {images}')
    return matches[0]


def volume_file(volume, ntfs_path, target, check=True):
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open('xb') as fd:
        result = run('ntfscat', volume, '/' + ntfs_path.lstrip('/'), check=False, stdout=fd)
    if result.returncode:
        target.unlink()
        if check:
            raise ValueError(f'Cannot read NTFS path {ntfs_path}: {result.stderr.decode(errors="replace")}')
        return None
    return target


def wim_paths(parts, index, base):
    result = run('wimlib-imagex', 'dir', parts[0], index, '--path=' + base, check=False)
    if result.returncode:
        return []
    return [s for s in result.stdout.decode('utf-8').splitlines() if s.startswith('/')]
