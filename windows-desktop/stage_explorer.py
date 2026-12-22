#!/usr/bin/python3
"""Stage original ARM32 shell components for a particular Windows PE image."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path, PurePosixPath
import struct
import tempfile

import pefile

from deploy_media import image_info, run, wim_paths

SYSTEM32 = '/Windows/System32'
ROOT_FILES = ('/Windows/explorer.exe',) + tuple(f'{SYSTEM32}/{name}' for name in (
    'ExplorerFrame.dll', 'browseui.dll', 'shell32.dll', 'shdocvw.dll', 'windows.storage.dll',
    'twinui.dll', 'twinui.pcshell.dll', 'Windows.UI.Shell.dll', 'imageres.dll', 'shellstyle.dll',
    'mmc.exe', 'mmcbase.dll', 'mmcndmgr.dll', 'devmgmt.msc', 'devmgr.dll',
    'control.exe', 'desk.cpl', 'themecpl.dll', 'themeui.dll', 'themeservice.dll'))
EXECUTABLE = {'.exe', '.dll', '.cpl', '.ocx'}


class Image:
    def __init__(self, path, index):
        self.path = path.resolve(strict=True)
        self.index = index
        info = image_info([self.path])
        self.info = next((row for row in info if row['index'] == index), None)
        if not self.info or self.info['arch'] != '5':
            raise ValueError(f'Expected ARM32 index {index} in {path}: {info}')
        paths = wim_paths([self.path], index, '/Windows')
        directories = {p.rsplit('/', 1)[0] for p in paths}
        self.files = {p.casefold(): p for p in paths if p not in directories}

    def extract(self, paths, dest):
        paths = sorted({p for p in paths if not (dest / p[1:]).is_file()})
        if not paths:
            return
        if any(not p.startswith('/') or '\\' in p or chr(10) in p or chr(13) in p or
               '..' in PurePosixPath(p).parts for p in paths):
            raise ValueError('Invalid path in WIM file list')
        dest.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8') as listing:
            listing.writelines(p + '\n' for p in paths)
            listing.flush()
            run('wimlib-imagex', 'extract', self.path, self.index, '@' + listing.name,
                '--dest-dir=' + str(dest), '--preserve-dir-structure', '--no-acls', '--no-globs')


def api_sets(file):
    """Read the target loader's API contracts, including revision families and named hosts."""
    with pefile.PE(str(file), fast_load=True) as pe:
        data = next(s.get_data() for s in pe.sections if s.Name.rstrip(b'\0') == b'.apiset')
    def words(at, count):
        return struct.unpack_from('<' + 'I' * count, data, at)
    def string(at, size):
        if size % 2 or at + size > len(data):
            raise ValueError('Invalid API set string')
        return data[at:at+size].decode('utf-16le').casefold()
    version, = words(0, 1)
    mapping = {}
    if version == 2:  # Windows 8 omits the api-/ext- prefix in its namespace.
        _, count = words(0, 2)
        for i in range(count):
            off, length, array = words(8 + i*12, 3)
            nvalues, = words(array, 1)
            hosts = {}
            for j in range(nvalues):
                alias, alias_len, host, host_len = words(array + 4 + j*16, 4)
                if host_len:
                    hosts[string(alias, alias_len)] = string(host, host_len)
            mapping[string(off, length)] = hosts
        return mapping
    if version != 6:
        raise ValueError(f'Unsupported API set schema {version}')
    _, size, _, count, entries, _, _ = words(0, 7)
    if size > len(data):
        raise ValueError('Truncated API set schema')
    for i in range(count):
        _, off, length, hashed_length, values, nvalues = words(entries + i*24, 6)
        hosts = {}
        for k in range(nvalues):
            _, alias, alias_len, host, host_len = words(values + k*20, 5)
            if host_len:
                hosts[string(alias, alias_len)] = string(host, host_len)
        mapping[string(off, length)] = hosts
        mapping[string(off, hashed_length)] = hosts
    return mapping


def imports(file):
    with pefile.PE(str(file), fast_load=True) as pe:
        if pe.FILE_HEADER.Machine not in (0x1c2, 0x1c4):
            raise ValueError(f'Unexpected machine {pe.FILE_HEADER.Machine:#x} in {file}')
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY[k] for k in
                                  ('IMAGE_DIRECTORY_ENTRY_IMPORT', 'IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT')])
        for directory, mode in [('DIRECTORY_ENTRY_IMPORT', 'load'), ('DIRECTORY_ENTRY_DELAY_IMPORT', 'delay')]:
            for dependency in getattr(pe, directory, []):
                names = [i.name.decode('ascii') if i.name else f'#{i.ordinal}' for i in dependency.imports]
                yield mode, dependency.dll.decode('ascii').casefold(), names


def exports(file):
    with pefile.PE(str(file), fast_load=True) as pe:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
        table = {}
        for symbol in getattr(getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', []):
            if not symbol.address:
                continue
            forward = symbol.forwarder.decode('ascii') if symbol.forwarder else None
            table[f'#{symbol.ordinal}'] = forward
            if symbol.name:
                table[symbol.name.decode('ascii')] = forward
        return table


def selected_assets(path):
    return path.startswith(('/windows/resources/themes/', '/windows/web/wallpaper/windows/',
                            '/windows/systemapps/shellexperiencehost_', '/windows/systemapps/microsoft.windows.shellexperiencehost_')) or (
        path.startswith('/windows/systemresources/') and any(part in path for part in
            ('explorer.', 'shell32.', 'windows.ui.shell', 'imageres.', 'twinui.')))


def stage(source, base, tree, working):
    cache = working / 'pe'
    cache.mkdir()
    schema = base.files[f'{SYSTEM32}/apisetschema.dll'.casefold()]
    base.extract([schema], cache)
    contracts = api_sets(cache / schema[1:])
    locales = {source.info['locale'], base.info['locale'], 'en-US'} - {''}
    roots = {p.casefold() for p in ROOT_FILES}
    for prefix in (SYSTEM32, '/Windows'):
        for locale in locales:
            roots.add(f'{prefix}/{locale}/devmgmt.msc'.casefold())
    roots.update(p for p in source.files if selected_assets(p))
    source_only = set()
    to_copy = set()
    checks = defaultdict(set)
    issues = defaultdict(set)
    dependencies = set()
    seen_symbols = set()
    tables = {}
    known_base = set()

    def include(path):
        if path in source.files and path not in base.files and path not in source_only:
            source_only.add(path)
            to_copy.add(path)
            parent, leaf = path.rsplit('/', 1)
            for locale in locales:
                mui = f'{parent}/{locale.casefold()}/{leaf}.mui'
                if mui in source.files and mui not in base.files and mui not in source_only:
                    source_only.add(mui)
                    to_copy.add(mui)

    def resolve(owner, module, symbols, mode):
        requested = module.casefold()
        if not PurePosixPath(requested).suffix:
            requested += '.dll'
        if requested.startswith(('api-ms-', 'ext-ms-')):
            contract = requested[:-4]
            hosts = contracts.get(contract) or contracts.get(contract.rsplit('-', 1)[0]) or contracts.get(contract[4:], {})
            alias = owner.rsplit('/', 1)[-1]
            module = hosts.get(alias) or hosts.get(alias.rsplit('.', 1)[0]) or hosts.get('')
            if not module:
                issues[(mode, owner, requested, 'API set unavailable')].update(symbols)
                return
        module = module.casefold()
        if not PurePosixPath(module).suffix:
            module += '.dll'
        candidates = [owner.rsplit('/', 1)[0] + '/' + module, '/windows/system32/' + module]
        provider = next((p for p in candidates if p in base.files or p in source.files), None)
        if not provider:
            issues[(mode, owner, requested, 'module absent')].update(symbols)
            return
        dependencies.add((owner, requested, provider, mode))
        if provider in base.files:
            known_base.add(provider)
        else:
            include(provider)
        for name in symbols:
            item = (mode, owner, provider, name)
            if item not in seen_symbols:
                seen_symbols.add(item)
                checks[(mode, owner, provider)].add(name)

    for p in roots:
        include(p)
    while to_copy or checks:
        batch = sorted(to_copy)
        to_copy.clear()
        source.extract([source.files[p] for p in batch], tree)
        for path in batch:
            if PurePosixPath(path).suffix in EXECUTABLE:
                for mode, module, symbols in imports(tree / source.files[path][1:]):
                    resolve(path, module, symbols, mode)
        pending = dict(checks)
        checks.clear()
        providers = {p for _, _, p in pending}
        base.extract([base.files[p] for p in providers if p in base.files and p not in tables], cache)
        source.extract([source.files[p] for p in providers if p not in base.files and p not in tables], tree)
        for mode, owner, provider in pending:
            if provider not in tables:
                at = cache / base.files[provider][1:] if provider in base.files else tree / source.files[provider][1:]
                tables[provider] = exports(at)
            table = tables[provider]
            for symbol in pending[(mode, owner, provider)]:
                if symbol not in table:
                    issues[(mode, owner, provider, 'export absent')].add(symbol)
                elif table[symbol]:
                    mod, name = table[symbol].rsplit('.', 1)
                    resolve(provider, mod, [name], mode)
    files = []
    for name in sorted(source_only):
        p = tree / source.files[name][1:]
        if p.is_dir():  # The WIM listing includes empty directories.
            continue
        with p.open('rb') as stream:
            files.append({'path': source.files[name], 'size': p.stat().st_size,
                          'sha256': hashlib.file_digest(stream, 'sha256').hexdigest()})
    return {'source': source.info, 'source_wim': str(source.path), 'base': base.info, 'base_wim': str(base.path),
            'file_count': len(files), 'bytes': sum(f['size'] for f in files), 'files': files,
            'retained_target_modules': sorted(base.files[p] for p in known_base),
            'missing_seed_files': [p for p in ROOT_FILES if p.casefold() not in source.files and p.casefold() not in base.files],
            'dependencies': [dict(owner=o, module=m, provider=p, mode=k) for o,m,p,k in sorted(dependencies)],
            'unresolved': [dict(mode=m, owner=o, module=p, reason=r, symbols=sorted(names))
                           for (m,o,p,r),names in sorted(issues.items())],
            'scope': 'Original file payload and normal/delayed PE import audit. COM registration, activation contexts, runtime DLL loads and desktop startup require guest verification.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('desktop_wim', type=Path)
    parser.add_argument('pe_wim', type=Path)
    parser.add_argument('output', type=Path, help='new directory containing overlay/ and manifest.json')
    parser.add_argument('--desktop-index', type=int, default=1)
    parser.add_argument('--pe-index', type=int, default=1)
    args = parser.parse_args()
    dest = args.output.absolute()
    if dest.exists():
        parser.error('Output directory already exists')
    source = Image(args.desktop_wim, args.desktop_index)
    base = Image(args.pe_wim, args.pe_index)
    if '/windows/explorer.exe' not in source.files or base.info['installation'].casefold() != 'windowspe':
        parser.error('Supply an ARM desktop WIM and an ARM Windows PE base')
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.explorer-', dir=dest.parent) as staging, tempfile.TemporaryDirectory() as scratch:
        root = Path(staging) / 'release'
        overlay = root / 'overlay'
        overlay.mkdir(parents=True)
        manifest = stage(source, base, overlay, Path(scratch))
        (root / 'manifest.json').write_text(json.dumps(manifest, indent=2, ensure_ascii=False)+'\n', encoding='utf-8')
        root.rename(dest)
    counts = {m: sum(item['mode'] == m for item in manifest['unresolved']) for m in ('load', 'delay')}
    print(f"{source.info['version']} into {base.info['version']}: {manifest['file_count']} files, {manifest['bytes']} bytes; unresolved import groups {counts}", flush=True)


if __name__ == '__main__':
    main()
