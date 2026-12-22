#!/usr/bin/python3
"""Read two pinned WIMs in memory. No guest loading or disassembly. Add --all for each import path."""
import argparse
from collections import Counter, defaultdict
import hashlib
import os
from pathlib import Path
import struct
import subprocess

import pefile

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / '.deps/windows-tools/wimlib-noble-1.14.4/sysroot/usr'
PE = 'build/windows-triad-r7/media/pe1/boot.wim'
ENT = '.deps/windows-media/15035-arm32/sources/install.wim'
INPUTS = [(PE, '51d4b423ac29b2a128248dee001813e587df6607d237d3339d335934d679e561'),
          (ENT, '527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178')]
ROOTS = ('audioendpointbuilder.dll', 'mmdevapi.dll')


def wim(cmd, filename, *args):
    env = dict(os.environ, LC_ALL='C.UTF-8', WIMLIB_IMAGEX_IGNORE_CASE='1',
               LD_LIBRARY_PATH=str(TOOLS / 'lib/x86_64-linux-gnu'))
    return subprocess.check_output([TOOLS / 'bin/wimlib-imagex', cmd, ROOT / filename, '1', *args], env=env)


def schema(pe):
    data = next(s.get_data() for s in pe.sections if s.Name.rstrip(b'\x00') == b'.apiset')
    version, size, _, count, entries, _, _ = struct.unpack_from('<7I', data)
    if version != 6 or size > len(data):
        raise ValueError('Not the expected v6 API-set namespace')
    def text(offset, length):
        if length % 2 or offset + length > size:
            raise ValueError('Invalid schema string')
        return data[offset:offset+length].decode('utf-16-le').lower()
    result = {}
    for i in range(count):
        _, off, n, hashed, vo, nv = struct.unpack_from('<6I', data, entries+24*i)
        hosts = {}
        for j in range(nv):
            _, alias, alen, host, hlen = struct.unpack_from('<5I', data, vo+20*j)
            hosts[text(alias, alen)] = text(host, hlen)
        result[text(off, n)] = result[text(off, hashed)] = hosts
    return result


class Image:
    def __init__(self, filename):
        self.filename = filename
        prefix = '/windows/system32/'
        self.members = {p[len(prefix):].lower(): p for p in
                        wim('dir', filename, '--path=/Windows/System32').decode().splitlines()
                        if p.lower().startswith(prefix) and '/' not in p[len(prefix):]}
        self.digests, self.tables = {}, {}
        with self.pe('apisetschema.dll') as pe:
            self.schema = schema(pe)

    def pe(self, name):
        data = wim('extract', self.filename, self.members[name], '--no-globs', '--to-stdout')
        self.digests[name] = hashlib.sha256(data).hexdigest()
        pe = pefile.PE(data=data, fast_load=True)
        if (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) != (0x1c4, 0x10b):
            raise ValueError('Not ARMNT PE32: '+name)
        return pe

    def exports(self, name):
        if name not in self.tables:
            with self.pe(name) as pe:
                pe.parse_data_directories(directories=[0])
                table = {}
                directory = getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None)
                for s in directory.symbols if directory else ():
                    if s.address == 0:
                        continue
                    target = s.forwarder.decode('ascii') if s.forwarder else None
                    table['#'+str(s.ordinal)] = target
                    if s.name:
                        table[s.name.decode('ascii')] = target
                self.tables[name] = table
        return self.tables[name]

    def resolve(self, parent, dll, symbol):
        chain, seen = [], set()
        while (parent, dll, symbol) not in seen:
            seen.add((parent, dll, symbol))
            chain.append((dll, symbol))
            if dll.startswith(('api-', 'ext-')):
                key = dll.removesuffix('.dll')
                hosts = self.schema.get(key, self.schema.get(key.rsplit('-', 1)[0], {}))
                host = hosts.get(parent, hosts.get(''))
                if host:
                    dll = host
                    continue
                # Report base schema and stand-alone file separately from runtime extension resolution.
                if dll not in self.members:
                    return ('no base host/file' if host is None else 'empty base host/no file'), chain
            if dll not in self.members:
                return 'host missing from System32', chain
            table = self.exports(dll)
            if symbol not in table:
                return 'export missing', chain
            if table[symbol] is None:
                return 'present', chain
            parent = dll
            module, symbol = table[symbol].rsplit('.', 1)
            dll = module.lower().removesuffix('.dll')+'.dll'
        raise ValueError('Forwarder cycle: '+str(chain))

    def audit(self, root, verbose):
        with self.pe(root) as pe:
            pe.parse_data_directories(directories=[1, 13])
            for kind, attr in [('normal', 'DIRECTORY_ENTRY_IMPORT'), ('delay', 'DIRECTORY_ENTRY_DELAY_IMPORT')]:
                outcomes, details = Counter(), defaultdict(list)
                descriptors = getattr(pe, attr)
                if not descriptors or not all(d.imports for d in descriptors):
                    raise ValueError('Incomplete root import table: '+root)
                for d in descriptors:
                    dll = d.dll.decode('ascii').lower()
                    for item in d.imports:
                        sym = item.name.decode('ascii') if item.name else '#'+str(item.ordinal)
                        status, path = self.resolve(root, dll, sym)
                        outcomes[status] += 1
                        if verbose or status != 'present' or 'devices-swdevice' in dll:
                            via = ' -> '.join('!'.join(pair) for pair in path)
                            details[status].append(via)
                print(f'  {root} {kind}: {len(descriptors)} descriptors; {sum(outcomes.values())} thunks; {dict(outcomes)}')
                for status, paths in details.items():
                    for path in paths:
                        print(f'    {status}: {path}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--all', action='store_true', help='also print all successful paths and provider hashes')
    args = parser.parse_args()
    for filename, expected in INPUTS:
        with (ROOT / filename).open('rb') as f:
            if hashlib.file_digest(f, 'sha256').hexdigest() != expected:
                raise ValueError('Wrong WIM: '+filename)
        print(f'{filename} index 1 sha256={expected}')
        image = Image(filename)
        for root in ROOTS:
            image.audit(root, args.all)
        for name in sorted(image.digests if args.all else (*ROOTS, 'apisetschema.dll', 'cfgmgr32.dll')):
            print(f'  SHA256 {name}: {image.digests[name]}')


if __name__ == '__main__':
    main()
