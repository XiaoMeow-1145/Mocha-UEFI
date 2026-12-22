#!/usr/bin/python3 -B
"""Run the frozen audio recipe, relinking only a recognized stale MSVC ARM MAP."""
import argparse
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
from types import SimpleNamespace

import build_close as frozen

HERE = frozen.HERE
RECEIPT_SHA = '139a4c5a918da4e852fe0ffbaca49961dcdd5e983f8648383f373b5cac1fecbc'
MAX_LINKS = 4
OBJECTS = ('adapter', 'filters', 'stream', 'board', 'car', 'codec', 'tegra')
# The two address fields are checked separately below. This digest covers all
# other MAP bytes, with exactly the row order allowances of the frozen checker.
MAP_SHAPE = {'original': 'acf99d36cf4f92cc75fd81af4a15a0759a82f7c06aa72231dbc30b4f6276192b',
             'candidate': '0c3448a5fba3499af5bd4555db2d8b8d9cafcf8fc544957df679998cf4f1cb6a'}
UNWIND_ROW = re.compile(rb' 0004:([0-9a-f]{8})( +(\$pdata[0-9]+\$(\S+)) +)([0-9a-f]{8})( +(\S+)\r\n)')
# The pinned ARM support libraries follow the explicit objects. Unnamed runtime
# entries occupy the gaps. Offsets are in 8-byte slots from the first library.
LIBRARY_SLOTS = {b'ntoskrnl:gshandler.obj': 13, b'bufferoverflowfastfailk:gs_driverentry.obj': 14,
                 b'bufferoverflowfastfailk:guard_support.obj': 15, b'bufferoverflowfastfailk:gs_support.obj': 18,
                 b'bufferoverflowfastfailk:gs_report.obj': 19}


def coff_unwind_order(inputs, live):
    """Only live, named COFF contributions, in the pinned LINK input and section order."""
    objects = {path.name: raw for path, raw in inputs.items()}
    for stem in OBJECTS:
        name = stem + '.obj'
        data = objects[name]
        table, count = struct.unpack_from('<II', data, 8)
        strings = table + 18*count
        items = []
        i = 0
        while i < count:
            symbol, offset, section, _, _, aux = struct.unpack_from('<8sIhHBB', data, table + 18*i)
            if symbol[:4] == bytes(4):
                pos = strings + int.from_bytes(symbol[4:], 'little')
                symbol = data[pos:data.index(0, pos)]
                key = (symbol, name.encode('ascii'))
                if key in live:
                    items.append((section, offset, key))
            i += 1 + aux
        for _, _, key in sorted(items):
            yield key


def known_stale_prefix(compare, raw, side, image, inputs):
    _, rows, _ = compare.map_rows(raw)
    group = [i for i, row in enumerate(rows) if b' $pdata' in row]
    if not group or group[-1] - group[0] + 1 != len(group):
        return False
    first, end = group[0], group[-1] + 1
    matches = [UNWIND_ROW.fullmatch(row) for row in rows[first:end]]
    if not all(matches):
        return False
    shape = b''.join(rows[:first] + sorted(m[2] + m[6] for m in matches) + rows[end:])
    if frozen.digest(shape) != MAP_SHAPE[side]:
        return False

    with frozen.pefile.PE(data=image) as pe:
        base = pe.OPTIONAL_HEADER.ImageBase
        table = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        records = struct.iter_unpack('<II', pe.get_data(table.VirtualAddress, table.Size))
        by_function = {base + (begin & ~1): i for i, (begin, _) in enumerate(records)}
    named = {}
    for row in rows[:first]:
        if compare.ROW.fullmatch(row.rstrip(b'\r\n')):
            _, symbol, va, *flags_owner = row.split()
            named[symbol, flags_owner[-1]] = int(va, 16) & ~1
    actual, final = {}, {}
    for m in matches:
        offset, va = int(m[1], 16), int(m[5], 16)
        if offset % 8 or va != base + table.VirtualAddress + offset or offset + 8 > table.Size:
            return False
        key = (m[3], m[7])
        actual[key] = offset // 8
        final[key] = by_function[named[m[4], m[7]]]

    # ICF aliases share one input slot as well as one final slot. Only one
    # contiguous input-order prefix may still show its pre-sort addresses.
    unique, old = {}, {}
    for key in coff_unwind_order(inputs, final):
        old[key] = unique.setdefault(final[key], len(unique))
    for key in final.keys() - old.keys():
        old[key] = len(unique) + LIBRARY_SLOTS[key[1]]
    changed = [old[key] for key in actual if actual[key] != final[key]]
    if not changed:
        return False
    last = max(changed)
    return all(actual[key] == (old[key] if old[key] <= last else final[key]) for key in actual)


# Checked against the frozen split objects and a close build whose complete PE
# and canonical MAP matched the frozen receipt. Object filenames, COFF header
# fields, section data/flags, relocations and symbol/string tables are framed.
OBJECT_SHA = {'original': '912349120938a2e8d5b6a53946ff50db474de46bc7ccf7e9121348fd86613186',
              'candidate': '8acc0d9d57f0d30bd4ce42cfa7449bc68574d407841942976542e5773a621f4a'}


def object_digest(compare, inputs):
    digest = sha256()

    def add(data):
        digest.update(len(data).to_bytes(4, 'little'))
        digest.update(data)

    for path, raw in sorted(inputs.items()):
        data, _, _, _ = compare.object_identity(raw, path.name)
        _, count, _, sym_offset, sym_count, _, _ = struct.unpack_from('<HHIIIHH', data)
        symbols = bytearray(data[sym_offset:])
        add(path.name.encode('ascii'))
        add(data[:4] + data[12:20])  # File offsets shift with the CodeView output path.
        for i in range(count):
            name, virtual, address, size, ptr, rel, line, nr, nl, flags = struct.unpack_from(
                '<8sIIIIIIHHI', data, 20 + 40*i)
            add(struct.pack('<8sIIHHI', name, virtual, address, nr, nl, flags))
            section = data[ptr:ptr+size]
            if name == b'.debug$S':
                payload, record = struct.unpack_from('<IH', section, 8)
                end = 12 + payload
                aligned = (end + 3) & ~3
                frozen.require(not any(section[end:aligned]), 'Unexpected CodeView padding')
                # object_identity validated the first S_OBJNAME. Keep every
                # other CodeView record, omitting only its variable output path.
                section = section[:8] + section[14:20] + section[14+record:end] + section[aligned:]
            add(section)
            add(data[rel:rel+10*nr])
            add(data[line:line+6*nl])
        i = 0
        while i < sym_count:
            name, _, _, _, storage, aux = struct.unpack_from('<8sIhHBB', symbols, 18*i)
            if (name, storage, aux) == (b'.debug$S', 3, 1):
                start = 18 * (i + 1)  # CodeView section length in its auxiliary record.
                symbols[start:start+4] = bytes(4)
            i += 1 + aux
        add(symbols)
    return digest.hexdigest()


def checked_link(invoke, compare, side, directory, inputs, image_sha, map_sha):
    image, linkmap = directory / 'MochaAud.sys', directory / 'MochaAud.map'
    for attempt in range(1, MAX_LINKS + 1):
        for path, approved in inputs.items():
            frozen.require(path.read_bytes() == approved, 'Link object changed: ' + path.name)
        # The pinned compiler uses a private directory. Require freshly emitted
        # outputs even if a tool exits successfully without producing one.
        if attempt > 1:
            image.unlink()
            linkmap.unlink()
        else:
            frozen.require(not image.exists() and not linkmap.exists(), 'Expected a fresh driver link')
        result = invoke()
        for path, approved in inputs.items():
            frozen.require(path.read_bytes() == approved, 'Link object changed: ' + path.name)
        pe, raw = image.read_bytes(), linkmap.read_bytes()
        frozen.require(frozen.digest(pe) == image_sha, 'Wrong ' + side + ' PE identity')
        try:
            canonical = frozen.canonical_map(compare, raw, pe)
        except ValueError as error:
            if not str(error).startswith('Unwind target does not match named function:'):
                raise
            if not known_stale_prefix(compare, raw, side, pe, inputs):
                raise
            print(f'{side} MSVC MAP {frozen.digest(raw)} rejected at link {attempt}/{MAX_LINKS}',
                  file=sys.stderr, flush=True)
            if attempt == MAX_LINKS:
                raise ValueError(f'{side} exhausted {MAX_LINKS} links with stale MAP addresses') from error
            continue
        frozen.require(frozen.digest(canonical) == map_sha, 'Wrong ' + side + ' canonical MAP identity')
        return result


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build(outdir):
    frozen.checked(HERE, {'receipt.json': RECEIPT_SHA})
    identity = json.loads((HERE / 'receipt.json').read_bytes())['identity']
    frozen.checked(HERE, {'build_close.py': identity['builder_sha256']})
    frozen.checked(frozen.ROOT, identity['recipe_sha256'])
    frozen.checked(frozen.FROZEN, identity['frozen'])
    compare = load('retry_map_compare', HERE.parent / 'audio-car-split/compare_build.py')
    control_map = frozen.canonical_map(compare, (frozen.FROZEN / compare.MAP).read_bytes(),
                                       (frozen.FROZEN / compare.SYS).read_bytes())
    recipe = load('retry_close_recipe', HERE / 'build_close.py')
    original_link = recipe.link

    def link(compiler, tree, out, work):
        side = out.name
        original = side == 'original'
        source_key = 'frozen_sources' if original else 'candidate_sources'
        frozen.checked(tree, identity[source_key])
        image_sha = identity['frozen' if original else 'candidate'][compare.SYS]
        map_sha = frozen.digest(control_map) if original else identity['candidate_canonical_map_sha256']

        def run(command, **kwargs):
            if '/driver' not in command:
                return subprocess.run(command, **kwargs)
            cwd = kwargs['cwd']
            paths = [cwd / (stem + '.obj') for stem in OBJECTS]
            frozen.require(Path(command[1]).resolve() == compiler.wdk.KIT / 'VC/14.15.26726/bin/Hostx64/arm/link.exe'
                           and [arg for arg in command if arg.lower().endswith('.obj')] == list(map(compiler.win, paths))
                           and '/out:' + compiler.win(cwd / 'MochaAud.sys') in command
                           and '/map:' + compiler.win(cwd / 'MochaAud.map') in command,
                           'Unexpected driver link command')
            # The pinned compiler has just archived all seven objects. Retain a
            # byte-for-byte snapshot independent of the scratch input files.
            inputs = {path: (out / 'objects' / path.name).read_bytes() for path in paths}
            frozen.require(object_digest(compare, inputs) == OBJECT_SHA[side], 'Wrong ' + side + ' COFF inputs')
            return checked_link(lambda: subprocess.run(command, **kwargs), compare, side, cwd,
                                inputs, image_sha, map_sha)

        # Both modules are private to this call. The frozen builder supplies
        # the command, prefix, toolchain, outputs and all post-link checks.
        compiler.subprocess = SimpleNamespace(run=run)
        original_link(compiler, tree, out, work)

    recipe.link = link
    report = recipe.build(outdir)
    report['relinker_sha256'] = frozen.digest(Path(__file__).read_bytes())
    return report


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--out', required=True, type=Path, help='new output directory outside the project')
    print(json.dumps(build(cli.parse_args().out), sort_keys=True, indent=2))
