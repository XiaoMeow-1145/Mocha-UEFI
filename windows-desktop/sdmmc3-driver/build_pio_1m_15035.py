#!/usr/bin/env python3
"""Rebuild the unsigned 1 MiB PIO SDMMC3 variant from the pinned board sources."""
import argparse
import errno
from itertools import groupby
import json
from pathlib import Path
import re
import tempfile

import pefile

import build as base


OUTPUT = base.ROOT / 'build/mocha15035-storage/pio-1m/unsigned'
GUARDED_OUTPUT = OUTPUT.parent / 'guarded/unsigned'
COMPAT_OUTPUT = OUTPUT.parent / 'tegra124-compat/unsigned'
# Preserve the historical no-argument recipe and its published receipt.
BOARD_SOURCES = {
    'legacy': (base.HERE / 'legacy', base.LEGACY_BOARD_HASHES),
    'guarded': (base.HERE / 'guarded-v1', {
        'mochasd3.c': 'efd6fa9360686b5bd87643b9cc5fd5dce588e78dcdf212149c6b22c15ec7c132',
        'mocha_clock.c': '575d842b2e8ebacd399ce0bcb78046213d83e6c3f7914840ea751c17eba0dfaa',
    }),
    'tegra124-compat': (base.HERE, {
        'mochasd3.c': '012a7f5d76be68f8841c26073c304f6fff62598447f7f4ed727b5e9c9754a952',
        'mocha_clock.c': '575d842b2e8ebacd399ce0bcb78046213d83e6c3f7914840ea751c17eba0dfaa',
    }),
}
OLD_LIMIT = b'#define MOCHA_MAX_BLOCKS 128U\n'
NEW_LIMIT = b'#define MOCHA_MAX_BLOCKS 2048U\n'


def prepare_sources(directory, board_dir, board_hashes):
    directory.mkdir()
    hashes = {}
    for name, data in base.pinned_sources(board_dir, board_hashes):
        if name == 'mochasd3.c':
            base.require(data.count(OLD_LIMIT) == 1, 'Expected one definition of the 128-block limit')
            data = data.replace(OLD_LIMIT, NEW_LIMIT, 1)
        (directory / name).write_bytes(data)
        hashes[name] = base.digest(data)
    return hashes


def map_contents(data):
    # LINK can permute whole symbol rows in the publics and statics tables, including .pdata.
    # Preserve section boundaries, row multiplicity and every field of every record.
    symbol = re.compile(rb' [0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+\S+\s+[0-9a-fA-F]{8,16}\b')
    result = []
    for rows_are_symbols, rows in groupby(data.splitlines(keepends=True), lambda row: bool(symbol.match(row))):
        result.extend(sorted(rows) if rows_are_symbols else rows)
    return b''.join(result)


def publish(product, receipt, output):
    # A second invocation may have already published the same complete build.
    try:
        product.rename(output)
        return
    except OSError as error:
        if error.errno not in (errno.EEXIST, errno.ENOTEMPTY):
            raise

    original_map = (output / 'mochasd3.map').read_bytes()
    base.require(map_contents(original_map) == map_contents((product / 'mochasd3.map').read_bytes()),
                 'The published linker map differs')
    expected_receipt = dict(receipt, linker_map_sha256=base.digest(original_map))
    base.require(json.loads((output / 'build.json').read_bytes()) == expected_receipt,
                 'The published build receipt differs')
    for relative in [Path('mochasd3.sys'), *(Path('source') / name for name in receipt['compiled_source_sha256'])]:
        base.require((output / relative).read_bytes() == (product / relative).read_bytes(),
                     f'The published {relative} differs')


def main(variant='legacy', *, output=None):
    board_dir, board_hashes = BOARD_SOURCES[variant]
    source_pins = {**board_hashes, 'sample_helpers.c': base.SAMPLE_HELPERS_SHA256}
    if output is None:
        output = {'legacy': OUTPUT, 'guarded': GUARDED_OUTPUT, 'tegra124-compat': COMPAT_OUTPUT}[variant]
    sample, library = base.inputs(base.CACHE, fetch=False)
    wdk_count = base.verified_inputs()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.compile-', dir=output.parent) as staging:
        product = Path(staging) / 'unsigned'
        product.mkdir()
        source = product / 'source'
        source_hashes = prepare_sources(source, board_dir, board_hashes)
        link_hashes = []
        first = None
        for _ in range(2):
            with tempfile.TemporaryDirectory(prefix='mochasd3-pio1m-arm-') as temp:
                work = Path(temp)
                image, symbols = base.native_build(work, sample, library, source_dir=source)
                linker_map = (work / 'mochasd3.map').read_bytes()
            link_hashes.append(base.digest(image))
            current = image, symbols, map_contents(linker_map)
            if first is None:
                first = current
            else:
                base.require(first == current, 'The two clean ARM builds differ')

        pe = pefile.PE(data=image)
        header = pe.OPTIONAL_HEADER
        base.require((pe.FILE_HEADER.Machine, header.Magic, header.Subsystem) == (0x01c4, 0x010b, 1),
                     'Expected a native ARMNT driver')
        base.require(header.DllCharacteristics & 0x41c0 == 0x41c0 and
                     (header.DATA_DIRECTORY[4].VirtualAddress, header.DATA_DIRECTORY[4].Size) == (0, 0),
                     'Unexpected image flags or certificate directory')
        imports = {module.dll.decode().lower(): sorted(s.name.decode() for s in module.imports)
                   for module in pe.DIRECTORY_ENTRY_IMPORT}
        providers = {'sdport.sys': ('System32/drivers/sdport.sys', base.PORT_SHA),
                     'ntoskrnl.exe': ('System32/ntoskrnl.exe', base.KERNEL_SHA),
                     'hal.dll': ('System32/hal.dll', base.HAL_SHA)}
        base.require(imports.keys() == providers.keys(), 'Unexpected imported module set')
        for name, (path, expected) in providers.items():
            available = base.exports(base.target_file(path), expected, name)
            base.require(set(imports[name]) <= available, f'Imports missing from build 15035 {name}')

        (product / 'mochasd3.sys').write_bytes(image)
        (product / 'mochasd3.map').write_bytes(linker_map)
        compiler = base.KIT / 'VC/14.15.26726/bin/Hostx64/arm'
        receipt = {
            'machine': 'ARMNT', 'target': '10.0.15035.0', 'signed': False,
            'image': 'mochasd3.sys', 'bytes': len(image), 'sha256': link_hashes[0],
            'build_count': len(link_hashes), 'independent_link_sha256': link_hashes,
            'maximum_block_count': 2048, 'maximum_block_size': 512, 'pio_threshold_bytes': 1048576,
            'source_change': {'file': 'mochasd3.c', 'old': OLD_LIMIT.decode().rstrip(),
                              'new': NEW_LIMIT.decode().rstrip()},
            'base_source_sha256': source_pins, 'compiled_source_sha256': source_hashes,
            'build_entry': Path(__file__).name, 'kit': '10.0.17763.0', 'wdk_inputs': wdk_count,
            'wdk_manifest_sha256': base.digest((base.KIT / 'manifest.json').read_bytes()),
            'msvc': '14.15.26726 Hostx64/arm',
            'tools_sha256': {name: base.digest((compiler / name).read_bytes()) for name in ('cl.exe', 'link.exe')},
            'sample_revision': base.SAMPLE, 'arm_sdport_lib_sha256': base.LIB_SHA,
            'port_sha256': base.PORT_SHA, 'kernel_sha256': base.KERNEL_SHA, 'hal_sha256': base.HAL_SHA,
            'characteristics': hex(header.DllCharacteristics), 'imports': imports,
            'linker_map': 'mochasd3.map', 'linker_map_sha256': base.digest(linker_map), 'symbols': symbols,
        }
        if variant != 'legacy':
            receipt['variant'] = variant
            receipt['board_source'] = 'mochasd3.c'
        (product / 'build.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
        publish(product, receipt, output)
    print(f'{output / "mochasd3.sys"} {len(image)} bytes SHA-256 {link_hashes[0]} (two clean ARM links)')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--variant', choices=BOARD_SOURCES, default='legacy',
                        help='select the pinned board revision and its output directory (default: legacy)')
    main(parser.parse_args().variant)
