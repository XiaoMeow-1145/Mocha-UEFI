"""Verify the stock OS boot member, kernel identity and board/CPU selectors."""
import argparse
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import runpy
import shlex
import stat
import struct
import sys
import zlib

from oem_range import URL, fetch_boot

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
REF = ROOT / 'build/windows-avwifi-15035/wifi-board'
TARGET = {'bytes': 8921088, 'sha256': '3f6c561e9c8dcbab9bb717adadbabd2d92841665eb7f51eba9f112f4b432d49f',
          'crc32': '899a64a5'}
DT = '4a274221594e83fee7a721a69e3178f5a8c1474302eb948165f2166e78661f54'
COMMIT = '79b4898e25fe3b506ff902e182b47068598c838a'
KEYS = ('LOCALVERSION', 'IKCONFIG', 'ARCH_TEGRA', 'ARCH_TEGRA_12x_SOC', 'MACH_ARDBEG', 'CPU_V7',
        'SMP', 'SMP_ON_UP', 'NR_CPUS', 'HOTPLUG_CPU', 'ARM_PSCI', 'TEGRA_CPUQUIET',
        'PAGE_OFFSET', 'IKCONFIG_PROC', 'TEGRA_USE_SECURE_KERNEL', 'TRUSTED_FOUNDATIONS', 'TRUSTED_LITTLE_KERNEL',
        'CMDLINE_FROM_BOOTLOADER', 'CMDLINE_FORCE', 'CMDLINE_EXTEND')


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identity(data):
    return {'bytes': len(data), 'sha256': sha(data), 'crc32': f'{zlib.crc32(data):08x}'}


def authenticate(data, target):
    got = identity(data)
    wrong = [k for k in target if got[k] != target[k]]
    require(not wrong, 'boot identity mismatch: ' + ', '.join(wrong))
    return got


def load_member(path):
    # Refuse symlinked components and check a regular file before and after opening.
    full = Path(os.path.abspath(path))
    require(full.resolve(strict=True) == full, 'symlinked input path refused')
    require(not any(full == d or d in full.parents for d in map(Path, ('/dev', '/proc', '/sys'))), 'special filesystem refused')
    st = full.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_size == TARGET['bytes'], 'expected a regular 8921088-byte boot member, not an archive or device')
    with os.fdopen(os.open(full, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        st2 = os.fstat(f.fileno())
        require(stat.S_ISREG(st2.st_mode) and os.path.samestat(st, st2), 'input changed before open')
        data = f.read(TARGET['bytes'] + 1)
    return data


def selectors(cfg):
    out = {key: None for key in KEYS}  # Missing is not the same as explicitly disabled.
    for line in cfg.decode('utf-8').splitlines():
        on = re.fullmatch(r'CONFIG_(\w+)=(.*)', line)
        off = re.fullmatch(r'# CONFIG_(\w+) is not set', line)
        m = on or off
        if m and m[1] in out:
            require(out[m[1]] is None, 'duplicate config selector: ' + m[1])
            out[m[1]] = m[2] if on else 'n'
    return out


def cpu_tokens(value):
    if value is None:
        return {'state': 'absent', 'CPU_tokens': None}
    if not value:
        return {'state': 'empty', 'CPU_tokens': []}
    lexer = shlex.shlex(value.decode('ascii'), posix=True)
    lexer.whitespace_split = True
    lexer.commenters = lexer.escape = ''
    lexer.quotes = '"'
    hits = []
    for token in lexer:
        if token == 'nosmp':
            hits.append(token)
        else:
            key, sep, arg = token.partition('=')
            if sep and key in ('nr_cpus', 'maxcpus'):
                hits.append(key + '=' + (arg if re.fullmatch(r'[0-9]*', arg) else '<nondecimal>'))
    return {'state': 'nonempty', 'CPU_tokens': hits}


def config_cmdline(cfg):
    vals = re.findall(rb'^CONFIG_CMDLINE="((?:[^"\\]|\\.)*)"$', cfg, re.M)
    require(len(vals) <= 1, 'duplicate built-in command line')
    return cpu_tokens(re.sub(rb'\\(["\\])', rb'\1', vals[0]) if vals else None)


def fdt_nodes(data):
    # Existing in-memory FDT reader; the recovery image routines are never called.
    return runpy.run_path(str(HERE.parent / 'cpu-os-owner/inputs.py'))['dt_nodes'](data)


def chosen_bootargs(dtb):
    nodes = fdt_nodes(dtb)
    val = nodes.get('/chosen', {}).get('bootargs')
    if val is not None:
        require(b'\x00' not in val.rstrip(b'\x00'), 'unexpected multi-string DT bootargs')
    return {'chosen_node_present': '/chosen' in nodes, **cpu_tokens(val.rstrip(b'\x00') if val is not None else None)}


def references():
    other = json.loads((REF / 'oem-board.json').read_bytes())
    require((other['archive'], other['member'], other['boot_bytes'], other['boot_sha256'], other['boot_crc32']) ==
            (URL, 'boot.img', TARGET['bytes'], TARGET['sha256'], TARGET['crc32']), 'prior release identity differs')
    dt = (REF / 'miui-cn-board.dtb').read_bytes()
    require((sha(dt), len(dt), other['dtb_sha256'], other['dtb_bytes'], other['dtb_offset']) ==
            (DT, 84648, DT, 84648, 8835072), 'retained DT identity differs')
    nodes = fdt_nodes(dt)
    dt_root = {k: nodes['/'][k].rstrip(b'\0').decode('ascii').split('\0') for k in ('model', 'compatible', 'nvidia,boardids')}
    sources = [('xiaomi-mocha_user_defconfig', 'b2125da5d7c9947b74d3ef3f221dd83f9e36a128'),
               ('xiaomi-tegra124-mocha.dts', '68375212bf6446d5daa43391987e446bf2ef2c6c')]
    cfg, dts = [(REF / name).read_bytes() for name, _ in sources]
    for data, (name, blob) in zip((cfg, dts), sources):
        require(hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest() == blob, 'MiCode Git blob mismatch: ' + name)
    # These three literals are in the direct root declaration of this exact source blob.
    direct = dts.decode().split('/ {', 1)[1].split('chosen {', 1)[0]
    for key, values in dt_root.items():
        decl = re.search(r'^\s*' + re.escape(key) + r'\s*=\s*([^;]+);', direct, re.M)
        require(decl and re.findall(r'"([^"]+)"', decl[1]) == values, 'source/retained DT root mismatch: ' + key)
    mach = (ROOT / '.deps/mocha-touch-kernel-temp/arch/arm/mach-tegra/board-ardbeg.c').read_bytes()
    mach_oid = '26bf003234daf7f9c5bae71c6ba9e12e91f277f8'
    require(hashlib.sha1(b'blob %d\0' % len(mach) + mach).hexdigest() == mach_oid, 'MiCode machine source differs')
    desc = mach.split(b'DT_MACHINE_START(MOCHA, "mocha")', 1)[1].split(b'MACHINE_END', 1)[0]
    require(b'smp_ops(tegra_smp_ops)' in desc and b'= mocha_dt_board_compat' in desc, 'MiCode Mocha binding differs')
    compat = mach.split(b'const mocha_dt_board_compat[] = {', 1)[1].split(b'};', 1)[0]
    require(re.findall(rb'"([^"]+)"', compat) == [b'nvidia,mocha'], 'MiCode Mocha compatible list differs')
    return {'MiCode_commit': COMMIT, 'git_blobs': dict(sources, **{'board-ardbeg.c': mach_oid}),
            'source_config_sha256': sha(cfg), 'source_config_bytes': len(cfg), 'source_config_selectors': selectors(cfg),
            'source_CONFIG_CMDLINE': config_cmdline(cfg),
            'source_machine': {'name': 'mocha', 'compatible': ['nvidia,mocha'], 'smp_ops': 'tegra_smp_ops'},
            'retained_DTB': {'sha256': DT, 'bytes': len(dt), 'root': dt_root, 'has_cpus_node': '/cpus' in nodes},
            'source_DTS_matches_retained_root_fields': True}


def kernel_sections(boot):
    require(boot[:8] == b'ANDROID!', 'not a legacy Android image')
    k, _, ram, _, second, _, _, page, dtsz, _ = struct.unpack_from('<10I', boot, 8)
    require(512 <= page <= 65536 and page & (page-1) == 0 and k > 48, 'unsupported Android layout')
    align = lambda n: (n+page-1) // page * page
    doff = page + sum(map(align, (k, ram, second)))
    require(page+k <= doff and (doff,dtsz) == (8835072,84648) and doff+dtsz <= len(boot), 'DT/layout differs from receipt')
    require(sha(boot[doff:doff+dtsz]) == DT, 'packaged DT differs from retained DT')
    # Ramdisk and second-stage ranges are not decoded or examined.
    return boot[page:page+k], boot[doff:doff+dtsz]


def linux_image(kernel):
    magic, begin, end = struct.unpack_from('<III', kernel, 36)
    require(magic == 0x016f2818 and 48 < end-begin <= len(kernel), 'unsupported ARM zImage header')
    extent = kernel[:end-begin]
    starts = [(m.start(), kind) for prefix,kind in ((b'\x1f\x8b\x08','gzip'),(b'\x5d\x00\x00','lzma-alone'))
              for m in re.finditer(re.escape(prefix), extent[:256*1024])]
    require(len(starts) <= 64, 'compressed stream search limit exceeded')
    cap = 64 << 20
    for off, kind in sorted(starts):
        try:
            d = zlib.decompressobj(31) if kind == 'gzip' else lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=128<<20)
            raw = d.decompress(extent[off:], cap+1)
        except (zlib.error, lzma.LZMAError):
            continue
        if not d.eof or len(raw) > cap:
            continue
        banners = sorted(set(re.findall(rb'Linux version [0-9]+\.[0-9]+[ -~]{1,480}(?=[\n\x00])', raw)))
        if len(banners) == 1:
            return raw, {'zImage_sha256': sha(kernel), 'zImage_bytes': len(kernel), 'compression': kind,
                         'stream_offset': off, 'Image_sha256': sha(raw), 'Image_bytes': len(raw), 'linux_banner': banners[0].decode('ascii')}
    raise ValueError('no supported bounded kernel stream with one unambiguous Linux banner')


def embedded_config(raw):
    start, end = b'IKCFG_ST', b'IKCFG_ED'
    require(raw.count(start) == 1 and raw.count(end) == 1, 'embedded IKCONFIG absent or ambiguous')
    a, b = raw.index(start)+len(start), raw.index(end)
    require(a < b, 'reversed IKCONFIG markers')
    d = zlib.decompressobj(31)
    data = d.decompress(raw[a:b], (1<<20)+1)
    require(d.eof and not d.unused_data and len(data) <= 1<<20, 'invalid or oversized IKCONFIG')
    return data


def machine_identity(raw, page_offset):
    # ARM32 3G/1G with the ordinary kernel text offset. Verify both strings through
    # independent linked pointers, the NULL list terminator and two descriptor fields.
    base = int(page_offset, 0) + 0x8000
    compat = b'nvidia,mocha\0'
    require(raw.count(compat) == 1, 'Mocha compatible string not unique')
    compat_at = raw.index(compat)

    def refs_to(offset):
        literal = struct.pack('<I', base + offset)
        return [m.start() for m in re.finditer(re.escape(literal), raw) if m.start() % 4 == 0]

    names = {m.start() for m in re.finditer(b'mocha\0', raw)}
    matches = []
    for array in refs_to(compat_at):
        if raw[array+4:array+8] != bytes(4):
            continue
        for ptr in refs_to(array):
            desc = ptr - 12
            if desc < 0 or desc + 40 > len(raw):
                continue
            tag, name, atags = struct.unpack_from('<III', raw, desc)
            if tag == 0xffffffff and name-base in names and atags == 0x100:
                matches.append({'name': 'mocha', 'compatible': ['nvidia,mocha'], 'ARM_Image_link_base': hex(base),
                                'descriptor_Image_offset': desc, 'name_Image_offset': name-base,
                                'compatible_array_Image_offset': array, 'compatible_string_Image_offset': compat_at})
    require(len(matches) == 1, 'no unique Mocha descriptor with the expected ARM32 layout')
    return matches[0]


def inspect_member(boot, refs):
    kernel, dtb = kernel_sections(boot)
    raw, k = linux_image(kernel)
    k['packaged_DTB_matches_retained'] = True
    # Legacy header holds a fixed primary field. Record whether the region used by
    # later formats for a continuation contains any data, without retaining its text.
    k['static_CPU_limits'] = {'legacy_header_cmdline': cpu_tokens(boot[64:576].split(b'\0', 1)[0]),
                              'header_bytes_608_to_1631_all_zero': not any(boot[608:1632]),
                              'packaged_DT_chosen_bootargs': chosen_bootargs(dtb), 'final_loader_arguments': 'unknown'}
    if any(boot[608:1632]):
        k['static_CPU_limits']['possible_header_continuation'] = cpu_tokens(boot[608:1632].split(b'\0', 1)[0])
    try:
        cfg = embedded_config(raw)
        flags = selectors(cfg)
    except (ValueError, zlib.error) as e:
        k['IKCONFIG'] = None
        k['IKCONFIG_limit'] = str(e)
        return k
    published = refs['source_config_selectors']
    limits = k['static_CPU_limits']
    limits['embedded_CONFIG_CMDLINE'] = config_cmdline(cfg)
    limits['embedded_policy_selectors'] = {key: flags[key] for key in ('CMDLINE_FROM_BOOTLOADER', 'CMDLINE_FORCE', 'CMDLINE_EXTEND')}
    k['IKCONFIG'] = {'sha256': sha(cfg), 'bytes': len(cfg), 'selectors': flags,
                     'matches_full_MiCode_config_digest': sha(cfg) == refs['source_config_sha256'],
                     'differences_from_MiCode_selectors': {n:{'packaged':v,'source':published[n]}
                                                           for n,v in flags.items() if published[n] != v}}
    try:
        k['machine_descriptor'] = machine_identity(raw, flags['PAGE_OFFSET'])
    except (ValueError, TypeError) as e:
        k['machine_descriptor'] = None
        k['machine_descriptor_limit'] = str(e)
    return k


def self_test():
    fixture = b'fixture only'
    good = identity(fixture)
    for key, wrong in (('bytes', 7), ('crc32', '00000000'), ('sha256', '0'*64)):
        try:
            authenticate(fixture, dict(good, **{key:wrong}))
        except ValueError as e:
            require(str(e) == 'boot identity mismatch: ' + key, 'unexpected gate failure')
        else:
            raise ValueError('failed to reject wrong ' + key)
    cfg = b'CONFIG_SMP=y\n# CONFIG_ARM_PSCI is not set\n'
    dummy = b'Linux version 0.0-test (fixture)\n\0IKCFG_ST' + gzip.compress(cfg, mtime=0) + b'IKCFG_ED'
    for kind, stream in [('gzip',gzip.compress(dummy,mtime=0)),('lzma-alone',lzma.compress(dummy,format=lzma.FORMAT_ALONE))]:
        k = bytearray(64) + stream
        struct.pack_into('<III', k, 36, 0x016f2818, 0, len(k))
        raw, desc = linux_image(bytes(k))
        flags = selectors(embedded_config(raw))
        require(desc['compression'] == kind and flags['SMP'] == 'y' and flags['ARM_PSCI'] == 'n' and flags['NR_CPUS'] is None,
                'fixture selector mismatch')
    require(cpu_tokens(None)['state'] == 'absent' and cpu_tokens(b'')['state'] == 'empty', 'missing/empty command line')
    limits = cpu_tokens(b'ignore="x maxcpus=1" nosmp nr_cpus=4 maxcpus=3 unrelated=drop')
    require(limits == {'state':'nonempty', 'CPU_tokens':['nosmp', 'nr_cpus=4', 'maxcpus=3']}, 'CPU token filtering')
    return 'three identity rejections, two inert kernel-stream fixtures, absent/empty and CPU-only argument filtering'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    inputs = p.add_mutually_exclusive_group()
    inputs.add_argument('--fetch-oem', action='store_true', help='read only this boot member using verified HTTPS ranges on the pinned OEM URL')
    inputs.add_argument('--boot-img', type=Path, help='existing regular file containing only the exact OS member, never a device/partition')
    p.add_argument('--self-test', action='store_true', help='exercise identity rejection and inert stream parsing in memory')
    a = p.parse_args()
    refs = references()
    saved = json.loads((HERE / 'receipt.json').read_bytes())
    require(saved['authenticated_boot'] == TARGET, 'recorded member identity differs')
    require(saved['reference_only'] == refs, 'local source/DT comparison differs from receipt')
    report = {'expected_identity': TARGET, 'reference_only': refs, 'authenticated_boot': None, 'packaged_kernel': None,
              'status': 'reference check only; no boot member supplied', 'matches_packaged_receipt': None, 'runtime_CPU_count': None}
    if a.self_test:
        report['self_test'] = self_test()
    if a.boot_img or a.fetch_oem:
        if a.fetch_oem:
            boot, report['transport'] = fetch_boot(TARGET)
        else:
            boot = load_member(a.boot_img)
        report['authenticated_boot'] = authenticate(boot, TARGET)
        measured = inspect_member(boot, refs)
        require(measured == saved['packaged_kernel'], 'fresh packaged kernel/CPU evidence differs from receipt')
        if a.fetch_oem:
            require(report['transport'] == saved['transport'], 'fresh OEM ranges differ from receipt')
        report['packaged_kernel'] = measured
        report['matches_packaged_receipt'] = True
        report['status'] = 'authenticated OS member and reproduced packaged kernel/CPU receipt'
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
