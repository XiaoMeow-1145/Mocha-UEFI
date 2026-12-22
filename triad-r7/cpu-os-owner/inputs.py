"""Identity and format checks for two fixed, offline Android inputs. No extraction."""
import hashlib
import io
import json
import lzma
import struct
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OEM = ROOT / 'build/windows-avwifi-15035/wifi-board'
K = ROOT / '.deps/mocha-touch-kernel-temp/arch/arm/mach-tegra'
ZIP_SHA = 'dc045943131a6d5cb406e741c76a109eac83cff860b1e2b16c99db40661b45ff'
STOCK_BOOT = '3f6c561e9c8dcbab9bb717adadbabd2d92841665eb7f51eba9f112f4b432d49f'
STOCK_DT = '4a274221594e83fee7a721a69e3178f5a8c1474302eb948165f2166e78661f54'
REC_DT = 'ff2d8faf3af582524ad30bc55b30c7dd53f3dfd8f204ee1f2009a373c8ef0b5a'
RAW_SHA = '2b20058a16eae267280bdcd1b2ed0e08de4645454940fe5aaa5cc6726a316516'
BOARD_IDS = ['1780:1100:3:A:7', '1845:1000:0:A:7']


def need(ok, why):
    if not ok:
        raise ValueError(why)


def pin(data, digest, name):
    need(hashlib.sha256(data).hexdigest() == digest, 'unexpected SHA-256: ' + name)
    return data


def align(n, boundary):
    return (n + boundary - 1) // boundary * boundary


def dt_nodes(data):
    magic, size, off, st, _, _, _, _, ns, nb = struct.unpack_from('>10I', data)
    end = off + nb
    need(magic == 0xd00dfeed and size == len(data) and end <= size and st+ns <= size, 'FDT bounds')
    nodes, stack = {}, []
    while off + 4 <= end:
        tag, = struct.unpack_from('>I', data, off)
        off += 4
        if tag == 1:
            j = data.index(0, off, end)
            stack.append(data[off:j].decode('ascii'))
            path = '/'.join(stack) or '/'
            need(path not in nodes, 'duplicate FDT node')
            nodes[path] = {}
            off = align(j+1, 4)
        elif tag == 2:
            need(stack, 'unbalanced FDT')
            stack.pop()
        elif tag == 3:
            n, ix = struct.unpack_from('>II', data, off)
            off += 8
            need(stack and ix < ns and off+n <= end, 'FDT property bounds')
            key = data[st+ix:data.index(0, st+ix, st+ns)].decode('ascii')
            props = nodes['/'.join(stack) or '/']
            need(key not in props, 'duplicate FDT property')
            props[key] = data[off:off+n]
            off = align(off+n, 4)
        elif tag == 9:
            need(not stack, 'unclosed FDT node')
            return nodes
        else:
            need(tag == 4, 'unknown FDT tag')
    raise ValueError('missing FDT end')


def board(data, recovery):
    nd = dt_nodes(data)
    def strings(val):
        return val.rstrip(b'\0').decode('ascii').split('\0') if val else []
    root = strings(nd['/']['compatible'])
    ids = strings(nd['/']['nvidia,boardids'])
    psci = {p: {key:strings(v.get(key)) for key in ('compatible','method','status')}
            for p,v in nd.items() if any(s.startswith('arm,psci') for s in strings(v.get('compatible')))}
    need(ids == BOARD_IDS and root == [('nvidia,tn8' if recovery else 'nvidia,mocha'), 'nvidia,tegra124'], 'wrong DT board/variant')
    need('/cpus' not in nd and not any(k in v for v in nd.values() for k in ('enable-method','cpu-release-addr')), 'unexpected per-CPU contract')
    expect = {'/psci': {'compatible':['arm,psci-0.2'], 'method':['smc'], 'status':['okay']}} if recovery else {}
    need(psci == expect, 'PSCI binding differs')
    return {'compatible':root, 'board_ids':ids, 'psci_nodes':psci, 'has_cpus':False}


def stock():
    receipt = json.loads(pin((OEM/'oem-board.json').read_bytes(), '597b591f4c7d3cecef184ba64d5c18a9afcc3ef0388d90b82ef053ec2ce26198', 'OEM receipt'))
    need(receipt['boot_sha256'] == STOCK_BOOT and receipt['dtb_sha256'] == STOCK_DT, 'OEM receipt identity')
    dt = board(pin((OEM/'miui-cn-board.dtb').read_bytes(), STOCK_DT, 'retained MIUI DT'), False)
    cfg = pin((OEM/'xiaomi-mocha_user_defconfig').read_bytes(), '7935adf37af6f961a7ef73644e51b90b7fc625caf0f5e1749267f26f6622f69d', 'MiCode config')
    machine = pin((K/'board-ardbeg.c').read_bytes(), 'ebc3d6016b9c632c323c0cacf4285f35ba1a07788601ba10b4a2551e0c0a14a0', 'MiCode machine')
    opts = machine.split(b'DT_MACHINE_START(MOCHA, "mocha")',1)[1].split(b'MACHINE_END',1)[0]
    need(b'smp_ops(tegra_smp_ops)' in opts and b'= mocha_dt_board_compat' in opts, 'Mocha machine')
    need({b'CONFIG_SMP=y', b'CONFIG_NR_CPUS=4', b'# CONFIG_ARM_PSCI is not set'} <= set(cfg.splitlines()), 'MiCode flags')
    return {'dt':dt, 'dt_sha256':STOCK_DT, 'boot_sha256_prior_receipt_only':STOCK_BOOT,
            'board_source_ops':'tegra_smp_ops', 'MiCode_ARM_PSCI':False}


def gzip_bytes(data, cap):
    d = zlib.decompressobj(31)
    result = d.decompress(data, cap+1)
    need(d.eof and len(result) <= cap and not d.unused_data, 'gzip stream bounds')
    return result


def newc(data, keys):
    i, found = 0, {}
    while i+110 <= len(data):
        need(data[i:i+6] == b'070701', 'unexpected cpio format')
        v = [int(data[j:j+8], 16) for j in range(i+6, i+110, 8)]
        n, ns = v[6], v[11]
        i += 110
        need(0 < ns <= len(data)-i and data[i+ns-1] == 0, 'cpio name bounds')
        name = data[i:i+ns-1].decode('utf-8')
        i = align(i+ns, 4)
        need(i+n <= len(data), 'cpio data bounds')
        if name == 'TRAILER!!!':
            need(not n and not any(data[i:]) and set(found)==set(keys), 'cpio trailer or missing target')
            return found
        if name in keys:
            need(name not in found and (v[1] & 0o170000)==0o100000, 'duplicate/nonregular init input')
            found[name] = data[i:i+n]
        i = align(i+n, 4)
    raise ValueError('missing cpio trailer')


def components(package):
    need(package.is_file() and package.stat().st_size == 17777734, 'wrong recovery archive size')
    with zipfile.ZipFile(io.BytesIO(pin(package.read_bytes(), ZIP_SHA, 'local recovery ZIP'))) as z:
        infos = [v for v in z.infolist() if v.filename == 'recovery.img']
        need(len(infos)==1 and infos[0].file_size==15785984 and 'boot.img' not in z.namelist(), 'wrong ZIP member')
        b = pin(z.read(infos[0]), '7f9a1224447a0aa1ec0f01cbd0e6b7239334ab9c5f0e6607518f7c48e687482a', 'recovery member')
    q = struct.unpack_from('<10I', b, 8)
    page, sizes = q[7], (q[0], q[2], q[4], q[8])
    need(b[:8]==b'ANDROID!' and page==2048 and sizes==(6983912,8665580,0,129386), 'legacy Android header')
    pos, parts = page, []
    for n in sizes:
        parts.append(b[pos:pos+n]); pos += align(n,page)
    need(pos == len(b) and b'androidboot.hardware=tn8' in b[64:576].split(b'\0',1)[0].split(), 'Android layout/variant')
    kernel, ram, _, dt = parts
    pin(kernel, '5d86ed6eb0973d17ee1e2e9f4e4e977151deb7d4c9a25718d700418f4d3774a9', 'recovery zImage')
    need(struct.unpack_from('<III', kernel, 36) == (0x016f2818,0,len(kernel)), 'zImage header')
    decom = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=128<<20)
    raw = decom.decompress(kernel[9240:], max_length=19866305)
    need(decom.eof and len(raw)==19866304, 'LZMA kernel size')
    pin(raw, RAW_SHA, 'uncompressed recovery Linux')
    pin(dt, REC_DT, 'recovery DT')
    pin(ram, '1d89568bc0e3c2f6ded4d36f9b8e23392d0cef45e179c02847ca908f00aad8ca', 'ramdisk')
    return raw, dt, newc(gzip_bytes(ram, 20<<20), ('init.rc','init.recovery.tn8.rc','default.prop'))


def identity(raw, init):
    a, b = raw.index(b'IKCFG_ST')+8, raw.index(b'IKCFG_ED')
    cfg = pin(gzip_bytes(raw[a:b], 1<<20), 'de6ac41326138bcb1208e9056b450aead7af2df6a950013bcdcc1f94edc18142', 'embedded IKCONFIG')
    flags = ['CONFIG_LOCALVERSION="_SmokeR24.2-V1.00"','CONFIG_SMP=y','CONFIG_NR_CPUS=4','CONFIG_ARM_PSCI=y','CONFIG_TRUSTED_LITTLE_KERNEL=y']
    need(set(flags) <= set(cfg.decode().splitlines()), 'recovery config')
    start = raw.index(b'Linux version 3.10.108_SmokeR24.2-V1.00'); end = raw.index(b'\n', start)
    fp = 'Xiaomi/lineage_mocha/mocha:7.1.2/NJH47F/210269f6c9:eng/test-keys'
    need(('ro.build.fingerprint='+fp).encode() in init['default.prop'].splitlines() and b'ro.product.device=mocha' in init['default.prop'].splitlines(), 'not the separate Mocha recovery')
    need(b'import /init.recovery.${ro.hardware}.rc' in init['init.rc'].splitlines(), 'init hardware import')
    lines = [s.split() for s in init['init.recovery.tn8.rc'].splitlines()]
    for limit,value in (('max','4'),('min','1')):
        key = ('/sys/devices/system/cpu/cpuquiet/tegra_cpuquiet/custom_'+limit+'_cpu_online').encode()
        need([b'write',key,value.encode()] in lines, 'cpuquiet policy')
    return {'linux_banner':raw[start:end].decode(), 'embedded_flags':flags, 'ramdisk_fingerprint':fp,
            'requested_online_counts':{'min':1,'max':4}, 'observed_run':None}
