"""Trace Mocha I2C5 naming in archived inputs. No device access, enumeration or transfer."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
KERNEL = ROOT / '.deps/mocha-touch-kernel-temp'
REV = '79b4898e25fe3b506ff902e182b47068598c838a'
PINS = {
    'dts': ('arch/arm/boot/dts/tegra124-mocha.dts', '68375212bf6446d5daa43391987e446bf2ef2c6c'),
    'board': ('arch/arm/mach-tegra/board-ardbeg.c', '26bf003234daf7f9c5bae71c6ba9e12e91f277f8'),
    'iomap': ('arch/arm/mach-tegra/iomap.h', 'ca65a767e9a246910b04a47fec6ad7833f3f169d'),
    'auxdata': ('arch/arm/mach-tegra/tegra-of-dev-auxdata.h', '7b30d3dc566045bcbad4249c372051dde7f069ce'),
    'devices': ('arch/arm/mach-tegra/devices.c', 'ce934dc82af036297e5c222b6ac9467e926f8e93'),
    'driver': ('drivers/i2c/busses/i2c-tegra.c', '66f370b5e224e5de2b4599d1eb0af9cdaa68db69'),
}
STOCK = Path('build/windows-avwifi-15035/wifi-board/miui-cn-board.dtb')
STOCK_SHA = '4a274221594e83fee7a721a69e3178f5a8c1474302eb948165f2166e78661f54'
FDTGET = ROOT / '.deps/sysroot/usr/bin/fdtget'


def _require(condition, why):
    if not condition:
        raise ValueError(why)


def _sources():
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1', GIT_NO_LAZY_FETCH='1',
               GIT_NO_REPLACE_OBJECTS='1', GIT_ALLOW_PROTOCOL='', GIT_OPTIONAL_LOCKS='0',
               GIT_TERMINAL_PROMPT='0')
    git = ['git', '-C', KERNEL, '-c', 'protocol.allow=never']
    lines, inventory = {}, {}
    for key, (path, pin) in PINS.items():
        oid = subprocess.check_output([*git, 'rev-parse', '--verify', f'{REV}:{path}'], env=env, text=True).strip()
        _require(oid == pin, f'{path}: revision resolves to {oid}, expected {pin}')
        # Some objects exist only as checked-out bytes in the partial clone. Never trust an unpinned copy.
        copy = KERNEL / path
        raw = copy.read_bytes() if copy.is_file() else b''
        def blob(data):
            return hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest()
        if blob(raw) != pin:
            raw = subprocess.check_output([*git, 'cat-file', 'blob', oid], env=env)
        _require(blob(raw) == pin, f'{path}: wrong contents')
        lines[key] = raw.decode('utf-8').splitlines()
        inventory[key] = {'path': path, 'blob': oid, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                          'ranges': []}
    return lines, inventory


def _stock_tree(workdir):
    data = (ROOT / STOCK).read_bytes()
    _require(hashlib.sha256(data).hexdigest() == STOCK_SHA, 'packaged MIUI DT changed')
    with tempfile.TemporaryDirectory(dir=workdir, prefix='mocha-board-tag-') as tmp:
        path = Path(tmp) / 'stock.dtb'
        path.write_bytes(data)  # fdtget consumes exactly the verified bytes.

        def get(node, prop, typ='s'):
            return subprocess.check_output([FDTGET, '-t', typ, path, node, prop], text=True).strip()

        alias = 'i2c4'
        node = get('/aliases', alias)
        reg = [int(v, 16) for v in get(node, 'reg', 'x').split()]
        return {'path': str(STOCK), 'sha256': STOCK_SHA, 'bytes': len(data),
                'machine_compatible': get('/', 'compatible').split(), 'alias': alias, 'alias_number': int(alias[3:]),
                'controller_path': node, 'compatible': get(node, 'compatible'), 'reg': reg, 'status': get(node, 'status'),
                'pmic_7bit_address': int(get(node + '/tps65913', 'reg', 'x'), 16)}


def measure(workdir: Path) -> dict:
    """Cross-check physical resource, DT alias, OF name and the driver's numeric tag input."""
    lines, sources = _sources()

    def evidence(key, lo, hi, *tokens):
        # Pinning makes these one-based, inclusive source ranges stable. Collapse whitespace only.
        excerpt = ' '.join(' '.join(lines[key][lo-1:hi]).split())
        for token in tokens:
            _require(token in excerpt, f'{sources[key]["path"]}:{lo}-{hi}: missing {token}')
        sources[key]['ranges'].append([lo, hi])
        return excerpt

    dt = _stock_tree(workdir)
    _require(dt['machine_compatible'] == ['nvidia,mocha', 'nvidia,tegra124'] and dt['status'] == 'okay'
             and dt['pmic_7bit_address'] == 0x58, 'unexpected packaged board or PMIC')
    evidence('dts', 13, 17, 'compatible = "nvidia,mocha", "nvidia,tegra124";')
    evidence('board', 1549, 1551, 'mocha_dt_board_compat[]', '"nvidia,mocha"')
    evidence('board', 1592, 1603, 'DT_MACHINE_START(MOCHA, "mocha")', '.init_machine = tegra_ardbeg_dt_init',
             '.dt_compat = mocha_dt_board_compat')
    evidence('board', 1507, 1519, 'tegra_ardbeg_dt_init(void)', '#ifdef CONFIG_USE_OF',
             'of_platform_populate(NULL, of_default_bus_match_table, ardbeg_auxdata_lookup, &platform_bus);')
    evidence('board', 918, 944, 'struct of_dev_auxdata ardbeg_auxdata_lookup[]', 'T124_I2C_OF_DEV_AUXDATA,')
    evidence('board', 320, 343, 'ardbeg_i2c_init(void)', 'i2c_register_board_info(')
    evidence('board', 1441, 1441, 'ardbeg_i2c_init();')

    base_line = evidence('iomap', 598, 599, '#define TEGRA_I2C5_BASE', '#define TEGRA_I2C5_SIZE')
    base, size = re.fullmatch(r'#define TEGRA_I2C5_BASE (0x[0-9a-fA-F]+) #define TEGRA_I2C5_SIZE SZ_(\d+)',
                              base_line).groups()
    base, size = int(base, 16), int(size)
    _require(dt['controller_path'] == f'/i2c@{base:x}' and dt['reg'] == [base, size], 'alias/resource mismatch')
    evidence('auxdata', 39, 39, '#define T124_I2C_OF_DEV_AUXDATA')
    aux_line = evidence('auxdata', 44, 44, 'OF_DEV_AUXDATA(')
    comp, addr, aux_name = re.search(r'OF_DEV_AUXDATA\("([^"]+)", (0x[0-9a-f]+), "([^"]+)", NULL\)',
                                     aux_line).groups()
    _require((comp, int(addr, 16)) == (dt['compatible'], base), 'auxdata does not match the firmware node')

    evidence('devices', 419, 430, 'i2c_resource5[]', '.start = TEGRA_I2C5_BASE,', '.flags = IORESOURCE_MEM,')
    template = evidence('devices', 673, 681, 'struct platform_device', '.resource = i2c_resource5,')
    symbol, name, ident = re.search(r'struct platform_device (\w+) = \{ \.name = "([^"]+)", \.id = (\d+),',
                                   template).groups()
    _require(f'{name}.{ident}' == aux_name and not any(symbol in line for line in lines['board']),
             'reinspect board references to the static controller')

    evidence('driver', 1416, 1431, 'if (pdev->dev.of_node)', 'bus_num = of_alias_get_id(pdev->dev.of_node, "i2c");',
             'bus_num = pdev->id;')
    evidence('driver', 1549, 1549, 'i2c_dev->adapter.nr = bus_num;')
    evidence('driver', 1498, 1498, 'i2c_dev->cont_id = pdev->id;')
    evidence('driver', 195, 195, 'int cont_id;')
    evidence('driver', 106, 109, '#define PACKET_HEADER0_PACKET_ID_SHIFT 16', '#define PACKET_HEADER0_CONT_ID_SHIFT 12')
    shift = '(i2c_dev->cont_id << PACKET_HEADER0_CONT_ID_SHIFT) | (1 << PACKET_HEADER0_PACKET_ID_SHIFT)'
    evidence('driver', 891, 896, 'i2c_dev->next_packet_header =', shift)
    evidence('driver', 954, 958, 'i2c_dev->packet_header =', shift)
    for rec in sources.values():
        rec['ranges'].sort()
    return {
        'schema': 'mocha.i2c5.board-tag.v1', 'revision': REV, 'sources': sources, 'stock_dt': dt,
        'board_init': {'machine': 'MOCHA', 'init_machine': 'tegra_ardbeg_dt_init', 'population_guard': 'CONFIG_USE_OF',
                       'populate': 'of_platform_populate', 'auxdata_table': 'ardbeg_auxdata_lookup'},
        'auxdata': {'compatible': comp, 'address': base, 'name': aux_name, 'platform_data': None},
        'static_device': {'symbol': symbol, 'name': name, 'id': int(ident), 'resource': 'i2c_resource5',
                          'referenced_in_board_ardbeg_c': False},
        'driver': {'adapter_number_dt': 'of_alias_get_id(pdev->dev.of_node, "i2c")',
                   'adapter_number_non_dt': 'pdev->id', 'tag_source': 'pdev->id', 'tag_member': 'int cont_id',
                   'shift': 12, 'width_before_packet_id': 4, 'has_mask_or_unsigned_cast': False},
        'known_board_tag': None,
        'limits': ['An alias and an auxdata name do not assign pdev->id. The static template is a separate object.',
                   'The OF-created device\'s numeric id is not established by these inputs. A signed left shift of '
                   'a negative int is undefined in ISO C; neither a -1 nor a -2 sentinel is assumed or encoded.',
                   'Static evidence only. No per-boot platform object, actual packet, or hardware state was observed.'],
    }


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as temp:
        print(json.dumps(measure(Path(temp)), indent=2))
