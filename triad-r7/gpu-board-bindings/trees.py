"""Decode only the two pinned Mocha FDTs via libfdt's fdtget, on regular files."""
from functools import lru_cache
from pathlib import Path
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[2]
FDTGET = ROOT / '.deps/sysroot/usr/bin/fdtget'
CAR = '/clock@60006000'
MC = '/memory-controller@70019000'
GIC = '/interrupt-controller@50041000'
ICTLR = '/interrupt-controller@60004000'
I2C = '/i2c@7000d000'


def need(ok, message):
    if not ok:
        raise ValueError(message)


class Tree:
    def __init__(self, path):
        self.path = path

    def query(self, flags, node, *key):
        return subprocess.check_output([FDTGET, *flags, self.path, node, *key], text=True)

    @lru_cache(maxsize=None)
    def props(self, node):
        return tuple(self.query(['-p'], node).splitlines())

    def children(self, node):
        return self.query(['-l'], node).splitlines()

    @lru_cache(maxsize=None)
    def raw(self, node, key):
        need(key in self.props(node), f'{node} lacks {key}')
        return bytes(int(x, 16) for x in self.query(['-t', 'bx'], node, key).split())

    def cells(self, node, key):
        b = self.raw(node, key)
        need(len(b) % 4 == 0, f'{node}: {key} not whole cells')
        return list(struct.unpack(f'>{len(b)//4}I', b))

    def strings(self, node, key):
        b = self.raw(node, key)
        need(b.endswith(b'\0') and b'\0\0' not in b, f'{node}: invalid string list {key}')
        return [s.decode('ascii') for s in b[:-1].split(b'\0')]

    def optional_strings(self, node, key):
        return self.strings(node, key) if key in self.props(node) else None

    def inherited(self, node, key):
        while key not in self.props(node):
            need(node != '/', 'no inherited '+key)
            node = node.rsplit('/', 1)[0] or '/'
        return node, self.cells(node, key)


def split(values, size):
    need(values and len(values) % size == 0, 'wrong cell tuple width')
    return [values[i:i+size] for i in range(0, len(values), size)]


def translate(regs, ranges):
    # Exclusive upper bounds: BAR1 ends exactly at the end of host1x's window.
    out = []
    for addr, length in regs:
        matches = [base + addr - start for start, base, size in ranges
                   if length > 0 and addr >= start and addr + length <= start + size]
        need(len(matches) == 1, 'span outside a unique enclosing bus range')
        out.append([matches[0], length])
    return out


def provider(t, path, phandle, width, arg_cells):
    need(t.cells(path, 'phandle') == [phandle] and t.cells(path, width) == [arg_cells],
         'wrong provider or specifier width: '+path)
    return {'path': path, 'phandle': phandle, 'compatible': t.strings(path, 'compatible')}


def interrupts(t, gpu, ram):
    origin, ph = t.inherited(gpu, 'interrupt-parent')
    need(origin == '/' and len(ph) == 1, 'unexpected GPU interrupt parent origin')
    path = ICTLR if ram else GIC
    chain = [provider(t, path, ph[0], '#interrupt-cells', 3)]
    if ram:
        owner, next_ph = t.inherited(path, 'interrupt-parent')
        need(owner == path and len(next_ph) == 1, 'ICTLR missing its upstream parent')
        chain.append(provider(t, GIC, next_ph[0], '#interrupt-cells', 3))
        need(chain[0]['compatible'] == ['nvidia,tegra124-ictlr', 'nvidia,tegra30-ictlr'], 'ICTLR identity')
    need(chain[-1]['compatible'] == ['arm,cortex-a15-gic'] and
         all(t.raw(p['path'], 'interrupt-controller') == b'' for p in chain), 'GIC identity')
    specs = split(t.cells(gpu, 'interrupts'), 3)
    need(all(kind == 0 and flags == 4 for kind, _, flags in specs), 'not level-high SPI')
    return {'inherited_at': origin, 'controller_chain': chain, 'specifiers': specs,
            'spi_intids': [32 + spi for _, spi, _ in specs],
            'role_names': t.optional_strings(gpu, 'interrupt-names')}


def power(t, ram):
    pm = I2C + ('/tps65913@58' if ram else '/tps65913')
    regs = pm+'/pmic/regulators'
    names = t.children(regs)
    need(t.cells(I2C, '#address-cells') == [1] and t.cells(I2C, '#size-cells') == [0]
         and t.strings(I2C, 'status') == ['okay'] and t.cells(pm, 'reg') == [0x58], 'PMIC bus/address')
    out = {'path': pm, 'i2c_address': t.cells(pm, 'reg')[0], 'compatible': t.strings(pm, 'compatible'),
           'pmic_compatible': t.strings(pm+'/pmic', 'compatible'), 'regulator_nodes': names,
           'smps45': None}
    if ram:
        need(out['compatible'] == ['ti,tps65913'] and
             names == ['smps8','smps9','ldo2','ldo5','ldo9','ldousb'], 'RAM regulator namespace changed')
    else:
        need(out['compatible'] == ['ti,palmas'] and 'ti,tps65913-pmic' in out['pmic_compatible']
             and names.count('smps45') == 1, 'stock PMIC identity')
        n = regs+'/smps45'; leaf = n+'/consumers/c1'
        need(t.children(n+'/consumers') == ['c1'] and t.props(leaf) == ('regulator-consumer-supply',),
             'not the stock unscoped supply entry')
        uv = [t.cells(n, 'regulator-'+s+'-microvolt') for s in ['min','max','init']]
        need(uv == [[700000],[1400000],[1000000]] and t.raw(n, 'regulator-boot-on') == b''
             and 'regulator-always-on' not in t.props(n), 'unexpected SMPS45 constraints')
        out['smps45'] = {'name': t.strings(n,'regulator-name'), 'consumer': t.strings(leaf,'regulator-consumer-supply'),
                         'consumer_device': t.optional_strings(leaf, 'regulator-consumer-device'),
                         'min_max_init_microvolts': [v[0] for v in uv], 'boot_on': True, 'always_on': False}
        need(out['smps45']['name'] == ['vdd-gpu'] and out['smps45']['consumer'] == ['vdd_gpu'], 'supply spelling')
    return out


def decode(path, ram):
    t = Tree(path); gpu = '/gpu@57000000' if ram else '/host1x/gk20a'
    parent = '/' if ram else '/host1x'
    compat = t.strings('/', 'compatible'); gpu_id = t.strings(gpu, 'compatible')
    need(compat == [('xiaomi,mocha' if ram else 'nvidia,mocha'), 'nvidia,tegra124'] and
         gpu_id == [('nvidia,gk20a' if ram else 'nvidia,tegra124-gk20a')], 'unexpected board or GPU')
    for bus in {'/', parent}:
        need(t.cells(bus, '#address-cells') == [1] and t.cells(bus, '#size-cells') == [1], 'unexpected bus width')
    local = split(t.cells(gpu, 'reg'), 2)
    ranges = None if ram else split(t.cells(parent, 'ranges'), 3)
    status = t.optional_strings(gpu, 'status')
    out = {'board_compatible': compat, 'gpu': gpu, 'gpu_compatible': gpu_id, 'status_property': status,
           'properties': list(t.props(gpu)), 'reg': local, 'bus_ranges': ranges,
           'reg_translated': local if ram else translate(local, ranges), 'irq': interrupts(t, gpu, ram),
           'pmic': power(t, ram), 'direct_vdd_supply': 'vdd-supply' in t.props(gpu)}
    need(not out['direct_vdd_supply'], 'a direct GPU supply phandle appeared')
    if ram:
        need(status == ['disabled'] and out['irq']['role_names'] == ['stall','nonstall'], 'RAM status/interrupt names')
        for prop, width, prov, tag in [('clocks','#clock-cells',CAR,'nvidia,tegra124-car'),
                                        ('resets','#reset-cells',CAR,'nvidia,tegra124-car'),
                                        ('iommus','#iommu-cells',MC,'nvidia,tegra124-mc')]:
            rows = []
            for ph, arg in split(t.cells(gpu, prop), 2):
                row = provider(t, prov, ph, width, 1)
                need(tag in row['compatible'], 'unexpected '+prop+' provider identity')
                rows.append(dict(row, argument=arg))
            out[prop] = rows
        out['clock_names'] = t.strings(gpu,'clock-names'); out['reset_names'] = t.strings(gpu,'reset-names')
        need([x['argument'] for x in out['clocks']] == [184,267] and out['clock_names'] == ['gpu','pwr']
             and [x['argument'] for x in out['resets']] == [184] and out['reset_names'] == ['gpu']
             and [x['argument'] for x in out['iommus']] == [19], 'RAM specifiers')
    else:
        need(status is None and set(t.props(gpu)) == {'compatible','reg','interrupts','nvidia,memory-clients'},
             'stock GPU declaration changed')
        out['board_ids'] = t.strings('/','nvidia,boardids'); out['memory_clients'] = t.cells(gpu,'nvidia,memory-clients')
        need(out['board_ids'] == ['1780:1100:3:A:7','1845:1000:0:A:7'] and out['memory_clients'] == [30,31]
             and ranges == [[0x53000000,0x53000000,0x06000000]], 'stock board, bus or clients changed')
    return out
