"""Evaluate only bank/bit arithmetic from the pinned MiCode C, never clock I/O."""
import hashlib
import os
import re
import subprocess as sp
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KERNEL = ROOT / '.deps/mocha-touch-kernel-temp'
REV = '79b4898e25fe3b506ff902e182b47068598c838a'
DIR = 'arch/arm/mach-tegra/'


def require(ok, why):
    if not ok:
        raise ValueError(why)


def member(name):
    path = DIR + name
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1', GIT_NO_LAZY_FETCH='1',
               GIT_ALLOW_PROTOCOL='', GIT_NO_REPLACE_OBJECTS='1', GIT_OPTIONAL_LOCKS='0', GIT_TERMINAL_PROMPT='0')
    oid = sp.check_output(['git', '-C', KERNEL, '-c', 'protocol.allow=never', 'rev-parse', '--verify', REV + ':' + path],
                          env=env, text=True).strip()
    raw = (KERNEL / path).read_bytes()
    require(hashlib.sha1(b'blob ' + str(len(raw)).encode() + bytes(1) + raw).hexdigest() == oid,
            'source differs from pinned MiCode tree: ' + path)
    return raw.decode(), {'path': path, 'blob': oid, 'sha256': hashlib.sha256(raw).hexdigest()}


def definition(s, name):
    vals = re.findall(r'^#define\s+' + name + r'\s+(0[xX][\da-fA-F]+)\b', s, re.M)
    require(len(set(vals)) == 1, 'missing/ambiguous macro ' + name)
    return int(vals[0], 16)


def measure(w):
    clk, csrc = member('tegra12_clocks.c')
    power, psrc = member('powergate-t12x.c')
    iomap, isrc = member('iomap.h')
    require(csrc['blob'] == 'd528f2c519ca45cb44ca4d0522fb89ca8f605c71' and
            psrc['blob'] == 'd2d8c9d22402e22aa747e90ff93d2ffc2beb23ad', 'unexpected native source')
    gpu = re.search(r'static struct clk tegra_clk_gpu = \{(.*?)^\};', clk, re.M | re.S).group(1)
    no = int(re.search(r'\.clk_num\s*=\s*(\d+)', gpu)[1])
    require(no == 184 and '"gpu_ref"' in gpu and '&tegra_clk_gpu_ops' in gpu and
            '"gpu_ref", .clk_type = CLK_AND_RST' in power and '"pll_p_out5", .clk_type = CLK_ONLY' in power,
            'not the T12 GPU partition clock entry')
    lines = clk.splitlines(keepends=True)
    fragments = ''.join(lines[50:77] + lines[88:106] + lines[712:725])
    c = '''#include <stdio.h>
#include <stdlib.h>
typedef unsigned u32;
struct clk { struct { struct { unsigned clk_num; } periph; } u; };
#define BUG_ON(x) do { if (x) abort(); } while (0)
''' + fragments + '''
int main(int argc, char **argv) {
    if (argc != 2) return 1;
    struct clk item = {0}, *c = &item;
    c->u.periph.clk_num = (unsigned)strtoul(argv[1], NULL, 10);
    printf("%u %u %u %u %u %u %u", (unsigned)PERIPH_CLK_TO_BIT(c),
        PERIPH_CLK_TO_ENB_REG(c), PERIPH_CLK_TO_ENB_SET_REG(c), PERIPH_CLK_TO_ENB_CLR_REG(c),
        PERIPH_CLK_TO_RST_REG(c), PERIPH_CLK_TO_RST_SET_REG(c), PERIPH_CLK_TO_RST_CLR_REG(c));
    return 0;
}
'''
    src, exe = w / 'bank.c', w / 'bank'
    src.write_text(c)
    sp.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fsanitize=undefined',
            '-fno-sanitize-recover=undefined', src, '-o', exe], check=True)
    def words(n):
        return list(map(int, sp.check_output([exe, str(n)], text=True).split()))
    require([words(n)[1] for n in (0, 32, 64, 96, 128, 160)] == [0x10, 0x14, 0x18, 0x360, 0x364, 0x280],
            'original CAR bank controls differ')
    mask, *offsets = words(no)
    require(mask == 1 << 24 and offsets == list(range(0x280, 0x298, 4)), 'unexpected original GPU clock words')
    labels = ('clock_status', 'clock_set', 'clock_clear', 'reset_status', 'reset_set', 'reset_clear')
    return {'revision': REV, 'sources': [csrc, psrc, isrc], 'clock_number': no, 'bank': no // 32, 'mask': hex(mask),
            'car_base': definition(iomap, 'TEGRA_CLK_RESET_BASE'), 'pmc_base': definition(iomap, 'TEGRA_PMC_BASE'),
            'car_words': dict(zip(labels, offsets)), 'gpu_clamp_offset': definition(power, 'PMC_GPU_RG_CNTRL_0'),
            'other_bank_controls': 6}
