"""Offline host reference for MiCode Palmas SMPS45/457. No bus or PMIC access."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


KERNEL = Path(__file__).resolve().parents[2] / '.deps/mocha-touch-kernel-temp'
REV = '79b4898e25fe3b506ff902e182b47068598c838a'
PINS = {
    'D': ('drivers/regulator/palmas-regulator.c', '403fb8312bfba01ffa419be1bfacd3bb1c2b693e'),
    'H': ('include/linux/mfd/palmas.h', 'b293b35646050d6eb91c3859ab168bd5bc1283f0'),
}


def _sources():
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1', GIT_NO_LAZY_FETCH='1',
               GIT_NO_REPLACE_OBJECTS='1', GIT_ALLOW_PROTOCOL='', GIT_OPTIONAL_LOCKS='0',
               GIT_TERMINAL_PROMPT='0')
    git = ['git', '-C', KERNEL, '-c', 'protocol.allow=never']
    lines, inventory = {}, []
    for label, (path, expected) in PINS.items():
        oid = subprocess.check_output([*git, 'rev-parse', '--verify', f'{REV}:{path}'], env=env,
                                      text=True).strip()
        if oid != expected:
            raise ValueError(f'{path}: expected pinned blob {expected}, got {oid}')
        data = subprocess.check_output([*git, 'cat-file', 'blob', oid], env=env)
        if hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest() != expected:
            raise ValueError(f'{path}: invalid Git blob content')
        lines[label] = data.decode('utf-8').splitlines(keepends=True)
        inventory.append({'path': path, 'blob': oid, 'sha256': hashlib.sha256(data).hexdigest()})
    return lines, inventory


# D and H splice markers below are inclusive, one-based lines of the exact blobs above.
# Compile no PMIC write helper, setter, bus driver, live probe, or kernel headers.
_HOST = r'''
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "Palmas fixture: %s\n", #x); exit(1); } } while (0)
typedef unsigned char u8;
// H 368-410
// H 4136-4174
// H 821-822
// H 830-830
// H 1063-1089
// H 1104-1109
// H 1122-1125
// H 1143-1169
// H 1269-1273
// D 34-102
}; /* only the first seven original entries, through SMPS7 */
// D 290-293
// D 301-301
// D 310-310

struct regmap { unsigned addr, value, reads; int error; };
static struct regmap input;
static void sample(unsigned addr, unsigned byte, int error) {
    CHECK(byte <= 255 && error <= 0);
    input = (struct regmap){addr, byte, 0, error};
}
static int regmap_read(struct regmap *m, unsigned addr, unsigned *dest) {
    CHECK(m == &input && addr == input.addr);
    ++m->reads;
    if (m->error) return m->error;
    *dest = m->value;
    return 0;
}
struct palmas { struct regmap *regmap[3]; };
struct descriptor { unsigned n_voltages, vsel_mask, vsel_reg; };
struct palmas_pmic {
    struct palmas *palmas;
    int smps123, smps457, range[PALMAS_NUM_REGS];
    unsigned current_reg_mode[PALMAS_NUM_REGS];
    struct descriptor desc[PALMAS_NUM_REGS];
};
struct regulator_dev { struct palmas_pmic *pmic; int id; };
#define rdev_get_drvdata(dev) ((dev)->pmic)
#define rdev_get_id(dev) ((dev)->id)
/* Distinct test tokens only; never export them as Linux regulator ABI values. */
enum { REGULATOR_MODE_NORMAL = 11, REGULATOR_MODE_IDLE, REGULATOR_MODE_FAST };
// D 320-328
// D 360-372
// D 442-460
// D 462-485

static const int ids[] = {PALMAS_REG_SMPS45, PALMAS_REG_SMPS457, PALMAS_REG_SMPS7};
#define ADDR(reg) PALMAS_BASE_TO_REG(PALMAS_SMPS_BASE, (reg))
static int eligible(struct palmas *palmas) {
    struct palmas_pmic fresh = {0}, *pmic = &fresh;
    unsigned reg;
    int ret, mask = 0;
// D 1335-1343
    for (int i = 0; i < 3; ++i) {
        int id = ids[i];
        bool ramp_delay_support = false;
        switch (id) {
// D 1379-1391
        CHECK(ramp_delay_support == (id != PALMAS_REG_SMPS7));
        mask |= 1 << i;
    }
    return mask;
}

static int ctrl(struct regulator_dev *dev, unsigned *active, unsigned *status) {
    struct palmas_pmic *pmic = dev->pmic;
    int id = dev->id, ret;
    unsigned addr, reg;
// D 1464-1469
    *active = (reg & PALMAS_SMPS45_CTRL_MODE_ACTIVE_MASK) >> PALMAS_SMPS45_CTRL_MODE_ACTIVE_SHIFT;
    *status = (reg & PALMAS_SMPS45_CTRL_STATUS_MASK) >> PALMAS_SMPS45_CTRL_STATUS_SHIFT;
    CHECK(pmic->current_reg_mode[id] == *active);
    /* is_enabled ignores errno in the original. Only replay an already-successful,
       immutable synthetic read here. Never ask it to consume an uninitialized reg. */
    return palmas_is_enabled_smps(dev);
err_unregister_regulator:
    return ret;
}

static int voltage(struct regulator_dev *dev) {
    struct palmas_pmic *pmic = dev->pmic;
    int id = dev->id, ret;
    unsigned addr, reg;
    pmic->range[id] = 0; /* independent, zero-initialized probe state per vector */
// D 1444-1450
// D 1456-1461
    CHECK(pmic->desc[id].vsel_reg == 0x2b);
    unsigned sel = reg & pmic->desc[id].vsel_mask;
    /* list_voltage itself does not bound the index: enforce its descriptor domain. */
    if (sel >= pmic->desc[id].n_voltages) return -ERANGE;
    return palmas_list_voltage_smps(dev, sel);
err_unregister_regulator:
    return ret;
}

static void names(int mask) {
    for (int i = 0; i < 3; ++i) if (mask & (1 << i)) printf("%s ", palmas_regs_info[ids[i]].name);
    putchar('\n');
}

int main(void) {
    struct palmas chip = {.regmap = {&input, NULL, NULL}};
    struct palmas_pmic pmic = {.palmas = &chip};
    const struct regs_info *a = &palmas_regs_info[ids[0]], *b = &palmas_regs_info[ids[1]];
    CHECK(REGULATOR_SLAVE == 0 && REGULATOR_SLAVE == PALMAS_BASE_TO_SLAVE(PALMAS_SMPS_BASE));
    CHECK(!strcmp(a->sname, b->sname) && !strcmp(a->sname, "smps4-in"));
    CHECK(a->ctrl_addr == b->ctrl_addr && a->vsel_addr == b->vsel_addr);
    CHECK(a->sleep_id == b->sleep_id && a->tstep_addr == b->tstep_addr && ADDR(a->tstep_addr) == 0x29);
    int gcount = 0, ccount = 0, vcount = 0, faults = 0, different = 0, rejected = 0;
    int masks[2] = {0}, min_uv[2] = {INT_MAX, INT_MAX}, max_uv[2] = {0}, last_sel = -1;
    const int errors[] = {-EIO, -ENXIO};
    const unsigned modes[] = {0, REGULATOR_MODE_NORMAL, REGULATOR_MODE_IDLE, REGULATOR_MODE_FAST};
    for (unsigned word = 0; word < 256; ++word) {
        int combined = !!(word & 0x20);
        sample(0x44, word, 0);
        int members = eligible(&chip);
        CHECK(input.reads == 1 && members == (combined ? 2 : 5));
        masks[combined] = members;
        ++gcount;
        for (int j = 0; j < 2; ++j) {
            struct regulator_dev dev = {&pmic, ids[j]};
            unsigned active, status;
            sample(0x28, word, 0);
            int enabled = ctrl(&dev, &active, &status);
            CHECK(enabled >= 0 && active == (word & 3) && status == ((word >> 4) & 3));
            CHECK(enabled == !!active && palmas_get_mode_smps(&dev) == modes[active] && input.reads == 2);
            different += active != status;
            ++ccount;

            int x2 = word >> 7, sel = word & 127;
            sample(0x2b, word, 0);
            int uv = voltage(&dev);
            CHECK(input.reads == 1 && pmic.range[dev.id] == x2);
            if (sel >= 122) {
                CHECK(uv == -ERANGE);
                ++rejected;
            } else {
                int expected = sel == 0 ? 0 : (500000 + (sel > 6 ? sel - 6 : 0) * 10000) * (1 + x2);
                CHECK(uv == expected);
                if (uv && uv < min_uv[x2]) min_uv[x2] = uv;
                if (uv > max_uv[x2]) max_uv[x2] = uv;
                if (sel > last_sel) last_sel = sel;
            }
            ++vcount;
        }
    }
    for (unsigned i = 0; i < sizeof(errors) / sizeof(errors[0]); ++i) {
        int error = errors[i];
        sample(0x44, 0xff, error);
        CHECK(eligible(&chip) == error && input.reads == 1);
        ++faults;
        for (int j = 0; j < 2; ++j) {
            struct regulator_dev dev = {&pmic, ids[j]};
            unsigned active = 99, status = 99;
            sample(0x28, 0xff, error);
            CHECK(ctrl(&dev, &active, &status) == error && input.reads == 1 && active == 99 && status == 99);
            sample(0x2b, 0xff, error);
            CHECK(voltage(&dev) == error && input.reads == 1);
            faults += 2;
        }
    }
    printf("%d %d %d %d %d\n", REGULATOR_SLAVE, PALMAS_SMPS_BASE, ADDR(a->ctrl_addr),
           ADDR(a->vsel_addr), ADDR(PALMAS_SMPS_CTRL));
    printf("%d %d %d %d %d %d %d %d %d %d\n", PALMAS_SMPS45_CTRL_MODE_ACTIVE_MASK, PALMAS_SMPS45_CTRL_MODE_ACTIVE_SHIFT,
           PALMAS_SMPS45_CTRL_STATUS_MASK, PALMAS_SMPS45_CTRL_STATUS_SHIFT, PALMAS_SMPS45_VOLTAGE_RANGE,
           PALMAS_SMPS45_VOLTAGE_VSEL_MASK, PALMAS_SMPS_CTRL_SMPS45_SMPS457_EN, PALMAS_SMPS45_CTRL_MODE_SLEEP_MASK,
           PALMAS_SMPS45_CTRL_MODE_SLEEP_SHIFT, PALMAS_SMPS45_CTRL_ROOF_FLOOR_EN);
    puts(a->sname);
    names(masks[0]);
    names(masks[1]);
    printf("%u %d %d %d %d %d\n", pmic.desc[ids[0]].n_voltages, last_sel, min_uv[0], max_uv[0], min_uv[1], max_uv[1]);
    printf("%d %d %d %d %d %d\n", ccount, vcount, gcount, faults, different, rejected);
    return 0;
}
'''


def _host_text(lines):
    def splice(m):
        key, first, last = m.groups()
        original = lines[key][int(first) - 1:int(last)]
        if len(original) != int(last) - int(first) + 1:
            raise ValueError(f'missing native fragment: {m.group()}')
        return ''.join(original).rstrip('\n')
    return re.sub(r'^// ([DH]) (\d+)-(\d+)$', splice, _HOST, flags=re.MULTILINE)


def measure(workdir: Path) -> dict:
    """Build in a private temporary subdirectory; return checked facts, never live state."""
    lines, inventory = _sources()
    with tempfile.TemporaryDirectory(dir=workdir, prefix='native-palmas-') as tmp:
        scratch = Path(tmp).resolve()
        src, exe = scratch / 'palmas.c', scratch / 'palmas'
        src.write_text(_host_text(lines), encoding='utf-8')
        subprocess.run(['cc', '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror', '-fsanitize=undefined',
                        '-fno-sanitize-recover=undefined', src, '-o', exe], check=True)
        regs, fields, supply, clear, combined, selector, controls = subprocess.check_output(
            [exe], text=True).splitlines()

    def numbers(keys, values):
        return dict(zip(keys.split(), map(int, values.split()), strict=True))
    rails = {'supply': supply, 'slaving_clear': clear.split(), 'slaving_set': combined.split()}
    if rails != {'supply': 'smps4-in', 'slaving_clear': ['SMPS45', 'SMPS7'], 'slaving_set': ['SMPS457']}:
        raise ValueError(f'unexpected supply/registration result: {rails}')
    return {
        'revision': REV, 'sources': inventory,
        'registers': numbers('slave_index smps_base ctrl voltage slaving', regs),
        'fields': numbers('active_mask active_shift status_mask status_shift range_mask vsel_mask slaving_mask '
                          'sleep_mask sleep_shift roof_mask', fields),
        'rails': rails,
        'selector': numbers('count valid_max x1_min_nonzero_uv x1_max_uv x2_min_nonzero_uv x2_max_uv', selector),
        'controls': numbers('ctrl_vectors voltage_vectors slaving_vectors read_failures active_status_disagreements selector_rejections', controls),
    }


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as work:
        print(json.dumps(measure(Path(work)), indent=2))
