"""Read-only checks of the fixed Smoke recovery Linux image (A32 link addresses)."""
import struct
from inputs import align, need

BASE = 0xc0008000


def symbols(raw):
    # This is a recipe for one SHA-pinned Linux Image, not a symbol finder.
    addr, count, names = 0xd56460, 0xd9e860, 0xd9e870
    n, = struct.unpack_from('<I', raw, count)
    need(n==73983 and align(addr+4*n,16)==count, 'kallsyms count/bounds')
    addresses = struct.unpack_from('<%dI'%n, raw, addr)
    need(all(a<=b for a,b in zip(addresses,addresses[1:])), 'kallsyms address order')
    i, packed, markers = names, [], []
    for j in range(n):
        if j % 256 == 0:
            markers.append(i-names)
        length = raw[i]
        packed.append(raw[i+1:i+1+length]); i += 1+length
    table = align(i,16)
    need(tuple(markers)==struct.unpack_from('<%dI'%len(markers),raw,table), 'kallsyms markers')
    start = i = align(table+4*len(markers),16)
    offsets, tokens = [], []
    for _ in range(256):
        end = raw.index(0,i); offsets.append(i-start); tokens.append(raw[i:end]); i=end+1
    need(tuple(offsets)==struct.unpack_from('<256H',raw,align(i,16)), 'kallsyms token index')
    want = set('setup_machine_fdt of_flat_dt_match setup_arch smp_set_ops smp_init_cpus boot_secondary tegra_smp_init_cpus tegra_smp_prepare_cpus tegra_secondary_init tegra_boot_secondary tegra_get_chip_id psci_init psci_0_2_init of_find_matching_node_and_match psci_cpu_on tegra_secondary_startup flowctrl_write_cpu_csr'.split())
    hits = {}
    for a, codes in zip(addresses,packed):
        s = b''.join(tokens[k] for k in codes)[1:].decode('ascii')
        if s in want:
            need(s not in hits, 'ambiguous kernel symbol: '+s)
            hits[s] = a
    need(set(hits)==want, 'missing CPU symbol')
    return hits


def dispatch(raw, sy, root_compatible):
    def word(a):
        need(BASE<=a<=BASE+len(raw)-4 and a%4==0, 'VA outside Linux file')
        return struct.unpack_from('<I',raw,a-BASE)[0]
    def string(a):
        need(BASE<=a<BASE+len(raw), 'string VA outside Linux')
        return raw[a-BASE:raw.index(0,a-BASE)].decode('ascii')
    def ins(a, *expected):
        need(all(word(a+4*i)==x for i,x in enumerate(expected)), 'Linux instruction at '+hex(a))
    def branch(a,top,dst):
        x = word(a); imm=x&0xffffff
        if imm & 0x800000:
            imm -= 1<<24
        need(x>>24==top and a+8+4*imm==dst, 'Linux branch at '+hex(a))
    def literal(site):
        x=word(site)
        need(x & 0xffff0000 == 0xe59f0000, 'expected PC-relative LDR')
        return word(site+8+(x&4095))
    def rel(add_site, displacement):
        return (add_site+8+displacement)&0xffffffff

    # The FDT matcher walks the linked machine descriptor array by 0x50.
    f = sy['setup_machine_fdt']
    ins(f+0x70,0xe599100c); branch(f+0x74,0xeb,sy['of_flat_dt_match'])
    ins(f+0x8c,0x11a04009); ins(f+0x94,0xe2899050)
    got=rel(f+0x10,literal(f+8))
    begin=word((got+literal(f+0x50))&0xffffffff); end=word((got+literal(f+0x54))&0xffffffff)
    need(end-begin==8*0x50, 'machine table bounds')
    matches=[]
    for d in range(begin,end,0x50):
        cp=word(d+0xc); names=[]
        for j in range(32):
            addr=word(cp+j*4)
            if not addr:
                break
            names.append(string(addr))
        else:
            raise ValueError('unterminated machine compatible list')
        if set(root_compatible).intersection(names):
            matches.append(d)
    need(matches, 'no machine descriptor for this DT')
    need(len(matches)==1 and string(word(matches[0]+4))=='tn8', 'no unique TN8 descriptor for this DT')
    d=matches[0]; ops=word(d+0x24)
    init,prep,secondary,boot=[word(ops+4*i) for i in range(4)]
    need([init,prep,secondary,boot]==[sy[k] for k in ('tegra_smp_init_cpus','tegra_smp_prepare_cpus','tegra_secondary_init','tegra_boot_secondary')], 'wrong machine SMP callbacks')
    setup=sy['setup_arch']
    branch(setup+0x398,0xeb,f); ins(setup+0x39c,0xe2506000); branch(setup+0x3a0,0x1a,setup+0x3c0)
    ins(setup+0x754,0xe5960024); branch(setup+0x758,0xeb,sy['smp_set_ops']); branch(setup+0x75c,0xeb,sy['smp_init_cpus'])
    s=sy['smp_set_ops']; b=sy['boot_secondary']
    ins(s+0xc,0xe1a0e000,0xe8be000f,0xe59fc014,0xe08fc00c,0xe28cc00c,0xe8ac000f,0xe89e0007,0xe88c0007)
    ins(b,0xe59f3018,0xe08f3003,0xe5933018); ins(b+0x14,0xe12fff13)
    stored=rel(s+0x18,literal(s+0x14))+12; loaded=rel(b+4,literal(b))+24
    need(stored+12==loaded, 'secondary dispatcher did not read installed fourth slot')

    # Follow the 0x40 chip branch. Both paths here belong to Linux, not EFI.
    branch(boot+0x44,0xeb,sy['tegra_get_chip_id']); ins(boot+0x70,0xe3500040)
    branch(boot+0x74,0x1a,boot+0x48c); branch(boot+0x78,0xea,boot+0x33c)
    ins(boot+0x374,0xe7963003,0xe5935000,0xe3550000)
    branch(boot+0x380,0x0a,boot+0x3a8)  # zero: native path
    ins(boot+0x390,0xe7962003,0xe7961004); ins(boot+0x3a0,0xe5923008,0xe12fff13)
    ins(boot+0x3d0,0xe3110001); branch(boot+0x3d4,0x0a,boot+0x3f8)
    branch(boot+0x3e0,0xeb,sy['flowctrl_write_cpu_csr'])
    image_got=rel(boot+0xc,literal(boot+4)); need(image_got==got, 'kernel GOT mismatch')
    guard=word((got+literal(boot+0x36c))&0xffffffff)
    ops_ptr=word((got+literal(boot+0x384))&0xffffffff)
    entry=word((got+literal(boot+0x38c))&0xffffffff)
    need((guard,ops_ptr)==(0xc16b0438,0xc12fa72c), 'wrong pinned Linux globals')
    need(guard >= BASE+len(raw), 'guard unexpectedly inside on-disk Linux Image')
    need(entry==sy['tegra_secondary_startup'], 'not a Linux secondary entry')

    # The 0.2 OF match entry names its initializer. Resolve that writer's
    # destination and source, rather than inferring CPU_ON from its name.
    p=sy['psci_init']; matcher=rel(p+0x10,literal(p))
    branch(p+0x18,0xeb,sy['of_find_matching_node_and_match'])
    ins(p+0x2c,0xe59330c0,0xe12fff33)
    entries=[matcher+i*0xc4 for i in range(3)]
    choices=[a for a in entries if string(a+64)=='arm,psci-0.2']
    v=sy['psci_0_2_init']
    need(len(choices)==1 and word(choices[0]+0xc0)==v, 'wrong PSCI 0.2 init')
    ins(v+0xa0,0xe79f3003); ins(v+0xb4,0xe08f6006); ins(v+0xd8,0xe5836008)
    stored_ops=word(rel(v+0xa0,literal(v+0x8c)))
    function=rel(v+0xb4,literal(v+0x84))
    need(stored_ops==ops_ptr and function==sy['psci_cpu_on'], 'CPU_ON writer and reader differ')
    return {'matched_machine':string(word(d+4)), 'machine_link_va':hex(d), 'smp_ops_link_va':hex(ops),
            'ap_callback':'tegra_boot_secondary', 'ap_callback_link_va':hex(boot), 'tested_guard_link_va':hex(guard),
            'guard_nonzero':'indirect slot assigned psci_cpu_on by successful PSCI 0.2 initializer; Linux entry',
            'guard_zero':'Tegra-native path including conditional Flow Controller path',
            'actual_guard':None,'monitor_reply':None,'observed_AP_execution':None,'Windows_handoff':None}
