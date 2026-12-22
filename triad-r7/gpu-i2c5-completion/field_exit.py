#!/usr/bin/python3
"""Static EBS/driver-removal audit of the frozen Mocha ARM32 15035 control. No guest execution."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import UUID

TRI = Path(__file__).resolve().parents[1]
ROOT = TRI.parent
PACKED = 'cpu-mp-field/replay.py'
TAG = 'gpu-i2c5-packets/field_tag.py'
R52 = 'gpu-controller-claims/receipt.json'
R54 = 'gpu-smps45-state/receipt.json'
R57 = 'gpu-i2c5-packets/receipt.json'
PINS = {
    PACKED: '1b96a9cab36fd7b91e8f6786f23130128690bdd1e3a69f4cf99865b1df402891',
    TAG: 'a76e6b407680f906a74c300b445206611ea5f85b8c8f8833752ea8bc50ce9f71',
    R52: '8c3910afadc8ece9a5c2c9198e2e3af6176fa2ae5fe76c9a45c3abdc0621401b',
    R54: '938c29d0dd21e4877c70c02d25cf66db37ec4c266e3d46fcfb6e9d26cf9aa458',
    R57: '9074f4c06eadc06eba4231557c6a072a72a43b386c120cea95ea7df3a1a3e28b',
}


def need(ok, why):
    if not ok:
        raise ValueError(why)


class View:
    """Read only Packed's two file-backed windows; addresses below are linked A32 VAs."""
    def __init__(self, packed):
        self.p, self.sym = packed, packed.sym
        self.code, self.edges, self.literals = [], [], []
        self.names = {a: n for n, vals in packed.symbols.items() for a in vals}

    def data(self, a, size):
        for base, raw in [(self.p.base, self.p.head), (self.p.hi, self.p.tail)]:
            if base <= a and a + size <= base + len(raw):
                return raw[a-base:a-base+size]
        raise ValueError('not in either frozen file-backed window: ' + hex(a))

    def word(self, a):
        return struct.unpack('<I', self.data(a, 4))[0]

    def text(self, a):
        s, nul, _ = self.data(a, 128).partition(b'\x00')
        need(nul and s and s.isascii(), 'invalid packed name: ' + hex(a))
        return s.decode('ascii')

    def label(self, a):
        if a:
            need(a in self.names, 'unresolved table pointer: ' + hex(a))
            return self.names[a]
        return None

    def check(self, a, words, purpose):
        expected = [int(x, 16) for x in words.split()]
        raw = self.data(a, 4*len(expected))
        need(raw == struct.pack('<%dI' % len(expected), *expected), 'changed ' + purpose + ' @' + hex(a))
        self.code.append({'va': hex(a), 'bytes_le': raw.hex(), 'shows': purpose})

    def literal(self, site, reg, expected=None):
        w = self.word(site)
        need(w & 0xff7f0000 == 0xe51f0000 and (w >> 12) & 15 == reg, 'not expected A32 literal load: ' + hex(site))
        addr = site + 8 + (1 if w & (1 << 23) else -1)*(w & 0xfff)
        val = self.word(addr)
        if expected is not None:
            need(val == (self.sym(expected) if isinstance(expected, str) else expected), 'changed literal @' + hex(site))
        self.literals.append({'va': hex(site), 'pool_va': hex(addr), 'value': hex(val)})
        return val

    @staticmethod
    def target(site, w):
        return (site + 8 + 4*((w & 0x7fffff) - (w & 0x800000))) & 0xffffffff

    def edge(self, site, target, tail=False):
        w = self.word(site)
        need(w >> 24 == (0xea if tail else 0xeb) and self.target(site, w) == self.sym(target),
             'wrong direct edge @' + hex(site) + ' to ' + target)
        self.edges.append({'va': hex(site), 'opcode': 'B' if tail else 'BL', 'to': target, 'target_va': hex(self.sym(target))})

    def direct_candidates(self, name):
        # Search aligned imm24 B/BL encodings, including literal pools, then validate every hit in its caller.
        start, stop, dst = self.p.base, self.sym('__efi_helloworld_begin'), self.sym(name)
        return [start+4*i for i, (w,) in enumerate(struct.iter_unpack('<I', self.data(start, stop-start)))
                if w >> 28 != 15 and (w >> 25) & 7 == 5 and self.target(start+4*i, w) == dst]


def exit_path(v):
    ck, lit, edge = v.check, v.literal, v.edge
    tab = v.sym('efi_boot_services')
    lit(0x80a61484, 4, 'efi_boot_services'); ck(0x80a614a4, 'e580403c', 'publish services at systab+0x3c')
    slots = {0x34: 'efi_create_event_ext', 0x80: 'efi_exit_boot_services', 0xc4: 'efi_create_event_ex'}
    for off, name in slots.items():
        need(v.word(tab+off) == v.sym(name), 'wrong EFI boot-services pointer ' + hex(off))
    lit(0x80a5e9fc, 3, 'efi_memory_map_key'); ck(0x80a5ea00, 'e5933000 e1530001 0a000002', 'require current map key')
    ck(0x80a5ea10, 'e3a0010a', 'stale key returns EFI_INVALID_PARAMETER')
    lit(0x80a5ea18, 5, 'systab'); ck(0x80a5ea1c, 'e595303c e3530000 1a000004', 'only first live boot-services call takes exit path')
    lit(0x80a5ea3c, 4, 'efi_events'); lit(0x80a5ea40, 7, 'efi_guid_event_group_before_exit_boot_services')
    ck(0x80a5ea5c, 'e3a02010', 'before-exit compares 16 GUID bytes'); edge(0x80a5ea64, 'memcmp'); edge(0x80a5ea74, 'efi_signal_event')
    lit(0x80a5ea7c, 3, 'timers_enabled'); ck(0x80a5ea78, 'e3a02000', 'timer-disable value'); ck(0x80a5ea84, 'e5c32000', 'disable timer processing')
    ck(0x80a5ea8c, 'e3002201', 'legacy EVT_SIGNAL_EXIT_BOOT_SERVICES = 0x201'); lit(0x80a5ea90, 1, 'efi_guid_event_group_exit_boot_services')
    ck(0x80a5eb5c, 'e5930010 e1500002 05831020', 'assign exit GUID to legacy type at event+0x20')
    lit(0x80a5ea9c, 7, 'efi_guid_event_group_exit_boot_services'); ck(0x80a5eab4, 'e3a02010', 'exit compares 16 GUID bytes')
    edge(0x80a5eabc, 'memcmp'); edge(0x80a5eacc, 'efi_signal_event')
    ck(0x80a5ead0, 'e3a0201f', 'raise TPL to 31'); lit(0x80a5ead4, 3, 'efi_tpl'); ck(0x80a5ead8, 'e5832000', 'store high TPL')
    edge(0x80a5eadc, 'efi_variables_boot_exit_notify'); lit(0x80a5eae8, 14, 0x60000202)
    ck(0x80a5eb78, 'e5930010 e150000e 0a000005 e5930004 e593c000 e58c0004 e580c000', 'unlink events except virtual-address-change type')
    lit(0x80a5eaf8, 3, 'efi_st_keep_devices'); ck(0x80a5eafc, 'e5d33000 e3530000 1a000003', 'nonzero keep-devices skips all four calls')
    for off, callee in enumerate(('bootm_disable_interrupts','eth_halt','board_quiesce_devices','dm_remove_devices_active')):
        edge(0x80a5eb08+4*off, callee)
    edge(v.sym('bootm_disable_interrupts'), 'disable_interrupts', True)
    ck(0x80a8123c, 'e5953000 e1a00005 e593303c e5933010 e12fff33', 'conditional Ethernet stop via ops, not an I2C release API')
    a = v.sym('board_quiesce_devices')
    need(min(x for x in v.names if x > a) == a+4, 'board quiesce hook grew')
    ck(a, 'e12fff1e', 'entire linked board_quiesce_devices: BX LR')
    edge(0x80a5eb1c, 'efi_runtime_detach'); edge(0x80a0089c, 'mocha_touch_exit_boot_services')
    ck(v.sym('mocha_touch_exit_boot_services'), 'e3a02001 e59f3004 e5c32000 e12fff1e', 'touch hook stores one byte then returns')
    lit(0x80a692e0, 3, 'boot_exited'); ck(0x80a5eb18, 'e3a04000', 'zero for clearing boot services'); ck(0x80a5eb3c, 'e585403c', 'clear systab.boottime')
    edge(0x80a5eb40, 'efi_update_table_header_crc32'); edge(0x80a5eb48, 'efi_set_watchdog'); edge(0x80a5eb4c, 'schedule')
    ck(0x80a2a1b8, 'e5943000 e12fff33', 'scheduler can call a runtime function pointer')
    return {'table_va':hex(tab), 'slots':{hex(k):{'name':n,'value':hex(v.word(tab+k))} for k,n in slots.items()},
            'guard':'current map key and non-null systab.boottime; keep_devices skips interrupt/eth/board/DM removal only',
            'board_quiesce':'linked weak BX LR, no override body', 'touch_runtime_detach':'sets boot_exited=1; no controller operation in that hook'}


def event_path(v):
    ck, lit, edge = v.check, v.literal, v.edge
    heads = {s: v.sym(s) for s in ('efi_events','efi_event_queue')}
    for a in heads.values():
        need(v.word(a) == v.word(a+4) == a, 'initial event list is not self-linked')
    lit(0x80a5ed58, 3, 'efi_events')
    ck(0x80a5ed4c, 'e58c3020', 'constructor stores group'); ck(0x80a5ed5c, 'e58c5010 e5932004 e58c6014 e583c004 e58c7018 e58c3000 e58c801c e58c2004 e582c000', 'store type/TPL/notify/context and append to live list')
    edge(0x80a5e990,'memcmp'); edge(0x80a5e9c0,'memcmp'); edge(0x80a5e9a0,'efi_queue_event'); edge(0x80a5e514,'efi_process_event_queue',True)
    ck(0x80a5e490, 'e5903018 e3530000 012fff1e', 'only queue a non-null notify callback'); ck(0x80a5e430, 'e1530008 98bd8df0', 'dispatch is TPL-gated')
    ck(0x80a5e45c, 'e5943010 e1a0000a e5941014 e12fff33', 'BLX event.notify(event, context); r4 points to event+8')

    before = 'efi_guid_event_group_before_exit_boot_services'; exit_group = 'efi_guid_event_group_exit_boot_services'
    a, a2, b = map(v.sym, (before, 'before_ebs_guid', exit_group))
    before_bytes = UUID('8be0e274-3970-4b44-80c5-1ab9502f3bfc').bytes_le
    need(a != a2 and v.data(a,16) == v.data(a2,16) == before_bytes and
         v.data(b,16) == UUID('27abf055-b1b8-4c26-8048-748f37baa2df').bytes_le, 'unexpected event group bytes')
    ck(0x80a82aec,'e28d1008 e28d0020','Mocha launcher supplies non-null timer-event output'); edge(0x80a82af4,'winprobe_install_acpi')
    ck(0x80a82290,'e59d3030 e3530000 1a00011b','registration branch if caller supplied event output')
    lit(0x80a82710,12,'timer_probe_resources'); ck(0x80a82754,'e3a01008','TPL_CALLBACK=8'); ck(0x80a82760,'e3a00c02','EVT_NOTIFY_SIGNAL=0x200')
    lit(0x80a82768,2,'before_ebs_guid'); ck(0x80a8276c,'e58d2000','fifth argument is before-exit group'); lit(0x80a82770,2,'winprobe_timer_before_ebs')
    edge(0x80a82510,'efi_close_event'); edge(0x80a82ba8,'efi_close_event')  # ACPI failure / launcher cleanup.
    need(v.text(lit(0x80a81e08,1)) == 'arm,cortex-a15-gic','wrong GIC compatible')
    edge(0x80a820f0,'ofnode_get_addr_index'); edge(0x80a82100,'ofnode_get_addr_index')
    ck(0x80a81acc,'e8950410','load GIC bases from callback context'); ck(0x80a81ad8,'ee1e6f10 ee1e8f33 e5942200','counter frequency/virtual control and GIC pending read')
    ck(0x80a81b58,'ee0e1f13 e3a01001 ee0e1f33','conditional virtual-timer programming'); ck(0x80a81bd8,'ec410f3e','restore timer compare')
    timer_calls = [[hex(site), v.label(dst)] for site,dst in v.p.calls('winprobe_timer_before_ebs')]
    need([n for _,n in timer_calls] == ['__efi_entry_check','udelay','printf','printf','tegra_cpu_is_non_secure','printf','printf'], 'changed timer callback BL set')
    edge(0x80a81cd8,'__efi_exit_check',True)

    # (constructor BL, type, type-load site, callback symbol/load site). Zero group arguments below are
    # immediates or return values already tested for zero; two public ABI adapters instead forward input.
    builtins = [
        (0x80a62ad0,0x100,0x80a62ac8,'efi_key_notify',0x80a62acc),
        (0x80a62b00,0x80000200,0x80a62afc,'efi_console_timer_notify',0x80a62af8),
        (0x80a6c6b8,0x60000202,0x80a6c6b4,'efi_var_mem_notify_virtual_address_map',0x80a6c6b0),
        (0x80a6c9dc,0x80000200,0x80a6c9d4,'efi_watchdog_timer_notify',0x80a6c9d0),
        (0x80a6ec10,0x100,0x80a6ec04,'efi_network_timer_notify',0x80a6ec08),
        (0x80a6ec70,0x80000200,0x80a6ec6c,'efi_network_timer_notify',0x80a6ec68),
        (0x80a6f470,0x200,0x80a6f464,'efi_initrd_return_notify',0x80a6f46c),
        (0x80a82774,0x200,0x80a82760,'winprobe_timer_before_ebs',0x80a82770),
    ]
    adapters = [0x80a5edec,0x80a5ee3c]
    need(v.direct_candidates('efi_create_event') == adapters + [r[0] for r in builtins], 'review packed constructor candidates')
    for site in adapters:
        edge(site,'efi_create_event')
    for site,typ,at,fn,cb in builtins:
        if typ in (0x100,0x200):
            ck(at, 'e3a00c01' if typ == 0x100 else 'e3a00c02', 'immediate constructor type')
        else:
            lit(at,0,typ)
        lit(cb,2,fn); edge(site,'efi_create_event')
    for site, words in [(0x80a62aac,'e2504000 1a000021'), (0x80a62abc,'e58d4000'),
                        (0x80a62ad4,'e2504000 159f0090 1a000017'), (0x80a62af4,'e88d0030'),
                        (0x80a6c6a4,'e58d4000'), (0x80a6c9cc,'e3a03000'), (0x80a6c9d8,'e58d3000'),
                        (0x80a6ebfc,'e3a03000'), (0x80a6ec0c,'e58d3000'), (0x80a6ec14,'e2505000'), (0x80a6ec60,'e58d5000')]:
        ck(site,words,'built-in constructor group argument path')
    lit(0x80a6f458,3,'efi_guid_event_group_return_to_efibootmgr'); ck(0x80a6f460,'e58d3000','initrd has a different group')
    ck(0x80a5eddc,'e59d3018 e1a00004 e58d3000','CreateEventEx passes caller group'); ck(0x80a5ee2c,'e3a03000 e1a00004 e58d3000','CreateEvent has no group; caller can supply legacy type')
    return {'initial_self_linked_heads':{s:hex(a) for s,a in heads.items()}, 'guid_bytes_le':{'before':v.data(a2,16).hex(),'exit':v.data(b,16).hex()},
            'before_equal_distinct_objects':[hex(a),hex(a2)], 'builtin_create_sites':[{'site':hex(site),'type':hex(typ),'notify':fn} for site,typ,_,fn,_ in builtins],
            'abi_forwarders':[hex(x) for x in adapters], 'branch_scan_half_open':[hex(v.p.base),hex(v.sym('__efi_helloworld_begin'))],
            'before_callback_direct_calls':timer_calls, 'identified_board_callback':'GIC/architected virtual-timer diagnostic; not an I2C5/DFLL release',
            'limit':'Static constructor candidates, not an event population at EBS. Creation may fail, events can be closed; EFI clients can register via the table.'}


def remove_path(v, bus_compat, dfll_compat):
    ck, lit, edge = v.check, v.literal, v.edge
    ck(v.sym('dm_root'),'e59900b8 e12fff1e','gd+0xb8 is DM root')
    ck(0x80a32788,'e3a01c46 e59900b8','r1=0x4600, root'); edge(0x80a32790,'device_remove')
    ck(0x80a32798,'e3a01c06 e59900b8','r1=0x600, same root'); edge(0x80a327a0,'device_remove',True)
    ck(0x80a33810,'e5940044 e2100001 0a000039','inactive device bypasses removal'); ck(0x80a33824,'e3a00006','DM pre-remove event type 6')
    edge(0x80a33830,'event_notify'); edge(0x80a33848,'device_chld_remove'); edge(0x80a33978,'device_remove')
    ck(0x80a33858,'e5946000 e3150001 e5962040 1a00000d','load driver (+0) and flags (+0x40); normal/remove-all bit not set by EBS')
    ck(0x80a33868,'e3150c06 03a03001 0a000002 e1120005 13a03001 03a03000','require driver flags intersect the requested mask')
    ck(0x80a33880,'e3150901 0a000002 e3120901 13e00f81 1a00001b e3530000 03e00080 0a000018','first pass also skips vital (0x4000); skip nonmatching drivers')
    edge(0x80a338a4,'uclass_pre_remove_device'); ck(0x80a33360,'e5903020 e5933004 e5933018 e3530000 0a000000 e12fff13','uclass driver pre_remove +0x18')
    ck(0x80a338b0,'e5963014 e3530000 1a00000d','driver.remove +0x14'); ck(0x80a338f8,'e12fff33','call remove slot')
    ck(0x80a3390c,'e5933000 e5933028 e3530000 0affffea','parent driver child_post_remove +0x28'); ck(0x80a33920,'e12fff33','call parent slot')
    ck(0x80a338dc,'e3c33001 e5843044 e3a00007','clear active bit and notify type 7 on completed removal'); edge(0x80a338ec,'event_notify')

    def rows(kind, first, after, size, count):
        prefix = '_u_boot_list_2_'+kind+'_2_'
        names = {v.sym(n):n[len(prefix):] for n in v.p.symbols if n.startswith(prefix)}
        need(sorted(names) == list(range(first,after,size)) and len(names) == count, 'incomplete '+kind+' table')
        return sorted(names.items())
    dl, dh = lit(0x80a322b0,2), lit(0x80a322b4,3); ck(0x80a322ec,'e2844044','linked driver lookup stride')
    ul, uh = lit(0x80a32300,1), lit(0x80a32304,3); ck(0x80a32334,'e2800048','linked uclass lookup stride')
    dr, uc = rows('driver',dl,dh,0x44,62), rows('uclass_driver',ul,uh,0x48,44)
    classes = {v.word(a+4):(a,n) for a,n in uc}; need(len(classes)==len(uc), 'duplicate uclass ID')
    focus = {'root_driver','simple_bus','i2c_tegra','i2c_generic_chip_drv','pmic_palmas','palmas_smps','palmas_ldo',
             'palmas_gpio','sysreset_palmas','tegra_car_bpmp','tegra_car_clk','tegra_car_reset','regulator_fixed'}
    selected, eligible, matches = {}, [], []
    for a, name in dr:
        uid, table, flags = (v.word(a+k) for k in (4,8,0x40)); u, cn = classes[uid]
        compat = []
        if table:
            for i in range(128):
                ptr = v.word(table+8*i)
                if not ptr:
                    break
                compat.append(v.text(ptr)); matches.append((name,compat[-1]))
            else:
                raise ValueError('unterminated of_match table for '+name)
        need(v.word(a+0x28) == 0, 'found parent child_post_remove slot in '+name)
        if flags & 0x600:
            eligible.append(name)
        if name in focus or flags & 0x600:
            selected[name] = {'driver_va':hex(a),'name':v.text(v.word(a)),'uclass':cn,'uclass_id':uid,'uclass_va':hex(u),
                              'of_match_va':hex(table),'compatible':compat,'probe':v.label(v.word(a+0x10)),
                              'remove':v.label(v.word(a+0x14)),'flags':flags,'ops_va':hex(v.word(a+0x3c)),
                              'uclass_pre_remove':v.label(v.word(u+0x18))}
    need(eligible == ['jedec_spi_nor','mmc_blk'] and set(selected) == focus|set(eligible), 'unexpected EBS-eligible driver set')
    need(all(selected[k]['flags'] & 0x600 == 0 for k in focus) and all(selected[k]['flags']==0x400 for k in eligible), 'changed flags')
    need(all(selected[k]['remove'] is None and selected[k]['uclass_pre_remove'] is None for k in ('i2c_tegra','i2c_generic_chip_drv','pmic_palmas','palmas_smps','palmas_ldo')), 'target teardown slot found')
    need(all(selected[k]['uclass_pre_remove'] is None for k in eligible) and selected['mmc_blk']['remove'] is None and
         selected['jedec_spi_nor']['remove']=='spi_flash_std_remove', 'eligible remove slots changed')
    edge(0x80a3b2b8,'spi_nor_remove',True); ck(v.sym('spi_nor_remove'),'e3a00000 e12fff1e','linked SPI NOR removal returns zero')
    need(selected['tegra_car_bpmp']['remove']=='tegra_car_bpmp_remove','CAR parent remove slot changed'); ck(v.sym('tegra_car_bpmp_remove'),'e3a00000 e12fff1e','CAR parent remove returns zero even if called')
    need(len(matches) == 101 and {n for n,c in matches if c in bus_compat} == {'i2c_tegra'} and
         all(c not in dfll_compat and 'dfll' not in c.lower() and 'dvfs' not in c.lower() for _,c in matches), 'OF driver matches changed')
    need(selected['i2c_tegra']['probe'] == 'tegra_i2c_probe' and v.word(v.sym('tegra_i2c_ops')) == v.sym('tegra_i2c_xfer') and
         int(selected['i2c_tegra']['ops_va'],16)==v.sym('tegra_i2c_ops'), 'transfer slot is not the controller ops')

    # The separate U-Boot DM event mechanism runs *before* the remove mask test. Check its known handlers.
    sl, sh = lit(0x80a2a2fc,2),lit(0x80a2a300,3); ck(0x80a2a338,'e2844008','event-spy stride')
    spies = [[v.label(v.word(a)),v.data(a+4,1)[0]] for a in range(sl,sh,8)]
    need(spies==[['efi_block_device_create',11],['install_smbios_table',11]],'unexpected static DM event spy')
    ck(0x80a24218,'e3a0000b','board_init_r LAST_STAGE_INIT event is type 11'); edge(0x80a2421c,'event_notify_null'); edge(0x80a24254,'__wrap_main_loop')
    ck(0x80a2a39c,'e5932010 e5930014 e12fff32','dynamic DM event dispatch'); need(v.direct_candidates('event_register')==[0x80a5cc18,0x80a5cc38],'review dynamic DM registrations')
    for site,ty,fn in [(0x80a5cc18,5,'efi_disk_probe'), (0x80a5cc38,6,'efi_disk_remove')]:
        ck(site-16 if ty==5 else site-12,'e3a0100'+str(ty),'DM event type'); lit(site-8,2,fn); edge(site,'event_register')
    edge(0x80a6dca4,'dev_tag_get_ptr'); edge(0x80a6dcb4,'device_get_uclass_id'); ck(0x80a6dcb8,'e3500017 0a000004 e3500055 0a000009 e3a00000','disk hook accepts only block/partition IDs after its tag check')
    need(classes[0x17][1]=='blk' and classes[0x55][1]=='partition','unexpected disk class IDs')
    return {'root_pass_masks':[0x4600,0x600], 'order':'if active: DM event 6, recurse children, filter flags, uclass pre_remove, driver remove, parent child_post_remove, free/deactivate and DM event 7 (error paths can stop traversal)',
            'driver_table':[hex(dl),hex(dh)], 'driver_count':len(dr),'driver_stride':0x44, 'uclass_table':[hex(ul),hex(uh)],'uclass_count':len(uc),'uclass_stride':0x48,
            'driver_offsets':{'probe':0x10,'remove':0x14,'child_post_remove':0x28,'ops':0x3c,'flags':0x40},'uclass_pre_remove_offset':0x18,
            'eligible_by_flags':eligible,'all_driver_child_post_remove_null':True,'of_match_records':len(matches),'of_match_for_control_dfll':[],
            'selected_slots':selected,'tegra_i2c_ops_xfer':hex(v.word(v.sym('tegra_i2c_ops'))),'static_dm_spies':spies,
            'known_dynamic_dm_events':{'5':'efi_disk_probe','6':'efi_disk_remove (block/partition only)'},
            'limit':'Linker list and static flags, not a list of bound/probed devices at exit. Event #11 is last-stage initialization, not EBS.'}


def measure(workdir: Path) -> dict:
    sys.dont_write_bytecode = True
    for n,sha in PINS.items():
        need(sha256((TRI/n).read_bytes()).hexdigest()==sha, 'changed frozen dependency: '+n)
    f = json.loads((TRI/R52).read_bytes())['field']; board = json.loads((TRI/R54).read_bytes())['board']; prior = json.loads((TRI/R57).read_bytes())
    need(f['drivers']['index']['architecture']=='ARM' and f['drivers']['index']['build']=='15035', 'not the Mocha ARM32 15035 control')
    image=ROOT/f['image_path']; nm=image.parent/'firmware.nm'; p=runpy.run_path(str(TRI/PACKED))['Packed'](image,nm)
    ids=(p.digest,p.map_hash,f['dtb_sha256'])
    need(ids==(f['image_sha256'],f['map_sha256'],board['ram_dtb_sha256']) and ids[:2]==(board['image_sha256'],board['map_sha256']) and
         board['claims_sha256']==PINS[R52] and prior['source_sha256']['field_tag.py']==PINS[TAG], 'field receipts disagree')
    need('80a04034 W board_quiesce_devices' in nm.read_text('ascii').splitlines(), 'not the linked weak board hook')
    helper = runpy.run_path(str(TRI/TAG))
    with TemporaryDirectory(dir=workdir, prefix='field-exit-') as tmp:
        tmp = Path(tmp); tag = helper['measure'](tmp)
        need(tag == prior['frozen_firmware_tag'] and tag['node']=='/i2c@7000d000' and tag['requested_sequence']==0 and
             not tag['executed'] and not tag['windows_tag_established'], 'R57 field-tag result changed')
        tree = tmp/'firmware-alias.dtb'; tool = ROOT/'.deps/sysroot/usr/bin/fdtget'
        def prop(node, key, ty):
            words=subprocess.check_output([tool,'-t',ty,tree,node,key],text=True).split()
            return [int(x,16) for x in words] if ty=='x' else words
        bus, dfll = tag['node'], '/clock@70110000'
        bc,dc=prop(bus,'compatible','s'), prop(dfll,'compatible','s')
        ds=prop(dfll,'status','s'); shared=prop(dfll,'clocks','x')[-2:]; region=prop(dfll,'reg','x')[4:6]
        need(bc==board['i2c5']['compatible'] and dc==['nvidia,tegra124-dfll'] and ds==['disabled'] and
             prop(dfll,'clock-names','s')==['soc','ref','i2c'] and shared==prop(bus,'clocks','x') and shared[-1]==47 and
             region==board['ownership_dependencies']['dfll_integrated_i2c_region']==[0x70110100,256] and board['i2c5']['primary_7bit_address']==0x58,
             'wrong field bus/DFLL context')
    v=View(p); exit_result=exit_path(v); events=event_path(v); removal=remove_path(v,bc,dc)
    return {'schema':'mocha.i2c5.field-exit.v1','input_sha256':dict(PINS),'image_path':f['image_path'],'image_sha256':p.digest,'firmware_nm_sha256':p.map_hash,
            'control_dtb_sha256':ids[2],'embedded_gpt_sha256':p.gpt_hash,'field_context':{'firmware_alias':tag['alias'],'node':bus,'i2c5_reg':[board['i2c5']['base'],board['i2c5']['bytes']],
            'target_7bit':0x58,'dfll_node':dfll,'dfll_compatible':dc,'dfll_status':ds[0],'dfll_i2c_reg':region,'shared_i2c_clock_id':shared[-1]},
            'ebs':exit_result,'efi_events':events,'dm_removal':removal,'linked_evidence':{'a32_bytes':v.code,'direct_edges':v.edges,'literal_loads':v.literals},
            'conclusion':'No positive I2C5/DFLL ownership transfer in the linked board, matched DM removal or identified before-EBS callback. EFI/DM support callbacks; the hardware state is not observable from this image.',
            'scope':{'firmware_executed':False,'hardware_accessed':False,'live_event_or_device_list_observed':False,'global_idle_proven':False,
                     'bus_or_dfll_handoff_established':False,'windows_resource_grant_observed':False}}


if __name__ == '__main__':
    with TemporaryDirectory(prefix='mocha-field-exit-') as work:
        print(json.dumps(measure(Path(work)), indent=2, sort_keys=True))
