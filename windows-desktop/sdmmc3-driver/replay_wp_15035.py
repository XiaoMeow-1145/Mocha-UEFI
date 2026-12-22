#!/usr/bin/env python3
"""Replay the photographed host state on the stock and board ARM32 paths; stdout only."""
import hashlib
import json
import sys

if sys.flags.optimize:
    raise SystemExit('Unoptimized Python is required for the original fragment checks.')
sys.dont_write_bytecode = True
import pefile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn import arm_const as arm

from build import OUT, PORT_SHA, ROOT
from test_driver import ArmHost, ARG_REGS, MEM, REQUEST, SCRATCH, SLOT, STACK, STOP, check

ORIGINALS = ROOT / 'build/qemu-winre80.lWcTJjJ6/wp15035-woev7gcd'
sys.path.insert(0, str(ORIGINALS))
import verify_wp as stock

PHOTO = 0x01F30000
FLIP = PHOTO ^ (1 << 19)
SAMPLE_SHA = '6945624ca5e54a44b2caff116a42f6162205a8ef973c0fc8a9141ccc74ce8be4'
BOARD_SHA = 'b4c8918ad08acd1f3d0cc09a0b761007dce4ac3f44851d9703c0d0edbe2fb730'
CHILD, PORT_SLOT, CONTROLLER, TABLE = (MEM+n for n in (0x8000, 0x9000, 0xa800, 0xaf00))
QUERY, REPLY = MEM+0xb000, MEM+0xb100


def sample_command_flags():
    sample = OUT.parent / 'sdport-audit/inputs/microsoft-1607/sdhc.inx'
    raw = sample.read_bytes()
    check(hashlib.sha256(raw).hexdigest() == SAMPLE_SHA, 'unexpected Microsoft sample INF template')
    logical = raw.decode('utf-16').replace(chr(13), '').replace(chr(92) + chr(10), '')
    rows = [line for line in logical.splitlines() if line.strip().lower().startswith('hkr,parameters,sdcmdflags,1,')]
    check(len(rows) == 1, 'expected one sample command policy')
    pairs = bytes.fromhex(rows[0].split(',',4)[4].replace(',', ' '))
    table = dict(zip(pairs[::2], pairs[1::2], strict=True))
    check(len(table)*2 == len(pairs) and [table[n] for n in (17,18,24,25)] == [1,1,5,5], 'wrong sample command controls')
    return table


def generic_property(word):
    m = stock.Fragment('sdbus.sys')
    m.write(stock.SLOT+4, stock.HOST)
    m.write(stock.SLOT+0x10c, stock.MMIO)
    m.write(stock.HOST+0x14, m.base+0x2b038)
    m.write(stock.HOST+0x2d, 0, 1)  # Generic.NTarm/SDHost; no WP GPIO
    m.regs(r4=stock.MMIO, r5=stock.SLOT, r6=stock.HOST, r7=0x400)
    m.run(0x86aa, 0x86d2)
    check(not m.read(stock.HOST+0x290) and not m.read(stock.SLOT+0x10) & (1 << 25), 'not a generic slot')
    state = m.read(stock.SLOT+0x10c)+0x24
    m.write(state, word)
    reads = []
    m.cpu.hook_add(UC_HOOK_MEM_READ, lambda uc, op, addr, n, val, data: reads.append((addr,n)), begin=state, end=state+3)
    m.write(stock.REQ+0x28, 2)  # SDP_WRITE_PROTECTED
    m.write(stock.REQ+0x2c, stock.BUFFER)
    m.write(stock.REQ+0x30, 1)
    m.write(stock.BUFFER, 0xfe, 1)
    m.regs(r4=stock.SLOT, r5=stock.REQ)
    m.run(0xca06, 0xca38)
    value = m.read(stock.BUFFER, 1)
    check(reads == [(state,4)] and value == int((word & (1 << 19)) == 0), 'generic property mismatch')
    return value, len(reads)


class BoardPort:
    def __init__(self, port, word):
        h = self.h = ArmHost(OUT)
        check(h.call('DriverEntry', 0x11, 0x22) == 0 and h.init() == 0, 'board registration or probe failed')
        self.base = port.OPTIONAL_HEADER.ImageBase
        h.uc.mem_map(self.base, port.OPTIONAL_HEADER.SizeOfImage)
        h.uc.mem_write(self.base, port.get_memory_mapped_image())
        # Recreate object links; use the actual 0x4c bytes passed by this DriverEntry.
        h.put(CHILD+0x580, PORT_SLOT)
        h.put(PORT_SLOT+8, CONTROLLER)
        h.put(PORT_SLOT+0xa60, SLOT)
        h.put(CONTROLLER+0x9c, TABLE)
        h.put(CONTROLLER+0xbc, SLOT-8)  # first slot, public extension precedes private storage
        h.uc.mem_write(TABLE, h.registration)
        callback = h.get(TABLE+0x38)
        check(len(h.registration) == h.get(TABLE) == 0x4c and callback == ((h.base+h.manifest['symbols']['MochaGetWriteProtectState']) | 1), 'wrong registered WP callback')
        self.calls = []
        def entered(uc, addr, size, data):
            check(uc.reg_read(arm.UC_ARM_REG_R0) == SLOT, 'wrong callback argument')
            self.calls.append((uc.reg_read(arm.UC_ARM_REG_LR) & ~1) - self.base)
        h.uc.hook_add(UC_HOOK_CODE, entered, begin=callback & ~1, end=callback & ~1)
        h.reg(0x24, 4, word)

    def query(self, length):
        h = self.h
        h.put(QUERY+0x10, 0xdeadbeef)
        h.put(QUERY+0x28, 2)
        h.put(QUERY+0x2c, REPLY)
        h.put(QUERY+0x30, length)
        h.put(REPLY, 0xfe, 1)
        start, reads, writes = len(self.calls), len(h.reads), len(h.writes)
        h.uc.reg_write(arm.UC_ARM_REG_SP, STACK+0xb000)
        h.uc.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
        for reg, value in zip(ARG_REGS, (CHILD, QUERY, 0, 0)):
            h.uc.reg_write(reg, value)
        h.uc.emu_start((self.base+0x1fc0) | 1, STOP, count=2048)
        status, value = h.uc.reg_read(arm.UC_ARM_REG_R0), h.get(REPLY,1)
        calls = self.calls[start:]
        expected = (0, 0, [0x2060]) if length else (0xc0000023, 0xfe, [])
        check(h.uc.reg_read(arm.UC_ARM_REG_PC) == STOP and h.get(QUERY+0x10) == 1, 'incomplete property query')
        check((status, value, calls) == expected and (len(h.reads),len(h.writes)) == (reads,writes), 'unexpected property result, callback, or MMIO')
        return {'status': f'0x{status:08X}', 'buffer': value, 'required_bytes': 1,
                'callback_return_rvas': [hex(addr) for addr in calls], 'mmio_reads': len(h.reads)-reads}

    def client_command(self, opcode, sample_flags, cached):
        """Enter the real client-request classifier. Never execute the next processing function."""
        h = self.h
        addr = self.base + 0xd020 + opcode
        check(h.get(addr, 1) == 0, 'expected the clean PE command-table byte')
        configured = sample_flags is not None
        if configured:
            h.put(addr, sample_flags, 1)  # model the verified sample value, not its installation
        h.put(PORT_SLOT+0xae3, cached, 1)
        h.put(CHILD+0x98, 2)  # synthetic function class accepted by the sampled command entries
        h.uc.mem_write(QUERY, bytes(0x50))
        h.put(QUERY+0x28, opcode, 1)
        h.put(QUERY+0x2c, 0)  # ordinary command table, not the application command table
        h.put(QUERY+0x30, REPLY)
        h.put(QUERY+0x34, 2)
        h.put(QUERY+0x38, 0x200)
        h.put(QUERY+0x40, REPLY)
        h.uc.reg_write(arm.UC_ARM_REG_SP, STACK+0xb000)
        h.uc.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
        for reg, value in zip(ARG_REGS, (CHILD, QUERY, SCRATCH, 0)):
            h.uc.reg_write(reg, value)
        next_function = self.base+0x3184
        flags = h.get(addr, 1)
        start, mmio = len(self.calls), (len(h.reads), len(h.writes))
        table_reads = []
        trace = h.uc.hook_add(UC_HOOK_MEM_READ, lambda uc, op, a, n, v, data: table_reads.append((a,n)), begin=addr, end=addr)
        stop = h.uc.hook_add(UC_HOOK_CODE, lambda uc, a, n, data: uc.emu_stop(), begin=next_function, end=next_function)
        try:
            h.uc.emu_start((self.base+0x1f00) | 1, STOP, count=2048)
        finally:
            h.uc.hook_del(stop)
            h.uc.hook_del(trace)
            h.put(addr, 0, 1)
        calls = self.calls[start:]
        check(table_reads == [(addr,1)] and calls == ([0x1f76] if flags and not cached else []), 'wrong table read or WP callback')
        check(mmio == (len(h.reads),len(h.writes)), 'client request accessed controller MMIO')
        pc = h.uc.reg_read(arm.UC_ARM_REG_PC)
        if not (flags & 3) or (cached and flags & 4):
            status = h.uc.reg_read(arm.UC_ARM_REG_R0)
            check(pc == STOP and status == (0xc0000022 if not (flags & 3) else stock.WRITE_PROTECTED), 'wrong client rejection')
            result = f'0x{status:08X}'
        else:
            check(pc == next_function, 'client request did not reach the next function')
            result = 'reached 0x3184; no transfer executed'
        return {'cmd': opcode, 'source': 'Microsoft 1607 sample byte modeled in memory' if configured else 'unchanged zero-initialized PE byte',
                'flags': hex(flags), 'cached_wp': cached, 'callback_count': len(calls), 'result': result}

    def response_byte(self, flags):
        # Supply modeled R2 response registers and read them using the candidate's actual registered handler.
        h = self.h
        source = bytes([flags])+bytes(range(1,16))
        h.request(9, response=4)
        h.mmio[0x10:0x20] = source
        check(h.get(TABLE+0x14) == ((h.base+h.manifest['symbols']['SdhcSlotGetResponse']) | 1), 'wrong registered response handler')
        h.call('SdhcSlotGetResponse', SLOT, REQUEST+8, SCRATCH)
        returned = bytes(h.uc.mem_read(SCRATCH, 16))
        check(returned == source and not h.writes, 'R2 changed or model sent a command')
        return returned[0]


def downstream(slot_wp, csd):
    lun = stock.card_and_lun(slot_wp, csd)['ordinary_lun_wp']
    status = stock.mode_and_disk(lun)['disk_is_writable_status']
    scsi = stock.write_command(lun)
    expected = bool(slot_wp or csd & 0x30)
    check(int(status, 16) == (stock.WRITE_PROTECTED if expected else 0), 'wrong disk query')
    check(scsi.get('request_status') == '0xC00000A2' if expected else scsi.get('disposition') == 'continues to normal transfer; no transfer executed', 'wrong SCSI branch')
    return {'lun_wp': lun, 'disk_is_writable': status, 'scsi_write': scsi.get('request_status', scsi.get('disposition'))}


def replay():
    raw = (ORIGINALS/'sdport.sys').read_bytes()
    check(hashlib.sha256(raw).hexdigest() == PORT_SHA and hashlib.sha256((OUT/'mochasd3.sys').read_bytes()).hexdigest() == BOARD_SHA, 'unexpected input binary')
    port = pefile.PE(data=raw)
    states = []
    for word in (PHOTO, FLIP):
        generic, reads = generic_property(word)
        board = BoardPort(port, word)
        positive, short = board.query(1), board.query(0)
        matrix = []
        for flags in (0, 0x10, 0x20, 0x30):
            received = board.response_byte(flags)
            matrix.append({'csd_tmp': bool(flags & 0x10), 'csd_perm': bool(flags & 0x20),
                           'generic': downstream(generic, flags), 'board': downstream(positive['buffer'], received)})
        states.append({'present_state': f'0x{word:08X}', 'input': 'physical pre-Windows observation' if word == PHOTO else 'bit 19 flipped in memory',
                       'generic_slot_wp': generic, 'generic_register_reads': reads, 'board_property': positive, 'board_short_buffer': short,
                       'card_and_disk': matrix})
    flags = sample_command_flags()
    client = BoardPort(port, PHOTO)
    controls = [client.client_command(n, value, 0) for n in (17,18,24,25) for value in (None, flags[n])]
    controls += [client.client_command(n, flags[n], 1) for n in (17,24)]
    return {'method': 'Original 15035 ARMNT instructions; board/SDPORT property call on one emulated CPU. Downstream fragments receive explicit intermediate bytes.',
            'limits': 'Synthetic objects and CSD response registers. The separate CMD classifier test models sample bytes, not registry installation or captured live traffic. No card command issued, no Windows boot, signature check, NTFS mount or media write.',
            'client_classifier': {'entry_rva': '0x1f00', 'probe_state': hex(PHOTO), 'sample_sha256': SAMPLE_SHA, 'controls': controls},
            'sha256': {**{k:stock.HASHES[k] for k in ('sdbus.sys','sdstor.sys','disk.sys')}, 'sdport.sys': PORT_SHA, 'mochasd3.sys': BOARD_SHA}, 'states': states}


if __name__ == '__main__':
    print(json.dumps(replay(), indent=2))
