"""Execute the linked ARM32 EFI table dispatch, using modeled probe and sample boundaries."""
import struct
import uuid

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
                               UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP)
from build_sd_diagnostic import require
from release_inputs import MTIB, MTIB_HEADER


class Arm:
    SCRATCH = 0x3000000
    STOP = SCRATCH + 0xF000

    def __init__(self, binary, symbols):
        self.sym = symbols
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        # The RAM GPT is opaque to variable services. The code, EFI table,
        # writable runtime data and boot stubs below all precede that GPT.
        start = symbols['_start']
        limit = symbols.get('diagnostic_media', start + binary.stat().st_size) - start
        with binary.open('rb') as f:
            code = f.read(limit)
        self.uc.mem_map(start, (len(code) + 4095) & ~4095)
        self.uc.mem_write(start, code)
        self.uc.mem_map(self.SCRATCH, 65536)
        self.stub = {}
        self.hooks = []

    def fake(self, name, callback):
        if name not in self.stub:
            addr = self.sym[name]
            def hook(uc, unused_addr, size, userdata):
                value = self.stub[name]()
                uc.reg_write(UC_ARM_REG_R0, value & 0xffffffff)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            self.hooks.append(self.uc.hook_add(UC_HOOK_CODE, hook, begin=addr, end=addr))
        self.stub[name] = callback

    def call(self, func, *args):
        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
        sp = self.SCRATCH + 0xE000
        self.uc.reg_write(UC_ARM_REG_LR, self.STOP)
        self.uc.reg_write(UC_ARM_REG_SP, sp)
        for r, value in zip(regs, args):
            self.uc.reg_write(r, value)
        for i, value in enumerate(args[4:]):
            self.uc.mem_write(sp + i * 4, struct.pack('<I', value))
        self.uc.emu_start(self.sym[func] if isinstance(func, str) else func, self.STOP, count=100000)
        require(self.uc.reg_read(UC_ARM_REG_PC) == self.STOP, f'{func} did not return')
        return self.uc.reg_read(UC_ARM_REG_R0)

    def u32(self, addr):
        return struct.unpack('<I', self.uc.mem_read(addr, 4))[0]


def verify(binary, symbols, revision=None):
    arm = Arm(binary, symbols)
    table = symbols['efi_runtime_services']
    name = arm.SCRATCH + 0x100
    guid, attrs, size, data = (arm.SCRATCH + n for n in (0x200, 0x300, 0x400, 0x500))
    arm.uc.mem_write(guid, uuid.UUID('885735a1-b302-48d0-8920-4d4f43485450').bytes_le)
    # EFIAPI ARM32 table, header 24 B. Test by calling its pointer fields.
    get, setvar = table + 48, table + 56
    require(arm.u32(get) == symbols['efi_get_variable'] and arm.u32(setvar) == symbols['efi_set_variable'], 'Boot variable table')
    for symbol in ('__efi_entry_check', '__efi_exit_check', 'puts', 'printf', 'mocha_touch_platform_abort'):
        arm.fake(symbol, lambda: 0)
    def named(which):
        arm.uc.mem_write(name, (which + '\0').encode('utf-16le'))
    def getvar(which, capacity=32):
        named(which)
        arm.uc.mem_write(size, struct.pack('<I', capacity))
        arm.uc.mem_write(attrs, bytes(4))
        extent = max(32, capacity + 8) if capacity > 32 else 32
        arm.uc.mem_write(data, bytes([0xcc]) * extent)
        rc = arm.call(arm.u32(get), name, guid, attrs, size, data)
        return rc, arm.u32(size), arm.u32(attrs), bytes(arm.uc.mem_read(data, extent))
    def protected(which):
        named(which)
        return arm.call(arm.u32(setvar), name, guid, 6, 1, data) == 0x80000008
    def diag(status, stage, error):
        rc, length, attr, buf = getvar('MochaTouchDiag')
        require((rc, length, attr) == (0, 16, 6) and buf[:16] == struct.pack('<4sBBBBiI', b'MTDG', 1, 16, status, stage, error, 0)
                and buf[16:] == bytes([0xcc]) * 16, 'Linked MTDG diagnostic values or buffer extent')
    def snapshot():
        rc, length, attr, buf = getvar('MochaTouchSnapshot', 64)
        require((rc, length, attr) == (0, 64, 6) and buf[:6] == b'MTSN\x01\x40' and
                buf[19] == 0 and buf[56:64] == bytes(8) and buf[64:] == b'\xcc' * 8, 'MTSN wire or extent')
        return buf[:64]
    names = ('MochaTouchState', 'MochaTouchDiag', 'MochaTouchSnapshot')
    if revision == 6:
        names += (MTIB['name'],)
    diag(0, 0, 0)
    require(snapshot()[6:] == bytes(58) and all(protected(n) for n in names), 'Boot snapshot and write protection')
    # Execute the same switch called by the linked ExitBootServices function.
    arm.call('efi_variables_boot_exit_notify')
    require(arm.u32(get) == symbols['efi_get_variable_runtime'] and arm.u32(setvar) == symbols['efi_set_variable_runtime'],
            'Runtime function pointers after EBS notification')
    require(all(protected(n) for n in names), 'Runtime write protection')
    require(getvar('MochaTouchSnapshot', 1)[:3] == (0x80000005, 64, 6), 'MTSN size negotiation')
    require(getvar('MochaTouchDiag', 1)[:3] == (0x80000005, 16, 6), 'MTDG size negotiation')
    diag(0, 0, 0)
    def setup(platform, decoder, stage, fault):
        for symbol, value in [('mocha_touch_platform_init', platform), ('mocha_touch_decoder_init', decoder),
                              ('mocha_touch_platform_stage', stage), ('mocha_touch_platform_fault', fault)]:
            arm.fake(symbol, lambda value=value: value)
        arm.call('mocha_touch_init')
    def evidence():
        addr = arm.uc.reg_read(UC_ARM_REG_R0)
        arm.uc.mem_write(addr, struct.pack('<IIiiB3x', 0x11223344, 0x55667788, -1, 1, 4))
        return 0
    arm.fake('mocha_touch_decoder_evidence', evidence)
    i2c_evidence = {}
    if revision == 6:
        # The producer is modeled at its boot-time ABI. Every word has a distinct
        # value so a misplaced register or a post-abort read fails the comparison.
        trace = struct.pack('<IIi8I', 15, 0x4a, -16, 0x41, 0x42, 0x43, 0x44, 0x51, 0x52, 0x53, 0x54)
        def trace_before_abort():
            arm.uc.mem_write(arm.uc.reg_read(UC_ARM_REG_R0), trace)
            return 0
        arm.fake('mocha_touch_platform_i2c_trace', trace_before_abort)
        setup(-16, 0, 20, 0)
        diag(1, 20, -16)
        arm.fake('mocha_touch_platform_i2c_trace', lambda: 0)
        name_mtib, length = MTIB['name'], MTIB['bytes']
        require(getvar(name_mtib, 1)[:3] == (0x80000005, length, 6), 'MTIB size negotiation')
        rc, copied, attr, record = getvar(name_mtib, length)
        expected = MTIB_HEADER + struct.pack('<BBi', 1, 20, -16) + trace
        require((rc, copied, attr) == (0, length, 6) and record[:length] == expected and
                record[length:] == bytes([0xcc]) * 8 and getvar(name_mtib, length)[3] == record,
                'MTIB frozen transport words, attributes, write extent or repeat read')
        i2c_evidence['i2c_boot'] = dict(MTIB, attributes=attr, size_query_bytes=copied,
                                        modeled_probe_status=1, modeled_probe_stage=20, modeled_probe_rc=-16,
                                        distinct_transport_words=11, repeat_read_identical=True)
    setup(-5, 0, 7, 0)
    diag(1, 7, -5)
    require(getvar('MochaTouchState')[0] == 0x8000000e, 'Platform-failed MTCH')
    setup(0, -1, 15, -110)
    diag(2, 15, -110)
    require(getvar('MochaTouchState')[0] == 0x8000000e, 'Decoder-failed MTCH')
    setup(0, 0, 17, 0)
    diag(3, 17, 0)
    snap = snapshot()
    require(snap[6:8] == bytes((3, 17)) and snap[17:19] == bytes((2, 4)) and
            struct.unpack_from('<iiII', snap, 40) == (-1, 1, 0x11223344, 0x55667788), 'MTSN probe evidence')
    require(getvar('MochaTouchState', 1)[:3] == (0x80000005, 24, 6), 'MTCH size negotiation')
    def sample(source, down):
        def poll():
            address = arm.uc.reg_read(UC_ARM_REG_R0)
            arm.uc.mem_write(address, struct.pack('<BB4H', source, down, 37, 52, 767, 1023))
            return 1
        arm.fake('mocha_touch_poll', poll)
    for seq, src, down in [(1, 1, 1), (2, 2, 0)]:
        sample(src, down)
        rc, length, attr, buf = getvar('MochaTouchState')
        require((rc, length, attr) == (0, 24, 6) and buf[:24] == struct.pack('<4sBBBBI6H', b'MTCH', 1, 24, src,
                1 | (down << 1), seq, 37, 52, 767, 1023, 0, 0) and buf[24:] == bytes([0xcc]) * 8, 'MTCH wire or extent')
    snap = snapshot()
    require(struct.unpack_from('<III', snap, 20) == (2, 2, 0) and snap[12] & 4 and snapshot() == snap,
            'MTSN poll history or non-consuming read')
    sample(127, 1)
    require(getvar('MochaTouchState')[0] == 0x80000007, 'Board accepted test-source ID')
    arm.call('mocha_touch_disable')
    diag(4, 17, 0)
    require(getvar('MochaTouchState')[0] == 0x8000000e, 'Map-failed MTCH')
    return dict(**i2c_evidence, boot_and_switched_runtime_dispatch=True, write_protected_both_phases=True,
                diagnostic_statuses=[0,1,2,3,4], state_sources=[1,2], rejected_source=127,
                mtch_bytes=24, mtdg_bytes=16, mtsn_bytes=64, snapshot_read_preserves_poll_count=True, attrs=6,
                scope='Linked ARM32 instructions in Unicorn. Platform probe and poll are modeled at their call boundaries.')
