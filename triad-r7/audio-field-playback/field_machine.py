"""Bounded, nominal Windows/HAL and digital peripheral model for the field SYS only."""
from collections import Counter
from hashlib import sha256
import struct

import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_BLOCK, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC, UC_ARM_REG_LR,
                               UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP)

from arm_audio_host import ArmAudio, ARG, COMMON, HEAP, RETURN, STACK, STUB, WATCH, WINDOWS_MMIO
from speaker_model import Amplifier, LEFT, REGIONS, RIGHT, Tegra

# Reject a different SYS or link map BEFORE creating an executable mapping. The older
# 0.1.0.0 ArmAudio constructor retains its own, entirely separate identity check.
FIELD_MAP = 'ef0164fc182f95382217f6844c22687f183ddb8c97ac3d111e18409d9e565671'
PINS = {
    'signed': ('69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d', FIELD_MAP),
    'control': ('23a7e2e286e152de054a95b70b67ea454c4497d6e7210f6691eafffd87c92acc', FIELD_MAP),
    'candidate': ('f2cdad6d897e9b78c3ba7151f429a148cadaba1fe3487a01587c1150e7a1fede',
                  '196d1ba4ea0d9c3fd0b00dc71ba07cea4aed812bd4c17f894c888e18d14acc58'),
}
MON_STACK = 0x05000000
# StopEngine is inlined into the field image's Quiesce; observe its enclosing entry.
FIELD_WATCH = (*(s for s in WATCH if s != 'StopEngine'), 'Quiesce', '?ProposeFormat@@',
               '?SetFormat@Stream@@', 'Monitor', 'MochaParkPair',
               'MochaAmpsCheck', 'MochaAmpsOff', 'Transferred')


def digest(data):
    return sha256(data).hexdigest()


class FieldAmp(Amplifier):
    """Keep the packet/RPC/slot model; add the normal field TFA status contract."""
    def __init__(self, revision, host):
        self.host = host
        self.gates = []  # Changes to enabled+unmuted, indexed by the NEXT serial frame.
        self.health_reads = 0
        super().__init__(revision)

    def reset(self):
        super().reset()
        self.reg.update({6: 0x6020, 9: 0x45})  # parked standby fixture, same as pinned_arm.Chips

    def write(self, reg, data):
        before = self.output
        assert reg not in (0x62, 0x80, 0x84), 'unexpected MTP write'
        if reg == 9 and int.from_bytes(data, 'big') & 0x18 and not self.reg[9] & 0x18:
            amps = self.host.hw.bus.amps.values()
            assert all(len(a.uploads) == 4 and a.reg[6] & 0xffa0 == 0x6020 for a in amps)
        super().write(reg, data)
        if self.output != before:
            if self.output:
                assert self.reg[6] & 0xff00 == 0x6000 and len(self.host.progress_samples) == 2
                assert all(a.reg[9] & 0x7d == 0x7c for a in self.host.hw.bus.amps.values())
            self.gates.append((len(self.host.hw.serial), self.output))

    def read(self, reg, length, serial_clock):
        if reg == 0x72 and self.reg[0x70] == 0 and self.reg[0x71] == 0x666:
            assert length == 3
            self.health_reads += 1
            return bytes(3)  # normal DSP heartbeat word (DSP instructions are not emulated)
        data = super().read(reg, length, serial_clock)
        if reg == 0 and serial_clock and self.reg[9] & 8 and not self.reg[9] & 1:
            # The field image also checks the switching state while the soft mute is set.
            data = (int.from_bytes(data, 'big') | 0x1000).to_bytes(2, 'big')
        return data


class FieldMachine(ArmAudio):
    """Field PE loader; reuse checked PortCls, MDL, DMA, ISR/DPC and packet-bus boundaries."""
    regions = REGIONS

    def __init__(self, label, image, linkmap):
        self.identities = (digest(image), digest(linkmap))
        if self.identities != PINS.get(label):
            raise ValueError('unexpected field SYS/MAP pair: ' + label + ' ' + str(self.identities))
        self._load_verified(image, linkmap)

    def _load_verified(self, image, linkmap):
        if not __debug__:
            raise RuntimeError('Run with assertions enabled; this model uses checked guest boundaries')
        self.symbols = {}
        for line in linkmap.decode('ascii').splitlines():
            cols = line.split()
            if len(cols) >= 3 and cols[0][:5] in ('0001:', '0002:', '0003:', '0005:') and len(cols[2]) == 8 and cols[2].isalnum():
                self.symbols[cols[1]] = int(cols[2], 16)
        self.uc = u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        u.reg_write(UC_ARM_REG_C1_C0_2, u.reg_read(UC_ARM_REG_C1_C0_2) | (0xf << 20))
        u.reg_write(UC_ARM_REG_FPEXC, 1 << 30)
        with pefile.PE(data=image) as pe:
            assert (pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic, pe.OPTIONAL_HEADER.Subsystem) == (0x1c4, 0x10b, 1)
            self.base = pe.OPTIONAL_HEADER.ImageBase
            end = self.base + pe.OPTIONAL_HEADER.SizeOfImage - 1
            u.mem_map(self.base, pe.OPTIONAL_HEADER.SizeOfImage)
            u.mem_write(self.base, pe.get_memory_mapped_image())
            self.entry = self.base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
            assert self.entry == (self.sym('GsDriverEntry') | 1)
            self.put(pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct.SecurityCookie, 0x15035a32)
            imports = [(e.address, e.name.decode('ascii')) for dll in pe.DIRECTORY_ENTRY_IMPORT for e in dll.imports]
        for p, size in ((STUB, 0x1000), (HEAP, 0x10000), (STACK, 0x10000), (COMMON, 0x10000), (MON_STACK, 0x10000)):
            u.mem_map(p, size)
        self.heap = HEAP
        self.stubs, self.pools, self.methods, self.ports = {}, {}, {}, {}
        self.mapped, self.open_mutex, self.locks = set(), set(), []
        self.bus_event, self.irq, self.notification = (self.alloc(32) for _ in range(3))
        self.resource_obj, self.fdo, self.pdo, self.irp = (self.alloc(128) for _ in range(4))
        self.adapter, self.ops, self.extension = self.alloc(16), self.alloc(32), self.alloc(512)
        self.put(self.fdo + 0x28, self.extension)
        self.put(self.adapter + 4, self.ops)
        self.dpc = self.isr = None
        self.queued = self.common = self.mdl = self.signals = self.irql = 0
        self.held_bus = self.bus_releases = self.irq_count = self.dpc_count = 0
        self.delays, self.hits = [], Counter()
        self.us = self.frame_remainder = 0
        self.progress_samples, self.stream_dispatches = [], []
        self.wake = self.thread = self.monitor_entry = self.monitor_arg = None
        self.sleep_until = self.monitor_context = self.monitor_return = None
        self.signaled = self.in_monitor = self.pending_join = False
        self.terminated = self.joined = self.thread_closed = False
        self.monitor_polls = 0
        self.hw = Tegra('success', self.dma_read)
        self.hw.bus.amps = {LEFT: FieldAmp(0x0180, self), RIGHT: FieldAmp(0x0280, self)}
        for idx, (_, size) in enumerate(self.regions):
            u.mmio_map(WINDOWS_MMIO + idx*0x1000, 0x1000, self.mmio_read, (idx, size), self.mmio_write, (idx, size))
        for address, name in imports:
            self.put(address, self.stub(name))
        for off, name in ((4, 'PutDmaAdapter'), (8, 'AllocateCommonBuffer'), (12, 'FreeCommonBuffer')):
            self.put(self.ops + off, self.stub(name))
        table = self.alloc(64)
        self.put(self.resource_obj, table)
        self.put(table + 0x24, self.stub('TranslatedList'))
        self.put(table + 0x28, self.stub('UntranslatedList'))
        self.port_table = self.alloc(32)
        self.put(self.port_table + 8, self.stub('PortRelease'))
        # Modeled PortCls Init, as in the 0.1 host: call the REAL miniport AddRef slot.
        self.put(self.port_table + 12, self.stub('PortInit', bytes.fromhex('10b5184603685b689847002010bd')))
        u.hook_add(UC_HOOK_CODE, self.external, begin=STUB, end=STUB + 0xeff)
        self.watch = {self.sym(name): name for name in FIELD_WATCH}
        u.hook_add(UC_HOOK_BLOCK, self.block, begin=self.base+0x1000, end=end)
        self.raw = self.resource_list(False, 'success')
        self.translated = self.resource_list(True, 'success')

    def block(self, u, address, size, unused):
        super().block(u, address, size, unused)
        if self.watch.get(address) == '?NewStream@Wave@@':
            wave, out, port, pin = (u.reg_read(r) for r in ARG)
            sp = u.reg_read(UC_ARM_REG_SP)
            capture, fmt = self.get(sp), self.get(sp+4)
            assert self.get(fmt) == 104, 'not the complete playback fixture'
            self.stream_dispatches.append(dict(wave_object=hex(wave), output_ptr=hex(out), port_stream=hex(port),
                pin=pin, capture=capture, format_pointer=hex(fmt), format_bytes=104,
                format_sha256=digest(bytes(u.mem_read(fmt, 104))), method_thumb=hex(address | 1)))

    def advance(self, microseconds):
        self.us += microseconds
        frames, self.frame_remainder = divmod(self.frame_remainder + microseconds*48000, 1000000)
        if frames:
            self.hw.clock(frames)

    def external(self, u, address, size, unused):
        name = self.stubs.get(address)
        a, b, c, d = (u.reg_read(r) for r in ARG)
        sp = u.reg_read(UC_ARM_REG_SP)
        result = 0
        if name == 'KeInitializeEvent':
            assert self.wake is None and (b, c) == (1, 0)
            self.wake = a
        elif name == 'PsCreateSystemThread':
            assert self.thread is None and b == 0x100000 and not d and not self.get(sp)
            self.monitor_entry, self.monitor_arg = self.get(sp+4), self.get(sp+8)
            assert self.monitor_entry == (self.sym('Monitor') | 1) and self.monitor_arg == self.isr[1]
            self.thread = self.alloc(8)
            self.put(a, self.thread)
        elif name == 'KeSetEvent' and a == self.wake:
            assert not (b or c)
            result, self.signaled = int(self.signaled), True
        elif name == 'KeWaitForSingleObject' and a == self.wake:
            assert self.in_monitor and not self.open_mutex and self.irql == 0
            timeout = self.get(sp)
            if timeout:
                assert struct.unpack('<q', u.mem_read(timeout, 8))[0] == -5000000
            if self.signaled:
                self.signaled = False
            else:
                self.sleep_until = self.us + 500000 if timeout else None
                self.monitor_return = u.reg_read(UC_ARM_REG_LR)
                u.emu_stop()
                return
        elif name == 'PsTerminateSystemThread':
            assert self.in_monitor and a == 0 and self.pending_join and not self.open_mutex
            self.terminated = True
            u.emu_stop()
            return
        elif name == 'ZwWaitForSingleObject':
            assert (a, b, c) == (self.thread, 0, 0) and self.signaled and not self.in_monitor
            self.pending_join = True
            self.caller_return = u.reg_read(UC_ARM_REG_LR)
            u.emu_stop()
            return
        elif name == 'ZwClose' and a == self.thread:
            assert self.joined and self.terminated and not self.thread_closed
            self.thread_closed = True
        elif name == 'KeStallExecutionProcessor':
            assert self.irql <= 3 and a <= 20
            self.advance(a)
        elif name == 'KeDelayExecutionThread':
            assert self.irql == 0
            interval, = struct.unpack('<q', u.mem_read(c, 8))
            assert interval < 0 and interval % 10000 == 0
            self.delays.append(-interval // 10000)
            self.advance(-interval // 10)
        elif name == 'KeQueryInterruptTimePrecise':
            # Nominal 10 MHz timebase. Residue comes solely from DMA bursts, NOT this timer.
            ticks = self.us * 10
            self.put(a, ticks, 8)
            u.reg_write(UC_ARM_REG_R1, ticks >> 32)
            result = ticks & 0xffffffff
            self.progress_samples.append((ticks, len(self.hw.apb_bytes)))
        else:
            return super().external(u, address, size, unused)
        u.reg_write(UC_ARM_REG_R0, result)

    def step_monitor(self):
        """Run the captured system-thread entry on a separate stack, only between foreground calls."""
        if not self.thread or self.terminated:
            return
        expired = self.sleep_until is not None and self.us >= self.sleep_until
        if self.monitor_context is not None and not (self.signaled or expired):
            return
        u = self.uc
        assert not self.open_mutex and not self.locks and self.irql == 0 and not self.in_monitor
        fg = u.context_save()
        try:
            self.in_monitor = True
            if self.monitor_context is None:
                target = self.monitor_entry
                u.reg_write(UC_ARM_REG_SP, MON_STACK + 0xf000)
                u.reg_write(UC_ARM_REG_LR, RETURN | 1)
                u.reg_write(UC_ARM_REG_R0, self.monitor_arg)
            else:
                u.context_restore(self.monitor_context)
                target = self.monitor_return
                timed_out = expired and not self.signaled
                self.signaled = False
                self.monitor_polls += int(timed_out)
                u.reg_write(UC_ARM_REG_R0, 0x102 if timed_out else 0)
            self.monitor_return = self.sleep_until = None
            u.emu_start(target | 1, RETURN, count=2000000)
            assert self.terminated or self.monitor_return, 'monitor did not block/terminate within budget'
            self.monitor_context = u.context_save()
        finally:
            self.in_monitor = False
            u.context_restore(fg)

    def call(self, target, *args):
        # As in ArmAudio.call, but allow exactly one WAIT for the real monitor thread
        # to exit at teardown. Do not dispatch an emulation call recursively from a hook.
        u = self.uc
        address = self.sym(target) if isinstance(target, str) else target
        sp = STACK + 0xf000
        for i, value in enumerate(args):
            if i < 4:
                u.reg_write(ARG[i], value)
            else:
                self.put(sp + 4*(i-4), value)
        u.reg_write(UC_ARM_REG_SP, sp)
        u.reg_write(UC_ARM_REG_LR, RETURN | 1)
        try:
            u.emu_start(address | 1, RETURN, count=4000000)
            if self.pending_join:
                self.step_monitor()
                assert self.terminated
                self.joined, self.pending_join = True, False
                u.reg_write(UC_ARM_REG_R0, 0)
                u.emu_start(self.caller_return | 1, RETURN, count=4000000)
            assert u.reg_read(UC_ARM_REG_PC) == RETURN, 'foreground instruction budget exhausted'
        except Exception as error:
            raise RuntimeError(f'field call {target!r} PC={u.reg_read(UC_ARM_REG_PC):#010x}') from error
        return u.reg_read(UC_ARM_REG_R0)
