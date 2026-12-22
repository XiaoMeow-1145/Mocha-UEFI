"""Replay the stock ARMNT 15035 HAL's MADT counting and row-filling routine.

consume(hal_bytes, madt_bytes) returns the two R0 status values, the two count
words, and the post-fill 0x38-byte internal records, not a Windows CPU count.
Inputs are the exact on-disk PE and an ordinary, checksummed revision-3 APIC
with 1..4 76-byte GICCs, one 24-byte GICD v2, and enabled BSP interface 0.
Only the board's 32-bit, v1 parking configuration is in scope. Disabled GICCs
may have no parking address. No device, physical mailbox, or guest is opened.

RVA 0xcaf0 takes (MADT*, pass) immediately after the caller's APIC lookup at
0xcaa2..0xcab2. Both complete table walks (including skips and any final BSP
reordering) run as Thumb instructions from the PE. The init caller uses pass
0 at 0x354ea..0x354ee and pass 1 at 0x35648..0x3564c. We supply its zeroed
row-table storage, not its full init sequence: the caller may replace the
first-pass descriptor count with platform capacity at 0x354fe..0x3550a and
allocates and clears a table with this capacity at 0x35528..0x35544. Here the
fixture capacity is exactly the observed first-pass count. The wrapper's
post-fill row-zero flags at 0xcad6/0xcad8 are *not* part of the result.

The legacy GIC branch (mode 1), BSP interface 0, and a ready private boot
allocator are supplied caller state. The feature-check, allocator and page
mapper themselves execute unmodified. Mapping uses the HAL image's initial
VA cursor and synthetic empty PTEs. The mapper updates its cursor and PTEs;
the fixture never translates or accesses a parking page. No HAL startup, AML
discovery, AP execution, physical CPU presence, or Windows scheduling is measured.
"""
import hashlib
import struct

import pefile
import unicorn as uc
from unicorn import arm_const as arm

HAL_SHA256 = '0fc1a42f95f632c7e9c03a662945bdfcdce02adf7135ebdcf42c4280321dacbc'
BASE, PAGE, ROW, MAX_CPUS = 0x80010000, 4096, 0x38, 4
MADT, TABLE, STACK, RETURN = 0x40000000, 0x41000000, 0x42000000, 0x43000000
POOL, KPCR = 0x44000000, 0x45000000
ENTRY = 0xcaf0
ROW_PTR, ENABLED, DESCRIPTORS = 0x265b0, 0x265c0, 0x265c4
GIC_MODE, BSP_ID = 0x26308, 0x26550
BOOT_CONTEXT, FREE_CURSOR, FREE_BYTES = 0x265f0, 0x265f4, 0x265f8
MAP_CURSOR, MAP_END = 0x25508, 0x27204
RW, RX = uc.UC_PROT_READ | uc.UC_PROT_WRITE, uc.UC_PROT_READ | uc.UC_PROT_EXEC


def _need(ok, message):
    if not ok:
        raise ValueError(message)


def _u32(b, off):
    return struct.unpack_from('<I', b, off)[0]


def _u64(b, off):
    return struct.unpack_from('<Q', b, off)[0]


def _pa(value):
    return 0 < value <= 0xffffffff and value % PAGE == 0


def _validate(m):
    """Admission only. No decoded row or count from here enters the emulator."""
    _need(44 <= len(m) <= 44 + MAX_CPUS * 76 + 24 and m[:4] == b'APIC' and
          _u32(m, 4) == len(m) and m[8] == 3 and not sum(m) % 256 and
          m[36:44] == bytes(8), 'expected a board-form revision-3 MADT')
    interfaces, uids, mpidrs, pages = set(), set(), set(), set()
    distributors, bsp, off = 0, False, 44
    while off < len(m):
        _need(off + 2 <= len(m), 'missing MADT descriptor header')
        kind, size = m[off:off + 2]
        _need((kind, size) in ((11, 76), (12, 24)) and off + size <= len(m),
              'expected a complete 76-byte GICC or 24-byte GICD')
        d = m[off:off + size]
        _need(d[2:4] == bytes(2), 'reserved descriptor bytes')
        if kind == 12:
            _need(_pa(_u64(d, 8)) and _u32(d, 16) == 0 and d[20:] == b'\x02\0\0\0',
                  'expected a 32-bit GICD v2')
            distributors += 1
        else:
            iface, uid, flags, protocol = struct.unpack_from('<4I', d, 4)
            parked, base, mpidr = _u64(d, 24), _u64(d, 32), _u64(d, 68)
            _need(flags in (0, 1, 2, 3) and _pa(base) and not any(d[40:68]) and
                  mpidr <= 0xffffff, 'expected a conventional ARM32 GICC')
            _need(protocol == 1 and _pa(parked) or not flags & 1 and
                  protocol in (0, 1) and parked == 0, 'expected an ordinary v1 parking page')
            _need(iface not in interfaces and uid not in uids and mpidr not in mpidrs and
                  (not parked or parked not in pages), 'duplicate GICC identity or parking page')
            interfaces.add(iface)
            uids.add(uid)
            mpidrs.add(mpidr)
            pages.add(parked)
            bsp |= iface == 0 and bool(flags & 1)
        off += size
    _need(1 <= len(interfaces) <= MAX_CPUS and distributors == 1 and bsp,
          'expected one GICD and one to four GICCs including enabled BSP interface 0')


def _pte(va):
    # Address of the private ARM32 PTE word read/written by 0xea36 and 0xea86.
    return 0xc0000000 + ((va >> 10) & 0x3ffffc)


def consume(hal_bytes: bytes, madt_bytes: bytes) -> dict:
    """Return count_status/fill_status, descriptor_count/enabled_count, and rows.

    All counts/fields/statuses are integers. table_hex is *all* descriptor_count
    slots in post-fill memory, including any unused zero slots; each populated
    row has its exact row_hex. Recording offsets are relative to the input MADT
    and reflect execution, not Python table iteration. See module boundaries.
    """
    _need(hashlib.sha256(hal_bytes).hexdigest() == HAL_SHA256, 'wrong 15035 ARMNT HAL')
    madt = bytes(madt_bytes)
    _validate(madt)
    with pefile.PE(data=hal_bytes, fast_load=True) as pe:
        _need((pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic, pe.OPTIONAL_HEADER.ImageBase)
              == (0x1c4, 0x10b, BASE), 'wrong ARMNT image layout')
        image = pe.get_memory_mapped_image()
    u = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    u.mem_map(BASE, (len(image) + PAGE - 1) & -PAGE, RX)
    u.mem_write(BASE, image)
    u.mem_protect(BASE + 0x25000, 3 * PAGE, RW)  # PE .data; code stays read-only
    for addr, access in ((MADT, uc.UC_PROT_READ), (TABLE, RW), (STACK, RW),
                         (RETURN, RX), (POOL, RW), (KPCR, RW)):
        u.mem_map(addr, PAGE, access)
    u.mem_write(MADT, madt)

    def word(addr):
        return _u32(u.mem_read(addr, 4), 0)

    def put(rva, value):
        u.mem_write(BASE + rva, struct.pack('<I', value))

    u.reg_write(arm.UC_ARM_REG_CPSR, 0x1d3)
    u.reg_write(arm.UC_ARM_REG_FPEXC, 1 << 30)
    u.cpr_write(15, 0, 13, 0, 4, 0, False, KPCR)  # TPIDRPRW; +0x594 is zero
    put(BOOT_CONTEXT, KPCR + 0x800)
    put(FREE_CURSOR, POOL)
    put(FREE_BYTES, PAGE)
    put(GIC_MODE, 1)  # value set by the legacy path at 0x8cac..0x8cb0
    _need(word(BASE + BSP_ID) == word(BASE + ENABLED) == word(BASE + DESCRIPTORS) == 0,
          'unexpected initial BSP or counts')
    window = word(BASE + MAP_CURSOR)
    _need(window == 0xffc00000, 'unexpected image mapping window')
    put(MAP_END, window + MAX_CPUS * PAGE)
    u.mem_map(_pte(window) & -PAGE, PAGE, RW)

    # Observations at actual record reads and the enabled row's identifier store.
    # Hooks never change registers, instructions, memory, or return addresses.
    count_offsets, fill_offsets, stored = [], [], []

    def visit(machine, pc, size, _):
        if pc == BASE + 0xcb5e:
            count_offsets.append(machine.reg_read(arm.UC_ARM_REG_R0) - MADT)
        elif pc == BASE + 0xcc20:
            fill_offsets.append(machine.reg_read(arm.UC_ARM_REG_R4) - MADT)
        else:
            stored.append((machine.reg_read(arm.UC_ARM_REG_R4) - MADT,
                           machine.reg_read(arm.UC_ARM_REG_R5)))

    for rva in (0xcb5e, 0xcc20, 0xcc66):
        u.hook_add(uc.UC_HOOK_CODE, visit, begin=BASE + rva, end=BASE + rva)

    def run(pass_number):
        u.reg_write(arm.UC_ARM_REG_R0, MADT)
        u.reg_write(arm.UC_ARM_REG_R1, pass_number)
        u.reg_write(arm.UC_ARM_REG_SP, STACK + PAGE - 16)
        u.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        u.emu_start(BASE + ENTRY + 1, RETURN, count=25000)
        _need(u.reg_read(arm.UC_ARM_REG_PC) == RETURN, 'HAL did not return')
        return u.reg_read(arm.UC_ARM_REG_R0)

    count_status = run(0)
    desc, enabled = word(BASE + DESCRIPTORS), word(BASE + ENABLED)
    _need(count_status == 0 and 1 <= enabled <= desc <= MAX_CPUS and
          len(count_offsets) == desc, 'unexpected HAL count pass')
    # Caller-provided zeroed storage; guard bytes are outside its logical end.
    put(ROW_PTR, TABLE)
    guard = bytes([0xa5]) * (PAGE - desc * ROW)
    u.mem_write(TABLE + desc * ROW, guard)
    fill_status = run(1)
    _need(fill_status == 0 and count_offsets == fill_offsets and len(stored) == enabled and
          all(addr == TABLE + i * ROW for i, (_, addr) in enumerate(stored)),
          'unexpected HAL fill pass')
    _need(word(BASE + ROW_PTR) == TABLE and word(BASE + ENABLED) == enabled and
          word(BASE + DESCRIPTORS) == desc and u.mem_read(TABLE + desc * ROW, len(guard)) == guard,
          'unexpected post-fill table bounds or counts')

    table = bytes(u.mem_read(TABLE, desc * ROW))
    _need(not any(table[enabled * ROW:]), 'nonzero unused HAL slot')
    rows = []
    for i in range(enabled):
        row = table[i * ROW:(i + 1) * ROW]
        va, pa = _u32(row, 0x20), _u64(row, 0x18)
        _need(window <= va < window + MAX_CPUS * PAGE and va % PAGE == 0 and
              word(_pte(va)) & 0xfffff000 == pa, 'fixture mapping and row disagree')
        rows.append(dict(interface=_u32(row, 0), uid=_u32(row, 4), lookup_id=_u32(row, 8),
                         parked_address=pa, mapped_va=va, performance_gsiv=_u32(row, 0x24),
                         mpidr_present=row[0x29], mpidr=_u64(row, 0x30), row_hex=row.hex()))
    return dict(count_status=count_status, fill_status=fill_status, descriptor_count=desc,
                enabled_count=enabled, row_stride=ROW, table_hex=table.hex(), rows=rows,
                count_gicc_offsets=count_offsets, fill_gicc_offsets=fill_offsets,
                populated_gicc_offsets=[off for off, _ in stored])
