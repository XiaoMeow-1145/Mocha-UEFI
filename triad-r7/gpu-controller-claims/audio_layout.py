"""Replay just the field audio driver's MapResources, not board or device startup."""
import hashlib
import struct

from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
                               UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_SP)

SYS_SHA = '69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d'
REPLAY_SHA = '3e154a2bc55521819914ad63043a623ca46087e5ae213c798f014cf0f85c096d'
ENTRY, CALLER, TABLE, IAT = 0x2d54, 0x32ce, 0x6610, 0x6074
MAP_CALL, RAW_SHORT, CONFIG_ERROR = 0x2e1e, 0x2df0, 0x2e58
REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
# All guest-writable data lives here. Neither the translated addresses nor the
# returned region tags are backed by guest memory, let alone physical memory.
BOARD, RAW, TRANSLATED, STACK_TOP = 0x1000000, 0x1001000, 0x1002000, 0x1004000
TRANSLATION, TAG = 0x20000000, 0x30000000


def _case(image, table, car_pieces, *, reordered, accepted):
    ranges = car_pieces + table[1:]
    slots = {base: i for i, (base, _) in enumerate(table)}
    translations = {base: TRANSLATION + i * 0x1000 for base, i in slots.items()}
    car, car_bytes = table[0]
    translations[car + 0x298] = translations[car] + 0x298
    order = list(reversed(ranges)) if reordered else ranges

    def resource_list(translated):
        # ARM32 CM_RESOURCE_LIST: one internal bus; one v1 partial list; 16-byte descriptors.
        mem = [struct.pack('<BBHQI', 3, 1, 0, translations[b] if translated else b, n) for b, n in order]
        # An ordinary level-sensitive, device-exclusive line descriptor. No IRQ is delivered.
        irq = struct.pack('<BBHIII', 2, 1, 0, 5 if translated else 136, 136, 1)
        descriptors = [irq, *mem] if reordered else [*mem, irq]
        return struct.pack('<IIIHHI', 1, 0, 0, 1, 1, len(descriptors)) + b''.join(descriptors)

    u = image.machine()
    u.mem_map(BOARD, STACK_TOP - BOARD, UC_PROT_READ | UC_PROT_WRITE)
    u.mem_write(RAW, resource_list(False))
    u.mem_write(TRANSLATED, resource_list(True))
    for reg, value in zip(REGS, (BOARD, RAW, TRANSLATED)):
        u.reg_write(reg, value)
    u.reg_write(UC_ARM_REG_SP, STACK_TOP)
    u.reg_write(UC_ARM_REG_LR, image.base | 1)  # stop at return, never run the caller

    expected_calls = [(translations[b], n) for b, n in order] if accepted else []
    tag_for = {translations[b]: TAG + 0x1000 * i for b, i in slots.items()}
    calls = []
    last = rejection = None
    import_word, = image.words(image.base + IAT, 1)

    def step(cpu, address, size, _):
        nonlocal last, rejection
        rva = address - image.base
        if rva == CONFIG_ERROR:
            rejection = last
        if rva == MAP_CALL:
            # Model only this BLX to the linked MmMapIoSpace IAT. No PE patch or host mapping.
            lo, hi, n, cache = (cpu.reg_read(reg) for reg in REGS)
            if (cpu.reg_read(UC_ARM_REG_R4) != import_word or hi != 0 or cache != 0 or
                    len(calls) >= len(expected_calls) or (lo, n) != expected_calls[len(calls)]):
                raise ValueError('unexpected modeled MmMapIoSpace request')
            calls.append((lo, n))
            resume = (address + size) | 1
            cpu.reg_write(UC_ARM_REG_R0, tag_for[lo])
            cpu.reg_write(UC_ARM_REG_LR, resume)
            cpu.reg_write(UC_ARM_REG_PC, resume)
        last = rva

    u.hook_add(UC_HOOK_CODE, step, begin=image.base + ENTRY, end=image.base + 0x2e5a)
    u.emu_start((image.base + ENTRY) | 1, image.base, count=20000)
    status = u.reg_read(UC_ARM_REG_R0)
    stored = struct.unpack('<13I', u.mem_read(BOARD, 13 * 4))
    car_mapped, = struct.unpack('<I', u.mem_read(BOARD + 0xe0, 4))
    want_tags = tuple(tag_for[translations[b]] for b, _ in table) if accepted else (0,) * 13
    if (u.reg_read(UC_ARM_REG_PC) != image.base or calls != expected_calls or stored != want_tags or
            car_mapped != (car_bytes if accepted else 0) or status != (0 if accepted else 0xc0000182) or
            rejection != (None if accepted else RAW_SHORT)):
        raise ValueError('field audio resource layout regression')
    return {'car_raw_base_length': [[hex(b), hex(n)] for b, n in car_pieces],
            'memory_descriptors': len(ranges), 'ntstatus': f'0x{status:08x}', 'modeled_map_calls': len(calls),
            'car_mapped_bytes': car_mapped, 'reject_branch_rva': hex(rejection) if rejection is not None else None}


def measure(raw: bytes, audio_ranges) -> dict:
    """Compare the field layout to two valid ACPI proposals using only this one signed image."""
    if hashlib.sha256(raw).hexdigest() != SYS_SHA:
        raise ValueError('expected signed field MochaAud.sys')
    # Reuse the pinned PE section/CPU helper without opening its separate release archive.
    from field import TRIAD, load
    replay = load('claim_audio_replay', TRIAD / 'audio-contract/replay.py', REPLAY_SHA)
    image = replay.DriverImage(raw)
    try:
        def instruction(rva, data):
            pos = image.checked_rva(image.base + rva, len(data), executable=True)
            return image.image[pos:pos + len(data)] == data

        imports = [s.address for dll in image.pe.DIRECTORY_ENTRY_IMPORT if dll.dll.lower() == b'ntoskrnl.exe'
                   for s in dll.imports if s.name == b'MmMapIoSpace']
        if (not instruction(CALLER, bytes.fromhex('fff741fd')) or  # Thumb BL 0x2d54
                not instruction(MAP_CALL, bytes.fromhex('a047')) or  # BLX r4
                image.words(image.base + 0x2e68, 2) != (image.base + TABLE, image.base + IAT) or
                imports != [image.base + IAT]):
            raise ValueError('field audio caller, resource table or map import changed')
        words = image.words(image.base + TABLE, 26)
        table = list(zip(words[::2], words[1::2]))
        field = [(int(b, 16), int(n, 16)) for b, n in audio_ranges]
        if field != table or field[0] != (0x60006000, 0x500):
            raise ValueError('field ACPI apertures differ from the signed audio table')
        car, n = field[0]
        before = [(car, 0x280)]
        split = [*before, (car + 0x298, n - 0x298)]
        cases = {name: _case(image, field, pieces, reordered=reordered, accepted=accepted)
                 for name, pieces, reordered, accepted in (
                     ('field', field[:1], False, True), ('field_reordered', field[:1], True, True),
                     ('short_car', before, False, False), ('split_car', split, False, False))}
        return {'scope': 'Offline ARM32 MapResources only; modeled mapping calls and IRQ descriptor, no device I/O.',
                'sys_sha256': SYS_SHA, 'map_resources_rva': hex(ENTRY), 'board_open_call_rva': hex(CALLER),
                'car_required_bytes': n, 'gpu_excluded_offsets_half_open': ['0x280', '0x298'],
                'raw_irq_vector': 136, 'cases': cases,
                'acpi_only_split_compatible': cases['split_car']['ntstatus'] == '0x00000000'}
    finally:
        image.pe.close()
