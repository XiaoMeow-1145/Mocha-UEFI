"""Inspect a temporary, production-compiled passive-board ARM publisher object."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
FIELD = ROOT / 'build/windows-triad-r7/passive-board'
RECIPE = 'common/.main.o.cmd'
INSTALL = 'winprobe_install_acpi'
HEADER = 'winacpi_header'
OBJDUMP = '.deps/sysroot/usr/bin/arm-linux-gnueabihf-objdump'
FIELD_RECEIPT = '75a6526f40bf1ed444d1970897a2fd18807cd2131fc7430fa00392395e4da0fa'
TOUCH_HEADERS = ('mocha_touch_hw.h', 'mocha_touch_platform.h')
CALLER_SAVED = ('r0', 'r1', 'r2', 'r3', 'ip', 'lr')
# Use exactly the local field recipe. A fresh interpreter gives its cached compiler
# environment the private TMPDIR and keeps its imports out of the caller's process.
COMPILE = """from build_sd_diagnostic import compile_object
import sys
compile_object(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:])
"""


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def verified(path, digest):
    data = path.read_bytes()
    need(sha256(data).hexdigest() == digest, f'Field input differs: {path.name}')
    return data


def field_inputs():
    field = json.loads(verified(FIELD / 'verification.json', FIELD_RECEIPT))
    links = json.loads(verified(FIELD / 'link-inputs.json', field['link_inputs_sha256']))
    index, = links['changed_indices']
    linked = links['inputs'][index]
    need(linked == links['candidate_publisher'] == field['changed_link_input'] and
         linked['path'] == '$WORK/passive-acpi.o', 'Field publisher link record differs')
    pins = field['input_sha256']
    recipe = field['recipe_and_tool_sha256']
    paths = ('windows-desktop/build_sd_diagnostic.py', 'build/mocha15035-storage/objects/profile.h',
             'av-pe-r6/board/board_guard.h')
    digests = {p: pins[p] for p in paths}
    for p in ('build/mocha/.config', 'build/mocha/' + RECIPE, OBJDUMP,
              '.deps/sysroot/usr/bin/arm-linux-gnueabihf-gcc'):
        digests[p] = recipe[p]
    for p, digest in digests.items():
        verified(ROOT / p, digest)
    # Stage the same two headers as the field build, from their pinned originals.
    headers = {}
    for name in TOUCH_HEADERS:
        p = 'touch-platform/' + name
        digests[p] = field['touch_source_sha256'][name]
        headers[name] = verified(ROOT / p, digests[p])
    return field, index, linked, digests, headers


def check_source(field, publisher, dsdt, gpu):
    original = verified(FIELD / 'passive-acpi.c', field['generated_c_sha256']).decode('utf-8')
    literal = re.compile(r'static const u8 cpu_aml\[\] = \{([^{}]+)\};')
    match, = literal.finditer(original)
    prefix, suffix = original[:match.start(1)], original[match.end(1):]
    need(publisher.startswith(prefix) and publisher.endswith(suffix), 'Change outside cpu_aml initializer')
    body = publisher[len(prefix):-len(suffix)]
    number = r'(?:0[xX][0-9a-fA-F]+|[0-9]+)[uUlL]*'
    need(re.fullmatch(rf'\s*{number}(?:\s*,\s*{number})*\s*,?\s*', body),
         'Expected a literal byte list for cpu_aml')
    for table, signature in ((dsdt, b'DSDT'), (gpu, b'SSDT')):
        need(len(table) >= 36 and table[:4] == signature and
             struct.unpack_from('<I', table, 4)[0] == len(table) and sum(table) % 256 == 0,
             f'Invalid expected {signature.decode()} header, length or checksum')
    need(len(dsdt) in (647, 659), 'Expected the field or split DSDT size')
    need(gpu == verified(FIELD / 'gpu.aml', field['output_sha256']['gpu.aml']), 'GPU differs from field SSDT')
    original_dsdt = verified(FIELD / 'dsdt-1cpu.aml', field['output_sha256']['dsdt-1cpu.aml'])
    need(dsdt[8] == original_dsdt[8] and dsdt[10:36] == original_dsdt[10:36], 'Fixed DSDT header fields differ')
    if len(dsdt) == 647:
        need(dsdt == original_dsdt, 'Field DSDT control differs')


def run(args, cwd, env):
    proc = subprocess.run(args, cwd=cwd, env=env, text=True, capture_output=True, timeout=60)
    if proc.returncode:
        raise RuntimeError(f'{Path(args[0]).name} exited {proc.returncode}: {proc.stderr.strip()}')
    return proc.stdout


def section_bytes(image, listing, section):
    # GNU objdump -h columns: index, name, size, VMA, LMA, file offset, alignment.
    rows = (line.split() for line in listing.splitlines())
    (row,) = [row for row in rows if len(row) == 7 and row[0].isdigit() and row[1] == section]
    size, offset = int(row[2], 16), int(row[5], 16)
    need(int(row[3], 16) == 0 and 0 < size <= len(image) - offset, f'Invalid object section {section}')
    return image[offset:offset + size]


def check_symbol(listing, kind, name, section, size):
    # Each selected function/array owns a whole -ffunction/-fdata-sections section.
    pattern = rf'^00000000\s+[lg]\s+{kind}\s+{re.escape(section)}\s+{size:08x}\s+{name}$'
    need(len(re.findall(pattern, listing, re.M)) == 1, f'Wrong symbol extent for {name}')


def disassembly(text):
    instructions, relocs = {}, {}
    for line in text.splitlines():
        # -dr's branch label can name the wrong function in an unlinked object.
        # Take the callee from the relocation at that exact instruction instead.
        ins = re.fullmatch(r'\s*([\da-f]+):\s+[\da-f]{8}\s+(\S+)\s*(.*?)\s*', line.split('@')[0])
        if ins:
            instructions[int(ins[1], 16)] = (ins[2], ins[3])
        rel = re.fullmatch(r'\s*([\da-f]+):\s+(R_ARM_\w+)\s+(\S+)\s*', line)
        if rel:
            address = int(rel[1], 16)
            need(address not in relocs, 'Duplicate relocation in publisher routine')
            relocs[address] = (rel[2], rel[3])
    return instructions, relocs


def fill_calls(insns, relocs, code):
    # The pinned GCC inlines winacpi_fill. Trace only its straight-line code from
    # the AML setup through the GPU root store, with r4 the common table base.
    # Unknown opcodes in that span fail closed. Calls clobber AAPCS scratch regs.
    cpu_pool, = [pc for pc, rel in relocs.items() if rel == ('R_ARM_ABS32', '.rodata.cpu_aml')]
    load, = [pc for pc, (op, args) in insns.items() if op == 'ldr' and
             (m := re.fullmatch(r'r1, \[pc, #(\d+)\]', args)) and pc + 8 + int(m[1]) == cpu_pool]
    start = max(pc for pc, (op, _) in insns.items() if pc < load and op == 'bl')
    need(relocs.get(start) == ('R_ARM_CALL', 'memset'), 'Missing start of inline table fill')
    # The first allocation returns the ACPI reclaim page via [sp, #slot]. The
    # compiler reloads that same slot into r4 to clear the 4096-byte table page.
    alloc, _ = sorted(pc for pc, rel in relocs.items() if rel == ('R_ARM_CALL', 'efi_allocate_pages'))
    op, addr = insns[alloc - 4]
    slot = re.fullmatch(r'r3, sp, #(\d+)', addr)
    need(insns[alloc][0] == 'bl' and op == 'add' and slot and
         insns[alloc - 12] == ('mov', 'r1, #9'), 'Missing ACPI reclaim allocation')
    clear, = [pc for pc, rel in relocs.items() if alloc < pc < start and rel == ('R_ARM_CALL', 'memset') and
              insns[pc - 4] == ('mov', 'r0, r4') and insns[pc - 12] == ('mov', 'r2, #4096')]
    need(insns[clear][0] == 'bl' and insns[clear - 16] == ('ldr', f'r4, [sp, #{slot[1]}]') and
         all(not args.startswith('r4,') for pc, (_, args) in insns.items() if clear < pc <= start),
         'Table base register does not come from the allocated page')
    regs = {'r4': ('table', 0)}
    calls = []
    for pc in range(start + 4, len(code), 4):
        op, args = insns[pc]
        dst, _, src = args.partition(', ')
        if op in ('mov', 'movw'):
            regs[dst] = int(src[1:]) if src.startswith('#') else regs.get(src)
        elif op == 'add':
            base, imm = src.split(', #')
            value = regs.get(base)
            regs[dst] = ('table', value[1] + int(imm)) if isinstance(value, tuple) and value[0] == 'table' else None
        elif op == 'ldr':
            literal = re.fullmatch(r'\[pc, #(\d+)\]', src)
            if literal:
                pool = pc + 8 + int(literal[1])
                kind, section = relocs[pool]
                need(kind == 'R_ARM_ABS32' and insns[pool][0] == '.word', 'Invalid literal pool relocation')
                addend, = struct.unpack_from('<I', code, pool)
                regs[dst] = (section, addend, pool)
            else:
                need(re.fullmatch(r'\[sp, #\d+\]', src), 'Unexpected load in inline table fill')
                regs[dst] = None
        elif op == 'bl':
            kind, target = relocs[pc]
            need(kind == 'R_ARM_CALL' and target in ('memcpy', HEADER), 'Unexpected call in inline table fill')
            args_at_call = [regs.get(f'r{i}') for i in range(4)]
            calls.append((pc, target, args_at_call))
            for name in CALLER_SAVED:
                regs.pop(name, None)
            source = args_at_call[1]
            if target == 'memcpy' and isinstance(source, tuple) and source[0] == '.rodata.gpu_ssdt':
                store, operands = insns[pc + 4]
                entry = re.fullmatch(r'(\w+), \[r4, #(\d+)\]', operands)
                need(store == 'str' and entry and int(entry[2]) == 96 and regs.get('r4') == ('table', 0) and
                     regs.get(entry[1]) == args_at_call[0], 'GPU pointer does not reach RSDT entry 3')
                return calls, int(entry[2])
        elif op == 'mvn':
            need(src == '#0', 'Unexpected immediate in inline table fill')
            regs[dst] = 0xffffffff
        elif op in ('str', 'strb', 'strh', 'strd'):
            need(re.fullmatch(r'\[\w+(?:, #\d+)?\]', src), 'Unexpected writeback in inline table fill')
        else:
            raise ValueError(f'Unexpected {op} in inline table fill at {pc:#x}')
    raise ValueError('GPU pointer store missing from inline table fill')


def check_header(insns, relocs):
    # Track only the bits of the incoming length (r2) through this straight-line
    # helper. The actual field build writes a packed u32 as four byte stores.
    regs = {'r0': ('header', 0), 'r1': 'signature', 'r2': 0, 'r3': 'revision'}
    stores = {}
    checksum_call = None
    for pc in range(0, max(insns) + 4, 4):
        op, args = insns[pc]
        dst, _, src = args.partition(', ')
        if op == 'mov':
            regs[dst] = ('imm', int(src[1:])) if src.startswith('#') else regs.get(src)
        elif op == 'ubfx':
            base, shift, width = src.split(', ')
            need(regs.get(base) == 0 and width == '#8', 'Unexpected header length bit extraction')
            regs[dst] = int(shift[1:])
        elif op == 'lsr':
            base, shift = src.split(', ')
            need(regs.get(base) == 0, 'Unexpected header length shift')
            regs[dst] = int(shift[1:])
        elif op == 'strb':
            m = re.fullmatch(r'\[(\w+), #(\d+)\]', src)
            need(m and regs.get(m[1]) == ('header', 0), 'Unexpected destination in header writer')
            offset = int(m[2])
            need(offset not in stores, 'Duplicate header byte store')
            stores[offset] = regs.get(dst)
        elif op == 'bl':
            kind, target = relocs[pc]
            need(kind == 'R_ARM_CALL' and target in ('memcpy', 'table_compute_checksum'), 'Unexpected header call')
            if target == 'memcpy':
                dest, count = regs.get('r0'), regs.get('r2')
                need(isinstance(dest, tuple) and dest[0] == 'header' and isinstance(count, tuple) and
                     count[0] == 'imm' and (dest[1], count[1]) in ((0, 4), (10, 6), (16, 8), (28, 4)),
                     'Header string copy overlaps another field')
                if dest[1] == 0:
                    need(regs.get('r1') == 'signature' and 0 not in stores, 'Wrong signature copy')
                    stores[0] = 'signature'
            if target == 'table_compute_checksum':
                need(checksum_call is None and regs.get('r0') == ('header', 0) and regs.get('r1') == 0,
                     'Checksum does not cover the supplied header and length')
                need([stores.get(i) for i in (0, 4, 5, 6, 7, 8)] == ['signature', 0, 8, 16, 24, 'revision'],
                     'Incorrect header fields before checksum')
                checksum_call = pc
            for name in CALLER_SAVED:
                regs.pop(name, None)
            if target == 'table_compute_checksum':
                regs['r0'] = 'checksum'
        elif op == 'add':
            base, offset = src.split(', #')
            need(regs.get(base) == ('header', 0), 'Wrong header string destination')
            regs[dst] = ('header', int(offset))
        elif op == 'ldr':
            regs.pop(dst, None)
        elif op == 'push' and pc == 0:
            continue
        elif op == 'pop' and args.endswith('pc}'):
            break
        else:
            raise ValueError(f'Unexpected {op} in header writer at {pc:#x}')
    need(checksum_call is not None and stores.get(9) == 'checksum', 'Incorrect header checksum store')
    return checksum_call


def inspect_object(obj, dsdt, gpu, env):
    image = obj.read_bytes()
    need(image[:7] == b'\x7fELF\x01\x01\x01' and struct.unpack_from('<HH', image, 16) == (1, 40),
         'Expected a relocatable little-endian ARM ELF32 object')

    def dump(*options):
        return run([ROOT / OBJDUMP, *options, obj.name], obj.parent, env)

    listing = dump('-ht')
    copies = {}
    for symbol, data in (('cpu_aml', dsdt[36:]), ('gpu_ssdt', gpu)):
        section = '.rodata.' + symbol
        check_symbol(listing, 'O', symbol, section, len(data))
        actual = section_bytes(image, listing, section)
        need(actual == data, f'Wrong bytes in {section}')
        copies[symbol] = dict(section=section, sha256=sha256(actual).hexdigest())

    def routine(name):
        section = '.text.' + name
        code = section_bytes(image, listing, section)
        check_symbol(listing, 'F', name, section, len(code))
        return (*disassembly(dump('-dr', '-j', section)), code)

    insns, relocs, code = routine(INSTALL)
    calls, gpu_slot = fill_calls(insns, relocs, code)
    for name, expected in (('cpu_aml', dsdt[36:]), ('gpu_ssdt', gpu)):
        (pc, args), = [(pc, args) for pc, target, args in calls if target == 'memcpy' and
                       isinstance(args[1], tuple) and args[1][0] == copies[name]['section']]
        dest, (_, addend, pool), length, _ = args
        need(dest[0] == 'table' and addend == 0 and length == len(expected), f'Wrong {name} memcpy arguments')
        copies[name].update(destination_offset=dest[1], length=length, literal_pool_offset=pool, call_offset=pc)

    strings = '.rodata.' + INSTALL + '.str1.1'
    data = section_bytes(image, listing, strings)
    candidates = [(pc, args) for pc, target, args in calls if target == HEADER and args[1][0] == strings and
                  data[args[1][1]:args[1][1] + 5] == b'DSDT\0']
    need(len(candidates) == 1, 'Expected one winacpi_header call using the DSDT signature literal')
    pc, (dest, (_, _, pool), length, revision) = candidates[0]
    need(dest[0] == 'table' and dest[1] + 36 == copies['cpu_aml']['destination_offset'] and
         length == len(dsdt) and revision == dsdt[8], 'Wrong DSDT header arguments')
    next_table = (dest[1] + length + 15) & ~15
    need(copies['gpu_ssdt']['destination_offset'] == next_table,
         'GPU copy destination is not the next 16-byte aligned table')
    hdr_insns, hdr_relocs, _ = routine(HEADER)
    header = dict(destination_offset=dest[1], length=length, revision=revision, call_offset=pc,
                  signature_literal_pool_offset=pool, length_store_offsets=[4, 5, 6, 7],
                  checksum_call_offset=check_header(hdr_insns, hdr_relocs))
    return dict(format='ELF32 little-endian ARM relocatable', object_bytes=len(image),
                object_sha256=sha256(image).hexdigest(), copy_routine=INSTALL, header_routine=HEADER,
                copies=copies, dsdt_header=header, gpu_rsdt_entry_offset=gpu_slot)


def check_object(work: Path, publisher: str, expected_dsdt: bytes, expected_gpu: bytes) -> dict:
    """Compile one passive publisher, check its ARM object, and return JSON evidence.

    work may be an existing scratch directory or a new leaf. All temporary products
    are removed on return or exception. Offsets in the result refer to the table
    allocation or to the named routine's ELF section, in bytes. The expected full
    DSDT identifies the caller's table. The object carries its body and builds its
    header at runtime. This checks the signature, length, revision and checksum
    arguments and stores. A mismatch or missing build dependency raises.
    """
    field, index, linked, pins, headers = field_inputs()
    check_source(field, publisher, expected_dsdt, expected_gpu)
    work = work.resolve()
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='publisher-', dir=work) as tmp:
        scratch = Path(tmp)
        source, obj = scratch / 'passive-acpi.c', scratch / 'passive-acpi.o'
        source.write_text(publisher, encoding='utf-8')
        lib = ROOT / '.deps/sysroot/usr/lib'
        env = dict(os.environ, TMPDIR=tmp, LC_ALL='C', LD_LIBRARY_PATH=f'{lib}/x86_64-linux-gnu:{lib}')
        include = scratch / 'src/lib/efi_loader'
        include.mkdir(parents=True)
        for name, data in headers.items():
            (include / name).write_bytes(data)
        flags = ('-I' + str(ROOT / 'av-pe-r6/board'), '-I' + str(include), '-Werror')
        run([sys.executable, '-B', '-c', COMPILE, RECIPE, source, obj, *flags], ROOT / 'windows-desktop', env)
        result = inspect_object(obj, expected_dsdt, expected_gpu, env)
    matched = (result['object_bytes'], result['object_sha256']) == (linked['bytes'], linked['sha256'])
    need(matched == (len(expected_dsdt) == 647), 'Rebuilt field link input does not match the expected control')
    result.update(publisher_sha256=sha256(publisher.encode('utf-8')).hexdigest(),
                  dsdt_sha256=sha256(expected_dsdt).hexdigest(), recipe=RECIPE, build_input_sha256=pins,
                  field_link_input=dict(index=index, **linked), matches_field_link_input=matched)
    return result
