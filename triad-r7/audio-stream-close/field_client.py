"""Replay the December 9 ARM play_sequence against a caller-supplied WASAPI transport."""
from collections import Counter
from hashlib import sha256
import struct
from uuid import UUID


CHECKER_SHA256 = '4a4b72865b7a7642f1ea80cbdb5b0c1ff2012e0a35bd46dbb1552774cf7a98f5'
FRAMES = 59_520
IIDS = {name: UUID(text).bytes_le for name, text in (
    ('client', '1cb9ad4c-dbfa-4c32-b178-c2f568a703b2'),
    ('render', 'f294acfc-3146-4483-a7bf-addca7c260e2'),
    ('clock', 'cd63314f-3fba-4a1b-812c-ef96358728e7'),
)}


def run_client(replay, backend, mix: bytes, *, fault=None) -> dict:
    """Run play_sequence(&ctx) on the checked field image. mix is the 40-byte KS tail.

    backend supplies initialize(), capacity (frames), padding(), write(bytes), start(),
    step(ms), ticks_ms(), position() (UINT64 frames), and stop(). Each write is one
    actual ReleaseBuffer. The replay supplies the already-bound endpoint and COM interfaces.
    fault optionally supplies (label, one-based occurrence, failed HRESULT).
    The returned status and log belong to this host invocation of play_sequence.
    """
    need = replay.check
    symbols = replay.R['symbol_rva']
    need(sha256(replay.image).hexdigest() == CHECKER_SHA256 and
         replay.PE.FILE_HEADER.Machine == 0x01c4 and
         (symbols['play_sequence'], symbols['queue']) == (0x2374, 0x2800), 'Wrong field checker')
    need(isinstance(mix, bytes) and len(mix) == 40, 'Expected 40 WAVEFORMATEXTENSIBLE bytes')
    m = replay.Model()
    data = replay.DATA
    ctx, fmt = data + 0x1000, data + 0x1400
    objects = {name: data + i * 0x100 for i, name in enumerate(('endpoint', 'client', 'render', 'clock'))}
    for obj in objects.values():
        m.p32(obj, obj + 0x20)  # separate vtables, unused slots remain null
    m.p32(ctx + 0x194, objects['endpoint'])  # struct spk::endpoint on ARM32
    m.u.mem_write(fmt, mix)
    align = struct.unpack_from('<H', mix, 12)[0]
    guard = b'\xa5' * 8
    base = data + 0x40000
    buf = base + len(guard)
    rw = replay.UC_PROT_READ | replay.UC_PROT_WRITE
    m.u.mem_map(base, (FRAMES * 8 + 2 * len(guard) + 4095) // 4096 * 4096, rw)

    counts = Counter()
    owned = []
    releases = Counter()
    log = []
    clock_positions, padding_frames, release_frames = [], [], []
    pcm = sha256()
    capacity = None
    initialized = started = stopped = False
    submitted = 0
    sample_bytes = None
    queue_args = ()
    outstanding = 0
    stop_attempted = False
    fault_seen = False
    if fault is not None:
        need(len(fault) == 3 and fault[1] > 0 and 0x80000000 <= fault[2] <= 0xffffffff,
             'Expected a failed HRESULT at a specific call')

    def out(ptr, value, width=4):
        need(replay.STACK <= ptr <= replay.STACK + 0x8000 - width and ptr % width == 0,
             'Invalid ARM stack output pointer')
        need(isinstance(value, int) and 0 <= value < 1 << (8 * width), 'Invalid unsigned output value')
        m.u.mem_write(ptr, value.to_bytes(width, 'little'))

    def action(callback, *args):
        need(callback(*args) is None, 'Expected a void transport operation')

    def bind(interface, slot, method, callback):
        name = interface + '.' + method
        def dispatch(args):
            need(args[0] == objects[interface] and (interface == 'endpoint' or interface in owned),
                 'Invalid this pointer or released interface at ' + name)
            need(m.u.reg_read(replay.arm.UC_ARM_REG_SP) % 8 == 0, 'Unaligned ARM stack at ' + name)
            nonlocal outstanding, queue_args, stop_attempted, fault_seen
            counts[name] += 1
            if name == 'client.Stop':
                need(started and not stop_attempted and not outstanding, 'Stop outside running stream')
                stop_attempted = True
            if fault is not None and (name, counts[name]) == fault[:2]:
                need(method != 'Release', 'IUnknown::Release does not return HRESULT')
                fault_seen = True
                if name == 'render.ReleaseBuffer':
                    # The model discards the reservation without committing any frames.
                    need(outstanding and args[1] == outstanding and args[2] == 0, 'Invalid failed ReleaseBuffer')
                    outstanding, queue_args = 0, ()
                return fault[2]
            return callback(args)
        m.p32(m.u32(objects[interface]) + 4 * slot, m.stub(name, dispatch))

    def acquire(name, ptr):
        need(name not in owned and m.u32(ptr) == 0, 'Invalid acquisition of ' + name)
        out(ptr, fmt if name == 'format' else objects[name])
        owned.append(name)

    def release(name):
        need(owned and owned[-1] == name and not outstanding and (not started or stop_attempted),
             'Unexpected release order or live stream at ' + name)
        owned.pop()
        releases[name] += 1
        return 0

    def activate(a):
        need(bytes(m.u.mem_read(a[1], 16)) == IIDS['client'] and a[2:4] == [1, 0],
             'IMMDevice::Activate expected IID_IAudioClient, CLSCTX_INPROC_SERVER, NULL')
        acquire('client', a[4])

    def initialize(a):
        nonlocal initialized
        # ARM32 AAPCS leaves r3 unused to align the two 64-bit REFERENCE_TIMEs.
        sp = m.u.reg_read(replay.arm.UC_ARM_REG_SP)
        duration, period, format_ptr, session = struct.unpack('<QQII', m.u.mem_read(sp, 24))
        need(not initialized and 'format' in owned and a[1:3] == [0, 0x80000] and
             (duration, period, format_ptr, session) == (2_500_000, 0, fmt, 0) and
             bytes(m.u.mem_read(fmt, len(mix))) == mix, 'Invalid shared NOPERSIST Initialize arguments')
        action(backend.initialize)
        initialized = True

    def get_capacity(a):
        nonlocal capacity
        need(initialized and capacity is None, 'Unexpected GetBufferSize')
        capacity = backend.capacity
        out(a[1], capacity)  # The checker itself rejects zero or more than 96,000 frames.

    def service(a):
        iid = bytes(m.u.mem_read(a[1], 16))
        need(initialized and capacity is not None and iid in (IIDS['render'], IIDS['clock']),
             'Unexpected IAudioClient::GetService IID or state')
        acquire('render' if iid == IIDS['render'] else 'clock', a[2])

    def observe_queue(cpu, address, size, user_data):
        nonlocal queue_args
        queue_args = tuple(cpu.reg_read(reg) for reg in replay.REGS)
    queue_pc = replay.BASE + symbols['queue']
    m.u.hook_add(replay.UC_HOOK_CODE, observe_queue, begin=queue_pc, end=queue_pc)

    def get_buffer(a):
        nonlocal outstanding, sample_bytes
        writer, kind, offset, frames = queue_args
        pad = padding_frames[-1] if padding_frames else 0
        need(not outstanding and not stopped and writer == a[0] and offset == submitted and
             0 < frames == a[1] == min(capacity - pad, FRAMES - submitted) and
             kind in (2, 4) and kind * 2 == align and m.u32(a[2]) == 0, 'Invalid ARM queue or GetBuffer')
        sample_bytes = kind
        outstanding = frames
        m.u.mem_write(base, b'\xa5' * (frames * align + 2 * len(guard)))
        out(a[2], buf)

    def release_buffer(a):
        nonlocal outstanding, submitted, queue_args
        need(outstanding and a[1] == outstanding and a[2] == 0, 'ReleaseBuffer size or flags changed')
        n = outstanding * align
        need(bytes(m.u.mem_read(base, len(guard))) == guard and bytes(m.u.mem_read(buf + n, len(guard))) == guard,
             'ARM sample write overran its buffer')
        raw = bytes(m.u.mem_read(buf, n))
        action(backend.write, raw)
        pcm.update(raw)
        release_frames.append(outstanding)
        submitted += outstanding
        outstanding, queue_args = 0, ()

    def padding(a):
        need(initialized and release_frames and not stopped and not outstanding, 'Padding outside stream')
        value = backend.padding()
        out(a[1], value)  # Preserve underruns, initial mismatches and over-capacity for ARM to inspect.
        padding_frames.append(value)

    def position(a):
        need(a[2] == 0 and padding_frames and not stopped, 'Invalid IAudioClock::GetPosition')
        value = backend.position()
        out(a[1], value, 8)
        clock_positions.append(value)

    def start(a):
        nonlocal started
        need(not started and submitted > 0 and padding_frames == [submitted] and len(clock_positions) == 1,
             'Invalid prefill, padding or clock at Start')
        action(backend.start)
        started = True

    def stop(a):
        nonlocal stopped
        action(backend.stop)
        stopped = True

    def sleep(a):
        need(started and not stopped and a[0] == 3, 'Invalid Sleep')
        counts['Sleep'] += 1
        action(backend.step, a[0])

    def ticks(a):
        need(started and not stopped, 'GetTickCount outside running stream')
        counts['GetTickCount'] += 1
        return backend.ticks_ms() & 0xffffffff

    def free_format(a):
        if a[0] == 0:
            need('format' not in owned, 'Lost acquired format')
            return
        need(a[0] == fmt and bytes(m.u.mem_read(fmt, len(mix))) == mix, 'Invalid CoTaskMemFree or mutated format')
        release('format')

    bind('endpoint', 3, 'Activate', activate)
    bind('client', 8, 'GetMixFormat', lambda a: acquire('format', a[1]))
    bind('client', 3, 'Initialize', initialize)
    bind('client', 4, 'GetBufferSize', get_capacity)
    bind('client', 6, 'GetCurrentPadding', padding)
    bind('client', 14, 'GetService', service)
    bind('client', 10, 'Start', start)
    bind('client', 11, 'Stop', stop)
    bind('render', 3, 'GetBuffer', get_buffer)
    bind('render', 4, 'ReleaseBuffer', release_buffer)
    bind('clock', 4, 'GetPosition', position)
    for name in ('clock', 'render', 'client'):
        bind(name, 2, 'Release', lambda a, name=name: release(name))
    m.set('CoTaskMemFree', free_format)
    m.set('Sleep', sleep)
    m.set('GetTickCount', ticks)

    # The GUID comparison in the inlined mix_kind must use the actual bytes.
    def memcmp(a):
        left, right = (bytes(m.u.mem_read(ptr, a[2])) for ptr in a[:2])
        return (left > right) - (left < right)
    m.set('memcmp', memcmp)

    # Keep the real note() and WriteFile call in the trace. The model normally maps the
    # entire PE read/execute; restore the writable .data page for note's interlocked flags.
    data_section = next(s for s in replay.PE.sections if s.Name.rstrip(b'\0') == b'.data')
    m.u.mem_protect(replay.BASE + data_section.VirtualAddress, 4096, rw)
    def vsnprintf(a):
        text = bytes(m.u.mem_read(a[2], 160)).split(b'\0', 1)[0]
        if text == b'%s hr=0x%08lx':
            label, hr = struct.unpack('<II', m.u.mem_read(a[3], 8))
            label = bytes(m.u.mem_read(label, 64)).split(b'\0', 1)[0]
            text = b'%s hr=0x%08x' % (label, hr)
        elif b'%u' in text:
            text = text % m.u32(a[3])
        need(b'%' not in text and len(text) < a[1], 'Unexpected field diagnostic format')
        m.u.mem_write(a[0], text + b'\0')
        return len(text)
    def std_handle(a):
        need(a[0] == 0xfffffff5, 'Expected STD_OUTPUT_HANDLE')
        return 1
    def write_file(a):
        need(a[0] == 1 and a[4] == 0, 'Unexpected diagnostic handle or overlapped write')
        raw = bytes(m.u.mem_read(a[1], a[2]))
        need(raw.endswith(b'\r\n'), 'Truncated diagnostic')
        log.append(raw[:-2].decode('ascii'))
        out(a[3], len(raw))
        return 1
    m.set('_vsnprintf', vsnprintf)
    m.set('GetStdHandle', std_handle)
    m.set('WriteFile', write_file)

    rc = m.call('play_sequence', ctx, count=15_000_000)
    need(not owned and not outstanding and started == stop_attempted and log, 'Incomplete stream cleanup or log')
    need(fault is None or fault_seen, 'Requested fault was not reached')
    if rc == 0:
        need(stopped and submitted == FRAMES and padding_frames[-1] == 0 and clock_positions[-1] > clock_positions[0],
             'Successful return without a drained stream and advancing clock')
    return dict(exit_code=rc, submitted_frames=submitted, submitted_bytes=submitted * align,
                pcm_sha256=pcm.hexdigest(), capacity_frames=capacity, sample_bytes=sample_bytes,
                clock_positions=clock_positions, padding_frames=padding_frames, release_frames=release_frames,
                releases=dict(releases), calls=dict(counts), initialized=initialized, started=started,
                stopped=stopped, log=log)
