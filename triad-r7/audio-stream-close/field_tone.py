"""December 9 SPKCHECK stereo PCM. Import field_pcm() or run with -B to verify the ARM queue."""
from hashlib import sha256
import math
import struct


FRAMES = 59_520
NOTE = 15_360
FADE = 480
PCM_SHA = '22135f7936fd5bf2617a73d33d5bbd7f3380b46b6b32a3078b0391c2afdb301c'


def field_pcm() -> bytes:
    """Return 48,000 Hz interleaved little-endian signed PCM16, left then right, without a header."""
    pcm = bytearray(FRAMES * 4)
    knots = [round(512 * math.sin(math.tau * i / 32)) for i in range(32)]
    for channel, start, period in ((0, 9_600, 96), (1, 34_560, 64)):
        for i in range(NOTE):
            index, remainder = divmod((i % period) * 32, period)
            weighted = knots[index] * (period - remainder) + knots[(index + 1) % 32] * remainder
            # The two small signed C divisions truncate towards zero, including during the fade.
            sample = math.trunc(weighted / period)
            gain = min(i, NOTE - 1 - i, FADE)
            sample = math.trunc(sample * gain / FADE)
            struct.pack_into('<h', pcm, (start + i) * 4 + channel * 2, sample)
    if sha256(pcm).hexdigest() != PCM_SHA:
        raise ValueError('Independent PCM differs from the recorded S16 stream')
    return bytes(pcm)


def capture_field_pcm() -> bytes:
    """Return the checked, concatenated ARM ReleaseBuffer bytes without printing a report."""
    pcm, _, _ = capture_field_audio(())
    return pcm


def capture_field_audio(library_names, *, verbose=False):
    """Read the field checker and requested System32 libraries from the same verified WIM."""
    from importlib.util import module_from_spec, spec_from_file_location
    import json
    from pathlib import Path
    import runpy
    import sys
    from tempfile import TemporaryDirectory
    from unittest.mock import patch

    triad = Path(__file__).resolve().parents[1]
    root = triad.parent
    # Keep the script-local imports and bytecode setting out of the caller's environment.
    search_path, bytecode = sys.path[:], sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        media = runpy.run_path(str(root / 'windows-desktop/touch-pe/media.py'))
        spec = spec_from_file_location('field_spk_regression', root / 'av-pe-r6/audio-details/regression.py')
        replay = module_from_spec(spec)
        spec.loader.exec_module(replay)
    finally:
        sys.path[:] = search_path
        sys.dont_write_bytecode = bytecode
    need = media['require']
    field = json.loads((triad / '2026-12-09-audio-live-1-field.json').read_bytes())['same_session']
    boot = triad / field['boot_receipt']
    host = json.loads(boot.read_bytes())['host_image']
    audit = triad / host['media_audit']
    report = json.loads(audit.read_bytes())
    image = triad / host['path']
    member = 'MochaTriad/SPKCHECK.EXE'
    need(media['sha'](boot) == field['boot_receipt_sha256'] and
         media['sha'](audit) == host['media_audit_sha256'], 'Boot or media receipt mismatch')
    need(media['sha'](image) == host['sha256'] == report['sha256'] == field['host_image_sha256'] ==
         '95a10beb0191a88a612728b3847c22c90784f9a116efc8ad4de3fa10cf305d89', 'Wrong field image')
    with TemporaryDirectory() as scratch:
        wim = Path(scratch) / 'field.wim'
        media['copy_wim'](media['fat_volume'](image, report['layout']['disk_offset']), wim)
        need(media['sha'](wim) == report['wim_sha256'] == field['wim_sha256'] ==
             '2c1094ebb5de29f41d0a6f1c9472d25c914c5819ba89236897bf7b7aab768100', 'Wrong packed WIM')
        media['wim_index'](wim)  # Checks index 1, ARM, build 15035.
        packed = media['wim_file'](wim, member)
        libraries = {}
        for name in library_names:
            path = 'Windows/System32/' + name
            libraries[name] = media['wim_file'](wim, path)
            reference = media['wim_file'](root / '.deps/windows-media/15035-arm32/sources/install.wim', path)
            need(libraries[name] == reference, 'Field and Enterprise library bytes differ: ' + name)
    need(sha256(packed).hexdigest() == report['wim_delta']['protected_sha256'][member] ==
         '4a4b72865b7a7642f1ea80cbdb5b0c1ff2012e0a35bd46dbb1552774cf7a98f5', 'Wrong field checker')

    # waveform(2) checks Get/ReleaseBuffer, canaries and every sample against an ideal sine.
    # The private replay instance also keeps the bytes released by the ARM code.
    symbols = replay.R['symbol_rva']
    need(replay.image == packed and replay.PE.FILE_HEADER.Machine == 0x01c4 and
         (symbols['play_sequence'], symbols['queue']) == (0x2374, 0x2800), 'Local checker or render RVA mismatch')
    baseline = (root / 'av-pe-r6/audio/SPKCHECK.EXE').read_bytes()
    baseline_sha = sha256(baseline).hexdigest()
    need(baseline_sha == replay.R['baseline_checker_sha256'] and baseline != packed, 'Wrong original R6 checker')
    if verbose:
        print(f"WIM index 1 ARM 15035  {member} == audio-details  {len(packed)} bytes  {sha256(packed).hexdigest()}")
        print(f'R6 audio baseline  {len(baseline)} bytes  {baseline_sha}')
        print(f"ARMNT Thumb  play_sequence RVA {symbols['play_sequence']:#x}  queue RVA {symbols['queue']:#x}")
    captured = bytearray()

    class Capture(replay.Model):
        def stub(self, name, callback):
            if name == 'GetBuffer':
                def get(args):
                    result = callback(args)
                    self.buffer = self.u32(args[2])
                    return result
                return super().stub(name, get)
            if name == 'ReleaseBuffer':
                def release(args):
                    result = callback(args)
                    captured.extend(self.u.mem_read(self.buffer, args[1] * 4))
                    return result
                return super().stub(name, release)
            return super().stub(name, callback)

    with patch.object(replay, 'Model', Capture):
        result = replay.waveform(2)
    need(len(captured) == FRAMES * 4 and sha256(captured).hexdigest() == result['bytes_sha256'] == PCM_SHA,
         'Incomplete or unexpected ARM S16 capture')
    reference = field_pcm()
    for label, start, end in [('lead', 0, 9_600), ('left', 9_600, 24_960), ('gap', 24_960, 34_560),
                              ('right', 34_560, 49_920), ('tail', 49_920, FRAMES)]:
        segment = captured[start * 4:end * 4]
        need(segment == reference[start * 4:end * 4], f'PCM mismatch in {label} at frames [{start}, {end})')
        if verbose:
            left, right = zip(*struct.iter_unpack('<hh', segment))
            print(f'{label:5s} [{start:5d}, {end:5d})  L [{min(left)}, {max(left)}]  R [{min(right)}, {max(right)}]')
    if verbose:
        print(f"{len(captured)} bytes  SHA-256 {result['bytes_sha256']}  max sine error {result['reference_max_error_codes']} codes")
    return bytes(captured), libraries, replay


if __name__ == '__main__':
    capture_field_audio((), verbose=True)
