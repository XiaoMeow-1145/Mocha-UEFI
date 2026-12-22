# Mocha ARM32 15035: PCM format and host-pin discovery in QEMU

The signed board miniport accepts the PCM header constructed by the 15035 endpoint builder. On wave host pin 0 the length query reports 104 bytes; reading those bytes returns the fixed stereo 48 kHz, 16-bit PCM format. This rules out rejection of that query **by this callback**. It does not show that Windows reached the callback on the tablet, activated an endpoint, or played audio.

## Reproduce

From the workspace root, run:

```sh
/usr/bin/python3 -B mocha-uefi/triad-r7/qemu-audio-format/check.py --verify mocha-uefi/triad-r7/qemu-audio-format/measured.json
```

[The saved guest readback](<measured.json>) (SHA-256: `17e7039a715a3a033a692c72e748413e319a540abc532a001096c81a30374c8e`) matched a second freshly compiled, diskless QEMU 8.2.2 Cortex-A15 run. [The runner](<check.py>) checks the source WIM, extracted component, signed driver and companion link map. It creates temporary inputs outside any field image and removes them after the run. No old VM, target hardware or guest disk is used.

## What ran

- **14 format cases.** The guest runs the 15035 service's property-envelope and WAVEFORMAT checks, then independently calls the released MochaAud 0.2.0.0 wave pin's format SET handler. The candidate OEM format (40-byte WAVEFORMATEXTENSIBLE) and the legacy PCM WAVEFORMATEX both pass at stereo 48 kHz / S16. Windows also accepts the structure of the 44.1 kHz case; the board handler returns `STATUS_NO_MATCH`. The candidate INF supplies test bytes; this does not establish that the released package set the OEM property. Only the service's ordinary CRT byte comparison is supplied by the fixture.
- **12 two-stage path queries.** The guest executes the service's unchanged straight-line header constructor for tags 0x0001, 0x0092 and 0x0164. It sends each 64-byte header to the signed wave intersection routine, using that pin's own range, first asking the length and then supplying 104 bytes. Both wave pins and two initial frame fills are checked; neither fill is claimed to be a field capture.

| Signed callback input | Size query | Readback |
| --- | --- | --- |
| PCM tag 0x0001, host pin 0 | 0x80000005, 104 required | SUCCESS, 104 bytes, bit-for-bit fixed stereo format |
| Other two tags, host pin 0 | 0xc0000272, 0 required | STATUS_NO_MATCH, output unchanged |
| Any of the three tags, bridge pin 1 | 0xc0000002, 0 required | STATUS_NOT_IMPLEMENTED, output unchanged |

Without SIMD initialization the bare-metal fixture stopped during the driver's own copy routine, after the successful size query (undefined-instruction vector, saved LR 0x00401638). Enabling NEON in **the fixture only** allowed the same signed bytes to return the data. This was a test-environment prerequisite, not a Windows or board fix. The guest does not run the whole endpoint builder, COM/PortCls traversal, a Windows session, or a Tegra transport.

## Physical discriminator

[The previous tablet snapshot](<../2026-12-03-passive-audio-trace.json>) found one board-owned render endpoint, publicly NOTPRESENT; playback was never attempted. Windows can return that public state even when reading the stored state fails. [Field instructions](<../audio-presence-field/README.md>): on a fresh boot of the separate presence RAM image, select **8 + Enter**. Capture the public and raw state, both cached PCM properties, and the terminal status before restarting. Missing cached properties alone do not establish where discovery stopped.
