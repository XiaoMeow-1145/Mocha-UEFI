# SPKCHECK: physical speaker test for Mocha R6 PE

**Status: host build and modeled regressions passed; no real tablet hearing result.** This program checks the built-in speakers of a Mocha tablet. It does not install a driver or qualify an installed OS. The host build, any virtual machine, a driver self-test, a working audio clock and a tap without hearing the tones are not physical evidence.

## Field procedure (touch or mouse, no keyboard required)

1. Boot the independent ARM32 Windows 10 build 15035 test PE with the frozen R6 audio package. Keep the production system/card out of this test. Disconnect headphones, external audio and docks. Choose a quiet spot, leave volume as-is, and keep the speakers away from your ear.
2. Launch [SPKCHECK.EXE](SPKCHECK.EXE) **without arguments** on the interactive desktop. It first checks the actual driver and route. There is no sound until the operator taps **Play once** (28-second limit). A failed preflight exits without playback.
3. Listen for one lower tone from the tablet's left speaker followed by a higher one from its right. Tap **Heard BOTH from tablet** only if both came from those physical speakers in that order. For silence, one side only, an external source or any doubt, choose **No / not sure**. There is no retry or automatic volume change. The second prompt expires after 32 seconds. A previous tap cannot serve as the listening answer.
4. Retain the diagnostic stdout and process exit code from the same run. A standalone manual logging example, writing only to the PE RAM disk, is below. The launcher should wait at least 90 seconds and reject an abnormal exit, missing result or mismatched result/exit code. A loader error in a more stripped PE can occur before the program prints anything. Only exit 0 **and** the final line `SPK_RESULT rc=0 status=PASS_PHYSICAL` on the real tablet with an honest listener count as a pass. Every other outcome leaves the installation gate closed.

```bat
SPKCHECK.EXE > X:\spkcheck.log
set "SPK_RC=%ERRORLEVEL%"
type X:\spkcheck.log
echo SPKCHECK process exit: %SPK_RC%
```

| Exit | Final status | Meaning |
| ---: | --- | --- |
| 0 | PASS_PHYSICAL | Correct bound device and endpoint before playback and after hearing; both tones explicitly heard. |
| 10 | TARGET_ABSENT | No present matching ACPI board device. |
| 11 | TARGET_NOT_READY | Hardware ID, class, service, active driver version or PnP status wrong/unreadable. The rollback driver does not qualify. |
| 12 | STACK_UNAVAILABLE | Wrong OS/PE/architecture, PnP/COM infrastructure unavailable or required audio services not running/observable. |
| 13 | NO_BOUND_ENDPOINT | No verified active integrated speaker or the tracked board/endpoint changed/disappeared. |
| 14 | AMBIGUOUS | Duplicate board instances or multiple endpoints satisfying the board criteria. |
| 15 | PLAYBACK_FAILED | Unsupported mix, WASAPI error, invalid padding/underrun, or failed stop. |
| 16 | NOT_CONFIRMED | Declined/uncertain, closed/cancelled, or no usable interactive display. |
| 17 | TIMEOUT | Input, playback progress or whole process deadline expired. |
| 18 | INTERNAL_ERROR | Internal, supervision or stdout error. |
| 64 | USAGE | Arguments were supplied; there is deliberately no unattended-pass switch. |

## What is bound

The [board ACPI declaration](../../audio-speaker/AUD0.asl#L6) publishes AUD0, hardware ID MOCH0002. The frozen [audio INF](../../audio-windows/MochaAud.inf#L13) targets ACPI\MOCH0002. The [PortCls adapter](../../audio-windows/adapter.cpp#L173) installs WaveRT and Topology and joins their bridge pins. Its [PCM/jack descriptors](../../audio-windows/filters.cpp#L15) and [speaker jack property](../../audio-windows/filters.cpp#L84) describe 48 kHz S16LE stereo and one connected internal, integrated FL/FR jack. There is a supported playback path, not just a private self-test. The driver, not the test, owns the RT5671/TFA9890/DMA path. The [earlier test](../../audio-wifi-check/audio.c#L96) enumerates a render index and checks stream progress; it is not physical listening evidence.

- [PnP check](board.c#L20): one present board instance in the ACPI enumerator, exact hardware ID (not just compatible ID), MEDIA class, MochaAud service, **active devnode driver version 0.2.0.0**, started and problem-free. Reads AudioEndpointBuilder and Audiosrv status; no start, restart or configuration writes.
- [Binding](endpoint.c#L14): only active eRender Speakers; follows the endpoint's unique connector to the upstream adapter and matches its PKEY_Device_InstanceId to that exact present devnode. Also requires the connected jack to report one connected internal, integrated stereo speaker. No default device, friendly-name, index or external-device fallback. Board and endpoint IDs must remain the same on recheck immediately before and after the listening test.
- [Playback](play.c#L38): activates IAudioClient on that endpoint only. Uses shared mode at native 48 kHz with a stereo S16 or float32 mix; no SRC request, exclusive stream, master/session volume change or amplifier/device IOCTL. [Waveform](tone.h#L4): 200 ms silence, 320 ms 500 Hz left, 200 ms silence, 320 ms 750 Hz right, 200 ms silence; 59,520 stereo frames, 10 ms fades, -36.12 dBFS peak (512/32,768). Other channel is silent. Existing mute/gain is respected; quiet is **not** a reason to bypass hearing.
- [Verdict order](gate.h#L6): bind, play consent, rebind, play/drain with a moving clock and stop, independent hearing confirmation, final rebind. The [two timed prompts](ui.c#L27) have different affirmative button locations, negative initial focus and a release/arming delay. No stdin or return-key default for consent. The [supervisor](main.c#L58) caps the worker at 82 seconds, including blocking COM calls.

## Build and evidence

From this directory on the existing build host:

```sh
/usr/bin/python3 -B build.py
/usr/bin/python3 -B regression.py
```

[Build receipt](build.json): deterministic ARMNT/Thumb Windows CUI, 14,336 bytes, SHA-256 `eb0e6b285666e8cfc80679e9247e431220b1c4d326be7487905d2e449379330e`. [Build script](build.py#L25) checks the R6 release ZIP (`c301e89bcdd83d74a3930d90c8d9315dd1cd55b9ce45a1a7757cd5e79b8e4886`), frozen signed SYS (`69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d`), frozen INF and R6 PE WIM index 1 (`c40746ec7567dddfeafeddf2c19f0cf9356f38039b06323a79f709a49c1fdad4`). Clang/LLD uses ARMNT import libraries generated from the 9 target DLLs, then audits all 74 imported names. No network, VM or mounted disk is needed. Target DLLs and audio components on disk do not prove that the services can start, that KS/WDMAUDIO INF dependencies resolved or that the board is wired up.

[Regression receipt](regression.json) and [replay runner](regression.py): the release Thumb binary was executed with Unicorn 2.1.4 and modeled Win32 calls, not on Windows. Eleven board cases include old 0.1.0.0, failed PnP and USB/virtual lookalikes; fourteen gate cases include no human, no progress and endpoint changes; nineteen COM topology cases cover USB/virtual/ambiguous/disconnected/changed routes; nine window-procedure cases cover non-affirmative, stale or incidental input. Both sample encodings were checked frame-by-frame with guard bytes and an independent reference, including the silent side, fades and amplitude. None of this proves native COM, touch, DMA, physical channel routing or acoustic output on a particular tablet. No installed system was accessed and no hardware result is asserted.
