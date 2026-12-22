# Mocha KS route reader

[KSROUTE.EXE](KSROUTE.EXE) is a standalone, unsigned ARM32 console candidate for collecting **declared KS filter properties only**. It was not executed on Windows, in a VM or on a board. It is absent from the field-run baseline and is now packaged in the separate [audio trace image](../audio-field/README.md) for manual selection. The fixtures below are synthetic; there is no route, active endpoint, playback, or audibility result from a device.

## What the reader checks

- The [reader](win_reader.c) requires ARM32 Windows 10.0.15035 in X: RAM WinPE (MiniNT). It calls the pinned [existing board guard](../../av-pe-r6/audio-details/board.c) before enumeration: one present target, matching ACPI hardware ID, MEDIA/MochaAud, driver version 0.2.0.0, started with no reported problem. It additionally requires the whole instance ID `ACPI\MOCH0002\0` and rechecks the board before accepting the snapshot.
- CM enumerates *present interfaces for that instance* using their reference-string property. Require exactly Wave + Topology in AUDIO, Wave in RENDER/REALTIME and Topology in TOPOLOGY. No fallback device, path suffix matching or friendly-name inference. Duplicate or ambiguous identities stop collection before any filter is opened.
- Two filter handles are opened with GENERIC_READ / OPEN_EXISTING solely to issue the twelve fixed IOCTL_KS_PROPERTY GET requests. No pin/stream handle, SET, endpoint activation, audio API, service manipulation, media update or hardware control. Only the existing standard output handle receives the report.
- Both [physical-connection](https://learn.microsoft.com/en-us/windows-hardware/drivers/stream/ksproperty-pin-physicalconnection) replies must give the expected peer **pin and complete board-enumerated interface path**: Wave1 to Topology0 and Topology0 to Wave1. Comparison is ASCII case insensitive and accepts the NT or Win32 DOS-device prefix. On Topology1, an error is not generally an absence: only zero output bytes with Win32 ERROR_NOT_FOUND (1168) after a matching same-property Topology0 positive control means *no peer reported by this query*. Unsupported/property-set-not-found, generic failures, empty successes and malformed replies are incomplete. A well-formed external peer means the observed property differs. This rule does not assert which error real PortCls will return.
- Check Wave0 audio category, IN and SINK/BOTH; Topology1 speaker category, OUT and NONE. Require the returned connection lists to include **both** segments Wave0 -> node0 input 1 and node0 output 0 -> Wave1, plus Topology0 -> Topology1. This is path presence, not a claim that these are the only edges or that node 0 has a particular runtime type.
- Wave0 gets one [data intersection](https://learn.microsoft.com/en-us/windows-hardware/drivers/stream/ksproperty-pin-dataintersection) with the fixed range. A successful call is insufficient. The [classifier](route.c) checks the [KSDATAFORMAT](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ks/ns-ks-ksdataformat) length, flags, reserved field, audio/PCM/WAVEFORMATEX GUIDs and 4-byte sample size. The body must give 48,000 Hz, two channels, 16 bits, 4-byte block alignment, 192,000 bytes/second. For extensible PCM it also checks cbSize 22, valid bits 16, mask 0 (unspecified) or 3 (FL/FR), and the PCM subtype. Unsupported layouts/attributes do not yield a match. No format is proposed, set or played.

## Interpreting output

Each GET reports property ID, Win32 error, returned byte count, result and available decoded fields. The [bounded log](log.c) is limited to 32 KiB, individual response buffers to 8 KiB, paths to 511 printable ASCII characters, and the worker to 20 s. A truncated log cannot yield a match. The snapshot is sequential, not an atomic routing transaction.

| Exit | Meaning |
| --- | --- |
| 20 | All twelve property checks matched the expected declarations. **Not** an ACTIVE endpoint, streaming test, or proof of audible sound. |
| 21 | Incomplete evidence or report, including unsupported/malformed replies. |
| 22 | Environment/board refused, or final guard changed and the snapshot was discarded. |
| 23 | Worker timeout; partial snapshot discarded. |
| 24 | At least one affirmative property differs; other fields can still be unknown. |

## Reproduce offline

From this directory:

```sh
python3 -B test.py --sanitize
python3 -B build.py
```

The [host runner](test.py) checks the request table and open/IOCTL/standard-output source surface, then runs the [fixtures](test_route.c) against the production parser and logger with ASan/UBSan. The 170 assertions cover a complete route, incorrect identities/pins, missing path segments, failed GETs, truncated records, unsupported versus controlled negative speaker queries, invalid intersections and the last two log bytes. They do not model the Windows I/O stack.

The [builder](build.py) hash-checks the original board guard and stock 15035 ARM32 WinRE WIM, extracts only five named DLLs from index 1 into local temporary storage, and checks each provider hash and exported names. It does not mount or alter the WIM. The unrelated service-status function in the guard translation unit is given internal linkage so it and its imports are not retained. The [receipt](build.json) records the actual DLL and source hashes, all imports, image type, byte count and executable SHA-256. Static resolution is not a runtime result.
