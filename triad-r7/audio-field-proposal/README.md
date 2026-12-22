# MochaAud 0.2.0.0: field-matched speaker discovery proposal for ARM32 15035

**The original field link was reproduced.** The new [unsigned control](<../../build/windows-triad-r7/audio-field-proposal-1/control/MochaAud.sys>) is byte-for-byte identical to the held pre-signing SYS. The [unsigned candidate](<../../build/windows-triad-r7/audio-field-proposal-1/candidate/MochaAud.sys>) was linked on that baseline with only the [existing discovery hunk](<../audio-host-proposal/pcm-discovery.patch>). The [build receipt](<../../build/windows-triad-r7/audio-field-proposal-1/pair.json>) and [field regression](<measured.json>) are separate from the earlier private pair. Neither output is an installation package.

| Artifact | Bytes | Raw SHA-256 |
|---|---:|---|
| Signed field member | 33,264 | `69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d` |
| Archived unsigned SYS and independently compiled control | 31,232 | `23a7e2e286e152de054a95b70b67ea454c4497d6e7210f6691eafffd87c92acc` |
| Independently linked candidate (unsigned) | 31,232 | `f2cdad6d897e9b78c3ba7151f429a148cadaba1fe3487a01587c1150e7a1fede` |

## Why this is the field baseline

The [field release](<../../build/windows-avwifi-15035-r6-delta/r6-avwifi-8e2ed51f-r1/Mocha-R6-AVWiFi-Update.zip>) and [host-input archive](<../../build/windows-avwifi-15035-r6-delta/r6-avwifi-8e2ed51f-r1-evidence/HOST-INPUTS.zip>) were checked by full SHA-256 before reading named members. The release manifest selects Windows 10 Enterprise ARM32 15035, hardware ID `ACPI\MOCH0002` and `DriverVer=03/02/2017,0.2.0.0`. Both archives have identical UTF-16 INF bytes (SHA-256 `90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d`). The [identity check](<field.py>) verifies both named digests in the field catalog's content in memory; it does not verify signers or change trust.

All six C/C++ files and five headers came from the host archive and match its audio build receipt. The field filter starts at `d33d74c8...`, the board implementation at `5c905214...`, and the speaker header at `9b257d31...`. The corresponding live files used for the [previous pair](<../audio-host-proposal/README.md>) are `4460fa0e...`, `448a1e64...` and `2d6df821...` respectively. No live file was substituted. The [private builder](<build_pair.py>) uses the existing MSVC 19.15.26726 / RS5 10.0.17763.0 driver recipe, verifies the 858 kit manifest entries and three extra audio inputs, and links in historical order.

The control and the signed member have identical PE section layouts and raw bytes in all six sections. They also have the same independently calculated PE/SIP SHA-256: `7e76b16376de2f94cfa525a1bf0fc129f00f34d022261b5b51cc19149d9eee81`. Across the entire unsigned length, the only differing file offsets are 304, 305, 306 (checksum) and 369, 372, 373 (security directory). The field file then appends precisely 2,032 bytes at offset 31,232. Thus the field's raw hash is not claimed for the unsigned control.

The [saved control map](<../../build/windows-triad-r7/audio-field-proposal-1/control/MochaAud.map>) is byte-identical to the [field companion map](<../../build/windows-avwifi-15035-r6-delta/signed-replay/companions/MochaAud.map>): `ef0164fc182f95382217f6844c22687f183ddb8c97ac3d111e18409d9e565671`. A separate clean rebuild reproduced both SYS files byte-for-byte. MSVC emitted a different symbol listing order on that run (raw map hashes `27d67732...` and `db9ab011...`). Every complete symbol record, address, owner and section still matched within its map table; no symbol or section is discarded. The build receipt records the raw hashes of the retained maps.

## What changed

The control must pass the field checks **before** the build changes the staged filter. The eight added lines match the original hunk byte-for-byte, with unique context in the historical filter. The candidate filter source is `3e4859671576808ab415844acfd065e2510eda3bad8d0ae86e189997c1459bb7`. Both links used the very same five non-filter object files, including the objects compiled from the historical board, codec and Tegra sources and headers. Only the filter object was replaced. This proves the compiled backend, not just a version label; the listed object hashes describe this compilation, not raw historical COFF files. Both binaries have the same 45 imports previously resolved for the target. The separate [target-import receipt](<../../build/windows-triad-r7/audio-field-proposal-1/target-15035.json>) identifies this exact candidate and records all 45 imports against the held 15035 Enterprise index 1. The driver regression does not access that image.

The field proposal table is still SET plus BASICSUPPORT, with no GET. The candidate does not take the later jack change, default format GET, INF change or board changes. Its SIP SHA-256 is `54336c2e7fd204aac7392b789307a97caf1cbc1bf7462555c977751d6ea50797`, distinct from the only named field SYS digest. It has no embedded signature. No old catalog was emitted or reused.

## Field-only regression

The [checker](<check.py>) executed the two linked Thumb images using their own maps and registered property callbacks. It reused the [builder query inputs and stream tests](<../audio-host-proposal/check.py>), [field format matrix](<../audio-contract/formats.py>) and [historical jack oracle](<../audio-contract/compare.py>).

- **2 of 28** proposal cases changed: on render pin 0, the exact 64-byte AUDIO/PCM/WAVEFORMATEX query (tested with initial fills 00 and A5) returned `STATUS_NOT_SUPPORTED` instead of `STATUS_NO_MATCH`. All other statuses and all returned data/lengths were unchanged. The handler still rejects that query on the bridge.
- Per SYS, 102 original field-format requests and 120 original jack requests passed. The stream tests made 10 NewStream and 8 SetFormat calls per SYS, plus the existing pin-admission suite. Short discovery headers remained unplayable; full 48 kHz stereo 16-bit PCM could be admitted and released in the model.
- The actual query bytes, the 88-byte range read from each linked field image and the observed proposal statuses match the inputs of the earlier [15035 host-method receipt](<../audio-host-decision/receipt.json>). That earlier run returned S_OK/FALSE for the original and S_OK/TRUE after reading the range for the candidate. **The Windows host method was not rerun in this task.** No device or guest was used, and no endpoint activation, playback or acoustic result is claimed.

## Recheck without overwriting

From the Mocha project root:

~~~sh
/usr/bin/python3 -B triad-r7/audio-field-proposal/check.py
/usr/bin/python3 -B triad-r7/audio-field-proposal/build_pair.py --rebuild-check
~~~

The first command rechecks the archives, membership, saved links and field regression. The second compiles in disposable scratch inside the new build directory and compares both links to the saved pair without overwriting it. The builder without that option requires an absent or empty private output directory. No source tree, release, installation entry, earlier receipt, boot/media image or trust policy was modified. No device, VM, Wi-Fi, signing, key search, packaging, backup or installer was used or created as part of this proposal.
