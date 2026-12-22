# Passive SMBIOS CPU identity for Mocha

This host-only [RAM candidate](<../../build/windows-triad-r7/ram-passive-cpu-identity-1/mocha-triad-passive-cpu-identity-1.img>) changes one of 392 firmware link inputs: the SMBIOS Type 4 writer. It does not enable secondary CPUs. No device, VM or Windows session was used, and neither the Windows display name nor the number of processors Windows schedules has been measured for this image. It is not a replacement for the current field image.

The [writer](<processor.inc>) requires both exact root compatible strings, `xiaomi,mocha` and `nvidia,tegra124`, before reading HIDREV. Only chip ID `0x40` leads to the current CPU's MIDR read. An ARM Cortex-A15 MIDR selects central processor, ARMv7, NVIDIA, `NVIDIA Tegra K1 (ARM Cortex-A15)` and populated/enabled. The unmasked MIDR is the low word of the ID; the high word is zero. Otherwise the original Type 4 is left intact.

## What the host verified

- The [replay](<cpu_replay.py>) runs 23 paired scenarios against the control and candidate: the packed four-node tree, one-node and renamed-model controls, malformed or missing compatible strings, HIDREV and MIDR variations, and EFI success and failures. It executes the linked SMBIOS generator, registrar, configuration-table installer and GUID lookup. Allocation, serial environment, EFI memory-map results and hardware inputs are modeled. The native case executes the packed MIDR instruction; other MIDR values are substituted only in its result register after it retires. The trace checks the access order and rejects peripheral writes.
- `dmidecode --from-dump` independently reads the actual emitted record bytes; only the entry pointer and checksum are rebased for its file format. With native MIDR `0x412fc0f1`, it reports `Central Processor / ARMv7 / NVIDIA / NVIDIA Tegra K1 (ARM Cortex-A15) / Populated, Enabled`. All seven count fields remain zero (unspecified). The other six structures, including their strings, match byte for byte in every pair. [Packed-case evidence](<../../build/windows-triad-r7/ram-passive-cpu-identity-1/verification.json#L30>)
- Four passive ACPI controls match both the freshly linked reference and the archived comparison. The valid cases expose only CPU0 (one enabled GICC), even when offered two or three synthetic unowned AP pages; the wrong-chip case installs nothing. No AP launcher or resident is linked into the image. [ACPI evidence](<../../build/windows-triad-r7/ram-passive-cpu-identity-1/verification.json#L2559>)
- The 256 MiB RAM GPT is byte-identical to the pinned v2 source. Candidate image SHA-256: `e461ff4c21f1511ce3088e401d74f9f761c14a58c792fc20d2f227d79b1219c3`. [Artifact hashes](<../../build/windows-triad-r7/ram-passive-cpu-identity-1/SHA256SUMS>)

To reproduce from the Mocha project root with the pinned toolchain, system Python, Unicorn and dmidecode, run the [builder](<build.py>) in verification mode. It rebuilds both links in private scratch and compares all four published files without replacing them.

~~~sh
/usr/bin/python3 -B triad-r7/cpu-smbios-identity/build.py --verify
~~~
