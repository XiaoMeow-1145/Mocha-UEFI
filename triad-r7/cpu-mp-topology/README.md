# December 7 Mocha CPU topology

The 21:28 local photograph shows pre-EBS GOP present and MP Services returning `EFI_NOT_FOUND` (`0x8000000e`). The query stopped before any MP method ran. Processor counts, AP entry, a device parking address, Windows startup and per-core scheduling are unobserved on December 7. The December 5 photograph shows Windows after a separate transfer of the same host image. [December 7 transcript](<../2026-12-07-passive-cpu-mp-channel-efi.json#L20>) · [December 7 image identity](<../2026-12-07-passive-cpu-mp-channel-boot.json#L14>) · [December 5 observation](<../2026-12-05-passive-cpu-mp-channel-history.json#L19>)

| CPU | GICC interface / UID / MPIDR | Flags | Parking protocol version | Physical Parked Address field |
| --- | --- | --- | --- | --- |
| CPU0 | 0 / 0 / 0 | `0x00000001` (enabled) | 1 | `0x0000000020007000` in the host replay |
| CPU1–3 | No GICC entries | Absent | Absent | Absent |

The 269,520,896-byte image has SHA-256 `07d8a7bbfd6de3d1ec0172dac561866150d31f88289d7c2ffa73091859238f5b`. All three successful cases in its archived audit produced the same MADT digest. An earlier host capture retained the 144 serialized bytes with that digest. Walking the revision-3 table gives a 76-byte GICC at offset 44 (GICC base `0x50042000`, performance GSIV 176) and a 24-byte GICv2 distributor at offset 120 (`0x50041000`). The wrong-board case published no tables. [Image audit](<../../build/windows-triad-r7/ram-passive-cpu-mp-channel-1/verification.json#L259>) · [Serialized bytes](<../../cpu-r6/firmware/r6-final-cpu.json#L97>) · [Decoded fields](<receipt.json#L44>)

The packed publisher stores its allocator result at GICC +24, flags at +12 and version at +16. The host allocator supplied `0x20007000` for CPU0. The 611-byte DSDT body at image offset `0xa3412` matches the retained DSDT byte for byte after restoring its 36-byte header. Static iASL decoding of this DSDT and the packed SSDT at `0xa4fb4` yields one processor device, `\_SB.CPU0`, HID `ACPI0007`, UID 0. [Linked instructions](<check.py#L83>) · [Allocator fixture](<../cpu-handoff/board_replay.py#L46>) · [AML evidence](<receipt.json#L75>)

The image’s embedded WIM contains the ARMNT 10.0.15035.0 HAL and the kernel importing `HalStartNextProcessor`. The HAL tests the GICC enabled bit, then loads both parked-address words and the protocol version at RVAs `0xcc34`–`0xcc38`. The branch through `0x144f0` requires version 1 and a nonzero address. The mailbox writer at `0x5208` checks the index and internal physical address, then publishes the interface ID after a barrier. The extracted HAL and kernel hashes also match the earlier mailbox experiment from a different WIM. Its out-of-range and zero-mailbox cases returned `0xc000000d` on synthetic records. [HAL instructions](<check.py#L176>) · [Current binary identities](<receipt.json#L96>) · [Earlier controls](<../cpu-hal-mailbox/receipt.json#L174>)

## Reproduce

From the Mocha project root, run the following with the system Python, its Capstone, pefile and Unicorn packages, and the project’s retained iASL, mtools and wimlib. The checker uses the existing packed-image and FAT/WIM readers. Temporary AML and WIM copies stay in this directory. [Image reader](<../cpu-mp-field/replay.py#L50>) · [Media readers](<../../windows-desktop/touch-pe/media.py#L64>)

```sh
/usr/bin/python3 -B triad-r7/cpu-mp-topology/check.py --verify
```

Verification compares the fresh result to the receipt and rejects twelve in-memory controls, including a wrong date and image digest, a modeled address promoted to a device reading, an extra checksum-valid AP row and an AML UID mismatch. [Control results](<receipt.json#L132>)
