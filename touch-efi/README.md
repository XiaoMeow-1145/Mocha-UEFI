# Mocha digitizer GetVariable overlay

This overlay exposes four named, volatile, read-only variables through the U-Boot 2025.10 GetVariable service. It uses the Mocha preparation patches already present in the firmware project. Each build selects one hardware or fixture profile.

## Stage a board build

Run these commands from the workspace root with `TOUCH_SRC` set to a fresh copy of the prepared U-Boot source tree, `TOUCH_OUT` to the temporary board output directory and `CROSS_COMPILE` to the ARM32 toolchain prefix. The parent packager stages the RAM disk at `$TOUCH_OUT/cmd/mocha_winprobe_disk.gz` and supplies the existing board profile.

```sh
python3 mocha-uefi/touch-efi/apply.py --tree "$TOUCH_SRC" --profile board
# Configure the existing Windows PE board profile, then merge the touch fragment.
"$TOUCH_SRC/scripts/kconfig/merge_config.sh" -m -O "$TOUCH_OUT" \
    "$TOUCH_OUT/.config" mocha-uefi/touch-efi/configs/board.config
make -C "$TOUCH_SRC" O="$TOUCH_OUT" CROSS_COMPILE="$CROSS_COMPILE" olddefconfig
grep -Fx CONFIG_MOCHA_TOUCH_BOARD=y "$TOUCH_OUT/.config"
make -C "$TOUCH_SRC" O="$TOUCH_OUT" CROSS_COMPILE="$CROSS_COMPILE" u-boot-dtb.bin
```

The board profile requires `TARGET_MOCHA`, `EFI_LOADER` and `MOCHA_WINPROBE_RUNTIME_MAP`. The project’s Winprobe runtime-framebuffer profile supplies the resident ARM32 map implementation. The application script checks source anchors, copies the platform and private decoder from their sibling directories, and gates the Mocha control-tree include on `CONFIG_MOCHA_TOUCH_BOARD`. It uses replacement files to preserve a caller’s hard-linked original sources. Use a fresh tree for each application.

The boot console prints `MTCH platform unavailable (stage=<n> errno=<rc>)` or `MTCH decoder unavailable (stage=<n> errno=<rc>)` with the recorded error and last platform stage before cleanup. `MTCH reader ready` indicates successful discovery. A trusted contact requires a separate successful sample.

## Read contract

Read `MochaTouchState` under vendor `{885735A1-B302-48D0-8920-4D4F43485450}`. A Windows PE caller can use `GetFirmwareEnvironmentVariableExW` with `SeSystemEnvironmentPrivilege` enabled in its token. A successful EFI read sets attributes to `0x6` and returns exactly 24 little-endian bytes. The record corresponds to Python `struct.Struct("<4sBBBBIHHHHI")`.

| Offset | Field | Value or meaning |
|---:|---|---|
| 0 | `char[4]` | `MTCH` |
| 4 | `u8 version`, `u8 size` | `1`, `24` |
| 6 | `u8 source`, `u8 flags` | 1 RMI4, 2 maXTouch, 127 QEMU fixture. Bit 0 means trusted and ready. Bit 1 means tip down. |
| 8 | `u32 sequence` | Advances on fresh reports including lift, modulo 2³². |
| 12 | `u16 x`, `u16 y`, `u16 maxX`, `u16 maxY` | Portrait coordinates with inclusive maxima. |
| 20 | `u32 reserved` | Zero. |

* `EFI_NOT_FOUND` means the sensor failed boot discovery or its runtime MMIO mapping was unavailable.
* `EFI_BUFFER_TOO_SMALL` reports a required size of 24 without polling the controller or writing the supplied buffer. A missing size pointer or a null buffer with sufficient size returns `EFI_INVALID_PARAMETER`.
* `EFI_NOT_READY` means there is no trusted sample yet, or another call holds the poll lock. `EFI_DEVICE_ERROR` clears trust after a bad report or transfer. An idle poll repeats the most recent trusted record.
* `SetVariable` for any of the four exact UTF-16 touch names under this GUID returns `EFI_WRITE_PROTECTED` for create, update and delete. Enumeration, other names and other GUIDs follow the existing variable store. The EFI runtime properties table already advertises GetVariable.

The Windows kernel interface takes a counted Unicode name, a binary GUID, an output buffer, an in/out `ULONG` length in bytes and an optional output `ULONG` attributes pointer. The 0.2.0.0 VHF driver calls it at PASSIVE_LEVEL with a 24-byte state buffer. Its input GUID and state name also work with this overlay. A diagnostic reader can request the diagnostic records independently of the state poller. [ARM WDK declaration](<../.deps/wdk-rs5/Include/10.0.17763.0/km/wdm.h#L25341>) · [Windows polling call](<../touch/vhf/driver.c>)

### Diagnose Windows error 203

If the state query returns Win32 error 203 (`ERROR_ENVVAR_NOT_FOUND`), read `MochaTouchDiag` under the same GUID and privilege. The diagnostic read copies a resident snapshot, including when state is unavailable. It performs no controller I/O and leaves the contact sequence and cached report untouched. It uses attributes `0x6` and a 16-byte little-endian record, Python `struct.Struct("<4sBBBBiI")`.

| Offset | Field | Meaning |
|---:|---|---|
| 0 | `char[4]` | `MTDG` |
| 4 | `u8 version`, `u8 size` | `1`, `16` |
| 6 | `u8 status` | 0 init has not run, 1 platform init failed, 2 decoder discovery failed, 3 probe succeeded, 4 committed virtual map lost required MMIO after a successful probe |
| 7 | `u8 platform_stage` | 0 unattempted or QEMU fixture. Board stages appear below. |
| 8 | `s32 boot_errno` | Signed platform init return for 1. For 2, the latched platform fault when nonzero, otherwise the decoder return. Zero for 0, 3 and 4. |
| 12 | `u32 reserved` | Zero. |

Board stages 1–17 retain their original meanings. Stages 1–8 cover DT, pin ownership, PR7, PK4, rail read, upstream rail, LDO3 and reset release. Stage 9 covers CAR and inherited controller ownership, 10 covers I²C4 controller setup, 11–13 register MMIO, 14 covers decoder discovery, 15 a transfer fault, 16 sealing the endpoint and 17 a successful seal. A committed map retains the original boot stage and errno across a partial boot failure. A rejected map can be retried.


Revision 5 assigned the following terminal stages to checks inside I²C4 setup. After resetting its own controller, that revision allowed up to 10 ms for packet mode to settle. Both MTDG and MTSN carry these values in their one-byte stage fields. [Frozen revision 5 packet and FIFO cases](<../build/touch-controller-replay.SHuXXW9T/verified-r5.json#L44>) · [Boot stage numbers](<../touch-platform/mocha_touch_platform.h#L7>)

| Stage | Condition recorded at boot |
| --- | --- |
| 18 | TX/RX FIFO flush request timed out. |
| 19 | Master shadow configuration load timed out. |
| 20 | The packet status register still reported busy after the settling interval. |
| 21 | TX FIFO free slots had not returned to eight. |
| 22 | RX FIFO still contained data. |
| 23 | Both TX and RX FIFO counts were outside their idle values. |
| 24 | Packet configuration, clock divider or interrupt mask readback differed from the expected setup. |

Instruction replay exercised 38 register scenarios on each revision 5 image. After the controller reset, holding normal-mode `STATUS[8]` high with `PACKET_TRANSFER_STATUS[0]` clear and `FIFO_STATUS = 0x80` stopped revision 4 at stage 10 with `-EBUSY`. Revision 5 reached discovery stage 14 and read five bytes from the model. Holding the packet busy bit high produced stage 20 with `-EBUSY` at 10 ms. Packet and FIFO recovery at 10,000 µs passed. Recovery at 10,001 µs missed the deadline. A separate host test exercised down, move and up reports for S7040 F12, mXT1664T native I²C and mXT1066T OEM HID. [Revision 4 replay](<../build/touch-controller-replay.SHuXXW9T/verified-r4.json#L24>) · [Revision 5 replay](<../build/touch-controller-replay.SHuXXW9T/verified-r5.json#L24>) · [Boundary cases](<../build/touch-controller-replay.SHuXXW9T/verified-r5.json#L251>) · [Three-panel report chain](<../touch/tests/test_report_chain.py#L17>)

On the tablet, the revision 5 window at about 14 s showed `stage 20 / rc -16`, `none @00` and `EFI polls/new/errors 0/0/0`. Windows showed `HID started 1/1` and `VHF D0`, with 35 driver polls, 35 errors and zero reports sent. At its 10 ms deadline, revision 5 interpreted bit 0 of register `0x58` as busy and took the stage 20 branch before decoder discovery. The displayed stage gives the branch taken. The FIFO contents and cause of the busy indication are unknown. [On-device counts](<../touch/WINDOWS-15035.md#修订-5-实机读数>) · [Revision 5 images and digests](<../touch/WINDOWS-15035.md#修订-5-的文件校验与模型验收>)

The revision 4 tablet window at about 21 s showed PnP `problem 0`, `HID started 1/1`, `platform failed`, `stage 10 / rc -16`, `none @00` and `EFI polls 0`. Revision 5 uses the same WinPE WIM and Windows touch driver. [Revision 4 evidence](<../touch/WINDOWS-15035.md#修订-4-的实机与模型记录>)


A short diagnostic buffer, including a null buffer with size zero, returns `EFI_BUFFER_TOO_SMALL`, size 16 and attributes `0x6` without writing data. A missing size pointer or a null buffer of sufficient size returns `EFI_INVALID_PARAMETER`. If the state and diagnostic queries both give error 203, the firmware image, enabled profile and named service path still need independent verification.

The November 24 tablet photograph records `FIRMWARE_READ_ERROR 0x000000cb` in the 17763.1 Win32 bridge. Its RAM-boot receipt matches the board manifest for image `040c1308cae760a949728073ad2876250227053fad0582bcd4268c941c806f79`. The bridge issued a state query and displayed its Win32 last error. That observation predates MTDG and provides no boot-stage, candidate or MMIO result for that panel. The 15035 revision 2 receipt records an ARM instruction model with successful and missing-page handoffs. The on-device report for revision 2 and the SD desktop is that fingers produced no input. [17763.1 photograph](<../build/mocha-winpe-desktop/physical-20261124T1932Z-touch.jpg>) · [RAM-boot receipt](<../build/mocha-winpe-desktop/physical-ramboot-20261124T192214.476166Z.json>) · [Board manifest](<../build/mocha-winpe-desktop/board.json>) · [Win32 state query](<../touch-win32/session.c>) · [15035 revision 2 receipt](<../build/windows-touch-15035/board/receipt.json>) · [15035 observations](<../touch/WINDOWS-15035.md>)

### Read controller identity and runtime progress

`MochaTouchSnapshot` uses the same GUID and attributes. It returns 64 little-endian bytes in every boot status, including before the first finger sample and after a failed conversion. A size query reports 64 with `EFI_BUFFER_TOO_SMALL`. A successful full read copies the last completed poll's counters from resident memory. It can complete while another caller holds the state poll lock and does no bus I/O.

| Offset | Encoding | Meaning |
|---:|---|---|
| 0–5 | 4 bytes, u8, u8 | `MTSN`, version 1, length 64 |
| 6, 7, 8 | u8, u8, s32 | MTDG status, boot stage and boot result |
| 12 | u8 flags | Bit 0 ExitBootServices committed, bit 1 SetVirtualAddressMap committed, bit 2 MTCH has a trusted cached sample |
| 13, 14 | u8, u8 | Registered and verified MMIO masks. Bits 0–3 identify CAR, PR7 GPIO, I²C4 and the optional PL031 fixture respectively. Verified is zero before map commit. |
| 15, 16 | u8, u8 | Sealed source and 7-bit address. RMI is 1/`0x20`, maXTouch is 2/`0x4a` and the fixture is 127/0. Both fields are zero before a successful seal. |
| 17, 18, 19 | u8, u8, u8 | Strict match mask (bit 0 RMI, bit 1 maXTouch), selected decoder mode (0 unknown, 1 F11, 2 F12, 3 native mXT, 4 HID mXT), reserved zero |
| 20, 24, 28 | u32 each | Completed decoder polls, fresh samples accepted (MTCH sequence), poll errors. Counters wrap at 2³². |
| 32, 36 | s32 each | Last raw poll return and most recent poll error. Errors persist through later success or idle. A rejected new sample records −22. |
| 40, 44 | s32 each | RMI and maXTouch probe results. Each is zero before discovery, one on strict match, or negative after exclusion/failure. |
| 48, 52 | u32 each | RMI and maXTouch evidence masks collected during boot |
| 56–63 | 8 bytes | Reserved zero |

RMI evidence bits 0–4 record F01, F11, F12, manufacturer 1 and an accepted non-flash F01 status. maXTouch bits 0–9 record HID ID `03eb:214f`, family `a4`, variant `04` or `0b`, valid info CRC24, T5, T9, T100, valid T7, scanning observed disabled and scanning confirmed active. Partial evidence remains available after a failed probe. A unique match can precede an activation or seal failure. Only a successful seal sets offsets 15 and 16. [Decoder evidence](<../touch/mocha_touch_decoder.c>)

After a successful board probe, both MMIO masks are normally 7 once SVAM commits. For example, a registered mask of 7 and a verified mask of 3 with status 4 identifies a failed I²C4 window. The firmware disables hardware polling as a group while retaining the independently verified bits, boot identity and most recent poll error. A ready status with zero accepted samples distinguishes a discovered panel from a delivered first contact. [MMIO conversion](<overlay/mocha_touch_map.c>) · [Runtime snapshot](<overlay/mocha_touch.c>)

### Read the boot I²C register capture

Revision 6 exports `MochaTouchI2cBoot` under the same GUID with attributes `0x6`. A size query returns 56 bytes. The board records I²C4 state during setup or discovery, while clocks and registers are accessible. EFI copies the captured words and terminal boot result to resident memory. Subsequent reads work after controller rollback, ExitBootServices and virtual remapping. The QEMU PL031 fixture leaves its Tegra sample flags clear. [Board capture](<../touch-platform/mocha_touch_platform.c>) · [EFI serializer](<overlay/mocha_touch.c>)

| Offset | Little-endian field | Meaning |
| --- | --- | --- |
| 0–5 | `MTIB`, u8 version, u8 size | Version 1, size 56 |
| 6, 7, 8 | u8 status, u8 stage, s32 boot result | Boot result as seen before the OS handoff. Later runtime-map status is available in MTSN. |
| 12 | u32 flags | Bit 0 before sample available, 1 after sample available, 2 the selected transfer queued headers, 3 setup or transfer hard error, 4 saw an address NAK, 5 saw a successful transfer. The last two bits cover the full discovery history. |
| 16, 20 | u32 address, s32 result | Selected seven-bit address, zero before any address was attempted. Result is the recorded setup or transfer errno. |
| 24, 28, 32, 36 | four u32 values | Before sample in order, packet status `+0x58`, FIFO status `+0x60`, GPIO input, interrupt status `+0x68`. |
| 40, 44, 48, 52 | four u32 values | After sample in the same order. For a queued transfer, the interrupt word records the event observed before write-one-to-clear acknowledgement. |

A setup failure can supply just the register state before rollback. For discovery, both sets of registers describe one selected exchange. The board retains the first hard error when present, then the first successful exchange, then an address NAK. GPIO bits 4 and 5 are samples from PV4 (SCL) and PV5 (SDA) with the pads in I²C mode. Their two levels describe the sampling instant. The GUI displays `no sample` when a validity flag is clear. [Win32 decoder](<../touch/check/firmware.c>)

### Revision 6 packet completion

Before takeover the firmware checks the previous owner’s active interface. Once it owns and resets I²C4, the first header can be queued when the configuration reads back correctly and the FIFO has eight free TX slots and zero RX entries (`(F60 & 0xff) == 0x80`). Under those conditions `P58[0]` may stay set at entry and at completion. Each exchange clears old IRQ state first. A single packet needs a fresh completion IRQ at bit 6 or 7. A combined write/read accepts fresh bit 6 (all packets complete). With only fresh bit 7, it requires `P58[24] = 1` (complete) and `P58[23:16] = 2` (the final packet). ID 1 or a clear complete bit cannot acknowledge that pair. Both paths require the exact expected byte count and empty FIFOs, with hardware errors checked first. [Inherited controller check](<../touch-platform/mocha_touch_platform.c#L388>) · [Owned controller and FIFO](<../touch-platform/mocha_touch_packet.c#L48>) · [Final packet check](<../touch-platform/mocha_touch_packet.c#L117>) · [Transfer loop](<../touch-platform/mocha_touch_packet.c#L173>)

Revision 5 stopped at stage 20 on this tablet. With revision 6 the user confirmed finger taps and drags in two separate boots: RAM WinPE, then the Windows 15035 desktop on the original TF card. The desktop boot used `fastboot boot`; the board firmware was not flashed. No panel model or on-device counter values were reported for either successful run. [Physical acceptance record](<../build/windows-touch-15035-0.2.1.0-r6/physical-acceptance.json>) · [Revision 6 tablet procedure](<../touch/WINDOWS-15035.md#修订-6-内存-winpe-实指测试>) · [Images and verification](<../touch/WINDOWS-15035.md#修订-6-文件与验证>)

## Runtime address handling

Discovery and power control run before the final EFI memory map. Resident polling uses direct calls and bounded buffers. A nonblocking ARM32 acquire/release lock covers page selection, data reads, cache update and serialization. The board registers three runtime MMIO windows, CAR status at `0x60006358` for `0x70` bytes, PR7 GPIO input at `0x6000d434` for 4 bytes and I2C4 at `0x7000c700` for `0x70` bytes.

The advertised 4 KiB pages begin at `0x60006000`, `0x6000d000` and `0x7000c000`. The prepared U-Boot memory-map builder assigns type `EFI_MMAP_IO` with `EFI_MEMORY_RUNTIME`. Boot-only PMIC, pinmux and I²C master setup use their physical addresses before EBS. The desktop and PE packages install `MCHA0001` with `_STA=0x0f` in the board DSDT, allowing Windows to bind its source driver even if controller discovery failed. [U-Boot memory-map builder](<../build/u-boot-src/lib/efi_loader/efi_memory.c#L305>) · [Board resources and vendor references](<../touch-platform/README.md#board-resources>) · [Board DSDT checks](<../windows-desktop/touch-board/board_checks.py>)

At the commit point of SetVirtualAddressMap, the firmware checks the entire physical span and its virtual destination against unique runtime MMIO coverage. It rejects a zero virtual page base before adding the register offset. It converts every registered pointer together. Missing or ambiguous coverage clears the pointers and disables touch while ordinary variables continue through their original runtime path. ARM relative relocation targets are collected before ExitBootServices. The test audit checks the linked image and all references originating in the overlay’s resident object sections.

## Isolated QEMU fixture and tests

For a full Windows PE test, apply `--profile qemu` to a separate prepared tree and merge `configs/qemu-fixture.config` into the existing ARM32 QEMU Windows profile. The board and fixture Kconfig choices are scoped to their respective targets. QEMU `virt` returns source 127. Full reads drive a 32-read cycle with press on read 9 and release on read 13 at `(416, 288)` on a `1536 × 2048` desktop. Size probes leave the cycle stationary. The optional `configs/qemu-mmio-smoke.config` reads the PL031 peripheral ID to exercise MMIO alias conversion in the EFI witness. Physical validation uses a board read with source 1 or 2 and a finger transition.

```sh
python3 mocha-uefi/touch-efi/tests/host.py
python3 mocha-uefi/touch-efi/tests/smoke.py qemu
python3 mocha-uefi/touch-efi/tests/smoke.py board
python3 mocha-uefi/touch-efi/tests/smoke.py default
```

The independent runners use invocation-private temporary builds and the project’s offline host tools. The board build links a small dummy RAM payload and verifies the compiled control tree. The default build compares the entire board image before and after staging with the option disabled. The QEMU EFI app checks the advertised service, sizing, writes, unrelated reads and the wire record across ExitBootServices. It switches to sparse page tables with a `+0x20000000` runtime alias, removes the physical runtime mappings, and interleaves diagnostic reads with 40 state reads across press and release. Additional boots omit the PL031 runtime mapping and leave its virtual page base zero. Both cases check diagnostic status 4, MTSN mapping bits, state unavailability and ordinary variable reads. A rejected EBS key and a rejected SVAM descriptor stride leave the respective handoff flag clear until the successful retry. The QEMU BIOS uses the first 64 MiB flash bank. The raw Mocha link is checked against the recorded 645,922,816-byte download capacity. The board packager also checks the padded Android image and reserved RAM boundary. [QEMU virt device tree](<../build/winacpi-virt.dtb>) · [Mocha RAM-boot receipt](<../build/mocha-winpe-desktop/physical-ramboot-20261124T192214.476166Z.json>) · [Board packaging bounds](<../windows-desktop/touch-board/build_firmware.py#L129>)
