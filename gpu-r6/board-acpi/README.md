# GK20A SSDT: offline, always absent

The released Mocha R6 desktop firmware still does **not** expose a GK20A ACPI device. This fixture adds one device only to an ACPICA process. Its private lab ID is `ACPI\MOCH0016`, its namespace path is `\_SB.G20A`, and its constant `_STA` is zero. It has **no enable switch**. The interpreter can explicitly evaluate the resource buffer even while the device is absent; that is not PnP enumeration or ownership of any physical resource.

## What was checked

The [ASL source](Gk20aAbsent.asl) declares only a device, HID, UID, status and current-resource buffer. The [compiled SSDT](out/Gk20aAbsent.aml) is 132 bytes (SHA-256 `c1d82e0ee717b567ecfebe7f91f9c8bcda7167afff5fcbe03e33f85a565de028`). iASL 20230628 reported zero errors, warnings, remarks and executable AML opcodes. ACPICA found no methods or OperationRegions contributed by this SSDT. It is not a replacement DSDT, firmware image or deployment package.

| Released R6 desktop DSDT branch | Original devices | Unchanged paths under the system bus (including bus) | Existing memory windows / IRQs / SystemMemory OpRegions | New GPU overlaps |
|---|---:|---:|---:|---:|
| Normal, 1,008 bytes | 7 | 54 | 15 / 3 / 6 | 0 |
| DPD-stuck, no Wi-Fi, 647 bytes | 4 | 29 | 14 / 2 / 2 | 0 |

The [audit](out/audit.json) records the original DSDT hashes, their body offset in the hash-pinned released Android image, baseline namespace/types, identity/status/resource values, OpRegion bounds, and both interpreter-returned resource buffers. Original table lengths and checksums are verified. For each branch a fresh, read-only ACPICA baseline is compared with DSDT+SSDT: five new namespace objects, no replaced paths and no changed compared values (26 normal, 16 DPD-stuck). ACPICA uses a synthetic hardware-reduced FADT, disabled startup execution of STA/INI, and no automatic return-value repair. Only static named objects are evaluated, and region metadata is inspected without evaluating region fields. No R6 AML power or GPIO method is invoked by the test.

On both branches the interpreter returned `_HID="MOCH0016"`, `_UID=0`, `_STA=0` and the **same 44-byte** `_CRS`. Its two 32-bit fixed read/write memory windows are `0x57000000..0x57ffffff` and `0x58000000..0x58ffffff`. The two separate Extended Interrupt descriptors are resource-consumer, level, active-high, exclusive: GSI 189 and 190. There is no ASIM window, display-controller resource, power resource, register method or interface.

The audit uses the actual returned buffer, not descriptors inferred from the ASL text. It checks every GPU memory interval and GSI against other GPU entries, every parsed existing DSDT current-resource buffer, and each literal SystemMemory OpRegion. Touching boundaries without sharing a byte are not conflicts. Negative controls deliberately overlap one SD window byte, a GPIO OpRegion, two GPU windows, and duplicate a board or GPU GSI. A separate control inverts IRQ polarity; the firmware-side validation rejects it. Zero conflicts applies only to resources declared in these two DSDTs; this is not a whole-chip ownership map, MADT audit, HAL allocation or proof that Windows can bind.

## Linux, INF and exact ARM SYS

The [pinned MiPadLinux DT](https://github.com/MiPadLinux/android_kernel_xiaomi_mocha/blob/8e2ed51f321777d3e1f21d9d72effaa9420ddd4e/arch/arm/boot/dts/tegra124-soc.dtsi#L603-L610) has level-high SPI 157/158 (GIC INTIDs 189/190); the extra 4 KiB aperture is [ASIM only](https://github.com/MiPadLinux/android_kernel_xiaomi_mocha/blob/8e2ed51f321777d3e1f21d9d72effaa9420ddd4e/drivers/gpu/nvgpu/gk20a/platform_gk20a_tegra.c#L487-L513). Level-triggering alone does not imply exclusive or shared. The actual [two Linux request calls](https://github.com/MiPadLinux/android_kernel_xiaomi_mocha/blob/8e2ed51f321777d3e1f21d9d72effaa9420ddd4e/drivers/gpu/nvgpu/gk20a/gk20a.c#L1352-L1371) pass flags `0`, not `IRQF_SHARED`. This supports an exclusive *fixture policy*, not a claim about every platform or Windows allocation. The three pinned source blobs are authenticated before comparison.

The [ARM cross-check](gate_bridge.py) pins the original [stage-one candidate](../miniport-stage1/candidate/MochaGpuGate.sys), packaged INF, link map, target ABI layout and [Thumb replay harness](../miniport-stage1/replay.py). The INF declares one NTarm System-class model for the exact evaluated HID, no LogConfig override, demand-start. No INF or driver change is required. The bridge builds simulated Windows raw/transformed descriptors from **each branch's actual AML output**. FixedMemory32 has no CM share flag, so device-exclusive memory and identity translation are explicit assumptions; HAL interrupt vectors `0x54/0x58`, DIRQL 5 and affinity masks 1/2 are synthetic. The ACPI polarity check is independent of the CM flags. The bridge explicitly invokes the callback despite `_STA=0` to test a contract, not to simulate PnP discovery.

Each branch executes 4,314 Thumb instructions from the unchanged SYS (SHA-256 `3ea40b13b72eb8a596c8cf0999458454b89b9b133b33384a8c68d43631145224`). Its 14 callback steps include accepting the derived ID and valid resource pair, rejecting the audio ID, shared or edge interrupts, the raw DT SPI instead of the GSI, duplicate GSI/vector, shifted/short windows and mismatched translated memory; the accepted resources are released. Zero hardware regions were mapped. This is neither a Windows PnP run nor hardware, GPU, KMD/UMD, display or D3D execution.

## Reproduce

Run from this directory in the existing checkout. It needs local ACPICA 20230628 under `mocha-uefi/.deps/acpica/usr/bin/`, R6 release artifacts under `mocha-uefi/build/windows-touch-15035-0.2.1.0-r6/desktop/`, the pinned Git objects in `../board/references/` and the unchanged sibling `../miniport-stage1/`. The system Python used here has pefile 2023.2.7 and Unicorn 2.1.4. No downloads, WIM mounts or host trust changes are required.

```sh
work=$(mktemp -d)
/usr/bin/python3 -B verify.py --out "$work/out"
diff -qr out "$work/out"
/usr/bin/python3 -B archive.py --out "$work/Mocha-GK20A-absent-acpi-dev.zip"
```

[Verification](verify.py) and [archiving](archive.py) require new output paths. Archiving rebuilds and replays in a fresh directory, compares the AML and normalized JSON byte-for-byte, includes a receipt and SHA-256 manifest, then reopens the zip to check every member. Reports omit changing host pointer values from ACPICA, but retain evaluated values and table/driver hashes. The archive includes the inert SSDT, its sources and audit evidence, not the original R6 firmware, any VM, an enable mechanism, signing material, installer or flash utility. Do not use the fixture as a firmware update.
