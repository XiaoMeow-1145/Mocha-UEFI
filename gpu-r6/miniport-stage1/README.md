# Mocha R6 GK20A: stage 1 resource gate

**这是一个未签名的 ARM32 Windows KMDF PnP 驱动候选，不是显示 miniport。** 它只检查受控 ACPI 设备的身份和两份已分配资源表，不读芯片。现有 R6 没有发布此 GPU 的 ACPI 节点，不能绑定这个候选。没有 Windows 启动、装载、真机测试或 D3D 加速结论。

| Result | Evidence |
|---|---|
| Unsigned native PE32/ARMNT, 8,704 bytes | [Candidate SYS](candidate/MochaGpuGate.sys), SHA-256 `3ea40b13b72eb8a596c8cf0999458454b89b9b133b33384a8c68d43631145224` |
| 5 direct imports found in original Enterprise ARMNT 15035 WIM, index 1 | [Build, provider hashes and versions](candidate/build.json) |
| 150 scripted callback steps, 30,381 actual final-SYS Thumb instructions; 0 hardware regions mapped | [ARM replay and per-step status](candidate/arm-replay.json) |
| Second isolated build and replay: all 6 candidate artifacts byte-identical | [Independent rebuild receipt](reproduced.json) |

## What is permitted

- The [NTarm INF](MochaGpuGate.inf) matches exactly `ACPI\MOCH0016`, a proposed **private lab ID** (`_HID` `MOCH0016`), not a registered vendor claim or an identity found on a shipping Mocha. Class `System`, service demand-start. No compatible-ID wildcard, ROOT model, display class, lower/upper filter, interface, coinstaller, extension INF, catalog, staging, signing or installation tool. The [candidate INF](candidate/MochaGpuGate.inf) is the same source encoded as UTF-16LE with BOM and CRLF.
- [GateIdentity](gate.c) rechecks `DevicePropertyEnumeratorName` = `ACPI` and an exact case-insensitive element in the hardware-ID `REG_MULTI_SZ`. A ROOT-enumerated node with a copied ID, a compatible ID alone, a suffix/prefix match or malformed/truncated property cannot create the FDO. A valid ACPI devnode attests only what the enumerator reported, not the silicon model or authorized firmware provenance.
- [GateResources](gate.c) requires **four** raw and four translated, index-paired, device-exclusive descriptors. Any paired permutation is legal. Both memory entries must be read/write, 32-bit, identity-translated, exactly `0x57000000..0x57ffffff` and `0x58000000..0x58ffffff` (16 MiB each), once each. No third ASIM aperture, display controller, other length/base, large-memory alias or additional descriptor.
- Both IRQs must be line/level, one raw GSI `189` (stall), one `190` (non-stall). The raw level may be zero/unspecified or equal the raw vector. Require two distinct nonzero translated vectors (not message/sentinel tokens), valid DIRQL, nonzero target affinity, group 0 if present. The Windows HAL vector **need not equal the raw GSI**. Source sense is active-high; the legacy CM level flag alone does not prove actual electrical polarity or that interrupts can be delivered. No ISR is registered.
- This is deliberately a narrow **acceptance policy** for a dedicated future node, not a decoder for all valid Windows resource representations. Renumbering or legitimate flags/extras outside this contract fail `STATUS_DEVICE_CONFIGURATION_ERROR`; do not silently loosen it to make a machine start. No synthetic ACPI node, firmware change, ROOT device or current-device ID substitution is shipped.

## PnP and power

The [KMDF driver](driver.c) registers callbacks via `FxDriverEntry` → `DriverEntry` → `WdfDriverCreate`. WDF owns underlying IRP dispatch and cancellation, lifetime and deletion. Per FDO it retains one interlocked software phase (`idle`, `prepared`, `D0`, `gone`). `PrepareHardware` checks both lists before publishing `prepared`; D0 entry/exit only changes the phase. Stop/release returns to `idle`, so restart revalidates both lists. Stop/remove queries do not mutate the phase; a canceled query needs no rollback. Surprise removal and cleanup mark `gone`; later exit/release do not resurrect it. Release after failed prepare is harmless. A queue-create failure propagates out of DeviceAdd for framework cleanup.

No power-policy ownership, named link, control device, user interface, memory mapping, register access, clocks, reset, rail, DMA, ISR, GPU firmware or display operations. Create requests complete `STATUS_ACCESS_DENIED`; the default queue completes other I/O with `STATUS_INVALID_DEVICE_REQUEST`. No address or IRQ survives a callback. No KMD/UMD, WDDM DDIs, D3D, scanout, modeset or BasicDisplay takeover. “D0” is an observed callback/state in this model, not evidence the silicon is powered.

## Inputs and limits

- Pinned [MiPadLinux commit](https://github.com/MiPadLinux/android_kernel_xiaomi_mocha/tree/8e2ed51f321777d3e1f21d9d72effaa9420ddd4e): [Tegra124 GK20A node](https://github.com/MiPadLinux/android_kernel_xiaomi_mocha/blob/8e2ed51f321777d3e1f21d9d72effaa9420ddd4e/arch/arm/boot/dts/tegra124-soc.dtsi#L603-L610) lists SPI 157/158, level-high. GIC SPIs start at INTID 32; this gives the proposed ACPI GSIs 189/190, **not** 157/158. [Linux resource table](https://github.com/MiPadLinux/android_kernel_xiaomi_mocha/blob/8e2ed51f321777d3e1f21d9d72effaa9420ddd4e/drivers/gpu/nvgpu/gk20a/platform_gk20a_tegra.c#L487-L513) explicitly labels the 4 KiB `0x538f0000` resource as ASIM-only. [Build script](build.py) verifies the pinned reference-tree ID and five source blob IDs/bytes before linking.
- The separate [R6 board evidence](../board/out/board-evidence.json) found `gpu@57000000` disabled in the R6 DTB and no corresponding GPU ID in the inspected released desktop or RAM-PE DSDTs. DTB data is not a Windows devnode and the resource-only driver cannot change this. See also the [offline WIM inventory](../board/out/windows-evidence.json); absence in the inspected driver store is not proof that no external driver exists.
- Original Enterprise WIM SHA-256 `527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178`. Read-only extracts from index 1: `ntoskrnl.exe` 10.0.15035.0; `WdfLdr.sys` and `Wdf01000.sys` 1.21.15035.0. The kernel provided `RtlCopyUnicodeString`, the loader provided the four imported bind/unbind names. WDF calls themselves use the function table, not PE imports. Checking imports, native PE metadata, checksum, empty security directory, CFG flags and WDF version is **not** CI acceptance, a real framework dispatch test, Windows boot or proof of installability.
- [Replay harness](replay.py) uses Unicorn to load the final SYS at its preferred base, dispatches through callback pointers **registered by that executable**, and checks target-compiled struct offsets/WDF indices from the [separate ARM COFF probe](candidate/arm-layout.json). The loader cookie and IAT, WDF bind/table and object semantics, assigned descriptors, callback order, and request completion are modeled. Boundary calls are allowlisted; arbitrary calls and hardware addresses are not serviced. It does not execute the Windows PnP manager, ACPI.sys, real KMDF binary, actual GIC or GPU. The [link map](candidate/MochaGpuGate.map) is a test input, not a hardware trace.
- Covered: wrong enumerator/IDs and lengths, failed bind/create/queue, 24 valid paired orderings, missing/extra/null and mismatched descriptors, wrong base/size/flags, duplicate BAR/GSI/vector, ASIM/DC rejection, GSI vs SPI/HAL vector, bad DIRQL/affinity, duplicate starts, idle/resume, query cancellation (unchanged state), stop/restart, normal/surprise removal and denied I/O. These are callback-level replay steps, **not 150 Windows boot tests**. No old VM, TF card, real device, existing boot media, firmware image or host trust state was modified.

## Reproduce offline

Run from `mocha-uefi/gpu-r6/miniport-stage1/` in the existing checkout. The relative input layout is intentional: under `mocha-uefi/` the originals are `.deps/wdk-rs5/`, `touch/vhf/.build/kmdf-1.21/`, `desktop/.build/tools/usr/` (clang/LLD 18.1.3), `.deps/windows-tools/wimlib-noble-1.14.4/sysroot/usr/` and `.deps/windows-media/15035-arm32/sources/install.wim`; the checked Git tree and sources are under `gpu-r6/board/references/`. These third-party inputs are not distributed in the stage archive. This host used `/usr/bin/python3` 3.12.3, pefile 2023.2.7 and Unicorn 2.1.4. WDK 10.0.17763.0 ARM libraries, KMDF 1.21 and `NTDDI_VERSION=0x0A000003` are used deliberately. All commands below write only new temporary artifacts; none installs a driver.

```sh
work=$(mktemp -d)
# Quick check of the shipped SYS, no WIM / toolchain required:
/usr/bin/python3 -B replay.py --package candidate --report "$work/replay.json"
cmp candidate/arm-replay.json "$work/replay.json"

# Clean build from C + INF, verify original WIM, replay, compare all six outputs:
/usr/bin/python3 -B reproduce.py --report "$work/reproduced.json"
cmp reproduced.json "$work/reproduced.json"

# To retain a fresh SYS, generated INF, map and target ABI yourself:
/usr/bin/python3 -B build.py --out "$work/candidate"
/usr/bin/python3 -B replay.py --package "$work/candidate" --report "$work/candidate/arm-replay.json"
diff -qr candidate "$work/candidate"

# Repack the development archive (17 entries including its internal SHA256SUMS):
/usr/bin/python3 -B archive.py --out "$work/MochaGpuGate-stage1-dev.zip"
```

The [reproduction helper](reproduce.py) and [archive helper](archive.py) require fresh output paths. The archive contains only source, candidate, map, ABI, receipts and SHA-256 manifest, with fixed member ordering and timestamps. No signing tools, keys, WIM blobs, vendor libraries, catalog or installer are included. Restore `miniport-stage1/` alongside the existing `board/` evidence in `mocha-uefi/gpu-r6/` for a full rebuild; quick replay is self-contained apart from Python dependencies.

## Next evidence to obtain

Before any GPU register access, make an isolated **offline ACPI fixture** for a proposed dedicated `MOCH0016` node and validate `_HID`, `_STA` and `_CRS` with an AML interpreter. Compare both memory windows, two GSIs, polarity, trigger and sharing against this contract and check overlap with all existing R6 resources. Do not publish or flash it as part of this stage. A later independently authorized environment must then show a genuinely enumerated ACPI devnode, its allocated Windows raw/translated lists, and a PnP start/stop/restart/remove trace. Neither an AML fixture nor this replay replaces that test. Power/reset ordering, firmware provenance, SMMU isolation and a real submission/completion path remain prerequisites for a graphics driver.
