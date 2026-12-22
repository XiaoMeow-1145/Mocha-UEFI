# GK20A: consume the WDDM start assignment

This source component turns the Windows assignment for **ACPI\MOCH0016** into two checked CPU-physical aperture ranges and two interrupt records. It is not a miniport, a device provider, or a successful DxgkDdiStartDevice. It does not change Code 28.

## Integration contract

Call MochaGpuCollectStartResources at PASSIVE_LEVEL during the real [DxgkDdiStartDevice](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dispmprt/nc-dispmprt-dxgkddi_start_device), with **that adapter's** dxgkrnl interface and PDO saved from AddDevice. It calls [DxgkCbGetDeviceInformation](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dispmprt/nc-dispmprt-dxgkcb_get_device_information), checks the returned PDO by pointer identity, then calls [IoGetDeviceProperty](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdeviceproperty) for enumerator and hardware IDs on that PDO. It checks the whole bounded MULTI_SZ as printable, non-space ASCII for this ACPI device, initializes the buffer to non-ID bytes before each query to reject missing terminators, requires the exact hardware ID, and does not consult compatible IDs, names, substrings or resource shape as a substitute. The context-owning adapter calls the extended collector with its live AddDevice pointer as well as the saved PDO. Both fields must match the single successful reply before the first property read. The original three-argument API supplies only a PDO. [15035 callback evidence and replay](<../gpu-start-handoff/README.md>)

- The live input is the OS-owned [DXGK_DEVICE_INFO](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/dispmprt/ns-dispmprt-_dxgk_device_info) translated list. The ABI supplies **no byte length**: use only the valid OS object. For an independently byte-counted copy use MochaGpuDecodeTranslatedCopy; that API cannot establish ownership. The supported ARM32 shape is one full descriptor, four ordinary 16-byte partials, 84 bytes total; no variable tail.
- The published [board SSDT](<../../build/windows-triad-r7/board/gpu.aml>) equals the [passive-board SSDT](<../../build/windows-triad-r7/passive-board/gpu.aml>), SHA-256 b1eb27d826af58bc55201a698061c3aab806900ac4be76798ea5cf82a9c084fc. G20A: HID MOCH0016, UID 0, STA 0x0f. Both Memory32Fixed RW windows are 16 MiB, at 0x57000000 and 0x58000000; both exclusive level-high interrupt declarations are GSIs 189/190. These constants reject unexpected assignments; they never substitute for a missing assignment.
- The helper requires two exclusive RW memory assignments of that shape and two distinct exclusive level-sensitive interrupt assignments: nonzero vectors/affinities, usable DIRQL, group zero. It records actual vectors, DIRQLs, affinities and descriptor indices. **Windows vectors are not GSIs.** The translated records do not prove polarity or stall/nonstall roles. Descriptor order may vary. Other flags, counts, address translations or shapes are unsupported.
- [The API](<start_resources.h>) returns values, not PnP pointers, register mappings, DMA addresses or interrupt connections. MochaGpuDescribeSpan checks the complete snapshot and performs nonwrapping range arithmetic. MochaGpuForgetStartResources invalidates it. The owning miniport must serialize with stop/remove, rebalance and power transitions; invalidate before each start and discard on failure. Non-success clears a valid output except when the fixed-size decode or span input overlaps it. In that case the helper returns `STATUS_INVALID_PARAMETER` and preserves both buffers. A successful plan does not authorize hardware access.

The prior [ConfigMgr probe](<../../gpu-r6/board/pnp.c>) reads user-mode resource descriptors, the [stage-one gate](<../../gpu-r6/miniport-stage1/gate.c>) is an admission gate, the [contract check](<../gpu-contract/check_runtime.py>) checks observations, and the [PMU transport](<../gpu-driver/pmu_transport.c>) works on ordinary DMEM captures.

## Offline verification

From this directory:

~~~sh
/usr/bin/python3 -B check.py --json
/usr/bin/python3 -B check_overlap.py
~~~

[The verifier](<check.py>) checks both pinned AML inputs and disassembles the shared bytes; validates local WDK 10.0.17763.0 input hashes; compiles with Clang 18 (Thumb-2 ARMNT, Cortex-A15, RS2 NTDDI 0x0A000003); and checks the sole kernel import against the pinned local ARM32 15035 kernel. Only the public Vista callback prefix is used. Two independent builds must match. A no-entry PE32 is used only to run the linked [Thumb code on guarded buffers](<replay.py>); the temporary directory is discarded. No network, OS, VM, MMIO access or PnP provider is involved.

Verified: **2,597 ARM calls**, 2,489 non-success outcomes as expected. Includes 24 descriptor permutations and 1,120 malformed-descriptor cases per decode/collect entry, every short copy, ID and callback failures, and stale-output invalidation. The current standalone object is 3,143 bytes with SHA-256 `0821bd7bca28c2aa9b2728c163ad3f1f9733ef33b025095abe88e5f2855b580e`. The sole undefined symbol is __imp_IoGetDeviceProperty. The separate overlap replay checks six rejections with an unchanged buffer page and four successful cases where the input and output are exactly adjacent.

The adjacent [aperture owner](<../gpu-apertures/README.md>) consumes this live resource path. Still needed: a real devnode and start assignment, owning miniport and PnP/power lifetime, verified silicon/power/clock/reset, IRQ routing/service, DMA isolation and GPU firmware/engines. WDDM registration, device start, rendering and scanout are not tested. No INF/SYS, signing, installation or boot-media modification.
