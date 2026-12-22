# Mocha GPU: the Windows node, not the rendering engine

[MochaGpuNode.exe](candidate/MochaGpuNode.exe) is a read-only Windows ARM32 console diagnostic for the **private R7 ACPI ID**. Integrate this one EXE into the optional diagnostics payload, separate from the driver store. There is **no driver or installer** in this directory. The executable does not replace the existing [all-node resource probe](../board/README.md) or [desktop display-path check](../desktop-display-path/README.md).

## What can actually be supplied

| Input checked | What it supports |
|---|---|
| ARM32 Enterprise 15035, index 1 (324 DriverStore INFs); stock PE indices 1/2 and R6 serviced PE index 1 (178 each) | No matching GK20A display package in the [disk inventory](../board/out/windows-evidence.json). BasicDisplay/BasicRender and desktop WARP are not a GK20A KMD/UMD. |
| Surface RT 9200 ARM32, index 1 (347 INFs) | Original NVIDIA package 9.17.13.0653 names Tegra 3, ID **ACPI\NVDA0105**, with an ARMNT KMD and UMD. Not K1. The catalog contains compatibility-publisher certificate metadata: this is not a verification of payload membership, a trusted chain on 15035, or a license/support statement for Mocha. Do not retarget it. |
| Local GK20A sources and candidates | The [unsigned KMDF resource gate](../miniport-stage1/README.md) is System-class, not a display miniport. The [WDDM link tests](../wddm-link/README.md), [display-only callbacks](../dod-present/README.md), and [Linux firmware study](../firmware-format/README.md) do not provide a native accelerated KMD/UMD. |

The [scoped package search and target ABI analysis](../board/README.md#原包与-wddm) found no authentic signed GK20A KMD **and** matching ARM32 UMD for this board/OS. This is a conclusion about the identified sources, not every private OEM archive. To change that result requires an unmodified vendor package with evidence for this silicon/board identity and 15035 ARM32 ABI, and verification of catalog membership, signatures and a trusted chain. No donor substitution, INF modification or trust change is proposed here.

R6's [release inspection](../board/README.md#板级证据) found no GPU in the inspected Windows DSDTs and a disabled GK20A DTB node. The R7 [desktop](../../build/windows-cpu-gpu-15035-r7/candidate/verification.json) and [PE](../../build/windows-cpu-gpu-15035-r7/pe-kernel/verification.json) receipts record a 133-byte [present SSDT](../board-acpi/Gk20aPresent.asl), SHA-256 b1eb27d826af58bc55201a698061c3aab806900ac4be76798ea5cf82a9c084fc. Its private _HID is MOCH0016, _STA is 0x0F. A table in an image is not evidence Windows took that boot path, saw the node, bound a service or allocated a resource. This utility tests that gap only. A different vendor identity is deliberately out of scope.

## Optional local observation

No hardware, Windows machine, Windows installation or VM was used for this release. For a separately authorized future local check on the intended 15035 ARM32 desktop/PE, use a normal command prompt; collect stdout and the immediately following exit code. Do not run by installing any driver. If existing application policy refuses the unsigned program, stop and record that it was not run; do not change trust settings. No particular privileges are assumed. For example, in the directory containing the executable:

~~~cmd
MochaGpuNode.exe
echo %ERRORLEVEL%
~~~

The EXE makes only local ConfigMgr read/free calls, writes to existing stdout, and exits. It does not emit instance IDs, class/driver registry paths or arbitrary service strings. Only Windows-assigned OEM INF basenames of the form oem<1-10 digits>.inf are disclosed. It does not access the device, use a private IOCTL, stage an INF, map any address, register an ISR or change registry, PnP, ACPI, signatures, clocks, reset or scanout.

| Actual report | Meaning |
|---|---|
| Exit 0, result=no_present_target | No exact ID in the present ACPI nodes this completed snapshot admits. Does **not** report physical absence. |
| Exit 0, result=one_present_target | Exactly one ACPI-enumerated present devnode had ACPI\MOCH0016 as an exact case-insensitive element of its *hardware* ID list. Not a matching compatible ID, stale instance string, or shape match. Read the fields below before drawing a binding conclusion. |
| Exit 2, result=ambiguous_multiple / incomplete | Multiple exact devnodes, or some data were denied, malformed, too large, changed or otherwise unreadable. Neither a clean negative nor a clean pass. error.* values are ConfigMgr codes for failed API calls, or the reported key, length or flags for a validation failure. |
| Exit 3 | Standard output unusable or partial. Do not treat a partial report as authoritative. |

For each exact node, the [production C](node.c) queries these facts independently on **that DEVINST**:

- **Binding evidence:** service (MochaGpuGate / BasicDisplay / nvlddmkm / other), setup class (System / Display / other), driver_key, selected_id and INF. Missing is different from a failed query. The driver key is the software-key property, not a path opened or a binary authenticated. selected_id=other may be a compatible or less specific match. A service name or OEM INF by itself cannot establish which binary ran, its publisher, or that its ABI is correct.
- **PnP status:** started and driver_loaded_flag are the reported DN_STARTED and DN_DRIVER_LOADED bits. A problem code is meaningful only under DN_HAS_PROBLEM. PnP status/problem is checked again after the other queries; a changed status makes the result incomplete. These queries are not atomic: unchanged flags do not rule out other PnP state changes. Missing properties and a stopped/problem node are valid observations, not automatically query errors.
- **Allocated resources:** only the first **ALLOC_LOG_CONF**, never requirements or forced/boot configs, and never another device's data. Mask bits 0 and 1 require the entire inclusive 0x57000000..0x57ffffff and 0x58000000..0x58ffffff windows. A shape requires those two and only those, two distinct IRQ allocations not marked edge, and no other descriptors. Number and flags/group of each reported IRQ are included. Windows IRQ numbers need not be raw GSIs 189 and 190. The [shape decoder](../board/resource.h) is not the stage-1 driver's raw/translated paired check. No proof of exclusivity, electrical polarity, power, ownership, interrupts firing, memory access or device execution.

A system-class MochaGpuGate, even with started=yes and the exact allocated shape, is **only a resource gate**. A Display-class node is also not a rendered frame. Validated native acceleration still needs the compatible trusted package and independent nonsoftware adapter/render execution evidence. Do not infer that the existing panel, BasicDisplay or WARP is driven by GK20A.

## Exact offline test results

~~~text
MochaGpuNode.exe 7680 bytes a26991bad1c16696b72ef567c06b7f2f4b150382650b72eb167e6f5b64f0c4b4; 14 direct named imports in 4 WIM indices
35 host scenarios passed; full stdout, exits, per-node allocation association, balanced handles; UBSan
Reproduced PE, imports.json and host-tests.json byte-for-byte: True
~~~

The [import receipt](candidate/imports.json) covers PE32/ARMNT, Thumb entry, console subsystem, 11 direct CFGMGR32 and 3 KERNEL32 named imports, no delay imports, and actual direct exports in hash-verified 15035 Enterprise index 1, stock PE 1/2 and R6 serviced PE 1. It does **not** demonstrate a successful Windows load or that another image has the same providers. The [host receipt](host-tests.json) includes every scenario's complete stdout, exit and handle balance; the Linux [fixture](test_host.py) compiles the same C with typed, synthetic ConfigMgr calls and UBSan. The Windows executable was built and inspected, **not executed**. Example fixture decisions, not device observations:

| Test input | Exact selected stdout fields | Exit |
|---|---|---:|
| One exact node, no service or allocation, PnP problem 28 | started=no; problem_code=0x0000001c; service=missing; allocated=none; result=one_present_target | 0 |
| Resource gate, PnP started, windows and sample IRQs 43/71 | started=yes; service=MochaGpuGate; setup_class=System; selected_id=exact_hardware_id; allocated=two_windows_two_nonedge_irq_shape; result=one_present_target | 0 |
| Tegra 3 ID or a near-ID even with the right windows | present_exact_nodes=0x00000000; result=no_present_target | 0 |
| Two exact nodes / status changed while reading | result=ambiguous_multiple / result=incomplete, respectively | 2 |
| Nonprogressing output write | No reliable stdout | 3 |

Rebuild in the existing checkout, from this directory. Requires the existing Clang/LLD 18 toolchain, C host compiler, Python 3.11+ with pefile, UBSan, wimlib, and the three inventoried WIM files. No network, signing, OS boot or new dependencies are needed in this workspace. Both generated destinations must be new. Scratch output can be outside the source tree.

~~~sh
work=$(mktemp -d)
/usr/bin/python3 -B build.py --out "$work/build"
/usr/bin/python3 -B test_host.py --out "$work/host.json"
cmp candidate/MochaGpuNode.exe "$work/build/MochaGpuNode.exe"
cmp candidate/imports.json "$work/build/imports.json"
cmp host-tests.json "$work/host.json"
~~~
