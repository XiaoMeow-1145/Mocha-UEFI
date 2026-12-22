# Mocha Android CPU owner: two different Linux inputs

**The stock-matched source selects Tegra SMP. A different Mocha recovery kernel can select PSCI *inside* that Tegra callback. Neither establishes who released a secondary core in the Windows PE1 boot.** Keep its single enabled GICC. These are offline Linux-consumer findings, not authorization for a pre-EFI call, register access, ACPI change or media update.

| Evidence | MIUI board DT and published MiCode source | Separately held recovery image |
|---|---|---|
| Identity | The [MIUI boot receipt](<../../build/windows-avwifi-15035/wifi-board/oem-board.json#L2>) records the official recovery ZIP's **boot** member. Only its [retained DT](<../../build/windows-avwifi-15035/wifi-board/miui-cn-board.dtb>) was rehashed here. | The [local ZIP](<<home>/下载/BootBlobs-MIUI-mocha-TOS.zip>) contains a **recovery** member, not the MIUI boot member. Its ramdisk identifies MI PAD / mocha, Lineage 7.1.2 `eng/test-keys`. The kernel identifies itself as 3.10.108_SmokeR24.2-V1.00. The package name is not an attestation. |
| Packaged DT | Root `nvidia,mocha`, `nvidia,tegra124`; no PSCI-compatible node. | Root `nvidia,tn8`, `nvidia,tegra124`; `/psci` is `arm,psci-0.2`, method `smc`, status `okay`. Both DTs have board IDs `1780:1100:3:A:7` and `1845:1000:0:A:7`. Neither has a `/cpus` node or explicit CPU enable/release property. |
| Kernel path | The [Mocha machine descriptor](<../../.deps/mocha-touch-kernel-temp/arch/arm/mach-tegra/board-ardbeg.c#L1592>) matches [the Mocha compatible list](<../../.deps/mocha-touch-kernel-temp/arch/arm/mach-tegra/board-ardbeg.c#L1549>) and selects `tegra_smp_ops`. The [published defconfig](<../../build/windows-avwifi-15035/wifi-board/xiaomi-mocha_user_defconfig#L483>) enables SMP with four possible CPUs, not ARM PSCI. [Prior blob-level provenance](<../cpu-owner-audit/README.md#L10>) ties the source to MiCode `79b4898e25fe3b506ff902e182b47068598c838a`. This is not a byte match to the stock executable. | Embedded IKCONFIG enables SMP, NR_CPUS=4, ARM_PSCI and TRUSTED_LITTLE_KERNEL. The matching descriptor still selects `tegra_boot_secondary`. Its Tegra124 path tests a runtime condition, as detailed below. |
| Android init | No exact stock boot kernel or ramdisk was identified among the checked project and named download inputs. | With header `androidboot.hardware=tn8`, ramdisk `init.rc:5` imports the hardware-specific file. `init.recovery.tn8.rc:16-17` requests CPUquiet max/min online counts 4/1. That is OS policy, not observed hotplug success or a firmware entry point. |

## What the compiled recovery kernel selects

1. The [symbol decoder](<selector.py#L8>) checks 73,983 kallsyms addresses, every 256th name marker and all 256 token offsets. It resolves functions in the **decompressed Linux image**, not in the ZIP's opaque boot/secure members. Addresses below are Linux link VAs, not hardware readouts.
2. The [DT-to-SMP check](<selector.py#L60>) follows the descriptor table used by `setup_machine_fdt`. Only one of eight descriptors matches the packaged root: TN8 at `0xc10f75b0`. This is the DT in the recovery member, not a capture of possible loader changes. On its SMP initialization path, `setup_arch` passes that descriptor's ops pointer at +0x24 to `smp_set_ops`; the fourth slot of table `0xc10f9534` reaches `tegra_boot_secondary` at `0xc0c47d50`. The generic `boot_secondary` reads the same installed slot. Replacing the root with the MIUI compatible list gives **no** match in this binary.
3. On its Tegra124 branch the [compiled callback](<selector.py#L93>) tests a Linux global (link VA `0xc16b0438`). The on-disk Linux image ends at `0xc12fa2c0` (exclusive), so the value there is not stored in the image. No verified writer of that guard was identified; it is **not** assumed to equal the PSCI probe result. Nonzero goes through the member at +8 of the PSCI ops object with Linux's `tegra_secondary_startup` destination. The [Linux PSCI 0.2 initializer](<selector.py#L109>) independently resolves to the matching DT-table entry and publishes `psci_cpu_on` to that **same member** on its successful path. Zero instead takes Tegra-specific handling, including a conditional Flow Controller path. This is conditional code, not a live flag value, a successful PSCI probe, or proof of AP execution. A check for a PSCI string, a config flag or even the first callback alone gives an incomplete answer.

## Input identities

All digests below are SHA-256. Android member-relative offsets are computed using its legacy header and 2,048-byte pages by [the intake code](<inputs.py#L126>); no nested file is written to disk.

| Input | Bytes / location | SHA-256 |
|---|---|---|
| MIUI boot member (prior receipt only) | 8,921,088 | `3f6c561e9c8dcbab9bb717adadbabd2d92841665eb7f51eba9f112f4b432d49f` |
| MIUI retained DT | 84,648; prior boot offset 8,835,072 | `4a274221594e83fee7a721a69e3178f5a8c1474302eb948165f2166e78661f54` |
| Held recovery ZIP | 17,777,734 | `dc045943131a6d5cb406e741c76a109eac83cff860b1e2b16c99db40661b45ff` |
| Recovery member | 15,785,984 | `7f9a1224447a0aa1ec0f01cbd0e6b7239334ab9c5f0e6607518f7c48e687482a` |
| ARM zImage | 6,983,912; offset 2,048 | `5d86ed6eb0973d17ee1e2e9f4e4e977151deb7d4c9a25718d700418f4d3774a9` |
| Uncompressed Linux | 19,866,304; LZMA stream at zImage +9,240 | `2b20058a16eae267280bdcd1b2ed0e08de4645454940fe5aaa5cc6726a316516` |
| Recovery ramdisk | 8,665,580; offset 6,987,776 | `1d89568bc0e3c2f6ded4d36f9b8e23392d0cef45e179c02847ca908f00aad8ca` |
| Recovery DT | 129,386; offset 15,654,912 | `ff2d8faf3af582524ad30bc55b30c7dd53f3dfd8f204ee1f2009a373c8ef0b5a` |

The names `blob` and `tos.img` in the same local archive are leads, not a binding to PE1. Their observed member sizes and SHA-256 were 4,428,524 / `e07800ba8b601a77b97aef45147e7398a054d56424b2d91ae7c9f487d88c14af` and 2,101,760 / `100c337722e0d4387e83d7b404341c67121f2ce1e52edcfd5a85e809efdec812`, respectively. No private instructions or installer were analyzed or executed. The verifier reads only the recovery member inside the pinned ZIP.

## Reproduce and interpret

From the Mocha project root, Python 3 with standard-library LZMA support only:

~~~sh
# Stock-source/retained-DT check without the optional nonstock ZIP:
python3 -B triad-r7/cpu-os-owner/verify.py
# Positive controls and ten semantic mutations of the nonstock bytes in memory:
python3 -B triad-r7/cpu-os-owner/verify.py --self-test "$HOME/下载/BootBlobs-MIUI-mocha-TOS.zip"
~~~

[Negative controls](<verify.py#L15>) bypass digest checks *only for synthetic mutations in memory*: mismatched board variants, non-enabled PSCI DT node, wrong machine callback, absent guard, wrong PSCI member, wrong Linux destination, bogus or disconnected publication, and false stock identity all fail. The regular intake pins the archive before decompression. Output is JSON on stdout, with the actual guard, monitor reply, observed AP execution and Windows handoff left null; no experiment binaries, kernel, ramdisk or extracted private payload are retained.

**What would change the Windows conclusion:** an existing record linking the Windows session to a particular predecessor and its documented chainload AP handoff, or equivalent same-session per-AP evidence of entry, identity, wake route and ownership through OS takeover. A matching board ID, packaged PSCI node, community recovery, or two opaque blobs in one ZIP do not supply that. No U-Boot or VM checks were repeated.
