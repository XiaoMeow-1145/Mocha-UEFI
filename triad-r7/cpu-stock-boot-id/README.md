# Round 15 · Stock MIUI boot kernel and CPU configuration

**The stock MIUI V9.2.4.0.KXFCNEK boot member matches all three prior identity fields**, with 8,921,088 bytes, SHA-256 `3f6c561e9c8dcbab9bb717adadbabd2d92841665eb7f51eba9f112f4b432d49f` and CRC32 `899a64a5`. Its ARM Linux banner identifies `3.10.24-g0a44c6c`, GCC 4.7, `#1 SMP PREEMPT Fri Apr 6 01:37:01 CST 2018`. The packaged kernel's embedded config sets `CONFIG_TRUSTED_LITTLE_KERNEL=y`. The published MiCode config explicitly disables that selector. This difference establishes which option the OS build included. Runtime firmware identity and responding CPUs remain unobserved. [Prior member identity](../../build/windows-avwifi-15035/wifi-board/oem-board.json#L2) · [Measured receipt](receipt.json)

| Measured OS component | Bytes | SHA-256 |
| --- | ---: | --- |
| ARM zImage | 7,697,392 | `98de051c38783fca58cc5f9738c7aeec054702d2dba8d866741a2bc5d189a78d` |
| Decompressed Linux Image | 16,557,772 | `d835a07d366086f078769d61760605c899bb4c102484a2192d47201d92e2cfc7` |
| Embedded IKCONFIG | 118,887 | `323c41f7960dee14f078b75099837e0f37612d552ce2f187fbf9a14e576e7b73` |
| Packaged DTB, also matching the previously retained DTB | 84,648 | `4a274221594e83fee7a721a69e3178f5a8c1474302eb948165f2166e78661f54` |

## CPU and machine evidence

| Linux config selector | Packaged IKCONFIG | Published MiCode config |
| --- | --- | --- |
| `ARCH_TEGRA_12x_SOC`, `MACH_ARDBEG`, `CPU_V7` | y | y |
| `SMP`, `HOTPLUG_CPU`, `TEGRA_CPUQUIET` | y | y |
| `NR_CPUS` | 4 | 4 |
| `ARM_PSCI` | n | n |
| `TEGRA_USE_SECURE_KERNEL` | y | y |
| `TRUSTED_FOUNDATIONS` | n | n |
| `TRUSTED_LITTLE_KERNEL` | **y** | **n** |

The Linux Image contains a unique matching ARM machine descriptor at byte offset 14,128,268. Its name pointer resolves to `mocha` and its compatible-array pointer resolves to `nvidia,mocha` followed by a null pointer. The packaged DT root lists `nvidia,mocha` and `nvidia,tegra124`, has model `NVIDIA Tegra124 TN8`, and matches both board IDs in the published DTS. The published machine definition selects `tegra_smp_ops`. The packaged DT has no `/cpus` node. Four is the OS build's configured maximum. [MiCode machine definition](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/mach-tegra/board-ardbeg.c#L1592) · [MiCode board DTS](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/boot/dts/tegra124-mocha.dts#L13) · [MiCode defconfig](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/configs/mocha_user_defconfig)

| Static CPU-limit input | Packaged observation |
| --- | --- |
| Legacy Android header command line | Present and empty. Header bytes 608 through 1631 are all zero. |
| DT `/chosen/bootargs` | Present and nonempty. Contains zero `nosmp`, `nr_cpus=` or `maxcpus=` tokens. |
| Embedded `CONFIG_CMDLINE` | Present and explicitly empty. |
| Embedded `CONFIG_CMDLINE_FROM_BOOTLOADER`, `CONFIG_CMDLINE_FORCE`, `CONFIG_CMDLINE_EXTEND` | All three symbols are absent from the embedded text. |
| Final arguments passed at boot and live CPU count | Unknown. |

## How the shipped kernel counts possible CPUs

The ordinary Mocha machine descriptor points to an SMP operations table whose first function enumerates possible CPUs. The checker follows both pointers in the authenticated Linux Image. For the Cortex-A15 part, the linked code reads bits 25–24 of L2CTLR and adds one. For a result above one it subtracts the SKU's disabled-core count, checks that the result is positive, then clips the published list to the kernel's current CPU ID limit. The limit's initializer in the shipped image is 4. [Machine descriptor layout](https://raw.githubusercontent.com/MiCode/Xiaomi_Kernel_OpenSource/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/include/asm/mach/arch.h) · [SMP operations layout](https://raw.githubusercontent.com/MiCode/Xiaomi_Kernel_OpenSource/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/include/asm/smp.h) · [Published enumeration source](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/mach-tegra/platsmp.c#L80) · [Shipped executable measurement](<capacity.json>)

Eight isolated runs supplied modeled chip identity, MIDR, L2CTLR, SKU and kernel limit. The shipped instructions performed the arithmetic and loop. With a four-core L2 field and no disabled cores, the calls to mark CPUs possible covered indices 0–3. Disabling one or two cores produced three or two entries. A Linux limit of two clipped four to two. A single-core L2 field skipped the SKU read, a different CPU part took the single-core fallback, and two invalid inputs reached the guard before any CPU was published. The replay stops at the end of enumeration or at the invalid-count guard. Actual tablet register values, processor wake-up and Windows scheduling require separate measurements. [Checker](<capacity.py>) · [All eight observations](<capacity.json>) · [Windows field evidence](<../cpu-field-inventory/README.md>)

From the Mocha project root, replay this result with the authenticated local member. The same checker also accepts `--fetch-oem --verify` to obtain that member from the recorded official archive.

~~~sh
/usr/bin/python3 -B triad-r7/cpu-stock-boot-id/capacity.py --boot-img /tmp/mocha-r15-stock-os-vxe1q6_1/boot.img --verify
~~~

## Acquisition and reproduction

The earlier footer-only result stopped after a non-public DNS classification. No TLS or proxy request had failed. A complete check through the **same** default proxy and certificate-verified named OEM URL received thirteen exact 206 ranges totaling 8,973,241 response bytes from the 399,040,856-byte ZIP. These covered the ZIP directory metadata, the root boot member's local header and name, and its 8,807,893 compressed bytes. The checker validates each range, rejects redirects, authenticates the full member in memory, and inspects only the packaged Linux and DT. [OEM recovery URL](https://cdnorg.d.miui.com/V9.2.4.0.KXFCNEK/miui_MIPAD_V9.2.4.0.KXFCNEK_97354839c6_4.4.zip) · [Range reader](oem_range.py)

From the Mocha project root, reproduce the receipt offline with the retained [ordinary OS member](</tmp/mocha-r15-stock-os-vxe1q6_1/boot.img>). Its temporary directory is private and its file mode is 0400. The OS may clean this directory. An existing copy with the same three identity fields also works. [Checker](check.py)

~~~sh
python3 -B triad-r7/cpu-stock-boot-id/check.py --boot-img /tmp/mocha-r15-stock-os-vxe1q6_1/boot.img --self-test
~~~

To repeat the same bounded OEM retrieval and compare the measured product and transport against the saved receipt, run the following command. With no input option the checker verifies local reference identities. Adding `--self-test` exercises mismatched hashes, synthetic kernel streams and CPU-argument filtering.

~~~sh
python3 -B triad-r7/cpu-stock-boot-id/check.py --fetch-oem
~~~
