# cpu-ap-board：CPU1–3 板级配置（离线链接与回放）

**状态：【离线】只在主机上编译、链接、回放。** 没有打包可启动镜像，没有生成任何上板文件，没有连接或操作平板，也没有使用 VM 或 Windows。`cpu-handoff/board-publisher.c`（CPU0 专用入口）没有改动，仍然拒绝 `CONFIG_MOCHA_AP_OWNER`。

## 做了什么

把 `../cpu-ap-launch`（SMC + PMC 上电）、`../cpu-witness-gate`（ARM1/SGI/RDY1 见证门控与只发布见证核的填表）、`../cpu-ap-retain`（停车页生命周期）接成一个板级配置，链接进整份固件，再在 Unicorn 里回放链接后的代码。

| 文件 | 作用 |
|---|---|
| `ap-publisher.c` | 新的板级入口。必须同时带 `-DCONFIG_MOCHA_R7=1`、`-DCONFIG_MOCHA_AP_OWNER=1` 且是 Mocha 板，否则 `#error`。按顺序包含下面暂存的文件。 |
| `ap-board.c` | `mar_board()`：寄存器访问、SMC、缓存维护、时钟，以及读回 CPU0 的 `ACTLR.SMP`。发布器这一侧新增的代码里，只有这个文件写寄存器地址、发 SMC。它不写任何 CP15 寄存器。 |
| `ap-early.c` | 同一构建里的第二个目标文件：`mach_cpu_init()`。它在 `board_init_f()` 里、MMU 打开之前给 CPU0 置 `ACTLR.SMP`。同样要求带 `CONFIG_MOCHA_AP_OWNER=1`，否则 `#error`。整个构建唯一新增的 CP15 写就在这里。 |
| `build.py` | 暂存、编译、链接、检查、回放、变异；`--write` 只能写一次回执，`--verify` 重跑比对。 |
| `replay.py` | 链接后代码的 Unicorn 回放（由 `build.py` 调用）。 |

`build.py` 在临时目录里暂存的文件（都来自固定哈希的源）：

- `acpi-4cpu-defs.inc`：`cpu-mp-madt/passive-acpi-4cpu.c` 截到 `winacpi_fill()` 之前（头文件、DT 资源读取、ExitBootServices 前的定时器、表头）；
- `witness-gate.c`、`witness-fill.c`、`ap-launch.c`、`ap-retain.c` 原样复制；
- `ap-images.inc`：生成的常驻代码 `resident.bin`（1472 B，等待点 `0x8cc`）和副核入口（280 B，页表偏移 `0x10c`）字节数组。

U-Boot 的 `linux/compiler-gcc.h` 把 `barrier()` 定义成函数式宏，而门控和启动平台结构里有同名成员，所以 `ap-publisher.c` 在包含这四个文件时用 `#pragma push_macro/pop_macro` 暂时取消这个宏。

## 链接方式

起点是 `../cpu-mp-field` 逐字节复现的身份对照链接（392 个输入，`control.bin` 哈希固定）。对它只做两处改动：

1. 把 CPU0 专用发布器对象 `ownerless-acpi.o` 换成 `ap-publisher.o`；
2. 紧接在它后面加一个 `ap-early.o`。

其余 391 个输入不变，共 393 个输入。对照链接里的 `mach_cpu_init` 是 `common/board_f.c` 的弱定义空函数（`W`，两条指令）。`ap-early.o` 的强定义会顶替它。

`ap-board.c` 的回调函数都标了 `noinline`。原因是 `mar_board()` 返回常量表，GCC 会把函数指针调用直接化，不加 `noinline` 时 SMC 会被内联进 `winprobe_install_acpi()`。回调留在独立函数里，才能逐个函数检查寄存器地址和 SMC。

## CPU0 的 `ACTLR.SMP`

12 月 12 日在板上读到的值（[../cpu-board-facts](../cpu-board-facts/README.md#上板结果2026-12-12)），读取时 U-Boot 已开 MMU：

- CPU0 `ACTLR` = 0；
- `NSACR` = `0x00060c00`（`NS_SMP` = 1）；
- `SCTLR` = `0x10c5107d`（MMU、D/I 缓存都开着）。

**做法（本次改动）**：置位挪到 MMU 打开之前，由 `ap-early.c` 的 `mach_cpu_init()` 完成。

U-Boot 的初始化顺序（源码事实）：

- `board_init_f()` 先调用 `arch_cpu_init()`、`mach_cpu_init()`，然后才是 `board_early_init_f()` 等（`common/board_f.c:919–923`）；
- D 缓存和 MMU 要到 `board_init_r()` → `initr_caches()` → `enable_caches()` → `dcache_enable()` 才打开（`common/board_r.c:111–114,619`，`arch/arm/mach-tegra/board.c:278–281`）；
- 本配置是 `CONFIG_SKIP_LOWLEVEL_INIT=y`，`start.S` 不调用 `cpu_init_cp15`/`cpu_init_crit`（`arch/arm/cpu/armv7/start.S:118–125`）。

`mach_cpu_init()` 的步骤：

1. 读 `SCTLR`、`ACTLR`、`NSACR`，原样记进 `.data` 里的 `mocha_ap_early[3]`。这个数组初值是三个 `ffffffff`。`.data` 在镜像复制范围之内，重定位时随镜像一起复制；U-Boot 自己的 `from_spl`（`arch/arm/mach-tegra/board.c:48`）也是这样在重定位前写的。
2. 只要 `SCTLR.M` 或 `SCTLR.C` 已置位、`ACTLR.SMP` 已置位、`NS_SMP` = 0 三者有其一，就什么都不写。
3. 仿照 U-Boot 的 `v7_enable_smp()`（`build/u-boot-src/arch/arm/include/asm/armv7.h:100–125`）处理 Cortex-A15 勘误 799270。写之前读一次 PMC `PWRGATE_STATUS`（`0x7000e438`），把清零后的值并进写入值，再写 `ACTLR`，然后 `dsb`/`isb`。不用那个函数里的 CP15 屏障操作。
4. 总是返回 0，因为 `board_init_f()` 遇到非零初始化调用会挂起。这里还没有控制台，所以不打印，只记。

`ap-board.c` 的 `mab_boot_smp()` 只读 `ACTLR`。`mar_start()` 在 `ITARGETSR0` 检查之后、发 SMC 之前调用它。读到未置位时：

1. 先打印 `WINPROBE board_init_f SCTLR=%08x ACTLR=%08x NSACR=%08x`，三个值来自 `mocha_ap_early`；
2. 再打印 `WINPROBE boot CPU ACTLR.SMP is clear, CPU0 only`；
3. 只发布 CPU0，不发 SMC。

读法：

| 上一行显示 | 说明 |
|---|---|
| `SCTLR` 的第 0 位或第 2 位为 1 | `board_init_f()` 时 MMU 或 D 缓存已开，没有写 |
| `NSACR` 第 18 位为 0 | 不允许非安全态写 SMP，没有写 |
| 两者都正常，`ACTLR` 第 6 位为 0 | 写了，但读回时已不在 |
| 三个值都是 `ffffffff` | `mach_cpu_init()` 没有运行 |

依据与风险：

- **MMU 和 D 缓存在 `board_init_f()` 时是关着的。【推断，未在板上读】** 依据有三条：
  - 原厂加载器把这份镜像当 Linux 内核启动，ARM Linux 启动约定要求 MMU、D 缓存关闭；
  - 本配置跳过了 lowlevel init；
  - 下面的入口路径静态检查。

  如果实际是开着的，`mach_cpu_init()` 不写，发布器读回为 0，只发布 CPU0。
- U-Boot 对 `v7_enable_smp()` 的注释把修改 SMP 位的时机放在"启动时 MMU 打开之前，或特定的复位/掉电序列中"。新做法符合这个时机；之前的版本是在 MMU 开着时置位，偏离了这个时机。
- 置位到副核启动之间没有任何副核运行过，CPU0 不可能漏掉广播维护。【推断】
- **发 SMC 不会清掉 CPU0 已置的 SMP 位。【离线静态，未进回执】** 方法：只读扫描原厂监视器镜像（`~/下载/文件/BootBlobs-STOCK-mocha/tos.img`，SHA-256 `100c337722e0d4387e83d7b404341c67121f2ce1e52edcfd5a85e809efdec812`，没有复制进项目），找出所有 ARM 和 Thumb 编码的 `ACTLR` 读写。写 `ACTLR` 的 MCR 只有 3 处：
  - `0x48000544`：复位入口 `0x48000538` 的第 4 条指令，把 `ACTLR` 清零，只有刚出复位的核会走；
  - `0x48000828`：从 `0x4800081c` 开始的另一个入口，内容与复位入口相同。这一整段（到 `0x48000aa8`）会被 `0x48001b04` 起的代码复制到 `0x7c012000`，推断是睡眠恢复用的入口；
  - `0x48000e80`：一个单独的"写 `ACTLR`"小函数。全镜像里没有找到对它的 ARM/Thumb 直接调用，也没有字面量指向它。

  `0x82000001` 的处理函数（`0x48001cc4`，见 ../cpu-stock-monitor）不在其中。反过来，如果 CPU0 以后经监视器的恢复入口回来，SMP 位会被清零。Windows 下会不会走这条路，目前不知道。
- 读回只能保证"没生效就不启动副核"。置位在这颗 A15 r3p3 上是否真正生效，没有真机依据。
- A15 技术参考手册对 SMP 位的原文尚未核对。
- 只发布 CPU0 时，靠上面那一行区分原因。"写了但读回不在"这一类还分不出是写入没生效，还是之后被清掉。

## 检查结果

### 编译拒绝

| 编译 | 结果 |
|---|---|
| `ap-publisher.c` 不带 `CONFIG_MOCHA_AP_OWNER` | `#error`：需要 `-DCONFIG_MOCHA_AP_OWNER=1` |
| `ap-early.c` 不带 `CONFIG_MOCHA_AP_OWNER` | `#error "The CPU0 SMP setup belongs to the CPU1-3 build: -DCONFIG_MOCHA_AP_OWNER=1."` |
| `cpu-handoff/board-publisher.c` 带 `CONFIG_MOCHA_AP_OWNER=1` | `#error "No matched Mocha AP owner is implemented."` |

### 目标文件检查

`ap-publisher.o` 与被替换的 CPU0 发布器对象对照：

- 新增外部引用只有 `get_timer`、`memcmp`、`mocha_ap_early`、`ofnode_first_subnode`、`ofnode_next_subnode`（时钟；页比较；`ap-early.c` 的记录；DT `/cpus` 遍历）。原有引用一个不少。
- 导出仍只有 `winprobe_install_acpi`、`winprobe_remove_acpi`。
- SMC 只在 `mab_smc`。**没有新增任何 MCR**：CPU0 发布器原有的 MCR/MCRR 都在 `winprobe_timer_before_ebs`（CNTV 定时器）。`mab_boot_smp` 只有一条 MRC，读 `ACTLR`。
- 新增的落在 `0x40000000–0x7fffffff` 的常量：`mab_*` 里的 PMC 与 GICD 基址；`winprobe_install_acpi` 里另有两个，已确认不是地址：
  - `0x52370000` = `MAR_GENERATION`（`ap-retain.c`）；
  - `0x71efffff` = `MAL_PAGE_HIGH` `0xf1f00000` 的编译形式（`page + 0x80000000 <= 0x71efffff`）。

`ap-early.o` 单独检查：

- 没有外部引用，导出 `mach_cpu_init` 和 `mocha_ap_early`，只有一个函数（23 条指令）。
- `.data` 正好 12 字节，三个 `ffffffff`；没有 `.bss`。唯一的重定位是指向 `mocha_ap_early` 的 `R_ARM_ABS32`。
- CP15 读只有 `SCTLR`、`ACTLR`、`NSACR`，写只有 `ACTLR`；没有 SMC。
- 唯一的寄存器范围常量是 PMC 页基址 `0x7000e000`，只在 `+0x438`（`PWRGATE_STATUS`）读一次。
- 不用栈。写内存只有三个字，都经由第一个字面量载入的 `mocha_ap_early` 地址。

### 链接检查（整份固件）

- 整份固件只有一条 SMC 指令，在 `mab_smc` 里；对照链接一条也没有。
- 整份固件里写 `ACTLR` 的只有 `mach_cpu_init`，调用它的只有 `board_init_f`。
- `mocha_ap_early` 在 `0x80aed980`，`nm` 类型为 `D`，在 `__image_copy_start..__image_copy_end` 之内；原始镜像里这 12 字节都是 `ff`。
- 打开缓存的调用关系与对照链接相同：`dcache_enable` ← `enable_caches`、`do_bootm_qnxelf`；`enable_caches` ← `board_init_r`。写 `SCTLR` 的函数集合也与对照链接相同。
- **入口路径**（静态，只跟直接调用）：
  - `reset` → `save_boot_params` → `save_boot_params_ret`。这里唯一的 `SCTLR` 写是 `start.S` 清 V 位（`bic r0, r0, #8192`），随后调用 `_main`。
  - 从 `_main` 在调用 `board_init_f` 之前调用的函数，加上 `board_init_f` 在调用 `mach_cpu_init` 之前调用的函数，直接可达的共 215 个。其中没有任何写 `SCTLR` 的函数，也没有 `dcache_enable`、`icache_enable`、`mmu_setup`、`enable_caches`。
  - 有 42 处间接跳转没有跟进，例如事件回调和控制台驱动。
- 回调函数只被 `winprobe_install_acpi`、`mwg_poll`、以及回调之间互相调用。
- 常驻代码和入口镜像在 ELF 与原始镜像里逐字节一致，各出现一次。

### 回放（`replay.py`）

每个场景里，CPU0 在 Unicorn 里依次运行链接后的代码：

1. `mach_cpu_init()`，无参数，必须返回 0。运行前记录必须是三个 `ffffffff`；运行中的内存写必须正好是记录的三个字，内容等于它读到的 `SCTLR/ACTLR/NSACR`；
2. `winprobe_install_acpi()` / `winprobe_remove_acpi()`。它们调用的 DT 遍历、板级防护、门控、启动、填表、回调，全部按链接结果执行。

除下面几项外都执行真实代码，这几项是模型：

- EFI 分配、配置表、事件；`printf/puts`（截获文本）；`get_timer`（每次 1 ms）；`flush_dcache_range`（缓存模型）。
- 寄存器：HIDREV、`MC_SECURITY_CFG0`、PMC `PWRGATE_TOGGLE/STATUS`、GICD `ITARGETSR0/SGIR`，默认值取 12 月 12 日板上读数。白名单按"寄存器 + 读/写 + 发起函数"列出；其他任何访问都让该场景失败。
- `mab_smc` 里的 SMC：按 TLK 行为，`0x82000001` 记下 r1 为入口，r0 返回 0，其他寄存器不变。
- CP15：
  - `mach_cpu_init` 只许读 `SCTLR/ACTLR/NSACR`、写 `ACTLR`；`mab_boot_smp` 只许读 `ACTLR`。其他 CP15 访问一律失败。
  - `board_init_f` 时的 `SCTLR` 是夹具：默认取板上 `0x10c5107d` 清掉 M、C 后的 `0x10c51078`。这是假设，没在板上读过。
  - 非安全态无 `NS_SMP` 时写 `ACTLR`，视为陷入未定义指令（失败）。
  - `SCTLR.M/C` 置位时写 `ACTLR` 也算失败（不在模型范围内）。
  - 勘误模型：写之前 16 条指令内没有设备读，这次写就被忽略。硬件上的实际后果未知，模型只检查读有没有做。
- 缓存模型：
  - CPU0 的 Unicorn 内存是 CPU0 的视图，DRAM 单独保存；副核只看得到 DRAM。
  - CPU0 写停车页时，对应的 64 字节行标脏。
  - `flush_dcache_range` 把脏行写回 DRAM，再把范围内每一行从 DRAM 重新载入。
  - 范围未按行对齐时照样维护，但会打印 U-Boot 的 `CACHE: Misaligned operation` 警告，场景失败。

CPU1–3 用 `../cpu-ap-launch` 的副核模型（各自独立的 Unicorn CPU，执行真实入口和常驻代码），由 PMC 模型上电、SGIR 唤醒。

10 个场景（默认值 = 12 月 12 日板上读数）：

| 场景 | `mach_cpu_init`：`ACTLR` 写 → 结果 | 发布 | SMC / PMC 写 / SGI | 结束时仍保留 |
|---|---|---|---|---|
| 板上读数；remove；同一会话再装一次 | `0x40` → `0x40` | 第一次 CPU0–3；第二次只有 CPU0 | 1 / 3 / 3；第二次 0 / 0 / 0 | `parking#1`（逐字节不变） |
| `board_init_f` 时 MMU、D 缓存已开（`SCTLR` `0x10c5107d`） | 不写 → 0 | CPU0（"is clear"） | 0 / 0 / 0 | 无 |
| `NSACR.NS_SMP` = 0（`0x00020c00`） | 不写 → 0 | CPU0（"is clear"） | 0 / 0 / 0 | 无 |
| SMP 写不生效 | 写了 → 仍为 0 | CPU0（"is clear"） | 0 / 0 / 0 | 无 |
| `ACTLR.SMP` 已经置位 | 不写 → `0x40` | CPU0–3 | 1 / 3 / 3 | `parking#1` |
| `MC_SECURITY_CFG0` 读到 0（安全态） | `0x40` → `0x40` | CPU0，三核 `SECURE_STATE` | 0 / 0 / 0 | 无 |
| `ITARGETSR0` = `0x02020202` | `0x40` → `0x40` | CPU0 | 0 / 0 / 0 | 无 |
| 监视器拒绝入口 | `0x40` → `0x40` | CPU0，三核 `SMC_REFUSED` | 1 / 0 / 0 | `parking#1`（保守） |
| CPU2 分区已上电 | `0x40` → `0x40` | CPU0、1、3 | 1 / 2 / 2 | `parking#1` |
| 给 CPU3 的 SGI 丢失 | `0x40` → `0x40` | CPU0–2（CPU3 `NO_READY`） | 1 / 3 / 3 | `parking#1` |

三个 "is clear" 场景里，"is clear" 的上一行必须正好是 `WINPROBE board_init_f SCTLR=… ACTLR=… NSACR=…`，三个值与 `mach_cpu_init()` 的记录逐一相同。例如 MMU 已开场景打印 `SCTLR=10c5107d ACTLR=00000000 NSACR=00060c00`。

每个场景结束时还做一次假唤醒：每个停在 WFI 的副核从 WFI 之后继续执行（HPPIR = IAR = 1023），必须回到原来的 WFI。

第一个场景里，寄存器访问与发起函数一一对应：

| 寄存器 | 发起函数 |
|---|---|
| PMC STATUS | `mach_cpu_init` 读一次（勘误要求的那次）；`mab_pmc_read` |
| PMC TOGGLE | `mab_pmc_read` 读，`mab_pmc_write` 写 |
| HIDREV | `tegra_get_chip` |
| MC | `tegra_cpu_is_non_secure` |
| GICD | `mab_itargetsr0` 读，`mab_sgir` 写 |

### 13 个变异全部被拒

每个变异都重新编译链接整份固件再回放：

| 文件 | 变异 | 被什么拦下 |
|---|---|---|
| `ap-board.c` | 门控只失效一个空范围 | 第一个场景：CPU0 看到陈旧的停车页，读不到 ARM1，一个 SGI 都没发 |
| `ap-board.c` | 缓存维护不按 64 字节行对齐 | 第一个场景：打印 `CACHE: Misaligned operation` |
| `ap-board.c` | SMC 的 r1、r2 对调 | 第一个场景：SMC 参数变成 `(0x82000001, 0, 入口)` |
| `ap-board.c` | 发布器不看读到的 `ACTLR.SMP` | MMU 已开场景：仍然发了 SMC |
| `ap-board.c` | PMC 基址写成 `0x7000e000` | 第一个场景：`mab_pmc_read` 读了 PMC +0x38，不在白名单里 |
| `ap-board.c` | SGI 写到 `GICD_SGIR + 4` | 第一个场景：`mab_sgir` 写了 GICD +0xf04 |
| `ap-early.c` | 不查 `SCTLR.M/C` | MMU 已开场景：MMU 开着时写了 `ACTLR` |
| `ap-early.c` | 不查 `NSACR.NS_SMP` | `NS_SMP` = 0 场景：写 `ACTLR` 陷入未定义指令 |
| `ap-early.c` | 写 SMP 之前不做设备读 | 第一个场景：勘误模型忽略这次写 |
| `ap-early.c` | SMP 当成 `ACTLR` 第 5 位 | 第一个场景：写入值成了 `0x20` |
| `ap-early.c` | 初始化调用返回 1 | 第一个场景：`mach_cpu_init` 返回值不是 0（板上会挂起） |
| `ap-early.c` | 不记录读到的三个值 | 第一个场景：`mach_cpu_init` 没有写记录 |
| `ap-board.c` | 打印时 `ACTLR`、`NSACR` 对调 | MMU 已开场景："is clear" 的上一行与记录不符 |

## 文件与哈希

| 文件 | SHA-256 |
|---|---|
| `ap-publisher.c` | `f51b3a3afad55839fe96fc0436d7d88c4ab55ca928ce982ac80b25370212de89` |
| `ap-board.c` | `80c5b7c7dd6e05d618655080ca0dbf7a2e913325faf2117f5e06326041d355a0` |
| `ap-early.c` | `db26ed210baff707dadc5d84d0842f5ee59ce2950f19ef8208873a962d23e970` |
| `build.py` | `1060a2d60d164d684f3795ed5792bf2a52c1229dd3d45f026b86c00685361205` |
| `replay.py` | `0144bdfde8f417c623d2a2717537856c293158950b843577442a001328ee3509` |
| `receipt.json` | `8f1c5047f082575979acbe720a7d296c36ce40a7ecb48214760701bf6b519201` |

链接产物只在临时目录里，结束即删除。回执记录的哈希：

| 产物 | SHA-256 |
|---|---|
| `ap-publisher.o` | `12fc77bfd3c0e3f132c9b2d0f9323564b225909d45978141c300a8f3ae0f4a58` |
| `ap-early.o` | `40a1e2804c169ac8c8ba63f177120bc06e1fb6bb55a7c379388582e9ab397d3f` |
| `firmware.bin`（原始链接，含 256 MB 媒体空洞，未打包） | `d1eaed28b62596cd7612b7a06176731b37ed7b092491cf6a0be7193972f82375` |
| 符号表（`nm -n`） | `4e3881dde2e5785c7eb7dcf1e837327e1654dc14fdf8b9f8dff4d6cfc9186194` |

之前两版已由本版取代：

- CPU0 SMP 在发 SMC 前、MMU 开着时置位：回执 `0a03cf54…`，原始链接 `5e509b38…`；
- 置位挪到 `mach_cpu_init()`，但不记录读数：回执 `7681fe40…`，原始链接 `5641b012…`。

固定输入（任何一个变化，`build.py` 都拒绝运行）：

- `cpu-ap-retain` 的固定输入全集：`ap-entry.S/.ld`、`ap-launch.c`、`witness-gate.c`、`witness-fill.c`、`passive-acpi-4cpu.c`、`resident.bin/.nm`、`mocha_winacpi.h`；
- `ap-retain.c`（`6ffdf6f7…`）和 `cpu-handoff/board-publisher.c`；
- 导入的六个脚本：`cpu-mp-field/build.py`、三个模块的 `check.py`、`handoff_check.py`、`reset-check/check.py`。这些脚本在执行前先核对哈希。

## 局限

- 回放里 EFI 服务、控制台、时钟、缓存维护和四类寄存器都是模型；副核一侧的局限与 `../cpu-ap-launch` 相同（监视器出口状态固定，PMC、SGI 投递、一致性、时序都是模型）。
- `board_init_f` 时 MMU、D 缓存关闭是推断。回放里的 `SCTLR` 是夹具；入口路径检查是静态的，不跟间接跳转。
- 没有打包可启动镜像。`../cpu-mp-field` 的 `prepare_control()` 只在内存里核对对照链接的镜像外壳哈希，不落盘。

## 上板之前

- 打包现场镜像是另外一步，本模块没有做。
- 任何真机 RAM 实验都必须先通知机主，等机主明确说"可以开始本次测试"；每次测试都要重新同意。本模块不构成任何上板授权。
- 还需要先写好单一判据和停止条件，并确认有恢复方案（不刷写、只 `fastboot boot`、原 TF 卡取出）。

## 复验

```bash
cd "<workspace>/mocha-uefi" && /usr/bin/python3 -B triad-r7/cpu-ap-board/build.py --verify
```

上次输出：`OK: 10 replay cases, 13 mutations rejected; raw d1eaed28b62596cd`（含 13 次变异的重新链接，约 4 分钟）。
