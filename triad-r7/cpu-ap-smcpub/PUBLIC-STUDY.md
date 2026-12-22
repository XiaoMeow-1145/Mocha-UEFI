# 公开 Mocha Linux 项目：它是怎么实现的（只看普通世界）

**状态：** 【公开源码】2026-12-13 整理，只读公开 GPL 源码、设备树、配置和文档，没有运行其中任何东西，没有碰平板。只记录它在普通世界一侧的做法，不分析安全层内部，也不解释返回值。下载文件放在 scratch 目录，没有拷进项目（文件清单见 §7）。

## 1. 项目构成

Pisces-Moze 发布了五个仓库，`mocha-moze-debian` 的 `manifests/repos.lock.json` 锁定了其余四个仓库的版本：

| 仓库 | 锁定提交 | 内容 |
|---|---|---|
| mocha-moze-boot | `e96271ed7b3eb66522ea6bbd2d8cfb1caf172b8e` | 上游 U-Boot v2026.07，加 Mocha 设备树、面板和 DSI 驱动；按原厂约定打包成 boot.img |
| mocha-moze-linux | `c6b38f692b6c7ebf23b6ee66a7feef8627e82fde` | Debian Linux 6.12.111 基线，加 Mocha 板级改动 |
| mocha-moze-drivers | `45bd7a2a3d894654735416518f2b49a2a945b664` | 外置模块：LP8556 背光、TFA98XX 功放、ASoC 声卡、相机 |
| mocha-moze-desktop | `559636ff6bf652e4b17b7d8dfe1e276a40149119` | 桌面、充电界面、视频播放 |
| mocha-moze-debian | `e9924dcc…`（main） | 文档、发布记录、rootfs 清单 |

内核仓库只有 6 个提交。Mocha 改动全部在 `056db45ad320ccab9300a91208772abbc6b2a83e` 这一个提交里：88 个文件，大部分是设备树、配置和 `moze/source-overlay` 下的副本。真正改动的内核源文件只有 20 多个。

## 2. 启动链：和我们几乎一样

| 阶段 | 公开项目 | 我们 |
|---|---|---|
| 1 | 原厂 Tegra bootloader、TOS、SOS 保留不动 | 同左 |
| 2 | LNX 分区或 `fastboot boot` 里的 Android boot.img 容器 → 32 位 U-Boot | `fastboot boot` 的 boot.img 容器 → 32 位 U-Boot |
| 3 | U-Boot 从 eMMC APP 分区载入内核、设备树和 initramfs，用 `bootm` 交给 Linux | U-Boot 作为 UEFI，载入 Windows 启动管理器 |
| 4 | **Linux 早期初始化里**发登记调用，之后由 Linux 启动副核 | **U-Boot 里**发登记调用、启动副核，再按 ACPI 停靠协议交给 Windows |

它的 U-Boot（`configs/mocha_defconfig.full`）：
- 上游 v2026.07；`CONFIG_SKIP_LOWLEVEL_INIT=y`，`CONFIG_SYS_DCACHE_OFF=y`（数据缓存关闭）；
- `CONFIG_TEGRA_SUPPORT_NON_SECURE=y`，没有 `ARMV7_NONSEC`/`ARMV7_PSCI`；
- 没有任何多核、IRAM 或安全层相关的改动，只加了设备树、面板和 DSI 驱动；
- 控制台是串口加面板，16×32 字体，白字黑底。

## 3. 四核：普通世界一侧的完整做法

**第 1 步：登记（`arch/arm/mach-tegra/reset.c`，补丁 +18/−1）**
- `tegra_cpu_reset_handler_init()` 在 `tegra_init_early()` 里调用，时间很早，只调用一次。
- 先用 `memcpy_toio` 把 `__tegra_cpu_reset_handler_start..end` 拷进 IRAM `0x40000000`（`irammap.h`："The first 1K of IRAM is permanently reserved for the CPU reset handler"）。
- 机型是 `nvidia,mocha`、并且设备树根节点有 `nvidia,mocha-secure-reset-vector` 时，调用 `arm_smccc_smc(0x82000001, 0x40000000, 0, 0, 0, 0, 0, 0)`（`reset-handler.S` 里两个标号之间的偏移为 0）。
- 返回 0 才继续，返回非 0 就停机（`BUG()`）。
- 原厂内核（mocha-kk-oss）的做法相同：先拷进 IRAM，再调用 `tegra_sm_generic(0x82000001, 0x40000000, 0)`。区别只在于它的辅助函数不设置 r3–r7（见 `README.md` §10.1）。

**第 2 步：给副核上电（`platsmp.c`，主线原样，未改）**
- Tegra124 走 `tegra114_boot_secondary()`。冷启动（核还不在 `tegra_cpu_init_mask` 里）时只调用 `tegra_pmc_cpu_power_on(cpu)`，也就是 PMC 打开那个 CPU 分区的电源门控。
- 冷启动不碰流控、钳位、时钟和复位。
- 热插拔再上电时，才改用流控：CSR 写 1，HALT 写 `WAITEVENT | SCLK_RESUME`。

**第 3 步：副核的第一段普通世界代码（`reset-handler.S` 第 140–289 行，在 IRAM 里执行）**
- `cpsid aif, 0x13`：进入 SVC 模式，关闭所有中断；
- 读 MPIDR，取低 2 位作为核号；不在"已知核"掩码里的核走 `__die`；
- 不是 LP1/LP2 唤醒时，直接 `bx` 到数据区里记录的 `secondary_startup` 物理地址。这时 MMU 还没打开。
- `__die` 会把出错地址写进 PMC_SCRATCH41，再用流控把自己挂起；如果没有挂起，就原地死循环。

**它的发布配置（`moze/dts/stable-desktop.dts`、`moze/configs/stable-desktop.config`）：**
- 根节点有 `nvidia,mocha-secure-reset-vector;`（第 4 行）；
- 设备树里虽然有 `psci` 节点（`cpu_on = 0x84000003`），但是 `status = "disabled"`。所以副核不是通过 PSCI 启动的，Linux 用的是机器描述里的 `tegra_smp_ops`；
- `CONFIG_SMP=y`、`CONFIG_NR_CPUS=4`、`CONFIG_HOTPLUG_CPU=y`；没有可用的 PSCI，CPU 空闲、调频和休眠都没有开（`docs/ISSUES.md`）；
- 文档：四核冷启动和负载测试通过（`README.md` 第 189 行，`docs/ISSUES.md` 第 5–6 行）。另有一台 3 GB 改装机，1530 MHz 下四核负载 30 秒通过（`docs/VALIDATION.md`）。

## 4. 与我们启动流程的对照（`../cpu-ap-board/ap-board.c`）

| 项 | 公开项目 | 我们 |
|---|---|---|
| 登记的入口 | IRAM `0x40000000`，那里先放好代码；副核先执行这段代码，再跳进 DRAM | **直接登记 DRAM 里的入口页**（`mab_entry`） |
| r3–r7 | 0 | 14:33 之前不设置；smcpub 里置 0 |
| 发调用时 | Linux 早期，MMU 已打开 | U-Boot 晚期（`winprobe_install_acpi`），MMU 和数据缓存都已打开 |
| 上电 | 只用 PMC 打开 CPU 分区电源门控 | 只用 PMC `PWRGATE_TOGGLE`/`STATUS`（一致） |
| 唤醒 | 不需要：副核直接跑进 Linux | 再用 SGI 唤醒停靠在入口页里的副核（停靠协议要求） |
| 意外的核 | `__die`：用流控把自己挂起 | 有门控；没有对应的 IRAM 代码 |

结构上唯一的差别是"登记 DRAM 入口"还是"登记 IRAM 里的跳板"，这正是 smcpub 要测的。上电只用 PMC 这一点，我们和主线已经一致。

## 5. WiFi、蓝牙、声音、显卡（硬件事实，取自发布设备树和文档）

| 项 | 公开项目里的做法 |
|---|---|
| WiFi | BCM4354，SDIO，接在 SDMMC1 `0x700b0000`（中断 SPI 14，4 位，最高 25 MHz，不可拔出）。`mmc-pwrseq-simple` 复位脚 GPIO X7 低有效，上电后等 200 ms。vmmc 用 Palmas SMPS9，vqmmc 用 SMPS8。用带内中断。Linux 主线 `brcmfmac`（SDIO、BCDC），固件和板级 NVRAM 取自机主自己的设备 |
| 蓝牙 | 同一颗芯片，UARTC `0x70006200`，`brcm,bcm43540-bt`，3 Mbps，关断脚 R1，唤醒脚 EE1，主机唤醒中断 U6，固件 `BCM4350C0.hcd` 取自设备 |
| 声音 | RT5671 codec（0x1c）加左右两颗 TFA9890（0x34/0x37），MCLK 12.288 MHz。功放受保护；靠 drivers 仓库里外置的 TFA98XX 驱动和 ASoC machine 发声，默认 0 dB |
| 显卡 | GK20A，Linux 用 Nouveau（`CONFIG_DRM_NOUVEAU=m`）。稳定配置里 GPU 节点关闭；原生桌面仍是实验，有未解决的崩溃 |
| 显示 | 双 DSI 面板 sharp-lq079l1sx01，1536×2048。U-Boot 和 Linux 都有修过的 DSI 驱动 |

这些对我们的 Windows 目标都只是硬件参考：WiFi 的接线和上电时序可以直接用；驱动层面没有可以直接拿来用的东西。

## 6. 对我们路线的含义（只说普通世界的做法）

1. smcpub 的设计和公开调用方的写法一致，不需要改。
2. 如果 smcpub 的调用 A 或调用 B 返回 0，四核路线的下一步，就是照公开做法改"登记入口"这一处：
   - 在 IRAM `0x40000000` 放一段很小的跳板：关中断，读 MPIDR，只放行预期的核，再跳到 DRAM 里现有的停靠入口；意外的核原地等待；
   - 登记 `0x40000000`；
   - 上电仍然只用 PMC，和现在一样。
   这一步要先单独写方案、离线检查，再征求机主同意。
3. IRAM 开头 1 KiB 在 Linux 里是永久保留给复位代码的，U-Boot 只在很早的时候读一次那里的 BIT。所以跳板留在 IRAM 里不会和其他东西冲突（这是【推断】，依据是这两处源码）。
4. 我们的控制台是 16×32 字体（固件里只编进了这一种字体），面板宽 1536 像素，即 96 列。观察器最长的 78 字符行还有 18 列富余（【推断】）。

## 7. 本次读过的公开文件

| 文件 | git blob | SHA-256（前 16 位） |
|---|---|---|
| linux `arch/arm/mach-tegra/reset.c` | `9e7988bf479beb12311d8e7de3557823bfcf6208` | `6b56303b6a94cd83` |
| linux `arch/arm/mach-tegra/platsmp.c` | `1f57e7c0feae789e23552bf69d53ae8622fdd9b9` | `18b6279690d1d7f9` |
| linux `arch/arm/mach-tegra/reset.h` | `51265592cb1ae7d2dd88a29c0c207e20e27db992` | `775e9c609d11cb0b` |
| linux `arch/arm/mach-tegra/reset-handler.S` | `0ea456264f3e9d856306dddcebbb76b2110f4eff` | `50c803cd9bc191fc` |
| linux `arch/arm/mach-tegra/irammap.h` | `a945a1c38aa50a640d69260c19e0f0d9e1992e0e` | `d82a22435432ebfe` |
| linux `moze/dts/stable-desktop.dts` | `1b51f9fc30ada0adfffbf11ec61573eae3b34ee8` | `91b85a2fa71c6b3f` |
| linux `moze/configs/stable-desktop.config` | `be1a5ee1d05102aea3094ceea350a7393d0dbde0` | `7b36a6bf2bccd77d` |
| linux `moze/configs/native-experimental.config` | `f8f2c107b59319d40890cdafef6eb9101f31ef0d` | `35eda4f22b9253a6` |
| linux 提交 `056db45ad320` 的文件清单和补丁 | GitHub API | — |
| boot `configs/mocha_defconfig.full` | `31f60601d13f4e30c710c3af69461869723b6440` | `cef2d6a27ab82cb3` |
| boot `README.md` | `1ac08fbadb3f1b62411284f69c5dd106b557e24a` | `e7cd1122812f1a39` |
| boot `overlay/arch/arm/dts/tegra124-xiaomi-mocha.dts` | `09e211e2252b9dc03864c541e5f5a73f2f069fd8` | `4c4611b11495c564` |
| debian `docs/` 下 STATUS、HARDWARE、ARCHITECTURE、ISSUES、VALIDATION，`README.md`、`SOURCES.md`、`manifests/repos.lock.json` | 2026-12-13 14:48–14:49 取自 main `e9924dcc…` | — |

原厂内核的 5 个文件见 `README.md` §10.1。
