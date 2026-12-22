# QEMU 实验：15035 不用通用计时器，改用 Tegra 计时器扩展

**状态：** 【离线 / QEMU】2026-12-20。只在本机 QEMU 里跑，没有碰平板，没有改 TF 卡，没有改任何系统策略。QEMU 的 `virt` 机器不是 Mocha，这里的结果不是真机结果。

背景见 `../cpu-cntfrq-consumers/README.md`：副核的 `CNTFRQ` 是 0，Windows 的通用计时器初始化会因此蓝屏；普通世界写不了 `CNTFRQ`。这里验证另一条路是否成立：不发布 `GTDT`，由 `CSRT` 表引入 Surface RT 的 `HalExtTegra2.dll`，用 Tegra 计时器当时钟。

## 0. 结论

1. 【QEMU】15035 的启动环境**接受并加载了**这份 2012 年的扩展。没有改它一个字节，没有开测试签名，BCD 用的是介质原件。
2. 【QEMU】没有 `GTDT` 时，Windows 15035 PE 用 Tegra 的 TMR1 做时钟，正常进到用户态并跑完脚本。运行期间 TMR1 的 `PTV` 一直是 `0xc0003d09`：使能、周期模式、计数 15625，在 1 MHz 下就是 Windows 的 15.6 ms 时钟节拍。
3. 【QEMU】反向对照成立：同样没有 `GTDT`、但不装扩展时，系统停在 Windows 徽标，10 分钟没有进展。
4. **没有验证的：** 多核（这里的固件只发布 1 个 CPU）；真实的 Tegra124 计时器硬件；完整版 Windows（这里是 PE）。

## 1. 三组运行

机器：`virt,gic-version=2,highmem=off,secure=on,tegra30-timer=on`，`cortex-a15`，1 个 CPU，2048 MiB，TCG。来宾是微软原版 15035 ARM32 PE（`boot.wim` `88648199…`，第 2 个映像），只加了一个启动脚本。

| 组 | 固件 ACPI | 来宾 | 结果 | `result.json` |
|---|---|---|---|---|
| `ctl` | FADT、MADT、**GTDT**、EHCI SSDT | 原版 PE | 进到用户态，脚本跑完。TMR1–4 的 `PTV` 全程为 0（没用 Tegra 计时器） | `7e0d4637…` |
| `csrt-noext` | GTDT 换成 **CSRT** | 原版 PE | 停在 Windows 徽标，600 秒超时（`runs/csrt-noext/last.png`） | `86b82ffa…` |
| `csrt-ext` | 同上 | PE 加扩展文件和一个注册表值 | 进到用户态，脚本跑完。TMR1 `PTV=0xc0003d09`，从第 40 秒采样起一直如此；TMR2–4 没用 | `05ee9f47…` |

- 来宾脚本里隔一段 `ping -n 11` 读两次时间：`ctl` 相差 14.5 秒，`csrt-ext` 相差 13.9 秒。两组的时钟速度相当。
- 计时器寄存器是运行期间每 10 秒从 QEMU 监视器读的（`result.json` 里的 `tegra_timer_samples`）。

## 2. 对来宾做的改动（只有 `csrt-ext`）

- 加文件 `Windows\System32\HalExtTegra2.dll`：`build/qemu-rt8-timer/reference/stock-HalExtTegra2.dll`，SHA-256 `9235e4b3…cc7331`，原样。
- 在 `SYSTEM` 配置单元加一个值，和 RT 8.0 的 INF 写的一样：`ControlSet001\Control\OSExtensionDatabase\VEN_NVDA&DEV_000A`，`HALExtension = HalExtTegra2.dll`。
- 没有动 BCD，没有开测试签名，没有改任何其它文件。

## 3. 固件里的 CSRT

一个资源组：厂商 `NVDA`、设备 `0x000A`，带 5 个计时器描述符（类型 2、子类型 0、UID 0–4）。完整字节在 `firmware.json` 的 `csrt_body_hex`。

- 【离线】winload 按 `VEN_%.4hs&DEV_%04x` 等四种格式到扩展数据库里找键（`winload.efi` 里的格式串）。
- 【离线】HAL 的登记接口不核对描述符内容，只要求类型是 2。所以这 5 个描述符是照扩展自己登记的资源写的，Surface RT 原机的 CSRT 长什么样没有资料。

## 4. 文件

| 文件 | SHA-256 前 16 位 | 说明 |
|---|---|---|
| `build_qemu.py` | `66dc3ae5b0ae997e` | QEMU 8.2.2 + 项目的 PMU 补丁 + `build/qemu-rt8-timer` 的 Tegra30 计时器模型 |
| `qemu-system-arm` | `e88bdac8e166ebff` | 构建结果，详情在 `qemu-model.json` |
| `build_fw.py` | `2c82d235fef20689` | 从 `build/win15035-qemu` 的 ACPI 源码快照编四版 QEMU 用固件（单核两版、四核两版，见第 7 节） |
| `fw-ctl/u-boot.bin` | `3ef0252ca13467c4` | 对照版。第 1、6 节的运行用的是 `0b0785801ed9da3f`（当时没固定构建时间，已被 12-21 的重编覆盖；ACPI 源码相同，`firmware.json` 里 `acpi_source_sha256` 是 `69683324…`） |
| `fw-csrt/u-boot.bin` | `e0ed9c9e1cb8de3c` | CSRT 版。第 1、6 节用的是 `8b918bed08ba39b7`，情况同上 |
| `run.py` | `112d9889cf09a004` | 准备来宾、启动、采样、收结果；`--disk` 可直接用整盘映像启动 |

复现：`python3 -B build_qemu.py`，`python3 -B build_fw.py`，`python3 -B run.py csrt-ext`。都不联网，不碰设备。

## 5. 限制

- QEMU 的计时器模型是照 Tegra30 写的（`build/qemu-rt8-timer/device/`）。Tegra124 的计时器是否逐位兼容，没有核对。
- 第 1、6 节的固件只发布 1 个 CPU。四核见第 7 节。
- `build_qemu.py` 里有一个测试开关（环境变量 `MOCHA_AP_CNTFRQ_ZERO`，让副核的 `CNTFRQ` 复位为 0），第 1、6 节没有用到，第 7 节用了。
- 证书有效期到 2012-12-19，QEMU 的时钟设在 2017-03-01。15035 仍然加载了它。真机上时钟不同，但已过期这一点相同。
- 平板上 Windows 的安全策略状态和这份 PE 不一定一样。

## 6. 用真机候选的介质再跑一遍（2026-12-20）

`run.py` 加了 `--disk`（第 1 节三组是用改之前的 `dc85c659…` 跑的，改动只加了这个选项和停止时读 RTC 寄存器）。用 `../timer-halext-board` 的 256 MiB 盘和它的基线盘各跑了一次，结果和第 1 节一致：新盘在没有 `GTDT` 时进到 PE 菜单，基线盘在没有 `GTDT` 时停在徽标，基线盘带 `GTDT` 时进到 PE 菜单。表格见 `../timer-halext-board/README.md` 第 2 节，结果在 `runs/board-media-csrt`、`runs/base-media-csrt`、`runs/base-media-ctl`。

## 7. 四核（2026-12-21，`../cpu-ap-win4/PLAN-HALEXT.md` 的阶段 A）

全部是【QEMU】，没有碰平板。QEMU 程序没有改（`e88bdac8e166ebff`）。

### 7.1 装置

- `-smp 4`。这个机型在没有 PSCI 通道时，四个核上电后都在运行，状态和 CPU0 相同（安全态 SVC）。
- `park.S`（`181b79e34f1f1021`）分两段：
  - 启动段（`park-boot.bin`，`3e66882a80beb6aa`）由 QEMU 装到 `0xbff00000`，CPU1–3 从这里起步，等固件把各自停车循环的地址写进 `0xbff00100 + 4n`。这块内存是固件保留、不进 EFI 内存图的。最初放在 `0x40100000`，被 U-Boot 的控制台缓冲区覆盖，副核跑飞，已改。
  - 停车循环由固件复制到每个核停车页的 `+0x800`：打开 GIC CPU 接口，`wfi`，应答中断；信箱里的处理器号等于自己、跳转地址非 0 时，清地址并跳过去（`r0` = 停车页地址）。这是 ARM 多处理器启动协议第 1 版的做法。
- 固件四核版（`build_fw.py` 的 `smp4_source`）：MADT 四个 GICC（每核一个停车页，`EFI_RESERVED_MEMORY_TYPE`），`_SB` 下 CPU0–CPU3 四个处理器设备，MADT 头部的 Local Interrupt Controller Address 填 GICC 基址（原因见 7.3）。
  - `fw-ctl4/u-boot.bin` `4f020dafac64605b`（`GTDT`）；`fw-csrt4/u-boot.bin` `0c347462089234cf`（`CSRT`）。
- 构建时间固定为 `SOURCE_DATE_EPOCH=1480000000`，四版固件现在可逐字节复现。

### 7.2 结果

| 组 | 命令 | 固件表 | 副核 `CNTFRQ` | 结果 | `result.json` |
|---|---|---|---|---|---|
| A1 | `run.py ctl --smp 4` | `GTDT` | 与 CPU0 相同 | 进用户态，`NUMBER_OF_PROCESSORS=4`，161 s | `1e367337126169a0` |
| A2 | `run.py ctl --smp 4 --ap-cntfrq-zero` | `GTDT` | 0 | 蓝屏 `HAL INITIALIZATION FAILED`；只有 CPU1 的信箱被用过；420 s 超时 | `601800f20a2a7fcb` |
| A3 | `run.py csrt-ext --smp 4` | `CSRT` + 扩展 | 与 CPU0 相同 | 进用户态，`NUMBER_OF_PROCESSORS=4`，171 s | `266e34688b34cf64` |
| A4 | `run.py csrt-ext --smp 4 --ap-cntfrq-zero` | `CSRT` + 扩展 | 0 | 进用户态，`NUMBER_OF_PROCESSORS=4`，161 s | `c9fc6f5dd4ccde69` |

- 四组的预期都对上了。A2 与 A4 只差"`GTDT` 换成 `CSRT` + 扩展"，A4 四核起来，A2 在第一个副核处停。
- 通过的三组：三个停车页的处理器号分别被写成 1、2、3，跳转地址都被清 0；注册表 `CentralProcessor` 下有 `0`–`3` 四个键。
- A3、A4 里 TMR1 的 `PTV` 是 `0xc0003d09`（与单核时相同）；A1、A2 里四个 Tegra 计时器始终是 0。
- A2 的蓝屏画面没有显示参数，`0xC00000A3` 没有直接读到。停在第一个副核、且只在 `GTDT` + 副核 `CNTFRQ` 为 0 时出现，与离线读到的那条比较一致。
- 来宾脚本里按亲和性掩码 1、2、4、8 各跑一条命令的检查**不能作为证据**：在只识别 1 个核的那轮里它也全部"通过"了。核数以 `NUMBER_OF_PROCESSORS` 和注册表为准。
- 客机内等待 10 秒的耗时：A1 12.4 s，A3 14.5 s，A4 13.5 s（四组并行跑，主机负载高）。

### 7.3 第一轮的失败和原因（MADT 头部字段）

第一轮（固件 `08cc00ffa4d6ad41` / `25dea90ab0c0c1ae`，MADT 头部该字段为 0，其余同上；结果留在 `runs-first-smp4/`）：

| 组 | 结果 | `result.json` |
|---|---|---|
| A1 | 蓝屏 `IRQL NOT LESS OR EQUAL`；CPU1、CPU2 的信箱被用过，CPU3 没有 | `234063bc66fb75d0` |
| A2 | 蓝屏 `HAL INITIALIZATION FAILED`；只有 CPU1 | `e2fd1949bc910fc3` |
| A3 | 同 A1 | `d0a492525d3d41a3` |
| A4 | 同 A1 | `3056e861952fe0b3` |

原因（【离线】读 `hal.dll` `0fc1a42f…`，基址 `0x80010000`；【QEMU】停机时的内存和栈与之相符）：

- `0x80018cc0` 取 MADT，把头部偏移 36 的 32 位值存到 `0x80036648`，当作所有核共用的 GICC 物理地址。
- 每个核初始化 GIC CPU 接口时（`0x800158ac`）：该值非 0 就映射一次、大家共用；为 0 就跳到 `0x8002172a`，重新取 MADT，按接口号找自己的 GICC 表项，用表项偏移 32 的地址。
- 取表函数 `0x800197b8` 依赖 `0x80035614` 处的指针，为空就返回空；调用处不检查，直接读 `[返回值 + 4]`。
- 这个指针由 ExtEnv 子系统在子阶段 18 清掉（`0x800456fc`）。第一个副核走完初始化后它就是空的，第二个副核初始化 GIC 时访问空指针。
- 停机时：CPU2 的栈上依次有 `0x80041151`（Interrupt 子系统）→ `0x800158ad` → 返回地址 `0x8002173d`，之后是异常处理；HAL 内存里 `0x80035614`、`0x80036564`、`0x80036648` 都是 0。

对真机的含义（【离线】）：`../` 下所有真机固件源码都没有填这个字段（全目录搜 `lapic_addr` 只有本目录的 `build_fw.py`）。真机四核候选需要填它，否则即使副核都能起来，也会在第二个副核处停。以前的真机四核尝试是否走到过这一步，没有证据。

### 7.4 没有覆盖的

- 副核怎么被放进停车页：这里是 QEMU 让它们上电即运行；真机要靠 PSCI 和驻留代码（`../cpu-ap-psci03g`）。
- 副核在 QEMU 里处于安全态，真机上不是。
- QEMU 的 GIC、`wfi` 唤醒和真机的差别；真机上 Windows 发 SGI 唤醒副核是否有效，没有验证。
- 四核下的功耗、发热。
- `MOCHA_DUMP_DIR` 环境变量是排错用的（停机时保存各核所在映像的内存），正常运行不用。

