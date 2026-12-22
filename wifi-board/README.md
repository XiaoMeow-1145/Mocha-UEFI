# Mocha A0101 板载 SDIO WLAN 主机，Windows ARM32 15035

`ACPI\MOCH0001` 对应 Tegra124 SDMMC1。固件准备供电、时钟和引脚并发布 `\_SB.SDC1`，Windows 端使用板级 PIO miniport 和 15035 原装 SDPORT。已在模型中执行编译后的固件、AML、miniport 及目标 SDPORT 的请求完成路径。实物 EEPROM 板号、芯片 CIS、Windows 设备启动及无线中断电平还需要板上记录。[构建和导入摘要](../build/windows-avwifi-15035/wifi-board/build.json) · [模型结果](../build/windows-avwifi-15035/wifi-board/model.json)

## 复现

在项目根目录运行。构建复用项目缓存中的 LLVM 18、ACPICA、WDK ARM 库、Microsoft 1607 SDHC 样例和已提取的 15035 系统文件。临时对象在独立输出目录内回收。[构建脚本](build.py) · [回放脚本](verify.py)

~~~sh
python3 -B wifi-board/build.py
python3 -B wifi-board/verify.py
python3 -B wifi-board/oem_board.py
~~~

第三条命令从随包的正式 DTB 核实板号、8 个引脚、SDIO1 驱动强度和 SMPS8。要从小米服务器复取时使用 `python3 -B wifi-board/oem_board.py --fetch`，它只分段读取恢复包的中央目录和启动镜像成员，校验 CRC32、启动镜像及 DTB 的 SHA-256；磁盘仅缓存 84,648 字节的 DTB。[复核脚本](oem_board.py) · [OEM 属性记录](../build/windows-avwifi-15035/wifi-board/oem-board.json) · [正式 DTB](../build/windows-avwifi-15035/wifi-board/miui-cn-board.dtb)

## 板型和板级资源

项目曾在 A0101 上读到 fastboot product `Mocha` 和引导器 `tegra-19r15.1-android-4.4-98-gbf89846`。小米 V9.2.4.0.KXFCNEK 恢复包内核附带的 DTB 在启动镜像偏移 8,835,072，根属性为 `NVIDIA Tegra124 TN8`、`nvidia,mocha`、`nvidia,tegra124`，构建源名为 `tegra124-mocha.dts`，列出 `1780:1100:3:A:7` 和 `1845:1000:0:A:7` 两组选择值。小米源码提交 `79b4898e25fe3b506ff902e182b47068598c838a` 的 Mocha 配置启用 BCM4354、SDIO 和硬件 OOB。两版正式 WLAN 固件的构建串均指向 `4354a1-roml/sdio`。[A0101 的引导记录](../README.md#真机交接与-windows) · [正式恢复包](https://cdnorg.d.miui.com/V9.2.4.0.KXFCNEK/miui_MIPAD_V9.2.4.0.KXFCNEK_97354839c6_4.4.zip) · [小米板 DTS](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/boot/dts/tegra124-mocha.dts) · [小米内核配置](../build/windows-avwifi-15035/wifi-board/xiaomi-mocha_user_defconfig#L1774) · [两版出货固件记录](../build/windows-avwifi-15035/oem/README.md)

| 资源 | 设置与所有者 |
| --- | --- |
| SDMMC1 | `0x700b0000`，长度 `0x200`。GIC SPI 14 即 GSIV 46，高电平、独占。固定 slot 0。 |
| 总线脚 | CLK PZ0、CMD PZ1、DAT0–DAT3 PY7、PY6、PY5、PY4。CLK 无上下拉，CMD/DAT 上拉，全部打开输入。SDIO1 drive 的 PD 32、PU 42。 |
| 供电 | PMIC SMPS8 `vdd-1v8` 为 SDMMC1 VDDIO 和 PWRDET 共用的常开 1.8 V，继承原厂 LK。PX7 为模块 WLAN_PWR，高有效，冷起时关电 100 ms、开电 100 ms。OEM reset 回调为空。 |
| 时钟与校准 | 解除 PMC IO_DPD2 的 SDMMC1 位，CAR 第 14 路以 PLLP 408 MHz 分频为 48 MHz。SDCLK 识别为 400 kHz，实际运行最高 24 MHz、1/4 位。Tegra tap 0、trim 2，1.8 V 校准偏移 `0x7676`。 |
| 功能中断 | DAT1 走主机状态 bit 8。OEM Broadcom 配置使用 PU5 高电平 OOB。PU5 输入有上拉，单独观察到高电平不足以证明设备中断。 |

SDMMC1 由小米内核板文件注册。其通用 `bcm4329_wlan` 名称和编译条件内 `02d0:4329` 的静态 CIS 与实际功能号需分开核对。Mocha 的 `CONFIG_MMC_EMBEDDED_SDIO` 已关闭。`02D0:4354` 是 Linux 产品表给出的候选，最终 Windows 匹配使用实际设备产生的 ID。[小米 SDHCI 板代码](https://github.com/MiCode/Xiaomi_Kernel_OpenSource/blob/79b4898e25fe3b506ff902e182b47068598c838a/arch/arm/mach-tegra/board-ardbeg-sdhci.c) · [配置项](../build/windows-avwifi-15035/wifi-board/xiaomi-mocha_user_defconfig#L3434) · [Linux SDIO 标识表](https://github.com/torvalds/linux/blob/master/include/linux/mmc/sdio_ids.h)

## 固件接入与实板诊断

在 LK 交接完成后、安装 ACPI 前，以 U-Boot 的 `udelay` 调用 `int mocha_wifi_prepare(wifi_delay)`。返回 `WIFI_OK` 时可把默认 AML 装作 SSDT，或把其完整 AML Scope 接在现有 DSDT 正文后，再更新长度及校验和。当前桌面整合器按实际返回码选择两份 DSDT。`_PS0/_PS3` 对 PX7 使用 Tegra 掩码写及幂等切换，`MCKH()` 从 CAR 计算父时钟。默认 F1 的 `MWOW()` 可读取 PU5。另一个 AML 为实现并启动 `\_SB.GPI0` 的固件声明 F1 GPIO 165 的 `GpioInt(Level,ActiveHigh,SharedAndWake)`。[固件 API](mocha_wifi.h) · [板初始化](mocha_wifi.c) · [ASL 源](SDC1.asl) · [默认 AML](../build/windows-avwifi-15035/wifi-board/SDC1.aml) · [反编译源](../build/windows-avwifi-15035/wifi-board/SDC1.src) · [GPIO 唤醒变体](../build/windows-avwifi-15035/wifi-board/SDC1-wake.aml) · [桌面迁移整合器](../windows-desktop/avwifi-board/build_board.py)

可将桌面整合固件重建到新的临时子目录。此命令只生成和检验文件。

~~~sh
board_run=$(mktemp -d build/windows-avwifi-15035/wifi-board/firmware-check.XXXXXX)
python3 -B windows-desktop/avwifi-board/build_board.py --out "$board_run/board"
~~~

独占 pre-OS 诊断通过 `mocha_wifi_probe(udelay, &r)` 运行；`r` 的类型为 `struct mocha_wifi_probe_result`。它冷启模块，发 CMD0/5/3/7 后通过真实 CMD52 读取 CCCR、FBR 和 common/F1/F2 的 CISTPL_MANFID。若某个函数没有独立 MANFID，其结果字段保留零，调用方取 common 身份。对 Broadcom F1 置 IOEx 后等待 IORx，再向 `0x1000a`（SBADDRLOW）各发一次 CMD52 和单字节 CMD53 并比对。它使能主中断和 F1，在 25 次间隔 1 ms 的采样中分别记录 CCCR INTx、SDHCI 卡中断和 PU5，最后冷起本控制器与模块，供 OS 重新枚举。用串口或调试器保存 `probe_status`、`restore_status`、`step`、`ocr`、两个函数的 CIS 字段、`cmd52_value`、`cmd53_value`、`irq_pending`、`dat1_irq_seen` 和 `wow_seen_high`。正常卡也可能在此窗口保持安静。运行中的 WLAN 固件要用实际设备事件佐证中断来源。[探针实现](probe.c) · [结果结构和状态枚举](mocha_wifi.h) · [OEM Broadcom 寄存器](../build/windows-avwifi-15035/wifi-board/xiaomi-sbsdio.h)

## Windows 主机与 WLAN 驱动交接

目标 15035 的 ARM 收件箱 INF 列 `PNP0D40 → SDHost`、`NVDA0112 → SDHostNVidia`、`NVDA0212 → SDHostNVidiaT40`，后两项使用 `CompatType=6`，`HostRevision` 分别为 0、1。目标文件未列 Mocha，也没有把这些 HID 与本板 Tegra124 寄存器行为关联的 OEM 证明。因此固件发布独立的 `ACPI\MOCH0001`，板级 INF 绑定 `mochawifi`，由原装 SDPORT 提供总线。构建逐项校验目标 SDPORT、HAL、NT 内核的导入，确认 SDPORT 和 SDBUS 均含功能 PDO 标识格式和标准接口 GUID。板级输出留待整合打包签署。[板级 INF](mochawifi.inf) · [ARMNT miniport](mochawifi.c) · [原装媒体与产物哈希](../build/windows-avwifi-15035/wifi-board/build.json)

- SD 总线产生 `SD\VID_vvvv&PID_pppp&FN_1` 与 `&FN_2`。`WFN1/WFN2` 的 `_ADR` 分别为 1 和 2，`_RMV=0`。F1 负责芯片控制寄存器和片上总线窗口，F2 供上层使用其 SDPCM FIFO。上层按实际功能 PDO 建立会话，匹配时保存 Windows 列出的完整硬件 ID。[Windows SD 设备标识](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/identifiers-for-secure-digital--sd--devices) · [ACPI 功能节点](SDC1.asl)
- 上层使用 `SDBUS_INTERFACE_STANDARD`，版本 `0x101`，GUID `6bb24d81-e924-4825-af49-3acd33c1d820`。通过标准 SD 总线请求提交 CMD52/53，并在初始化的 SD 功能中断回调清掉芯片中断源后调用 `AcknowledgeInterrupt(Context)`。若固件启用 PU5 OOB，使用实际可用的 GPIO 中断资源或由上层轮询芯片中断状态；默认 AML 提供的 `MWOW()` 是电平采样。主机把 DAT1 卡中断独立交回 SDPORT，即使与传输完成同时到达。[WDK 接口声明](../.deps/wdk-rs5/Include/10.0.17763.0/km/ntddsd.h#L184) · [IRQ 实现](mochawifi.c#L359)
- 主机以真实 CMD5 R4 选择模块的 VDD 电压窗口，VDDIO 固定 1.8 V。CMD52/53 返回原始 R5，PIO 支持未对齐的尾字和块模式，单请求最多 128 × 512 字节，CMD53 不插入自动 CMD12。`MochaWifiCounters` 的 RVA 位于构建摘要，八个 32 位字段依次是 CMD5/52/53 次数、DAT1 次数、最后 R4/R5 和最后 CMD52/53 参数。[主机请求实现](mochawifi.c) · [调试符号 RVA](../build/windows-avwifi-15035/wifi-board/build.json)

## 验证范围

七个固件回放覆盖有事件、安静、无卡、损坏 CIS、R5 错误、数据不符及 DPD 卡住。成功路径各运行 CMD5 ×2、CMD52 ×59、CMD53 ×1。ARMNT 回放注册 16 个回调，覆盖 R4/R5、未对齐字节和双向 2 × 512 字节块传输，以及单独和合并到达的 DAT1。ACPICA 执行九个时钟、电平及电源用例。另外两个联合用例在同一个 ARM CPU 模型上执行真正的 15035 `SdPortCompleteRequest`、完成 DPC 和 Type 3 重新提交。七字节 CMD53 收到一次重新提交和成功完成；R5 错误进入 `0xc0000185` 恢复分支。锁、定时器、内核 DPC 队列、最终工作项及硬件输入来自模型。`attach_mmio(uc, scenario)` 供桌面固件回放复用，仅在传入的 Unicorn 实例中映射五个板级寄存器范围，返回对象提供 `.mmio`、`.powers`、`.commands`。[完整回放记录](../build/windows-avwifi-15035/wifi-board/model.json) · [验证实现](verify.py)
