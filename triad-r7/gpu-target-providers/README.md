# 15035 中哪些驱动能匹配这块板？

**两份目标镜像都没有找到匹配 `ACPI\MOCH0016` 的显示驱动。** 五项菜单镜像的[现场记录](<../2026-12-03-passive-audio-trace.json#L22>)已经有一个精确匹配的 GPU 设备，但它是 Code 28，没有 INF、服务或已分配资源，未测试绘制。以下是离线核对，并非新的上板结果。

| 对象 | 已核实的结果 |
| --- | --- |
| [15035 桌面镜像](<receipt.json#L27>) | SYSTEM 118 + DRIVERS 206 = 324 个仓库包。两个注册表合并后的包目录集合与实际仓库完全相同。GPU 硬件 ID 无命中。 |
| [菜单 9 独立 RAM 镜像](<receipt.json#L233>) | SYSTEM 89 + DRIVERS 90 = 179 个仓库包，同样逐包核对、GPU 无命中。[另外随附的两个包](<receipt.json#L408>)只匹配音频 `ACPI\MOCH0002` 和触摸 `ACPI\MCHA0001` / `ROOT\MCHA0001`。 |
| [已知应当命中的型号](<receipt.json#L46>) | `NVDA0112` 和 `NVDA0212` 的服务是 `sdbus`（SD 主机），`NVD_USBEHCI` 是 `usbehci`（USB 主机），`PNP0C50` 是 `hidi2c`（HID 客户端）；在另一个注册表也能查到音频端点类。 |
| [总线库和显示回退](<receipt.json#L340>) | 两份镜像都有 ARM32 `SpbCx`，注册为 `Simple Peripheral Bus Support Library`，依赖 `acpiex`。它不是 Tegra I²C 控制器。`BasicDisplay` 与 `BasicRender` 对应 ROOT 设备；它们不能证明是 GK20A 在绘制。 |

**哪些板级接口可以用？** 在[两份成品固件的 ACPI 表](<../gpu-acpi-providers/receipt.json#L37>)中，没有声明连接 TPS65913 的 I²C5 主机或 PMIC 子设备；GPU 节点只给出两个 16 MiB 窗口和中断 189、190，没有电源、时钟或复位方法。音频驱动使用 I²C1 与编解码器、功放通信。[触摸固件](<../gpu-acpi-providers/receipt.json#L289>)开机时访问同一颗 PMIC 是为面板的 LDO3 和 SMPS10，交给 Windows 的触摸接口只使用 I²C4。这些接口均不提供管理 GPU 电源轨 SMPS45 的途径，也不说明真机电源轨一定断电。

**Surface RT 能否补上？** [9200 参照包](<../gpu-surface-providers/README.md#L5>)确有 I²C、平台电源、PMU 和显示驱动。这四个核心驱动的构建记录都是 T30，PMU 还标明 Cardhu；显示型号是 Tegra 3 的 `ACPI\NVDA0105`，不是 Mocha 的 `ACPI\MOCH0016`。同为 ARM32 不证明硬件或驱动接口兼容。这里不替换硬件 ID，也不安装参照包。

**后续判断标准。** 板级供电、时钟、复位的管理者，与 GK20A 的 ARM32 内核显示驱动和用户态驱动，是两项不同的依赖。需要分别核实候选确实支持 Tegra124。即使设备启动，仍须将实际绘制和像素回读[归属到同一个 Mocha 适配器](<../gpu-identity/README.md>)，才构成硬件渲染证据。

从项目根目录复跑三项只读检查：

```sh
/usr/bin/python3 -B triad-r7/gpu-target-providers/check.py --verify
/usr/bin/python3 -B triad-r7/gpu-acpi-providers/check.py
/usr/bin/python3 -B triad-r7/gpu-surface-providers/audit.py --check
```

[目标核验程序](<check.py>)固定桌面 WIM、完整 RAM 镜像和其内嵌 WIM 的散列，在临时目录中提取文件。上述结果限于所查的镜像、固件板表、驱动包及其型号；不是全网驱动清单、通电测量或真机 PnP 运行。
