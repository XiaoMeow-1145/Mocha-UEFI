# Mocha GK20A：原厂设备树到 Windows RAM 镜像

**板载的两个 GPU 内存窗口和两个中断编号在三份描述中吻合。原厂还把 SMPS45 声明为 GPU 供电；Windows 的 GPU 表没有提供控制这条电源轨的接口。** 所以针对这版固件，没有依据再改写窗口或中断号。现场 Code 28 表示没有已安装的匹配驱动，不是对电源轨状态的测量。本项没有启动 Windows、读取寄存器、驱动电源或改动任何镜像。

## 对比的对象

- **OEM**：[MIUI V9.2.4.0.KXFCNEK 的提取记录](<../../build/windows-avwifi-15035/wifi-board/oem-board.json#L2-L15>)定位到原厂启动包成员内的 84,648 字节。核验的是[留存的设备树二进制](<../../build/windows-avwifi-15035/wifi-board/miui-cn-board.dtb>)，不是从公开源码重新编译的树；本次未重新下载或验签原始 ZIP，也不假定启动器没有对设备树作运行时修改。
- **RAM**：分别重算[五项菜单现场来源](<../../build/windows-triad-r7/ram-passive-audio-trace-1/verification.json#L2-L10>)和[未上板的菜单 9 候选](<../../build/windows-triad-r7/ram-passive-audio-host-path-1/verification.json#L2-L15>)两份整镜像的 SHA-256。按 Android 头部定位末尾 DTB，按已核验的链接符号定位 GPU SSDT、基础 DSDT 的 AML 表体。三段在两镜像中逐字节相同；[每段的偏移和摘要](<receipt.json#L12-L43>)可复核。没有把控制设备树当作 Windows 枚举来源；也没有把基础表的静态模板当作真机内存中的整张表。

| 项目 | OEM 与独立 RAM 的差异 | 对 Windows 驱动的意义 |
| --- | --- | --- |
| 内存窗口 | OEM 的 GK20A 在 host1x 总线下；按该总线的 ranges 换算后，前两个窗口在 0x57000000、0x58000000，各为 16 MiB。RAM 控制树与 Windows SSDT 都只有这两个。OEM 的第三个 4 KiB 窗口由[板级参考驱动](<../../gpu-r6/board/references/kernel/drivers/gpu/nvgpu/gk20a/platform_gk20a_tegra.c#L487-L502>)明确标为仅供 ASIM 使用。 | 不向平板分配或访问第三个窗口。固件所列窗口不是 Windows 已分配资源的证明。 |
| 中断 | 两树都列出电平高有效 SPI 157、158。但同是 phandle 1，[OEM](<receipt.json#L95-L123>)直接指向 Cortex-A15 GIC；[RAM](<receipt.json#L227-L265>)先指向 Tegra ICTLR，再到 GIC。仅 RAM 树写明 stall、nonstall 的名字。 | Windows SSDT 的独占、电平高有效 GSI 是 189、190，顺序吻合；_CRS 不含角色名。不能把翻译后的 Windows 中断向量按数值或别的树的 phandle 贴上角色标签。 |
| 供电 | 两棵树的 PMIC 均在同一 I²C 控制器、同一地址 0x58。OEM 的 [SMPS45](<receipt.json#L124-L172>) 名为 `vdd-gpu`，消费者供电名为 `vdd_gpu`，无消费者设备名；声明 boot-on，未声明 always-on。RAM 的 [TPS65913](<receipt.json#L267-L286>) 只列六路调压器，无 SMPS45。两边的 GPU 节点本身都没有 vdd-supply 属性。 | 声明给出了供电归属线索，不是电压测量。RAM 树缺少这一路的描述，并不意味着物理上没有或没有上电。不能从声明推导 Windows 能安全控制它。 |
| 时钟、复位、DMA | OEM GPU 节点只列 compatible、reg、interrupts 和下游 memory-clients 30/31。RAM 控制树的 GPU 节点是 disabled，用 CAR 描述时钟与复位、用 MC 描述 IOMMU 组 19。 | 这些是不同绑定中的标识，不能互换。静态 disabled 也不表示 Windows 缺失 GPU 节点；[Windows 表](<receipt.json#L333-L366>)以 ACPI 声明该节点，内容只有 _HID、_UID、_STA 和 _CRS。 |

## 实测边界和复跑

[五项菜单的实机照片转录](<../2026-12-03-passive-audio-trace.json#L22-L37>)显示精确匹配一个 ACPI\MOCH0016，未启动、无匹配 INF 或服务、无资源分配。菜单 9 的新镜像使用相同板表，但没有把旧照片当作这份新镜像的运行结果。下一步缺的是由匹配的 Windows 板级驱动管理 **GPU 供电、时钟和复位** 的证据，以及显示驱动自身的中断、DMA 与渲染路径；不是再改资源数字或复制一段 Linux 设备树。单独补一个 SMPS45 节点不会创建 Windows 驱动。

从项目目录验证：

```sh
/usr/bin/python3 -B triad-r7/gpu-board-bindings/check.py --verify
```

[核验程序](<check.py#L135>)使用 libfdt 读二进制、iASL 解码同一 SSDT。另在临时副本上依次将总线范围缩短一字节、限定供电消费者设备、交换供电名称、改中断上级、混用内存客户端和 IOMMU 组、反转两个中断；[六种对照](<receipt.json#L410-L418>)全部以对应原因被拒绝。这里没有新增板测步骤。

## 原厂 Linux 怎样找到 SMPS45

查询者是 Tegra 的 GPU 调频调压代码，它用 `regulator_get(NULL, rail->reg_id)` 请求 `vdd_gpu`，不是 GPU 节点直接引用调压器。在工作站上编译[该版 MiCode 的名称解析代码](<../gpu-stock-supply/README.md#L11-L17>)，以两份真实设备树的 PMIC 子节点作为输入：**原厂 19 路中命中 SMPS45；RAM 的六路中没有命中**。把原厂别名限定给单个设备，或者移除该别名后，无设备名的请求都不再命中，但按调压器本名 `vdd-gpu` 仍能找到它。见[四组名称查找结果](<../gpu-stock-supply/README.md#L27-L36>)。

这只验证了 Linux 如何解释这份板卡描述，不是 Linux 已成功获得调压器，更不是 Windows 有权去操作它。对 Windows，应先验证**谁实际拥有并能管理该 PMIC 与 GPU 时钟、复位**，以及是否有匹配此设备和目标 ARM32 版本的显示驱动。未做到之前，不修改 `_CRS`，不添加猜测的电源方法，也不发布新的上板镜像。
