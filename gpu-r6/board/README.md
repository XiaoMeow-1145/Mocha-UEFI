# Mocha R6 GK20A：板级资源发现与原生显示包审计

本目录交付 **Windows 10 ARM32 15035 的只读 PnP 资源发现程序**，不是 NVIDIA KMD、UMD 或显示 miniport。它不改变正在工作的扫描输出，不创建硬件 ID，不发 IOCTL，不映射物理地址，不启用设备，不安装证书或驱动。输出落到已有标准输出句柄。当前结果是源码/原介质检查和主机模拟测试，没有实机运行记录或 3D 加速结论。

## 板级证据

固定 [MiPadLinux 内核提交](https://github.com/MiPadLinux/android_kernel_xiaomi_mocha/tree/8e2ed51f321777d3e1f21d9d72effaa9420ddd4e)。[审计脚本](audit_board.py) 按该版缓存 Git 树核对每个参考文件的 Git blob ID，再计算 SHA-256；在发版镜像内定位相同 DTB 和相应 AML **表体**，校验独立 AML 表头长度/校验和，用 iASL 反编译设备。原始输入路径、镜像及表哈希、嵌入偏移和设备名见[机器可读报告](out/board-evidence.json)。这是静态归属证据，不是对整块主板做实时枚举。

| 对象 | 从固定代码或实际 R6 得到的结论 |
|---|---|
| GK20A 寄存器与第二窗口 | [SoC 源](references/kernel/arch/arm/boot/dts/tegra124-soc.dtsi#L603) 和 [GPU 资源表](references/kernel/drivers/gpu/nvgpu/gk20a/platform_gk20a_tegra.c#L487)：BAR0 从 0x57000000 到 0x57ffffff，BAR1 从 0x58000000 到 0x58ffffff，均 16 MiB（端点包含）。此处 BAR 是平台资源的叫法，不代表 PCI 枚举。0x538f0000 长 0x1000 的第三窗口明确仅 ASIM，不是平板 GPU 资源。 |
| GK20A 中断 | stall / nonstall，为 GIC SPI 157 / 158、level-high；对应 GIC INTID 189 / 190。**不是**要求 Windows 报这两个向量值。记录每个 devnode 的 IRQ 分配及 flags/group 原字；正形状只要求两个不同、未标为 edge 的分配，不确认实际接线或极性。 |
| DMA / SMMU | 下游 [SWGID 头](references/kernel/arch/arm/mach-tegra/include/mach/tegra-swgid.h#L56) 定义 GPU=30、GPUB=31；下游 DT 使用 memory-clients。实际 R6 DTB 的 iommus 为 phandle 5 指向 nvidia,tegra124-mc、组 19，对应另一 ABI 的 [TEGRA_SWGROUP_GPU](../../build/u-boot-src/dts/upstream/include/dt-bindings/memory/tegra124-mc.h#L24)。不能互换或据此假定 Windows 已建立 DMA domain。 |
| 电源、时钟、复位 | Mocha [实际包含的 PMIC](references/kernel/arch/arm/boot/dts/tegra124-mocha.dts#L5) 是 TPS65913/Palmas，[SMPS45](references/kernel/arch/arm/boot/dts/tegra124-platforms/tegra124-tn8-pmic-e1736-1000-a00.dtsi#L213) 提供 vdd-gpu / consumer vdd_gpu，boot-on 不是 Windows 当前轨压的证明。[下游平台](references/kernel/drivers/gpu/nvgpu/gk20a/platform_gk20a_tegra.c#L351) 有 TEGRA_POWERGATE_GPU 与 PLLG_ref、pwr、emc；R6 二进制 DTB 中则是 clock-names gpu/pwr、reset-names gpu。没有已验证的 Windows 供电、解复位、DMA 或中断服务。 |
| 扫描输出 / 面板 | [DC0 与 DC1](references/kernel/arch/arm/boot/dts/tegra124-soc.dtsi#L547) 分别为 0x54200000、0x54240000，各 0x40000 字节，SPI 73/74（INTID 105/106）；[Mocha](references/kernel/arch/arm/boot/dts/tegra124-mocha.dts#L39) 启用 DC0 与 DSI、32 bpp；[面板](references/kernel/arch/arm/boot/dts/panel-s-wqxga-7-9-x6.dtsi#L7) 1536×2048、双路左右对称 DSI，共 8 条 data lane、复位 PH3。扫描输出可以在没有可用 3D 引擎时工作。上述区段不是固件 framebuffer 的像素存储地址。 |

实际桌面启动镜像和 RAM PE 启动镜像都包含 status=disabled 的 GK20A DT 节点。桌面标准 DSDT 列出 CPU0/SDC3/MTCH/AUD0/SDC1/WFN1/WFN2，DPD-stuck 对应的短表体是该 AML 的前缀，只有 CPU0/SDC3/MTCH/AUD0；RAM PE DSDT 只有 CPU0/SDC3/MTCH。这些 DSDT 没有 GK20A devnode。它们不能证明 GPU 物理缺席，也不能替代 Windows 实际分配或启动时表选择证据。

## 原包与 WDDM

[只读介质审计](audit_media.py) 对每个给定 WIM 的所有索引做目录查询和临时提取，不挂载可写 WIM。每个 DriverStore 包根目录的 INF 都按文本扫描（忽略注释），对 Display 类再列模型行；PE32 机型/导入/导出与文件、WIM 的 SHA-256 均见[报告](out/windows-evidence.json)。临时的 Microsoft/NVIDIA 文件检查完即销毁，不随本目录的探针分发。

| 来源 | 检查结果 |
|---|---|
| 15035 Enterprise ARM32，安装索引 1 | 扫描 324 个 DriverStore INF。Display 类为系统类 INF、通用 Basic Display INF 和低分辨率 override，不含匹配 GK20A 的 OEM 包。存在 dxgkrnl、dxgmms1/2、cdd、BasicDisplay/BasicRender、DXGI、D3D11、D3D10WARP；系统有 D3D 组件不等于 GK20A 加速。 |
| 原版 15035 WinPE 索引 1、2；R6 serviced WinPE 索引 1 | 每个索引 178 个 INF；对应 System32 位置均没有 DXGI、D3D11、D3D10WARP。可以把无 D3D 依赖的 PnP 枚举与桌面 D3D 实验分开。 |
| Surface RT 8.0 ARM32 9200，索引 1 | 扫描 347 个 INF。NVIDIA 显示 INF 9.17.13.0653 (2012-09-12)，ACPI\NVDA0105 明确标为 NVIDIA Tegra 3，KMD nvlddmkm.sys + UMD nvd3dum.dll 均为 ARMNT。原 nv_disp.cat 的 PKCS#7 含 Microsoft Windows Hardware Compatibility Publisher 证书；这只鉴别证书元信息，未证明成员关系、当前 Windows 信任链，更不证明 K1 兼容。不能改装。 |

15035 dxgkrnl 的 36 个非零 EAT 条目都有名、无转发：有 DxgCoreInterface，**没有命名导出** DxgkInitialize 或 DxgkInitializeDisplayOnlyDriver。Enterprise 的 BasicDisplay 普通导入来自 ntoskrnl、KSR API 合约和 watchdog；BasicRender 仅 ntoskrnl、hal；二者无 delay-import 目录，均含 UTF-16 的 \Device\DxgKrnl 以及 IoGetDeviceObjectPointer、IoBuildDeviceIoControlRequest、IofCallDriver 的导入。这些是链接证据，不确定私有注册协议，不能得出 15035 不支持 WDDM 的结论，也不要把新版 SDK import lib 生硬链接成可加载的 KMD。

**补充实证：** [两种 ARM32 显示开发探针](<../wddm-link/README.md>)分别使用 17763 公开静态支持库中的定义，所需普通导入各 12 个，均能在 15035 内核按名找到。注册函数不必是 dxgkrnl 的同名导出；这仍不是加载或运行时相容的证明。另有[原厂 GK20A 固件的格式与六段组装](<../firmware-format/README.md>)，仅在主机及 ARMNT 指令模型的普通内存中比较，不触及供电、MMIO、DMA、扫描输出或 GPU 执行。独立的 [ARM32 竖屏显示更新回调](<../dod-present/README.md>)已验证重叠移动与重绘，但目标是普通内存，还没有 Windows 扫描输出的所有权。

公开排查范围：[Microsoft Update Catalog: Tegra K1](https://www.catalog.update.microsoft.com/Search.aspx?q=Tegra%20K1)、[GK20A](https://www.catalog.update.microsoft.com/Search.aspx?q=GK20A) 这两个字面检索未找到对应包；[Surface 2 官方规格](https://support.microsoft.com/en-us/surface/models/surface-2-specifications) 是 Tegra 4；[NVIDIA L4T R21.7](https://developer.nvidia.com/linux-tegra-r217) 支持 Jetson TK1/Linux，不是 Windows 二进制。NVIDIA Linux 硬件驱动可作板级证据，不能当作 15035 的 UMD/KMD。详见 [Microsoft WDDM 驱动模型](https://learn.microsoft.com/en-us/windows-hardware/drivers/display/migrating-to-the-windows-vista-and-later-display-driver-model)。在以上范围未找到同时满足 **合法原包、ARMNT、GK20A、目标 KMD/UMD ABI** 的发布物；未宣称全球不存在 OEM 私有包。

## 可用程序与验收

[MochaPnP.exe](out/MochaPnP.exe) 是 PE32/ARMNT、Thumb-2、5632 字节。SHA-256：

~~~text
2bb8f82093ffc729204652c2cffd446a7065f2e5e887072e7bbd60402f6734e8
~~~

[枚举器](pnp.c) 只遍历 present devnodes 的 ALLOC_LOG_CONF；[资源解析](resource.h) 按 [MEM_DES 文档](https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/ns-cfgmgr32-mem_des) 与[公共 SDK 的 packed 头](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/cfgmgr32.h) 区分需求与已分配表、读取包含端点的 64 位区间、IRQ_DES_32 的编号和 flags/group。每个设备独立计数。只有该设备的两个精确窗口、两个不同非 edge 的 IRQ 分配、无未知/多余资源和读取错误才给出形状候选；总线覆盖范围、DC、额外模拟窗口、跨设备拼接均不算。输出中的 mask：bit 0=BAR0，1=BAR1，2=ASIM，3=DC0，4=DC1；OVERLAP 与 EXACT 分开。

在原卡桌面做只读验收时，请用[正式桌面检查包与中文流程](<../../windows-desktop/CPU-GPU-15035-R6.md>)；它收集不含设备实例 ID 的摘要，不安装驱动。以下是开发阶段单独在 RAM PE/测试副本运行此枚举器的用法，不用来判断桌面 3D。设备详情留在本地，不改 BCD、签名策略或驱动仓。若已确认 X: 是 RAM 盘且工具已在可读测试介质上，可在工具所在目录执行：

~~~cmd
MochaPnP.exe > X:\gpu-pnp.txt
echo %ERRORLEVEL%
~~~

| 结果 | 可得结论 |
|---|---|
| 0 / NO_MATCHING_ALLOCATED_SHAPE | 查询完成，没有符合本工具严格条件的已分配 devnode；不是物理 GPU 不存在。 |
| 0 / RESOURCE_SHAPE_ONLY | 保存完整 DEV/内存/IRQ 输出，核对实例所属总线与真实固件、资源翻译和所有权。只是候选，不代表驱动已绑定、MMIO 可访问、IRQ 实际触发或 GPU 能画图。 |
| 2 / INCOMPLETE | 至少一个节点/范围读取失败、权限不足、PnP 列表持续变化或数据格式异常；即使某设备行看似匹配，也不能把整轮当作干净基线。保留错误行，不放宽权限/系统策略。 |
| 3 | 写标准输出失败，日志不可靠。 |

若要报告硬件 3D，仍需真实对应 devnode/驱动及硬件适配器的渲染执行结果，剔除软件/BasicRender/WARP。不用本程序配置设备或试写地址；没有满足条件的原包时，下一步先验证 ACPI 命名空间、资源所有权、供电隔离与 DMA/中断约束，保持现有显示路径不动。

## 离线复现

在本目录运行（依赖本工作区既有的编译器、wimlib、ACPICA、dtc 和合法本地介质；脚本不安装依赖）：

~~~sh
python3 -B audit_board.py
python3 -B audit_media.py
python3 -B build.py
gcc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -g -O1 test_host.c -o out/pnp-host-test
out/pnp-host-test
~~~

[构建检查](build.py) 要求实际输出只有 9 个 ConfigMgr 查询/释放入口加 ExitProcess/GetStdHandle/WriteFile、无 delay imports；逐名对照 15035 Enterprise、两个原版 PE 索引和 R6 PE 的实际导出，见[导入/哈希报告](out/imports.json)。[22 个离线测试](test_host.c) 用 mock 调用相同生产枚举代码，校验同一设备、跨设备、缺资源、DC/ASIM、重复/edge IRQ、64 位地址、反向/截断/异常头、列表竞争、访问拒绝、短写、句柄释放等。测试不调用真 GPU，不把模拟结果写成设备实测。
