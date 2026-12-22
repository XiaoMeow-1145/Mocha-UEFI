# 小米平板 1：R6 原卡的 CPU 和 GPU 检查

**现在可测的是 Windows 实际启用了哪些核、识别了哪些显示设备。尚无可在原卡启用四核或 GK20A 硬件加速的更新。** 继续用已经能轻点、拖动的原 R6 和原 TF 卡。无需任务管理器、设备管理器、高级系统设置或管理员权限。

## R7 候选：四核与 GK20A 枚举（未上板）

**这是供 `fastboot boot` 从内存临时启动 WinPE 的候选固件，不是已验收版本，也不进入主系统。** 复用原 R6 PE 的 WIM 和 RAM GPT，只替换固件；不写卡、不改系统盘。

PE 镜像：[mocha-pe-r7.img](<../build/windows-cpu-gpu-15035-r7/pe-kernel/mocha-pe-r7.img>)，269,520,896 字节，SHA-256 `137097c8dc8359a0ac157957eb83b5119032dffb8bd3b6278ca681ee73e8a4a3`；[构建、符号与离线校验回执](<../build/windows-cpu-gpu-15035-r7/pe-kernel/verification.json>)。它的磁盘段与原 R6 PE 逐字节相同（`722f2b5f…`），只有固件外部不同。桌面链路的 R7 镜像另存于 [candidate](<../build/windows-cpu-gpu-15035-r7/candidate/mocha15035-sd-desktop-portrait-r7.img>)，本轮不用它验证。

### 这次改了什么

- **CPU 四核（带门控）：** 按固定内核 `reset.c`/`platsmp.c` 的做法启动次核。先把 AP 复位入口复制到 IRAM 首 1 KiB；若当前处于非安全态，先以 SMC `0x82000001` 把该地址交给安全监控器；再把 Tegra EVP 复位向量指向 IRAM 并回读、加锁。IRAM 地址被拒绝时回退到 DRAM 地址，两种都被拒绝才保持单核。AP 入口同时按内核 Cortex-A15 路径执行 `clrex`、置 ACTLR.SMP、开启 I-cache 和分支预测。每个次核必须在保留邮箱写出自己的 MPIDR/CPSR/SCTLR/GICC 见证；三个都通过才在 MADT 增加 3 个 GICC，并把 CPU1–3 以 `ACPI0007` 追加到 DSDT。任一失败只发布原来的单核表。
- **GPU 枚举：** 独立 GPU SSDT，`_HID "MOCH0016"`、`_UID 0`、`_STA 0x0F`，两个 16 MiB 32 位读写窗口（0x57000000/0x58000000）和 GSI 189/190（level/active-high/exclusive）。DSDT 与 R6 相同（CPU0/SDC3/MTCH）。
- **仍然没有 D3D：** 15035 没有可复用的 GK20A 内核态/用户态显示驱动，本仓库也不提供 KMD/UMD；GPU 只是被枚举并分配资源，不会绘图。

### 临时启动与判读

从 `mocha-uefi` 目录执行（序列号按你的设备替换）。整份 PE 从 RAM 启动：

```sh
fastboot -s YOUR_SERIAL boot build/windows-cpu-gpu-15035-r7/pe-kernel/mocha-pe-r7.img
```

启动早期屏幕（请拍屏）：

| 屏幕行 | 含义 |
| --- | --- |
| `WINPROBE ACPI CPUs=4 GPU=MOCH0016` | 四核 MADT/DSDT 已发布，GPU 节点已加入 RSDT |
| `WINPROBE APs online: 4 GICC ...` | 三个次核都通过见证 |
| `WINPROBE AP reset vector=40000000` | EVP 已接受 IRAM 复位入口；`80a…` 表示回退到 DRAM 地址 |
| `WINPROBE AP witness x/3, staying single core` | 只发布单核；记录 x 后停止 |
| `WINPROBE AP reset vector write rejected, staying single core` | IRAM 与 DRAM 地址都被拒绝；单核回退，记录屏幕后停止 |
| `WINPROBE AP power gate n failed` | PMC 上电失败；仍按见证结果决定 |

PE 启动后，在诊断控制台执行：

```bat
echo %NUMBER_OF_PROCESSORS%
```

应为 `4`。可选：`reg query HKLM\SYSTEM\CurrentControlSet\Enum\ACPI /s /f MOCH0016`，能命中才说明 PE 的 PnP 已枚举 GPU 节点；若环境没有该命令或 PnP 未运行，就只记固件屏幕证据。TouchCheck 窗口照旧可验证触控。

**判据：** 固件屏幕出现 `CPUs=4` 且 PE 内 `%NUMBER_OF_PROCESSORS%` 为 4，才可记为四核启动；固件屏幕出现 `GPU=MOCH0016`（可选再命中 ACPI 注册表查询），才可记为 GPU 枚举成功。PE 退出后重启即回原卡，无需重新刷写。D3D/绘图不在本轮范围。

### 离线证据范围

- DSDT 反汇编为 `CPU0, SDC3, MTCH, CPU1, CPU2, CPU3`，四个 `ACPI0007`；GPU SSDT 反汇编核对 `MOCH0016`、`_STA 0x0F`、两个 16 MiB 窗口和 GSI 189/190。
- 嵌入的 CPU 追加 AML 与 GPU SSDT，分别与 [Cpu1to3.asl](<../cpu-r6/topology/Cpu1to3.asl>)、[Gk20aPresent.asl](<../gpu-r6/board-acpi/Gk20aPresent.asl>) 的 iasl 编译结果逐字节一致。
- AP 蹦床与停车协议对象进入最终链接（`mocha_ap_entry`、`parking_v1`、`tegra_powergate_power_on`）；镜像边界 `_start=0x80a00000`、`start+n=_end`、低于 `0xf1f00000`。
- **没有实机证据：** 以上都是构建期检查。EVP 是否接受 IRAM 入口（或退回 DRAM）、次核是否真正起跑、PE 是否启用四核，都要以上板拍屏和 PE 内读数为准。
- PE 重建：`python3 windows-desktop/touch-board/build_r7_pe.py --out <目录>`；桌面链路重建：`python3 windows-desktop/touch-board/build_r7.py --out <目录>`。两者都会重新执行上述离线校验。

## 先做一件事：运行桌面检查

1. 取 [R6 桌面检查包](<../build/windows-cpu-gpu-15035-r6/desktop/Mocha-R6-Desktop-Check.zip>)。大小 12,021 字节，SHA-256：`849164d142e5d2170bb2bdbd41073b36fa9b226fbcd00598c87e8330749087b1`。[发布回执](<../build/windows-cpu-gpu-15035-r6/desktop/release.json>)。
2. 在**平板本机的原卡 Windows 10 Enterprise ARM32 15035 桌面**上，长按或右击压缩包，选“全部提取”，打开解压出的文件夹，双击 **[StartHere](<../cpu-gpu-check/desktop/StartHere.cmd>)**（后缀可能被隐藏）。不用 WinPE 或远程桌面。这一步不画图、不固定线程、不安装驱动、不要求重启；只查询 Windows 的公开接口并写本轮报告。
3. 记事本会打开一份以 `Mocha-Summary-` 开头的摘要。**请只回传这份摘要，或拍下从首行到末行的清晰照片。** 以 `Mocha-Private-` 开头的详细报告可能含设备实例号或序列号，不必回传。两个报告有相同后缀，通常在解压目录；不可写时在用户临时目录。若系统拦截、没看到摘要、出现错误或退出非零，拍下所见后停止，不要改策略。

## 摘要如何判读

| 摘要字段 | 含义与下一步 |
| --- | --- |
| `madt.gicc_count` / `enabled` | 固件表里的处理器接口及其中启用的接口；读不到会记 `unavailable` 或 `error`，不等于 0 核。R6 发布成品的两条固件分支都只声明一个启用接口。 |
| `active_logical`、`cpu.windows_core_records`、掩码 | Windows 的活动逻辑处理器、拓扑记录和进程可用范围。要进一步验证调度，再单独双击 [Cores](<../cpu-gpu-check/Cores.cmd>)。四核判据：这台平板本机报告四个单核记录、四个活动逻辑处理器，且四个不同核的前后核号均正确，`cpu.scheduled_logical=4 all_windows_active=yes`。若为 1，即使有 `yes` 也只验证了一核。这里测试的不是并行吞吐、频率或热管理。 |
| `NODES`、`RESULT` | `NO_MATCHING_ALLOCATED_SHAPE` 表示未查到同一设备获配符合条件的两个地址窗口和两个中断，不表示 GPU 坏了。`RESOURCE_SHAPE_ONLY` 表示只匹配资源，还未证明驱动绑定或可绘图。`INCOMPLETE`、非零退出或缺字段均不能作完整结论。 |
| `dxgi.index`、`local_nvidia_count` | 只表示 Windows 枚举的适配器。结果为 0 就先停；恰好为 1 才建议另行双击 [Draw](<../cpu-gpu-check/Draw.cmd>)。它在同一个非软件、本机 NVIDIA 适配器上画 4×4 离屏图，核对设备标识和全部 16 个像素，不退回 WARP。只把 `draw.verified=local_nvidia_luid_and_16_pixels` 记为**该适配器本次绘图通过**；归属 GK20A 还需同机的设备/驱动证据。出现设备复位或蓝屏不要重跑。 |

首轮只需摘要。`launcher.exit=0` 表示查询按预期结束，不代表四个核在线或 GPU 可用。[随包中文说明](<../cpu-gpu-check/desktop/README.txt>)。

### 可选：确认桌面和输出信号各有多大

首轮仍只需上面的摘要。若要确认当前 Windows 活动显示路径，另取[显示路径检查包](<../gpu-r6/desktop-display-path/DisplayPath-15035-arm32.zip>)（8,313 字节，SHA-256：`f6e397ddb988bbd5eb1b46b77cdb4d70f3235049641a7855992c5a1d7e3d70d1`）。在平板本机的普通桌面全部解压，双击 [Run-DisplayPath](<../gpu-r6/desktop-display-path/Run-DisplayPath.cmd>)，查看同目录生成的 `DisplayPath.txt`。不装驱动，不改分辨率；策略阻止就停止。不要在远程桌面或 WinPE 代测。

报告把桌面源的像素大小和显示目标的活动信号大小分开；两者可以不同，报告缺字段也不等于无屏。它不读取显存地址，不证明 GPU 加速。[包内工具及 22 项 ARM32 回放](<../gpu-r6/desktop-display-path/README.md>)。

## 驱动做到哪里

- **CPU：** 按[固定版 Mocha 内核](https://github.com/MiPadLinux/android_kernel_xiaomi_mocha/tree/8e2ed51f321777d3e1f21d9d72effaa9420ddd4e)核对 A15 资源；在独立四核 Cortex-A15 模型上实际运行了[次核停车与定向唤醒代码](<../cpu-r6/firmware/README.md>)。[ACPI 多核表生成器](<../cpu-r6/topology/model_madt.c>)只用模型数据验证：6 种合格记录扩为四核，69 种退回原 R6 表，22 种不写输出，[结果](<../cpu-r6/topology/result.json>)。板上实际复位入口、缓存一致性及三个次核各自到达保留邮箱的记录仍缺；不能只改核数，也不发布刷机镜像。[前置诊断的放行条件](<../cpu-r6/preflight/README.md>)。
- **GPU：** R6 的设备树将 GK20A 标作禁用，两条桌面 ACPI 分支都没有发布它的设备节点。已按板源实现[Windows ARM32 资源检查驱动候选](<../gpu-r6/miniport-stage1/README.md>)，用两个 16 MiB 窗口和 GSI 189/190 验证资源；独立的 [ACPI 验证表](<../gpu-r6/board-acpi/README.md>)固定为“不存在”，并未装入 R6。候选不操作 GPU，不是显示驱动。检查过的介质没有匹配 K1 的 ARM32 显示包；Surface RT 的包是 Tegra 3，不应改装。后续需要真实设备枚举、资源与电源/DMA 所有权，以及匹配 15035 的显示内核和用户态驱动与真机绘图证据。[板源和原版介质核对](<../gpu-r6/board/README.md>)。
- **工具验证：** 从最终 ZIP 取回两份 ARM32 程序字节后，CPU/显示通过 99 个逻辑、13 个 CPU、21 个显示用例，[PnP 通过 11 个场景](<../build/windows-cpu-gpu-15035-r6/desktop/pnp-zip-replay.json>)（78,098 条成品 Thumb 指令）。API 由模型提供；桌面启动器核对了命令、摘要白名单和缺字段分支，未在真实 Windows 执行。本轮未使用旧 AV 虚拟机、未连接真机、未更改原卡或固件。

### 新增的离线证据（不需要换桌面包）

- **CPU 次核交接：** 两份已发布的 R6 固件都能找到标准 UEFI 图形输出协议的注册代码，用同一方法未找到 UEFI 多处理器服务或与 R6 匹配的次核启动合同。小米公开的 Linux SMP 实现不能作为 R6 获得该合同的证据；这也不是一次实机枚举结果。[成品与板源核验](<../cpu-r6/platform-contract/README.md>)。另有[启动前只读查询器](<../cpu-r6/efi-mp-query/README.md>)：在两个装载地址执行同一份 ARM 机器码，45 个模拟场景共 90 次，未调用任何启动或改变次核状态的方法。未在 R6 运行；它是开发用 EFI，不是桌面程序，不要放到原卡上或用它替换启动文件。
- **GPU 固件：** 已用 Windows ARM32 目标代码离线解析四份原厂 GK20A 文件，并把两颗图形控制器的六段启动数据在普通内存中组装成 28,160 字节。主机和 ARM32 各 22 个组装场景一致，未向 GPU 上传或执行。[原件、实现和复验](<../gpu-r6/firmware-format/README.md>)。
- **显示驱动链接：** 17763 的公开 ARM32 显示支持库能够分别链接两个注册函数，两种探针各自的 12 个普通导入都在原版 15035 内核中找到。探针入口直接拒绝加载；不证明版本间能注册，更不是可安装的显示驱动。[链接与导入核对](<../gpu-r6/wddm-link/README.md>)。
- **竖屏显示更新：** ARM32 回调已经能按 Windows 显示接口处理 1536×2048 画面的重叠滚动和局部重绘。63 个离线用例中，16 个调用成功（包括空更新和原地移动），47 个按预期拒绝且未写目标；逐字节比较的是整块普通内存，不是面板读回，也不是 GK20A 加速。[回调、复验及实机前提](<../gpu-r6/dod-present/README.md>)。

- **启动显示描述：** 从实际 ARM32 显示驱动接口表调用启动和归还函数，50 个模拟用例通过。其中 8 个记录了符合竖屏条件的描述，接口报成功但宽度为零时仍判定无描述，接口失败后不留下旧地址。没有映射显存，没有在 Windows 启动或归还设备。[用例与实现](<../gpu-r6/dod-post/README.md>)。

无线和扬声器是独立项目，请用[原卡 Wi-Fi / 扬声器指南](<AVWIFI-15035-R6.md>)里的只读 Check；不要用旧的五驱动安装器。
