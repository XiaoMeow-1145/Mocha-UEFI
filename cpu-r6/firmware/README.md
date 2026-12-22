# Mocha R6：已验证到哪里

**不能发布四核上板镜像。** 已验收的 R6 桌面只向 Windows 描述 CPU0。三个虚拟 AP 确实跑完了同一份 A32 停车代码；并没有证据表明这台 Mocha 上的 CPU1–3 已收到复位入口，或 Windows 15035 在它们上执行过。未改原镜像、介质、设备、主机信任或旧 VM；未触碰频率、电压或热保护。

| 证据 | 实际结果 | 不能据此推断 |
|---|---|---|
| [R6 镜像回放](<r6-final-cpu.json>)，含 WLAN 成功/失败两路 | 发布后均为一个 ACPI0007 CPU0 / UID 0，一个 enabled GICC：接口 0、MPIDR 0、parking v1；GICD v2 为 0x50041000，GICC 为 0x50042000，FADT ARM_BOOT_ARCH=0。每路一页 EfiReservedMemory，ID 全 1，跳址 0，固件半页全 0，记录到对该页的 clean 调用。链接的弱 CPU 钩子在 0x80a23f18 只返回 0。 | 回放的 0x20007000 是**模拟分配地址**；不是板上的邮箱位置。weak hook 不证明前级做过什么。 |
| 同一份 R6 镜像中的 DTB | 四个 A15 节点 reg=0..3，无 enable-method。/pmu 的 SPI 144..147 按 phandle 分别绑定四核，换算 GSIV 176..179；仅 176 在发布的 MADT 里。 | 设备树节点、IRQ 与核号都不是已经启动的 AP。 |
| [QEMU 串口和三份 AP 见证](<virt-protocol.json>) | QEMU 8.2.2 virt，4 个 Cortex-A15、GICv2、无磁盘和网络。CPU0 等到三个 AP 停车；对每个 AP，错误 ID、零地址、超过 4 GiB 的地址均未跳。正确的定向 SGI7 后各自清零 64 位跳址，保留 ID，跳入 mock OS 并写出 OSOK。三行 MPIDR 不同；每核 4 次 SGI，未被定向的 AP 不受影响，OS 区哨兵及 BSP 邮箱未破坏。 | 只有实验板用 PSCI/HVC 拉起 vCPU；不是 Tegra 的 CPU_ON、非实际 Windows/ExitBootServices，也不证明真机一致性。 |
| [Mocha 后段入口及拒绝用例](<tegra124-late.json>) | 448 字节、无重定位的板级入口+与 QEMU 完全相同的 268 字节停车代码。Unicorn 执行 A32 指令；注入四种 CP15 读数及只读 MMIO。8 个正例（含停车/直接交接），32 个拒绝例全部停在本地 WFI，无写入；全部 40 例无 MMIO 写。特意用 Aff0 1/2/3 配接口 3/1/2。 | 注入读数并非真机；这里只到 WFI 指令或 mock 入口，未模拟电源开关、复位或中断传播。 |

**板级边界为何在复位之前。** 固定版本 [Mocha board definition](https://github.com/MiPadLinux/android_kernel_xiaomi_mocha/blob/8e2ed51f321777d3e1f21d9d72effaa9420ddd4e/arch/arm/mach-tegra/board-mocha.c#L1142-L1152) 选择 Tegra SMP ops；[核数与上电分支](https://github.com/MiPadLinux/android_kernel_xiaomi_mocha/blob/8e2ed51f321777d3e1f21d9d72effaa9420ddd4e/arch/arm/mach-tegra/platsmp.c#L264-L366) 区分初次上电和此前上过电的核，检查 G/LP 集群；数量还取决于 A15 L2CTLR 及熔丝。AP 的电源域 ID 9/10/11 不是 GIC CPU Interface Number。内核的[复位初始化](https://github.com/MiPadLinux/android_kernel_xiaomi_mocha/blob/8e2ed51f321777d3e1f21d9d72effaa9420ddd4e/arch/arm/mach-tegra/reset.c#L40-L83)涉及 IRAM、secure monitor、一次性 EVP 向量和锁；[复位分派](https://github.com/MiPadLinux/android_kernel_xiaomi_mocha/blob/8e2ed51f321777d3e1f21d9d72effaa9420ddd4e/arch/arm/mach-tegra/headsmp.S#L373-L469)还要区分冷启动与低功耗返回，最终衔接的是 Linux 启动状态。不能把该路径直接指向 Windows。R6 对应的[链式引导配置](<../../build/u-boot-src/doc/board/xiaomi/mocha.rst#L98-L112>)跳过低级初始化；板源和一个寄存器“未锁”读数都不能授权改写上一阶段的入口。固定源的 17 个文件均核对 Git blob，见[清单](<pinned-kernel.json>)。

**可复用的部分。** [停车代码](<parking_v1.S>)与[Mocha 后段入口](<tegra124_late.S>)没有放进任何板镜像。后者要求已由可信上级把 AP 带到非安全 A32 SVC，给出真实保留页；检查 MIDR/MPIDR、芯片号、G 集群、CPSR/SCTLR、ACTLR.SMP、banked GIC 目标与接口后才转交。ACTLR.SMP 置位不等于已完成入域前缓存失效，PMR 非零不等于目标 SGI 可递交。BSP 仍须验证安全态、保留内存归属/属性与互不重叠、硬件 cache 维护/一致性、SGI 的分组/优先级和路由；本实现仅支持停车期间只投递 SGI、EOImode=0 的配置。保留内存返回不能重新初始化邮箱。

**下一次可以改变结论的证据。**
1. 使用来源可核的同一前级固件或**已有**只读交接记录，确认 R6 当时的安全态、G/LP、可用核/熔丝、冷暖状态、EVP/SB 所有权与实际 IRAM 分派目的。没有授权的分派入口就停止，不写 EVP/SB、PMC、FLOW，不探测性调用 SMC。
2. 合法受控的启动链须让 CPU1–3 **各自**在任何多核 ACPI 表发布前写独立见证：本核 MPIDR/MIDR、banked GIC 目标、入口状态、4 KiB 保留邮箱物理地址及等待点。只从 CPU0 读三个 banked 接口、只给表填四行、只见上电位，均不合格。
3. 用同一块硬件或可追溯的板级回放验证按目标唤醒、64 位确认、隔核不扰动、固件内存及原 ACPI 发布链仍正确，再进入独立候选及 Windows 观测门槛。当前报告不是上述板级回放；实验 ELF/对象也不是可刷候选。

**复跑**（从本目录执行；构建物默认在自动清理的私有临时目录；源码核对可离线）：

~~~sh
/usr/bin/python3 -B capture_r6.py
/usr/bin/python3 -B test_virt.py
/usr/bin/python3 -B test_tegra124_late.py
# 已有固定版本源码树时，只读取它：
/usr/bin/python3 -B pinned_sources.py --verify /path/to/pinned/tree
~~~

[验收原镜像](<../../build/windows-touch-15035-0.2.1.0-r6/desktop/mocha-tf-r6.img>) SHA-256：`c56fa2f65b9c1478d840f90a4bb10f1b0240c88857c381c0bfdfe4e0a8d9947c`。公开协议是 Microsoft [Multi-processor Startup for ARM Platforms, v1](<https://d2pgu9s4sfmw1s.cloudfront.net/UAM/Prod/Done/a062E00001fEWkoQAG/462cbe08-5386-4cbe-9f5b-e09aea467f15?response-content-disposition=inline%3Bfilename*%3DUTF-8''mp-startup-for-arm-platforms.pdf&Expires=2087419551&Key-Pair-Id=APKAJKRNIMMSNYXST6UA&Signature=jeCD4VO~6sQwAm3pR3vLStkMbQBRkfUEiUAGpgYBYBzM5WouwiQyUfcBiQjFW566WSCnE2JPDNYG~Y48yPTBpOJTZ1iOrFmmIlQLjccOvdjCeHqgLkq3NLQvE13mWeCMJAWiDvcTiwH6Z6EDSJcq-jbRvnF84lEN25eBrzOMord18lLNXhpeZBHlCygzuYJWBIkP1eAY~1tAHCphYxUpl1s-H7Ey~kcCoLKHsh9u3ONhs94GrOqbejUCLVuVZla2UauvP2SCOBbrWKmsz21qsQ06zU6gH2z9r9caKkM9ArYhb2k8V~ES-srVJKL~lvKWiyJi8idROYxRbIv8lP5e6g__>)，§3.1–3.7、§4，2014-09-23 修订；核对 PDF SHA-256：`cca396bc6950b7f9c10b79ec3a7be75078f071805245ceed8c5368bfa123c322`。
