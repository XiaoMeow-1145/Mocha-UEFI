# Mocha CPU 前置诊断：仅主机审计，未放行板测

**结论：ARM 程序可以在条件明确的模型中读当前核并绘制竖屏。尚不能确认原厂加载器会把这份载荷放在预期地址，也没有原厂入口的活动显存交接证据。没有发布可直接提交给 fastboot 的裸镜像。** 未连接平板、运行 fastboot、启动 Windows 或打开任何块设备。仅交付主机审计用 ELF；完整 Android 头与载荷只在主机内存中组合，不存档也不输出到普通文件。

## 交付与证据

- [构建记录](<../../build/windows-cpu-gpu-15035-r6/preflight/build.json>)：两次新建临时目录独立构建，ELF、原始载荷与 Android 字节序列完全相同。Android 自带的 unpack_bootimg 在匿名内存文件上解包，所得内核与 ELF 两个加载段及对齐间隙重建出的字节一致。
- [ARM ELF](<../../build/windows-cpu-gpu-15035-r6/preflight/cpu-preflight.elf>)：SHA-256 `f9665dcf0feb9420b2561542a5f44dc59095d26f73156de5538802292d342a33`。
- 仅在匿名内存中完成核验的 Android v0 字节序列 26,624 B，SHA-256 `c0037d4a6eba2e20a9064cc26e8f41a39ac76382086c57c1a54217cc599fadbe`。
- [竖屏回放 PNG](<../../build/windows-cpu-gpu-15035-r6/preflight/portrait-svc-model.png>)、[44 例逐项回放](<../../build/windows-cpu-gpu-15035-r6/preflight/replay.json>)、[交付文件 SHA-256 清单](<../../build/windows-cpu-gpu-15035-r6/preflight/SHA256SUMS>)。PNG 直接解码自模拟 ARM 实际写出的显存，**不是实机照片**。

## Android 头与 ARM 入口

采用[原有打包方法](<../../desktop-boot/make-board.py#L124>)，不运行原 R6/U-Boot/EFI 主流程。冻结的 [R6 格式头](<../../desktop-boot/mocha-fastboot-v0.header>)精确复用，仅修改内核字节数。头为 ANDROID! v0；第一页 2,048 B，内核位于文件偏移 2,048，长度 24,576 B，恰好整页，无 ramdisk、second、附加 DT 或 AVB。内核 SHA-256 `bc3258ce3b26d4bd7f206a5ccbc01a0eb0e0a1f181a782e4ad3398374fadd35b`；未合入模型用的 FDT、样例寄存器值、Windows 代码或磁盘镜像。

| 验证对象 | 实际结果 | 不代表什么 |
|---|---|---|
| 头中的 kernel_addr、tags_addr | 0x10008000、0x10000100；空 ramdisk/second 的历史地址为 0x12000000/0x10f00000 | 都不是此 ELF 的可用 Mocha SDRAM 加载契约 |
| ELF32 little-endian ARM / A32 入口 | 0x80a00000，第一条为 0xe10f3000（MRS r3,CPSR） | 静态入口不证明加载器跳到了它 |
| PT_LOAD RX | [0x80a00000, 0x80a0320a)，12,810 B | 不是初始化过显示的桌面固件 |
| PT_LOAD RW | [0x80a04000, 0x80a06000)，8,192 B 全部栈字节包含在载荷内 | 不使用外部栈、堆或未随文件加载的 BSS |

## 运行条件与意义

[入口](<start.S>)首先保留 CPSR；仅接受 A32 小端、r0=0、SVC 或 SYS，要求 IRQ/FIQ 已屏蔽、SCTLR 的 M/C 已清零、实际 PC 与链接地址一致。不改变任何这些状态。不支持 HYP、MON、用户或异常模式。SCTLR 只为拒绝开启 MMU/D-cache 的状态而读，不作为观察结果显示。合法交接之后才各读一次 MIDR、MPIDR，以入口 CPSR 的最低五位显示模式。它们是本执行上下文可见的值，不证明其他物理核在线，也不判断安全状态。SCTLR 检查不能确认没有二阶段转换或虚拟化陷入；需要外部可信的物理地址与执行权交接。

[交接处理](<handoff.c>)只读 r2 指定的、8 字节对齐的完整 v17 FDT（不超过 256 KiB，位于 Mocha SDRAM 最低 128 MiB 内，不与载荷重叠）；不扫描 RAM 或探测显示寄存器。必须有 Mocha 与 Tegra124 的板型、2 GiB 内存、显式启用的 /chosen/framebuffer，地址直通、32 位 x8r8g8b8、1536×2048、stride=6144、整整 12 MiB 且独占匹配的 /memreserve/。只接受页对齐普通 SDRAM，全部位于 [0x88000000, 0xf1f00000)；拒绝无保留、重叠、歧义、initrd、并存的其他保留机制等。这个窄策略故意会拒绝一些合法但无法在本项目确认的交接。不能用描述反向证明加载器真实可信，也不能证明物理面板在扫这块 RAM。

[绘制](<screen.c>)采用已校验 [R6 桌面符号表](<../../build/windows-touch-15035-0.2.1.0-r6/desktop/firmware.nm#L3445>)中的 16×32 字体，只提取可打印 ASCII（6,080 B）；数值字号 4 倍，单字符 64×128。复用的是 [Terminus 字模](<../../build/u-boot-src/include/video_font_ter16x32.h>)，不是 R6 的显示初始化。有效条件下仅写传入的显存与本载荷栈，结束处 DSB 后停在原地；不访问板级寄存器、不清中断、不读 GIC，也不依赖串口、时钟或设备中断。失败时不绘制，保留原图或黑屏，不能把无输出解释为某个核失败。没有 SMC、PSCI、核停车/唤醒、WFI、复位、电源、时钟、GPU、显示控制器或存储操作。

## 回放与边界

[回放脚本](<replay.py>)从实际 ELF 加载段重建载荷，与构建时 Android 解包出的内核及匿名内存封装核对摘要，使用 Unicorn 2.1.4 执行入口和完整 C 程序；仅映射 RX 程序、RW 栈、只读 FDT，正例额外映射只写显存，两侧无显存映射。A15/SVC 与 A7/SYS 使用不同模拟显存地址，正例不替换任何寄存器读取或绘制指令。两次分别得到模型自己的 MIDR、MPIDR 与模式，并对比独立 Pillow 字模参考；每帧全部 3,145,728 像素及保留字节相符（12,582,912 B）。PNG 显示的是 **模型值** MIDR 0x412FC0F1、MPIDR 0x80000000、CPSR 模式 0x13 SVC。不能把 A7 对照理解为 Mocha 上的另一颗核。

42 个负例均停在拒绝分支，未读 MIDR/MPIDR、未映射或写显存。包括从原 R6 桌面镜像中精确提取的 DTB（SHA-256 `319a56983e1e3a3f7d1847f199becb19c38a8e78bbfda9d8d620032c69949063`）、ATAGS、错误 PC/入口状态、大小、pitch、格式、内存及预留冲突等。HYP/MON 选择和 MMU-on 负例只注入守卫输入，不宣称模拟器能进入相应真实状态。反汇编中的特权读取/屏障仅为 MRS CPSR、MRC SCTLR、MRC MIDR、MRC MPIDR、DSB。场景覆盖不等于对任意输入的形式化证明。

**板测放行仍缺两项独立证据：**（1）原厂 RAM 启动加载器在这一路径、这类小型载荷上实际使用的物理复制地址、跳转点、指令/控制状态及 r2 归属；（2）该时刻真实、活动、可写且独占的显示内存交接，包含地址、大小、像素格式及行距。入口的地址守卫无法阻止加载器在跳转前复制到错误地址。在桌面模型中执行后续 GOP/显示分配得到 0xf0f00000 [已有记录](<../../README.md#L140>)，不能硬编码成原厂入口显存。设备树 [simple-framebuffer 绑定](<../../.deps/sources/u-boot-2025.10/dts/upstream/Bindings/display/simple-framebuffer.yaml#L12>)把此节点定义为**运行时**信息，不能以静态面板时序或内核命令行的显存保留替代。无上述证据则维持审计状态，不转成板测/刷写交付。

## 仅主机复现

在工作区根目录执行；不需要网络、旧 VM、外设或管理员权限。宿主需现有的 ARM 交叉工具链、unpack_bootimg、Python 3.12、Unicorn、Pillow 及项目已置备的 libfdt。在 /var/tmp 创建的小编译目录会自动清理。所有交付均为普通文件。

~~~sh
/usr/bin/python3 -B mocha-uefi/cpu-r6/preflight/build.py
/usr/bin/python3 -B mocha-uefi/cpu-r6/preflight/replay.py
(cd mocha-uefi/build/windows-cpu-gpu-15035-r6/preflight && sha256sum -c SHA256SUMS)
~~~

[两次构建和回放的固定输入](<build.py#L27>)按只读方式打开，构建前后和回放后再次计算 SHA-256：[原 R6 桌面启动件](<../../build/windows-touch-15035-0.2.1.0-r6/desktop/mocha-tf-r6.img>) `c56fa2f65b9c1478d840f90a4bb10f1b0240c88857c381c0bfdfe4e0a8d9947c`，[原 R6 PE 启动件](<../../build/windows-touch-15035-0.2.1.0-r6/board/mocha-pe-r6.img>) `b89e6d015c1087e8614abe8317c105366a0b28f9cad2b7dca8bdb24157bb62fa`。未读写原卡，未修改原 R6、CPU 停车目录或其他代理的成果。
