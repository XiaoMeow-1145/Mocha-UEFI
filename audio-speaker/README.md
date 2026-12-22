# 小米平板 Mocha 内置扬声器

Windows 10 ARM32 build 15035 的 `\_SB.AUD0` 使用硬件 ID `MOCH0002`，支持 48 kHz、双声道、16 位有符号 PCM。WaveRT 小端口调用六个板级接口。离线检查能验证驱动链接、目标系统导入、缓冲区算法和原厂配置。[上次真机记录](../triad-r7/2026-12-02-passive-pe1-run2.json#L36)确认签名驱动已启动，但没有活动播放端点，测试没有进入播放。以下板级路径是驱动实现，不是听测结果。[板级接口](../audio-windows/board.h) · [独立 SSDT](AUD0.asl)

## 实际播放路径

HAL 公共缓冲区 → Tegra124 APBDMA CH0 → APBIF0 TX FIFO（`0x7030000c`）→ AHUB XBAR → I²S0/DAP1 → RT5671 AIF1 → RT5671 AIF2 → 两颗 TFA9890。Android 的 I²C adapter 0 对应 Tegra I²C1（`0x7000c000`），RT5671 位于 `0x1c`，左、右功放分别位于 `0x34`、`0x37`。RT5671 提供串行位时钟和帧同步，PW4 提供外部 MCLK。厂板数据指定 Tegra 为 I²S 从设备，使用板载双功放控制扬声器。[板级注册](../.deps/mocha-touch-kernel-temp/arch/arm/mach-tegra/board-ardbeg.c#L373) · [Android 声卡连接](../build/windows-avwifi-15035/audio/ref/tegra_rt5671.c#L490) · [原厂混音配置](../build/windows-avwifi-15035/oem/miui-cn/system/etc/nvaudio_conf.xml#L103)

原厂中国版 V9.2.4.0.KXFCNEK 的启动镜像 SHA-256 为 `3f6c561e9c8dcbab9bb717adadbabd2d92841665eb7f51eba9f112f4b432d49f`，包内 MANIFEST 的 boot.img SHA-1 为 `wX/ojB69vGAlv3XncijGpO7GbzY=`。从启动镜像偏移 `0x86d000` 取出的 DTB 为 84,648 字节，SHA-256 为 `4a274221594e83fee7a721a69e3178f5a8c1474302eb948165f2166e78661f54`。树中 DAP1 的 PN0/PN1/PN3 为输入，PN2 为输出，PW4 为 extperiph1 输出，PC4/PC5 为 I²C1。I²C1 标记为 okay，AHUB 和 I²S0 标记为 disabled。该分支另在板级 C 代码中注册音频平台设备及 I²C 编解码器。恢复包使用可公开取得的 AOSP 测试证书，物料来源还通过小米 CDN 的包 URL、设备标识及文件摘要交叉核对。[恢复包](https://cdnorg.d.miui.com/V9.2.4.0.KXFCNEK/miui_MIPAD_V9.2.4.0.KXFCNEK_97354839c6_4.4.zip) · [原厂 DTB](../build/windows-avwifi-15035/audio/ref/stock-boot-86d000.dtb) · [签名和来源记录](../build/windows-avwifi-15035/oem/provenance.json) · [设备注册](../.deps/mocha-touch-kernel-temp/arch/arm/mach-tegra/board-ardbeg.c#L497)

## 资源与运行

驱动按 13 个原始物理起始地址识别资源，映射各自的 Windows 翻译地址。CH0 独占的电平中断是 GIC SPI 104（ACPI GSI 136），APBIF0 的 DMA 请求号是 1。固件及其他 Windows 设备需协调共享的 CAR、I²C1 等资源。当前 U-Boot 在同一 I²C1 总线上驱动地址 `0x2c` 的 LP8556 背光。运行期的 I²C1 客户端可通过内核同步事件 `\BaseNamedObjects\MochaI2C1BusV1` 串行访问，持锁后各自配置总线。音频关闭时保留公用 I²C1 和 APBDMA 的时钟。[ACPI 资源](AUD0.asl#L12) · [Windows 资源匹配](board.c#L20) · [I²C1 访问](tegra.c#L105) · [背光设备](../build/u-boot-src/arch/arm/dts/tegra124-xiaomi-mocha.dts#L304)

驱动在启动时拒绝已启用的 CH0、APBIF0 或 I²S0 通路。它保存音频时钟、复位状态、路由、CIF 和 DAP 管脚复用寄存器，关闭时恢复这些字段。PN0–PN3 和 PW4 的 GPIO 功能选择保持为原厂使用的外设模式。RT5671 接好时钟后，两颗 TFA9890 检查芯片版本和工厂校准位，再加载启动补丁、ROM 补丁及正常音乐模式的扬声器模型、配置、预置和 EQ。后四类 DSP 参数在载入后逐字节回读。两侧均通过检查且 DMA 有进展后，以 −12 dB 初始增益解除静音。关闭时对两颗功放分别静音、请求断电并读回状态。I²C 出错时保留相关时钟，供设备仍在线时的后续 STOP 重试。如果移除设备时总线持续失联，功放的最终断电状态无法确认。[时钟与路由](tegra.c#L19) · [功放初始化](codec.c#L137) · [关闭顺序](codec.c#L223)

DMA 使用 HAL 分配的 32 位设备逻辑地址。每个硬件传输段按 16 字节突发对齐，上限 65,536 字节。CH0 从中断里排入下一个传输段，在请求的通知区间末尾由 DPC 通知 WaveRT。播放游标使用硬件剩余字节数，再扣除 APBIF 尚未发送的 FIFO 数据。安全写游标从 DMA 消耗位置领先一个 16 字节突发。功放 DSP 的声学延迟需实测。暂停、释放或移除时先停止传输并排空 DPC，再释放缓冲区。[DMA 与中断](board.c#L48) · [位置与环形缓冲区](ring.h) · [资源释放](board.c#L420)

播放进入 RUN 或从暂停恢复时，驱动先测一次 DMA 速率，再解除静音。播放期间，[监视线程](board.c#L311)每约 500 ms 检查 DMA 和功放。按 48 kHz、每帧 4 字节计算，允许 4% 加 64 字节的差值；32 位字节计数回绕不算停转。采样间隔小于 40 ms 或超过 2 s 时[重新取样](board.c#L201)。停转或持续错速会触发已有的停机流程：尝试静音两侧功放、停止 DMA、锁存故障，不自动重启。此保护只在已经进入播放路径后起作用，不会将 NOTPRESENT 端点变为 ACTIVE。

## 离线复验

在项目根目录运行：

```sh
/usr/bin/python3 -B audio-speaker/tests/runtime_progress.py --full
```

[回归入口](tests/runtime_progress.py#L211)默认用 MSVC 19.15 和 WDK 10.0.17763.0 在临时目录重编当前源码，退出时删除该次构建及报告。ARM 代码在 Unicorn 下执行，DMA 剩余计数、计时、功放和 Windows 内核接口由夹具提供。去掉 `--full` 只跑播放保护；加上它会用同一份新驱动复查引脚、格式、KS 路由声明、[两个端口的注册与失败回滚](../triad-r7/audio-contract/registration.py)、[播放缓冲区的实际大小、释放和失败重试](../triad-r7/audio-contract/wavert_buffers.py#L125)，以及原版 15035 的导入。脚本不签名、不安装、不修改原有包或启动镜像。

本轮两次构建得到相同的 31,232 字节 ARMNT SYS，SHA-256 为 `b51b681275787d30a96f010f8236bff1042af115aecaa990bb35065ec7af5d9d`。播放保护通过 18 个场景和 29 个原有板级用例；相同夹具下，[旧驱动](../build/windows-triad-r7/audio-format-fix-1/unsigned/MochaAud.sys)在播放中停转或只达到 44.1 kHz 等效速率时仍处于 RUN。新驱动在这两种情况下均停机，但正常回绕、完成中断与采样相遇、暂停恢复均不会误停。目标系统的 45 个导入均已解析；这不是 Windows 已加载此构建或喇叭发声的证据。

独立的[原厂配置检查](verify.py)还可核对原厂 DTB、七个管脚、请求线和中断、左右路由、九个固件对象及环形缓冲算法。它的 `--out` 必须指向全新的目录；[历史构建报告](../build/windows-avwifi-15035/audio-windows/build.json)和[历史导入报告](../build/windows-avwifi-15035/audio/target-imports.json)不是本轮产物。
