# Mocha 内置扬声器的 Windows 端点

该驱动为 Windows 10 ARM32 build 15035 的 `\_SB.AUD0` 提供一个 WaveRT 播放流。设备的硬件 ID 为 `ACPI\MOCH0002`。端点接受每秒 48,000 帧的双声道 S16LE PCM，支持普通 PCM 和带声道掩码的 WAVEFORMATEXTENSIBLE。Wave 的播放引脚经 DAC 节点和 PortCls 物理连接进入 Topology，输出引脚描述为内置立体声扬声器。INF 使用系统自带的 KS 和 WDMAUDIO 注册节，并声明事件驱动模式。[端点描述](filters.cpp) · [端口注册](adapter.cpp#L156) · [安装信息](MochaAud.inf#L13)

## 构建与目标系统

从 Mocha 工程根目录运行。为 `out` 选择尚不存在的目录；旧签名包和已发布的 RAM 镜像不是输出位置。构建用 ARM 版 MSVC 19.15 和 WDK 10.0.17763.0，链接三个小端口对象和三个板级 C 对象。[构建入口](build.py) · [补充 WDK 输入](stage_libs.py)

```sh
out=build/windows-triad-r7/audio-pin-fix-local
xvfb-run -a /usr/bin/python3 -B audio-windows/build.py --out "$out"
/usr/bin/python3 -B audio-windows/verify_target.py --driver "$out/unsigned/MochaAud.sys" --report "$out/target-15035.json"
python3 -B triad-r7/audio-contract/compare.py --driver "$out/unsigned/MochaAud.sys"
```

当前源码先检查引脚，再回答两种插孔属性的 BASICSUPPORT：桥接引脚不支持 GET，物理扬声器引脚仍报告连接的内置左右声道。已单独构建[未签名的 ARMNT 候选](../build/windows-triad-r7/audio-pin-fix-1/unsigned/MochaAud.sys)（31,232 字节，SHA-256 `c5cd097671bd02cbb6535330499ed254c58b31bda0c466559648bc4d1b5ee1d6`）；[构建记录](../build/windows-triad-r7/audio-pin-fix-1/build.json)包含链接映射与过滤器对象的哈希。[目标系统检查](../build/windows-triad-r7/audio-pin-fix-1/target-15035.json)在原版 ARM32 Enterprise 15035 索引 1 解析了全部 45 个导入。

[回调回归](../triad-r7/audio-contract/README.md)针对旧签名驱动、当前源码和新链接的驱动执行同一组 120 种请求。变化限于桥接引脚或无效引脚参数的 48 种支持查询；所有扬声器引脚响应和所有 GET 结果均保持原样。另用主机 ARM 指令仿真执行了与候选驱动共享过滤器对象的[原生探针](verify_filters.cpp)，15 组通过。这些不是 Windows 加载、端点绑定或实机听测记录。此候选未签名，不可沿用旧签名目录文件；已发布的 RAM 镜像仍带原版 0.2.0.0。

早期集成构建（非上述候选）为 29,184 字节、40 个导入。[历史构建记录](../build/windows-avwifi-15035/audio-windows/build.json) · [历史导入与 OEM 核查](../build/windows-avwifi-15035/audio-windows/target-15035.json)

## 从设备启动到发声

| 阶段 | 实现和验证依据 |
| --- | --- |
| PnP 启动 | 两种固件 DSDT 均发布 AUD0。StartDevice 在注册 Wave 和 Topology 前按物理基址核对 13 个 MMIO 窗口、映射其翻译地址、验证原始 GSI 136（GIC SPI 104），取得 32 位 HAL DMA 适配器并接通中断。[固件命名空间](../windows-desktop/avwifi-board/build_board.py#L39) · [ACPI 资源](../audio-speaker/AUD0.asl#L12) · [Windows 资源匹配](../audio-speaker/board.c#L20) |
| 准备播放 | 用户态映射的 MDL 覆盖 HAL 直接分配的公共缓冲区。轮询使用硬件计数器和 FIFO 占用量。请求周期通知时，APBDMA CH0 的传输结束中断触发 DPC，再设置 WaveRT 注册的事件。[缓冲区](../audio-speaker/board.c#L304) · [中断与 DPC](../audio-speaker/board.c#L58) · [事件注册](stream.cpp#L81) |
| RUN 与停播 | 音频样本经过 APBIF0、AHUB 和 I²S0/DAP1，再经过 RT5671 和左右 TFA9890。RUN 才在 I²C1 上探测编解码器和两颗功放。RT5671 检查 Realtek 厂商号及有效产品寄存器读值，板级厂商源码未给出唯一的产品号。左右功放还要各自通过固件要求的芯片版本和工厂校准检查。两侧载入并回读音色配置，DMA 计数确有进展后，驱动才会以 −12 dB 初始增益解除静音。暂停和停播会停止传输并排空通知。[板级状态机](../audio-speaker/board.c#L259) · [编解码器与功放](../audio-speaker/codec.c#L137) |

固件和其他设备须协调 CAR 时钟、复位及 I²C1 总线的使用，并留出 APBDMA CH0、APBIF0、I²S0 和对应中断。Windows 端点可在验证功放之前出现在系统中。确认实机播放需要观察连续 DMA、左右声道各自发声及暂停后的恢复。声学输出和端到端延迟均待实机测量，当前 GetHWLatency 返回全零。[板级来源和资源共享约定](../audio-speaker/README.md) · [延迟接口](stream.cpp#L74)

## 验证记录

原生过滤器探针与驱动链接同一个过滤器对象。ARM32 WinPE 15035 上的 15 项检查覆盖拓扑、48 kHz 格式协商、拒绝不支持的格式和内置扬声器插孔属性。另一个运行 ARMNT 驱动代码的硬件模型记录到 8 次中断、8 次 DPC 和 8 次 WaveRT 事件，检查了光标跨圈、暂停和恢复。其采样点在数字 I²S 链路上，时钟和外设由模型提供。[探针代码](verify_filters.cpp) · [原生测试记录](../build/windows-avwifi-15035/audio-windows/native-15035.json) · [数字链路模型记录](../build/windows-avwifi-15035/audio/arm-audio-replay.json)

音频包从统一开发签名发布物逐字节提取，发布凭据保留所用 ZIP、签名的 INF/SYS/CAT 摘要和证书指纹。独立的 ARM32 WinPE 15035 签名检查及离线 DISM Add-Driver 验证已在首个集成版上完成，Enterprise DriverStore 中读回的三个文件与输入完全一致。将完整桌面系统的 PnPUtil 程序单独放进 WinPE 运行时，它以状态 2 拒绝了同一包，SetupAPI 日志没有 Mocha 记录。这条结果只对应上述 WinPE 调用。[当前包凭据](../build/windows-avwifi-15035/audio-windows/package.json) · [首个集成版原生检查](../build/windows-avwifi-15035/audio-windows/native-15035.json)

在统一 r1 发布物上，Windows 15035 的 DISM 将存储控制器、音频、SDIO F2 和 WLAN F1 四个包分别发布为 `oem0.inf` 至 `oem3.inf`。音频对应 `oem1.inf`，DriverVer 为 `02/09/2017,0.1.0.0`。37 项原生返回码检查全部为零，包含 16 次 SignTool 验证和四次 Add-Driver。四个 DriverStore 目录读回的 12 个文件均与该版本匹配。原始 PE 启动策略及 Enterprise 来源摘要保存在记录中。[r1 原生四包记录](../build/windows-avwifi-15035/audio-windows/native-avwifi-15035/821845ab4453146472564777de07a76e1a0b5b3cc816797cd54ef7e6eaedd646/result.json) · [四包原生验证程序](verify_release_store.py)
