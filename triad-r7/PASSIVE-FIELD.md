# Mocha 被动 RAM 诊断：保留 GPU 与扬声器的真机证据

[已上板的原被动镜像](../build/windows-triad-r7/ram-passive-pe1/mocha-triad-passive-pe1.img)（269,516,800 字节），SHA-256：

```text
718ad9c168f1756993665a41f25f6f14e1b4e21549359e0e13427976a63031cb
```

[整镜像读回记录](../build/windows-triad-r7/ram-passive-pe1/verification.json)绑定了实际 GPT、Windows PE、GPU/扬声器 ACPI 表和 CPU0 固件。它不是平板运行记录。固件只声明 CPU0，不启动另外三核。旧的主动四核 PE1、KB3 [继续封存，不上板](EXPERIMENT-HOLDS.md)。

## 本轮之后的进度

[第二次 RAM 启动的真机记录](2026-12-02-passive-pe1-run2.json)已足够定位以下阶段，不需要为这次记录再拍照片。下面的旧菜单说明保留作复现参考。

| 项目 | 这次真机已证实 | 下一次必须验证的事 | 完成标准 |
| --- | --- | --- | --- |
| CPU | 12 月 5 日 Windows 报告 `NVIDIA Tegra K1 (ARM Cortex-A15)`，活动逻辑处理器 1 个。此前绑定运算在 CPU0 通过。12 月 7 日 U-Boot 的 MP Services 查找返回 `EFI_NOT_FOUND`。[Windows 清单](<2026-12-05-passive-state-origin-screen.json>) · [EFI 照片转录](<2026-12-07-passive-cpu-mp-channel-efi.json>) | [同版 HAL 离线枚举](<cpu-hal-enumeration/README.md>)能区分四条描述和四条启用记录。[12 月 9 日镜像的固件表与 HAL 回放](<cpu-hal-mailbox/README.md#december-9-which-wake-path-is-available>)只得到 CPU0，表未声明 PSCI。在主机上补入模拟副核记录并选中内置 GICv2 控制器后，HAL 发出 SGI 0，随后等待副核回应。[七项唤醒对照](<cpu-hal-mailbox/README.md#built-in-gicv2-wake-callback>) 仍需查明前级如何启动、交接 CPU1–3，再验证实际绑定运算。 | 型号与板上处理器相符，且同一次启动中四核各自通过绑定运算。 |
| GPU | [12 月 5 日同次启动的 GPU 清单](<2026-12-05-passive-state-origin-gpu.json>)精确枚举 1 个节点，Code 28，未启动，没有选中的 INF、服务或已分配资源。 | 接通板级供电、时钟、复位、中断和 DMA，让目标 Windows 的显示驱动实际接管设备；离线测试固件消息不等于接管。 | 在完整桌面上由该 NVIDIA 适配器执行 Direct3D 绘制并读回正确像素；软件渲染不算。 |
| 声音 | 菜单 9 在板载扬声器上走到播放输入引脚：短 PCM 能力查询为 FALSE，完整 48 kHz 双声道为 TRUE；端点仍非活动，未播放。 | 拆分版已复验短格式、停机和缓冲区归还保护。板级 ARM 对象与两张 ACPI 根表都指向调整后的 GPU 表位置。本地 4 套签名包均不含该版；[15035 桌面和两份现场 RAM](<audio-store-match/README.md>)也未提供另一个匹配型号的驱动。取得现行策略可接受的修正包并与该板表配对后，在独立 RAM 中核对绑定与 ACTIVE 状态。[驱动、板表和签名包核对](<audio-split-readiness/README.md>) | 活动端点确属本板，拔下耳机，分别从机身两侧听到相应声道。 |

没有把未签名候选装进这次镜像；主动副核实验仍不应上板。

之后的离线证据：[声卡格式交叉测试](../build/windows-triad-r7/audio-format-fix-1/ks-route-crosscheck.json)表明原版和候选都能返回相同的 48 kHz 立体声格式，未观测运行时的物理连接；[副核交接测试](../build/windows-triad-r7/cpu-handoff/verification.json)的 49 个用例运行在指令模型上，无副核启动控制方时，固件仍只发布 CPU0；[GPU 队列测试](../build/windows-triad-r7/gpu-driver/verification.json)核对了合成消息，不是 GPU 的上电或驱动启动记录。

另查了同一现场镜像的 [Windows 启动配置](<cpu-boot-policy/README.md>)：没有限制核数的启动项。[Windows 次核入口配对测试](<cpu-hal-mailbox/README.md>)中，三个已停车的模拟核分别读到了自己的上下文；尚无真机副核复位或调度的新记录。[GPU 命令序号实验](<gpu-pmu-sequence/README.md>)只验证主机如何回收私有请求、防止误用已发布的序号，不是 GPU 命令完成或绘制结果。

## 两个只读检查的真机结果（12 月 3 日）

[五项菜单镜像](<audio-field/README.md>)已经上板。[三张现场照片](<2026-12-03-passive-audio-trace.json>)将唯一 `not-present` 端点确定为板载声卡；12 项 KS 查询均达到匹配条件，但 Windows 仍没有活动播放端点，检查器未播放。GPU 精确匹配一个节点，没有 INF、服务或已分配资源；CPU 仍是 CPU0。下面四项菜单说明属于更早的镜像。

[后一次存在性检查](<2026-12-03-passive-audio-presence.json>)中，板载播放端点的原始状态和公共接口读数都是 4（NOTPRESENT），两个 PCM 缓存属性都是 VT_EMPTY。这不等于没有播放引脚，也不能仅凭空缓存判定 Windows 没找到它。

[15035 状态写入与事件回放](<audio-state-origin/README.md>)显示，构建失败时可以将现有播放端点从 1 写为 4 并保留其注册表键。创建和删除也经过状态 4。照片中的单次读数无法确定来源。[带事件读取器的独立 RAM 候选](<audio-state-field/README.md>)在 **4 Details → 8** 查询同一板载端点的已存事件，并区分零匹配、日志不可用和采集期间端点变化。该候选仍带现场签名驱动。它只读本次 RAM 会话的事件，不播放声音；零匹配也不能排除曾发生状态写入。带保护修正版在空且可写的引脚缓存下能保留播放引脚，在空且只读时即使短 PCM 已匹配，仍可能走到同一个状态 4。[成品复验](<audio-state-origin/packed.json>)未测到实际历史、端点激活或声音。

[12 月 5 日 Details 8 真机记录](<2026-12-05-passive-state-origin-history.json>)显示板载播放端点公共状态与原始 DWORD 均为 4。指定 RAM 日志未找到（错误 2），`FILE_UNAVAILABLE`、退出 21；未查询服务或扫描事件，同一会话不必重跑。

12 月 5 日 23:22 临时启动合并镜像后，真机已进入 Windows 并完成 **4 Details → 8** 采集。EventLog 服务正在运行（4），通道已启用（1）。RAM 上的日志文件缺失（错误 2），随后按通道名调用 `EvtQuery` 返回错误 50（`ERROR_NOT_SUPPORTED`）。读取器在第一条事件之前退出，报告 `QUERY_FAILED`、三个计数均为 0、退出码 21。板载端点在前后两次核对中均为 `NOTPRESENT`（公共状态和原始 DWORD 都是 4）。这次采集无法确定状态由谁写入。同一菜单项会重显已缓存的报告。[本次真机照片记录](<2026-12-05-passive-cpu-mp-channel-history.json>) · [读取器及结果含义](<audio-channel-source/README.md>)

[回放同一播放端点的状态读取](<audio-device-state/README.md>)：两次现场 RAM 镜像内的相关系统库均与回放字节相同。两种枚举入口共 28 次状态调用，每次都重新查键；有效 DWORD 4 和查询失败都可返回 `S_OK / NOTPRESENT`。现场的独立查询确实读到了 DWORD 4，但无法确定系统方法的查询结果、状态写入者或声音输出。

[按同一成品核对事件服务](<audio-channel-backend/README.md>)发现：15035 的 WinPE/MiniNT 启动分支会跳过命名日志查询所需的后端初始化；服务仍可报告运行。查询在按通道查找前即可返回 50。这是该版原始代码对现场错误的解释，尚无平板上的服务调用栈。改查询方向、通配符或重复菜单不能补出这个后端，也不能确定谁把端点写成 4。另核对了[本镜像的其他音频事件及配置](<audio-channel-backend/trace-scope.json>)，未取得可关联该端点、包含失败原因的实机事件。无需为此重启或补拍同一报告。

12 月 9 日 13:23（台北时间），机主确认原 TF 已取出，Mocha 的 Fastboot 接收了 R7 扬声器镜像，`Sending` 和 `Booting` 均返回 `OKAY`。本次只执行了一次临时 RAM 引导。Windows 菜单与两项音频服务正常运行。板载端点公共状态和原始 DWORD 均为 4，活动端点为零，播放检查停在 `rc=13 / NO_BOUND_ENDPOINT`。ETW 停止及读取成功，目标提供程序交付 0 条记录，丢失计数为 0。[实机传输回执](<2026-12-09T132337+0800-audio-live-1-boot.json>) · [两张照片与启动前主注册表对照](<2026-12-09-audio-live-1-field.json>) · [现场步骤、判据和镜像](<audio-live-trace/README.md>)

## EFI 协议的真机结果（12 月 7 日）

同一散列的镜像在 21:28 再次临时 RAM 启动。启动前照片显示 GOP 查找成功且接口存在，MP Services 返回 `0x8000000e`（`EFI_NOT_FOUND`），末行 `mp_not_found` 与 `query rc=8000000e` 一致。结果覆盖此时 U-Boot 的 EFI 协议列表。CPU1–3 的进入、等待、唤醒和 Windows 调度仍待验证。[照片转录](<2026-12-07-passive-cpu-mp-channel-efi.json#L20>) · [本次启动回执](<2026-12-07-passive-cpu-mp-channel-boot.json>) · [观测说明](<cpu-mp-field/README.md>)

[同一 RAM 镜像的处理器表与 Windows HAL](<cpu-mp-topology/README.md>)：成品的 AML 只有 CPU0。与该成品回放散列一致的 MADT 也只有一条已启用的 CPU0 记录；没有 CPU1–3 的记录或停驻地址。CPU0 地址 `0x20007000` 是主机回放分配的值，不是真机读数。表由谁发布、HAL 如何消费它们，与副核是否真的在等待，是两个问题。

## 菜单 9：用 console v2 复测

**12 月 4 日：v2 已完成采集，不需要再按 9、重启服务或补拍。** [本次照片转录](<2026-12-04-passive-audio-host-path.json>)中，`ACPI\MOCH0002\0` 在采集前后均为驱动 0.2.0.0、problem 0。唯一播放端点为 `not-present`，归属依据为 `TOPOLOGY`。读取器从 speaker 经五个部件走到这块板卡的 Software_IO 输入；同一对象对 64 字节 PCM 能力头返回 `S_OK / FALSE`，对完整的 104 字节、48 kHz、16 位双声道 PCM 返回 `S_OK / TRUE`。原生末行和菜单页脚都报 20，随后返回主菜单。20 表示两项回答齐全，未开流，也没有听测。

原菜单 9 曾在按键后长时间没有可见信息，那次没有取得报告，不能追认其原因。下面的启动和按键步骤只作复现记录，不是本次的新操作要求。

[console v2 独立 RAM 镜像](<../build/windows-triad-r7/ram-passive-audio-host-path-2/mocha-triad-passive-audio-host-path-2.img>)，269,516,800 字节，SHA-256：`79aba4c268166f93c5be8091edf71b562d126641827d1041c29a4df8a653e3ff`。[成品读回](<../build/windows-triad-r7/ram-passive-audio-host-path-2/verification.json>)确认与[原菜单 9 镜像](<../build/windows-triad-r7/ram-passive-audio-host-path-1/mocha-triad-passive-audio-host-path-1.img>)相比只替换 WIM 内的菜单程序；被动 CPU0 固件、签名驱动、读取器和存储策略均未变。本次真机照片显示 v2 的确认、报告和菜单返回；照片不包含镜像散列。[改动与回归](<audio-host-path-console/README.md>)。

1. 当前 PE 不会自动更新。准备测试时让原 TF 卡保持取出，回到原厂 fastboot；仅对唯一的 Mocha 和上述镜像做一次临时 RAM 启动。设备、散列不符或现有策略拒绝就停止；不刷写、不安装、不改策略。
2. 新 PE 默认显示数字菜单。看到 **9 Host path (console v2)** 后按 **9 + Enter**，看同一控制台：第一行应是 `[9] Accepted: host path.`。如果读取器仍在运行，启动器每等满 5 秒报告一次进度，子进程等待上限 30 秒。无需打开查看器、运行其他选项或播放声音。
3. 如出现 `[9] STOP stage=…`，只记录这条（保留可能的 `win32=`）；如连 `Accepted` 都没有，记录最后可见的提示，不要把无回显当成声卡结果。若出现 `[9] Verified report`，记录同一报告中的 `EP`、两条 `PCM`、`path_result`、原生末行和 `[triad] native_exit=`，缺行时保留实际的失败阶段即可。再次按 9 会重显同一次采集或失败原因，不会再启动读取器。

| 报告 | 下一步如何判断 |
| --- | --- |
| 20，两个 HR 都是 S_OK，短 FALSE、完整 TRUE | Windows 找到了可查询的板载输入引脚，拒绝通用 PCM 头但接受完整 48 kHz 双声道格式。这与[原签名驱动的离线回放](<audio-host-path-replay/README.md>)相符，尚不能认定它是 NOTPRESENT 的唯一原因。 |
| 20，两个 HR 都是 S_OK，短 TRUE、完整 TRUE | 该连接器通过两种查询。接着核对同次报告里的端点状态和上游路径。 |
| 20，两个 HR 都是 S_OK，完整 FALSE | 该连接器拒绝完整的 48 kHz 双声道格式。保留同次的引脚及路径结果，先核对格式应答。 |
| 21 / 22 / 23 | 分别为查询不完整 / 前置或复核条件不符 / 读取器超时。NA 不是 FALSE；没有 PCM 行不是物理连线断开的证据。 |

早先[用零号公共引脚做的回放](<audio-builder-host-cache/README.md>)中，成功取得引脚时两个缓存可以都为空。照片里的公共编号却是 `0x00010000`，与 KS 引脚索引 `0` 不同。[按实际编号重跑](<audio-path-photo/README.md>)后，空缓存需要成功写入 `65536` 才能保留候选引脚。真机只查询了拓扑和格式，没有观察到服务对缓存的写入或拒绝；不要手填属性、改权限或重启服务来模拟成功。

[完整三格式回放](<audio-builder-tag-loop/README.md>)把 Windows 实际尝试的三个格式放在同一轮选路里。在有对端的模型中，原签名驱动拒绝短 PCM 头后，另外两个格式也没能选出播放引脚；候选驱动找到的 PCM 引脚则一直保留到下一步。若缺少对端，三次都不会询问驱动；若必要的属性写入失败，最后也会报告“找不到”。这个错误不会把端点设成 `NOTPRESENT`，不能由此断定真机故障原因。[按照片复核](<audio-path-photo/README.md>)使用实际五个部件的描述；原签名驱动在模型里的两项回答与照片一致。候选在同一模型里两项都为 TRUE，但原签名目录不覆盖候选。不把它装入现场镜像，不改信任；要验证是否激活端点，须有被现有策略接受的修正包。

[已发布声卡包与修正候选的核对](<audio-release-intake/README.md>)：11 份现场与历史副本去重为 4 个发布包，均拒绝短 PCM；当时核对的 4 个原目录均不覆盖当时的两份修正候选。仅改格式的现场候选会在模拟 DMA 停转或降速时继续驱动两侧功放。另一份未签名候选 `e8470763…` 在同一份程序上通过了短查询，并在这两类模型故障下关闭两侧功放。[同一候选的三格式选路](<audio-release-intake/guard-route.json>)还表明，公共编号 `65536` 能写入或已匹配时，Windows 在连接模型中保留播放引脚；必要写入被拒时，短 PCM 虽通过，最终仍没有选中。10 次回放均未开流，真机缓存权限未知。这是早期签名回件的比对基准，不是上板许可。

[缓冲区归还后的故障保护](<audio-buffer-latch/README.md>)：旧候选因播放停转锁存故障后，归还缓冲区会清除故障，即使调用方从未显式 STOP。新的独立驱动把资源释放与显式 STOP 分开；两份驱动的短格式查询和运行监视也已重新对照。[新旧驱动的 16 个用例](<audio-buffer-latch/lifecycle.json#L510>)验证了正常恢复和清理失败。新驱动未签名，[已核对的 4 个不同发布包](<audio-buffer-latch/released-links.json#L8>)均不包含此修复；没有板上端点激活或出声的证据。

[保留引脚后的七组对照](<audio-retained-host/README.md>)确认，可选回送、关键字引脚或硬件音频引擎缺失时，带保护候选仍可走到按端点 ID 查找的步骤；硬枚举错误则会中止。原签名版在更早的三格式阶段失败。[查找之后的原生分支](<audio-retained-reopen/README.md>)还要求以读写方式打开普通端点的属性库。上述服务调用的结果由模型提供，实际端点能否重新取得、属性能否写入仍待现场证据；这些对照没有建立 ACTIVE 端点，也没有开流。

## 原版复现：先判断是否需要重启

- **原 Field02 会话还开着**：不用重启或重新播放。进入旧界面 **Details → Speaker → Next**，拍下 **Endpoint inventory**（`active_render`、`bound_integrated_speaker`）和 **Endpoint checks**（`index`、`step`、`hr`，含所有续页）。这是定位原来 `rc=13` 的首选。见[旧版页面说明](../av-pe-r6/audio-inventory/README.md#先取哪两张照片)。
- **旧会话已结束**：不能恢复那次 RAM 日志，也不要把新结果补到旧记录里。只有在机主确认原 TF 卡已经取出、平板在 fastboot、同意对这份散列做一次临时 RAM 启动之后，才进入下面的新测试。不要刷写、解锁、换签名策略或接入旧卡。遇到目标不唯一、哈希不符、现有策略拒绝或启动环境不符就停止。

## 原版复现：在四项菜单中操作

拔下耳机，使用触屏键盘的数字键加 Enter。报告每七行翻页：Enter 继续，0 加 Enter 返回。先拍照再翻页，断电后日志会消失；不需要把数据写到卡上。

1. **2 GPU PnP**：拍下 `present_exact_nodes`、`result`；若有节点，再拍 `started`、`problem_code`、`service`、`selected_id`、`allocated` 和退出码。退出 0 既可能找到一个节点，也可能没有。即使精确的 `ACPI\MOCH0016` 已启动并获分配资源，仍不能证明 GK20A 已渲染。此 PE 没有匹配的显示驱动和 D3D11 测试栈。
2. **3 Speakers**：仅在原检查器允许时点 Play，按实际从机身听到的左右声道作答，拍下 `SPK_RESULT`。如返回 13，先拍来自该次检查的 `First native refusal: EPCHK index=… step=… hr=…`；如果屏幕写没有拒绝行，就保留原话。再拍随后自动启动的独立快照：板上 KS 接口 present/registered、系统 render active/总数及 preflight 结果。两次枚举按其标签分别记录。快照返回 20 只表示采集完整，不表示出声。
3. **仅作对照**：1 CPU cores 只测试 Windows 当前能调度的核；这份镜像一个核成功就是其预期结果，不是四核通过。4 Details → 2 可另取一份新的扬声器快照；3 和 4 分别显示本次会话与原生装载日志。新快照不能代替原检查器缺失的 HRESULT。

## 为什么没有先换声卡驱动

- 两边的 15035 均已登记微软通用音频端点型号 `MMDEVAPI\AudioEndpoints`，安装清单的 SHA-256 相同（`4765f2b828a466ca9dd1ff162995164267d4024aa58f8ec3defae8997a62084a`）。端点构建服务及核心二进制也一致。两边的未启动配置均未预建播放端点。结合本板[服务已启动的记录](2026-12-02-passive-pe1-run2.json)，没有依据重新安装通用端点包或再次启动服务。
- [原版音频包](../audio-windows/MochaAud.inf#L16)引用 KS.Registration 与 WDMAUDIO.Registration。读取同版 15035 两个镜像的索引 1：完整桌面有两份 INF，最终 PE 有 WDMAudio 安装清单和 KS 内核组件，但没有 KS 安装清单。桌面的 KS.Registration 只有 AddReg：274 项类别名称、4 项视频插件值和 5 项通用流设备的 RunOnce。两边未启动的注册表都没有这 283 项，所引用的通用辅助程序和驱动则两边都有。它不直接创建本板播放端点；是否在本次安装时处理了该节，需要运行时的 SetupAPI 记录。在两边未启动的 SYSTEM 初始配置中，默认控制集均为 ControlSet001，两项音频服务启动类型均为 2；两边均未预建 Control/MediaCategories 下的扬声器类别。这些是安装前状态，不是安装失败或运行时端点缺失的证明。
- 原签名驱动确实在没有物理插孔的桥接引脚上错误报告支持 GET。[源码修正与对照](audio-contract/README.md)只改变该引脚的支持声明，实际扬声器引脚响应保持不变。没有证据表明那次端点检查询问了桥接引脚，所以该对照修正没有装入本镜像。
- [扬声器插孔与 Windows 端点判断的联测](<audio-jack-state/README.md>)：现场签名版和带播放保护的候选都把 Topology 引脚 1 报为已连接；Windows 的插孔分支没有请求 UNPLUGGED (8)。仅在离线对照中把“已连接”改为否，该请求才出现。真机的 NOTPRESENT (4) 是另一种状态，不应据此改插孔或强写 ACTIVE。
- [实际 ARM 注册代码回放](audio-contract/README.md#what-the-linked-adapter-actually-registers)确认，驱动交给 PortCls 的是同一设备上的 Wave 引脚 1 → Topology 引脚 0；没有交换端口或引脚。回放没有执行 Windows 的连接查询，也不能替代[只读菜单 5](audio-field/README.md)的端点归属和连接结果。
- [缓冲区回放](audio-contract/README.md#wavert-buffers-after-a-stream-opens)里，两份驱动都能为已经打开的流分配缓冲区，分配失败后也能重试。真机的 `NO_ACTIVE` 出现在选取端点时，尚未请求播放缓冲区。两者不是同一故障阶段。
- 结合[扬声器判读表](../av-pe-r6/audio-inventory/README.md#照片怎样缩小范围)处理观察：没有板卡接口，优先看驱动绑定及接口注册；板卡接口已启用但系统没有活动端点，转查端点构建及状态；有活动端点则用 EPCHK 区分形态、适配器归属与 jack 检查。只有原检查器完成路由复核、播放和现场听测才能确认内置扬声器出声。
- [播放引脚回放](<audio-contract/README.md#pin-admission-before-buffer-allocation>)中，原签名驱动与候选都能协商并打开 48 kHz、16 位立体声；两个 Wave 对象共用同一条播放流配额。它测的是 miniport 的行为，不是 Windows 已为该引脚创建了活动端点。
- [现场版本的选路与数字播放联测](<audio-field-playback/README.md>)把发现与开流分开：连接模型里，原签名版没被选中；直接指定同一播放引脚给它完整的 48 kHz 格式，则与经选路的候选一样，左右功放数字输入各收到 26,401 个正确样本。这不是实机出声，也没有把候选放进菜单 9 镜像。

## 如何核实以后的四核与硬件绘制结果

- **CPU：** 离线运行同一个已归档程序，给它三份表：正确声明、四条 GICC 的 MPIDR 全为 0、四条的接口号全为 0。模拟的 Windows 均报四个核，三份输出逐字节相同；重读旧日志无法区分。[独立检查](<cpu-affinity/README.md#isolated-candidate>)同时要求四套正确且不重复的 UID、接口号、声明 MPIDR，四个不同的 Windows 核掩码，以及同一进程依次绑定 0–3 时各自通过运算和调度位置复核。它不读取物理 MPIDR，也不证明四核同时执行；没有装入现场镜像。
- **GPU：** 模拟另一块本地 NVIDIA 适配器时，归档程序读回 16 个正确像素即报成功，没有查询这块适配器属于哪个设备。[独立归属检查](<gpu-identity/binding.c#L142>)在绘制前、读回后分别从适配器 LUID 取得接口路径，经 SetupAPI 查出该活动接口的设备实例，要求两次都是唯一、已启动且无问题的 `ACPI\MOCH0016`；不根据路径文字或接口类别猜测。此检查没有装入现场镜像。[被动 PE 的系统库核对](<gpu-identity/check.py#L49>)确认 System32 缺少 DXGI、D3D11 和着色器编译器，现场 GPU 菜单只能查 PnP，不能验收硬件绘制。

## CPU 型号和核数的证据

两次真机启动均只报告一个活动逻辑处理器，CPU0 绑定运算通过。取两份已上板镜像和菜单 9 候选的同一段固件离线生成 SMBIOS，系统型号为 Xiaomi Mi Pad A0101，处理器型号和核数未填写，插槽状态位也为零。临时把设备树从四个 CPU 节点减到一个，处理器记录逐字节相同。[固件清单、独立解码和现场记录](<cpu-field-inventory/README.md>)

原厂 MIUI V9.2.4.0 系统内核启用 SMP 和 CPU 热插拔，上限为四核，关闭 ARM PSCI。沿包内 Mocha 板型指针运行其普通枚举代码，模拟硬件报四核时发布 0–3，SKU 禁用一核时发布 0–2，系统上限设为二时发布 0–1。包内静态启动参数没有指定核数上限，实际启动时加载器传入的参数未知。实际包内的 `CONFIG_TRUSTED_LITTLE_KERNEL=y` 与公开 MiCode 默认配置的 `n` 有差异。副核在 Windows 引导链中由谁启动、何时交接，以及 CPU1–3 能否执行绑定任务，仍需该引导链的证据。[原厂系统成员核验](<cpu-stock-boot-id/README.md>) · [公开源码选择规则](<cpu-stock-selectors/README.md>)

官方快刷包清单指向的 4 MiB 引导器成员已完整读取。12 月 5 日 23:22 fastboot 回报的完整版本字符串在该成员中没有连续 ASCII 或 UTF-16LE 命中，板上前级仍未识别。同包 Android 内核启用四核 SMP 和 Trusted Little Kernel，配置中 ARM PSCI 关闭。Windows 所需的副核启动与交接契约仍待核实。[快刷包的成员核验](<cpu-owner-audit/README.md#factory-member-vs-the-2322-getvar>)

原厂内核在准备阶段向安全监控程序登记复位入口后，未检查返回值。它启动某个核时按该核的上电历史选择电源管理控制器或流控制器。RAM 成品用 MP GUID 调用 `LocateProtocol`，后续代码读取接口提供的处理器信息。修改当前只启用 CPU0 的配置需要核实实际前级的交接契约和三个副核分别进入、等待并交给 Windows 的过程。四核验收以同一次 Windows 启动中 CPU0–3 各自完成绑定运算为准。[原厂内核的副核指令](<cpu-stock-secondary/README.md#linked-operations>) · [RAM 成品的查询指令](<cpu-mp-field/observer-role.json>)

现场 PE1 和菜单 9 候选的 `cpu.inf`、`c_processor.inf` 经 SHA-256 核对分别一致。Windows 15035 的处理器类配置从 `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0` 读取 `ProcessorNameString` 作为显示名称。ARM 处理器驱动模型仅列出通用 ID `ACPI\Processor`，关联 `FxPPM`。这两份旧镜像的真机记录没有 CPU0 的兼容 ID、驱动绑定或显示名称。现场工具记录 ARM 架构、活动核数和绑定运算结果，未保存处理器级别或修订号。[现场工具](<../cpu-gpu-check/cpu.c#L55>)

另外核对了这两份 WIM 的 ARM32 系统库。`kernel32.dll` 和 `KernelBase.dll` 均导出 `RegGetValueW` 和 `GetNativeSystemInfo`，四个导出均指向 Thumb 可执行代码。更新后的 `inventory` 模式调用这两个接口采集显示名称、级别和修订号。[12 月 5 日后继镜像的真机照片](<2026-12-05-passive-state-origin-screen.json>)记录了型号、级别和修订号。[清单源码](<../cpu-gpu-check/cpu.c#L54>)

12 月 5 日照片中的 `3087 / 0x0303` 不来自型号字符串。[用该次 RAM 镜像复核 Windows 的取值过程](<cpu-native-id/README.md>)：内核在初始化时读取处理器主 ID 寄存器（MIDR），保存部件号和修订字段；`GetNativeSystemInfo` 返回缓存值。照片中的数值对应部件号 `0xc0f`、变体 3、修订 3，与 Cortex-A15 r3p3 相符。但厂商编号没有包含在这两个字段中：六组离线对照中，仅改变厂商编号，输出仍然相同。这不是完整 MIDR 的实机读回，也不是 CPU1–3 的调度证据。

[独立 CPU 身份候选](<cpu-smbios-identity/README.md>)只更改 SMBIOS 的处理器记录。23 组配对离线验证中，满足 Mocha、Tegra124 及 Cortex-A15 三项检查时，记录可解码为 `NVIDIA Tegra K1 (ARM Cortex-A15)`；其他六条 SMBIOS 记录不变，核数仍未填写。四组 ACPI 对照中，有效板型仍只声明 CPU0。与现场 PE1 同字节的[15035 内核取名证据](<cpu-smbios-identity/windows-name-15035.json>)表明：内核可用 Type 4 的中央处理器类型及版本字符串设置 Windows 名称。该独立候选本身仅在主机验证；12 月 5 日的后继镜像已实测读到型号，但没有新增可调度的核心。

[带名称读取器的独立 RAM 镜像及操作说明](<cpu-identity-console/README.md>)沿用上述 CPU0 固件。旧菜单虽有 CPU 清单，打包的程序却不读名称；这份成品已读回核实更新的读取器及其菜单校验值。**4 Details → 1 CPU** 读取型号，主菜单 1 是绑定运算。12 月 5 日在含相同读取器的后继镜像上已拍到型号和核数，不必重跑清单或菜单 9。

[从成品固件到名称控制台的对照](<cpu-name-flow/README.md>)执行了同版 15035 的加载器、内核型号写入路径和候选读取器。现场固件不设置型号，原来有值时会保留；候选固件在 CPU0 子键存在且允许写入时，使读取器显示 `NVIDIA Tegra K1 (ARM Cortex-A15)`。`Not Available` 可由后续独立的隐藏配置覆盖产生，并不是缺少固件型号时的默认写入。三份离线 SYSTEM 配置均未启用该项。12 月 5 日真机的清单显示该完整型号，而非 `Not Available`。型号可以重复写到不同的已有子键，不证明相应核心已上线。

[固件入口到 ACPI 处理器表的对照](<cpu-entry-tree/README.md>)核实了现场菜单 9 版与 CPU 名称候选实际取用哪棵设备树。即使入口寄存器 `r2` 指向有效的原厂树，默认配置仍使用镜像自带的树。显式选择的四核和单核测试树生成完全相同的 CPU0 中断表；只改变 CPU0 性能中断号，表内相应值则由 176 变为 184。这说明代码读取了设备树，但不会按其中的核数给 Windows 增加处理器。原厂前级交接时 CPU1–3 的状态仍无实测；不因此解除四核实验的上板限制。

## GPU 板卡信息的离线核对

[Switch WoA GPU 适配对照](<gpu-switch-reference/README.md>)：固定源码同时提供 Kepler 用户态参考和 GM20B 专用的 Windows 后端。15035 ARM32 桌面实有 EnumAdapters2，没有 Switch 扫描器要求的 EnumAdapters3；旧接口的离线选择不等于板卡已启动或已渲染。

[ARM32 显示驱动启动回调](<gpu-start-handoff/README.md>)：把本次系统给出的适配器 LUID 与同一设备对象的资源配对。两台模拟设备交换资源时均被拒绝；四次资源完全匹配的启动仍返回“设备未就绪”，没有误报启动或渲染。39 次调用、141 项离线检查通过；不需要重启平板。

[共享控制器资源核对](<gpu-controller-claims/README.md>)：声卡声明覆盖 GPU 的六个时钟、复位寄存器。回放 23:22 镜像中的声卡驱动，原布局和倒序均通过；只改 ACPI 缩短窗口，或为 GPU 挖去 24 字节，均在第一次映射前返回配置错误。PMC 的两个具体控制字只共页；这些结果不解释更早的 Code 28。

[GPU 参考时钟回退](<gpu-clock-owner/README.md>)：原厂首次开启时钟可能同时释放复位，计数也无法识别固件留下的时钟。新的 ARM32 逻辑只撤回自己确认开启的时钟；45 个离线场景、533 项断言通过。尚无板级供电授权，未接入真机启动。

[GPU 电源状态读取](<gpu-smps45-state/README.md>)：区分 SMPS45 与组合轨 SMPS457、请求模式与状态字段。ARM32 离线回放验证了短传输或超时不会发布数据。现场 WIM 有 KMDF 1.21 和 SPB 库，尚无已交付的 I²C5 连接，未测得真机电压。

[GPU 电源芯片连接](<gpu-pmic-connection/README.md>)：冻结的 15035 系统按 PnP 分配的 64 位 ID 打开 I²C 连接。新客户端在 ARM32 离线回放中拒绝过期分配、在读取失败后清理目标；20 个整链场景均通过。尚无 Mocha 的 I²C5 板级授权，未读真机、未接入显示驱动。

[GPU 电源芯片读取的控制器端准备](<gpu-i2c5-packets/README.md>)：Windows 两段单字节请求生成的七个字与原厂代码逐字匹配。原厂设备树的别名是 `i2c4`，冻结 RAM 固件按序号 `0` 查找同一控制器；均不能当作 Windows 已取得的编号。尚未发出真机请求。

[GPU 电源读取的接收与取消](<gpu-i2c5-completion/README.md>)：1,572 个主机和 ARM32 用例通过，六个采样位置的 18 次故障均未发布读数。退出 EFI 的静态代码不能证明 I²C5 已交还；有效中断也不能排除 FIFO 中的旧字节。尚未读取板上 PMIC。

[GPU 供电读取前的 I²C5 交接](<gpu-i2c5-handoff/README.md>)：原厂发送路径可以忽略 FIFO 清空超时。新逻辑在 599 个主机与 ARM32 离线用例中只放行 10 次模拟提交，589 次按预期拒绝。I²C5 的七个时钟及复位控制字均落在音频声明的范围内；两个 15035 环境仍未找到能接手它和 PMIC 的板级驱动，没有读取真机。

[音频与 I²C5 共用的时钟寄存器](<audio-car-ownership/README.md>)：七个字同在 AUD0 的 0x500 字节范围，音频访问其中四个字，使用位 2，I²C5 使用位 15。两份实际资源解析器都拒绝拆分。窄授权候选在 464 个主机和 ARM32 用例中通过，两个受保护入口拒绝了 186 个错误授权。完整播放入口仍需覆盖更早的 I²C1 操作。

[原厂设备树与两份 RAM 镜像的二进制对比](<gpu-board-bindings/README.md>)表明：两处 16 MiB 窗口和两个中断号吻合，五项菜单和菜单 9 的 GPU 板表逐字节相同。原厂将 TPS65913 的 SMPS45 声明为 GPU 供电；RAM 控制树列出同一 PMIC，但没有这一路。[原厂 Linux 供电名称查找](<gpu-stock-supply/README.md#L27-L36>)在原厂描述中命中 SMPS45，在 RAM 描述中未命中。这个差异不能解释 Windows 的 Code 28，也不证明真机是否带电。下一步是识别能在 Windows 下管理供电、时钟和复位的板级驱动；本项不需要补拍 GPU 照片或重启平板。

[Windows 驱动核对](<gpu-target-providers/README.md>)：15035 桌面版 324 个、菜单 9 的 RAM 环境 179 个仓库包均无 `ACPI\MOCH0016` 匹配，另行随附的两个板载包只认音频和触摸。`SpbCx` 是库，当前板表没有声明通往 TPS65913 的 I²C5 主机，触摸和音频接口也不管理 GPU 供电。Surface RT 参照包针对 Tegra 3；不替换设备 ID 去套用它。本轮不需要上板或补拍。

[GK20A 命令队列的 ARM32 对照](<gpu-gpfifo/README.md>)确认了私有条目的字节和回绕位置。[Windows 提交范围对照](<gpu-submit-span/README.md>)进一步区分了 DMA 缓冲区的物理地址和通道映射：194 组测试均只向普通内存中的影子队列暂存，没有向 GPU 提交工作。[12 月 5 日真机 GPU 清单](<2026-12-05-passive-state-origin-gpu.json>)仍是 Code 28；没有新 GPU 镜像，不用重启或补拍。

[GPU 提交后何时可以回收映射](<gpu-submit-lifetime/README.md>)：相同的 32 位栅栏号不一定是同一次提交。离线修正让每次提交保留自己的映射引用；旧票据不能释放新引用，抢占和故障也不计为完成。785 次 ARM32 调用通过，其中 345 次按预期拒绝。真实的中断来源和映射仍需驱动提供；这不是硬件完成记录，不需要为此接平板。

[对本次启动镜像的图形组件复核](<gpu-inbox-scope/README.md>)发现两个独立前提：板载 GPU 仍没有匹配驱动；这份 RAM 镜像也未包含现有绘图测试需要的 DXGI、D3D11 和着色器编译器。与桌面版相同的基础显示和软件渲染组件不能代替 GK20A 驱动。补运行库不能消除 Code 28；当前不用重跑绘图。

[冻结的 GPU 绘图回放](<gpu-render-interface/README.md>)在 77 个整链用例中模拟了 40 次绘制，仅 3 次通过板卡归属和全部 16 个像素的复核。无显示输出的用例也要求驱动发布属于板载节点的活动接口，完整 LUID 匹配，且适配器支持硬件渲染。[12 月 5 日真机清单](<2026-12-05-passive-state-origin-gpu.json#L21-L47>)仍是 Code 28，设备未启动；没有 GK20A 绘制结果，不必重跑菜单。

[不需要现场着色器编译器的绘图检查](<gpu-fixed-shaders/README.md>)完成了 180 次 ARM32 离线对照：缺少编译器时旧版返回 2，新版能检查模型中的全部 16 个像素；缺少 DXGI 或 D3D11 时两版仍然拒绝。两版的板载设备归属检查结果相同。现场镜像仍缺这两个运行库，板载 GPU 仍未启动；不需要接平板或重跑菜单。

[拆分声卡时钟资源的成品验证](<audio-car-split/README.md>)：私有驱动把 GK20A 的六个时钟／复位字排除在音频映射和访问之外。80 个资源用例、9,996 次访问器调用及新旧播放对照均经离线复验。[编译后板表交叉检查](<audio-car-split/table-pair.json#L12>)验证了原表只能配旧驱动、拆分表只能配新驱动，低段多占一个 GPU 字也在首次映射前拒绝；现场没有新驱动、资源授权、GPU 渲染或扬声器出声记录。

[拆分版的签名包与板表核对](<audio-car-split/paired_return.py#L75>)：11 份本地副本中有 4 套不同的完整签名包，均不含拆分驱动，原目录也均不覆盖它。独立输入的完整板表必须与拆分样本匹配；主机核对不会给出真机加载或播放结论。

[GPU 的 pwr 时钟及资源核对](<gpu-pwr-clock/README.md>)：同样的 4096 个输出寄存器样本在原厂逻辑和 ARM32 解码器上得到相同的配置，但不能给出实测频率。父时钟关闭时，原厂初始化即使不改变位值也会写入，不能当成只读探针。原板表和声卡拆分表均未向 GPU 声明 CAR 资源；社区启动表的 102 MHz 请求不是硬件读数。

[OUT5 四字节资源的 Windows 接收验证](<gpu-pwr-resource/README.md>)：独立测试板表通过 ARM32 回放把只读描述符交给板级回调。两个模拟设备交错启动、重新分配和释放时，各自只保留有效的新地址；四种不合格板表全部被拒绝。原板表和声卡拆分板表均未声明该资源，真机没有新增分配或 GPU 绘制记录。

[核对 SD 时钟、GPU 和 Windows 驱动](<car-owner-audit/README.md>)：原板表和声卡拆分板表中的 SD 方法各通过 2,048 种配置回放；访问跟踪只见 SD 自己的源／分频字，102 MHz 不是 GPU `pwr` 的读数。桌面与菜单 9 驱动库里的两个 NVIDIA SD 型号都归 `sdbus`，本次搜索未找到可确认的 Windows CAR 管理驱动。未新增真机资源、渲染、四核或出声证据。

[GK20A 固件的完整字节校验](<gpu-firmware-intake/README.md>)：主机和 ARM32 回放都拒绝了 8 个旧格式检查会接受的单字节改动，其中 4 个不会改变组装结果。此项只验证输入身份；现场仍为 Code 28，未加载驱动或执行硬件绘制。

[修正声卡关闭空流后的唤醒](<audio-stream-close/README.md>)：在通电或断电时关闭已暂停的无缓冲区流，旧驱动会在下次唤醒重走获取、暂停，修正版不再重放；仍打开的流可以恢复，既有播放故障也继续受保护。此项仅经 ARM32 主机回放，不改变现场端点状态。
