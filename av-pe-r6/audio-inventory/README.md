# R6 扬声器：把 rc=13 定位到具体步骤

**现有结论：没有确认需要修改的驱动缺陷，也没有左右出声证据。** [Field02 仪表板记录](<../20261130-YOUR_SERIAL-field-02-dashboard.json>)只记录了声卡驱动加载返回 0、`SPK_RESULT rc=13 status=NO_BOUND_ENDPOINT`；`active_render` 和 `endpoint_check_records` 都未知。这个返回码不等于系统没有任何音频端点。[原检查顺序](<../audio-details/gate.h#L6>)在询问听者前、播放前及听者确认后都会重新核对路由。仅凭最后一行，无法分辨是首次拒绝，还是路由随后改变。

## 先取哪两张照片

1. **若仍保有原 Field02 测试的 RAM 会话**：不要重试或重启。依次点 `Details` → `Speaker` → `Next`，拍下 **Endpoint inventory** 整页（`active_render` / `bound_integrated_speaker`）；再点 `Next`，拍 **Endpoint checks** 的 `index`、`step`、`hr`，如有多页请继续。此路径只读原次日志，不触发音频或无线测试。若已换会话，不能把新照片当作上一次的详情。参见[页面定义](<../ui-details/details.c#L192>)和[按钮处理](<../ui-details/avcheck.c#L214>)。
2. **在另建的无 Wi-Fi RAM PE 上**：从触控入口启动[独立探针](<SPKDIAG.EXE>)，不需要接键盘。拍下 “Mocha speaker inventory | no sound tested” 对话框全页，然后点 `OK`。介质维护者也可在[原测试](<../audio-details/SPKCHECK.EXE>)返回 13 后自动启动探针；两者不要同时运行。保留原检查器输出到本次 RAM 盘，再启动探针。两次枚举有先后；结果不同时分别记录，不拼成一个快照。

默认模式输出简短报告到 stdout 并弹出同一报告；`SPKDIAG.EXE --stdout` 不弹窗，供已有触控界面收集到 `X:` 日志。只需记录数值、分支名和 HRESULT，不需要设备路径、友好名或整份原始系统日志。采集线程最多 20 秒，操作员拍照/点 `OK` 的时间另计。原检查器不带参数，须有听者在场，不能用本探针代替。

## 照片怎样缩小范围

| 读数 | 能说明什么 |
| --- | --- |
| `Board guard rc` 或 `audio services rc` 非 0 | 本次没有验证到指定声卡或两项服务未能确认为 RUNNING。先看上方返回码；跳过的项/`-1` 是不可观测，不能当作零个设备。 |
| `Board KS interfaces: present / registered (all)` | 只计这块已验证的 ACPI 声卡实例。前者是当前启用接口，后者还含已登记但未启用的接口；不是两个互斥数。发布 INF 为 Wave 声明 Audio/Render/Realtime，为 Topology 声明 Audio/Topology，因此可对照 `Audio 2, Render 1, Topology 1, Realtime 1`，不是硬编码的过关条件。若 Render 或 Topology 为 `0 / 0`，优先核对该实例安装/接口登记记录；若为 `0 / 1`，先区分已登记与已启用。 |
| `NO_ACTIVE`，且全部状态的总数也为 0 | 本轮系统没有列出任何 render MMDevice。若板卡 KS 接口却都已启用，可把下一次调查聚焦于端点构建/注册，不先换功放或放宽检查。 |
| `NO_ACTIVE`，但总数非 0 | 看 `disabled`、`not-present`、`unplugged`、`unknown`。这些是**系统范围**的数量，不能据此认领为板卡端点。也不要自动启用或更换默认设备。 |
| 活跃端点存在，`FORM_*` / `TOPOLOGY_*` / `CONNECTOR_*` / `ADAPTER_*` / `INSTANCE_*` | 原检查器首先拒绝了什么：扬声器形态、拓扑/连接器或实际适配器实例未得到证明。`hr=NA` 是值未通过条件，不代表 HRESULT 成功或失败；十六进制值则来自失败调用。 |
| `PEER_*` / `PART_*` / `JACK_*` | 已走到适配器归属之后。对照该步骤的 HRESULT 或 jack 的数量、内部位置、集成端口、连接状态及左右声道映射，不把其他端点当作板卡。 |
| `MATCH` / `Preflight rc=0` | 当前软件路由满足筛选，不表示已经播放或听到声音。只有另行运行原检查器、路由复核、音流与现场左右侧证都通过才能报物理通过。`REBIND_BOARD` / `REBIND_ENDPOINT` 则只能在原检查器复核时观察，不会由本探针的首次绑定出现。 |

诊断按发布版[绑定代码](<../audio-details/endpoint.c#L69>)执行一次新预检，不链接播放/听测逻辑。每个候选报告第一个不满足的步骤，最多显示 6 个 `EPCHK`，额外数量单列。`SPKDIAG rc=20` 只是完整采集，即使预检返回 13 也可为 20；`21` 部分或不可用、`22` 非目标 PE 拒绝、`23` 超时、`64` 参数错误。`SPKDIAG` 绝不输出 `SPK_RESULT`，不能映射成扬声器 PASS。

## 无 Wi-Fi 组合 PE 的最小音频输入

沿用已有授权的 ARM32 15035 R6 RAM 启动/触控/装载策略；不要引入无线包、驱动、应用或网络步骤。以下是音频增量，不是新的安装流程：

| 输入 | SHA-256 |
| --- | --- |
| [R6 增量归档](<../../build/windows-avwifi-15035-r6-delta/r6-avwifi-8e2ed51f-r1/Mocha-R6-AVWiFi-Update.zip>)，只取下面三个音频成员 | `c301e89bcdd83d74a3930d90c8d9315dd1cd55b9ce45a1a7757cd5e79b8e4886` |
| `drivers/audio/MochaAud.inf` | `90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d` |
| `drivers/audio/MochaAud.sys` | `69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d` |
| `drivers/audio/MochaAud.cat` | `c4062af6104a2d5475a626c6ce83bd78b415f6070c7c5f6ffe5567f802746cf9` |
| [Field02 物理扬声器检查器](<../audio-details/SPKCHECK.EXE>) | `4a4b72865b7a7642f1ea80cbdb5b0c1ff2012e0a35bd46dbb1552774cf7a98f5` |
| [新只读探针](<SPKDIAG.EXE>)，14,336 字节 | `3878facb4b787e2f7460c5474ca5ca6ff8aacabd1566b9b40bb184be1726e04d` |

归档内 `release.cer` 的 SHA-256 为 `d01c12e2fad150e85fe6c481fa55a37ee5bab5382ad11a2fc3fa73041e65f437`，仅标识原件，不建议导入证书。若原策略拒绝签名，应记录真实返回并停止该项，不改 CI、信任、时钟或原系统。诊断只在 ARM32 10.0.15035 且 MiniNT、系统目录 `X:\Windows`、`X:` 为 RAM 盘时工作；板卡身份与服务严格复用[发布版守卫](<../audio-details/board.c#L20>)。

[现有 R6 Setup 基线](<../../build/windows-touch-15035-0.2.1.0-r6/serviced/boot-r6.wim>) 索引 1 (`c40746ec7567dddfeafeddf2c19f0cf9356f38039b06323a79f709a49c1fdad4`) 与[原始同版 WinRE](<../../.deps/windows-media/15035-arm32/recovery/winre.wim>)索引 1 包含两工具直接导入的所有符号：探针 51、原检查器 74；涉及的 9 个 DLL 在两者中逐个字节相同。[Setup 导出核对](<setup-audit.json>)、[构建与 WinRE 导出回执](<build.json>)。这是静态必要条件，不是完整动态依赖、COM 激活、PnP 成功或服务正在运行的证明。两幅环境都已带 AudioCore/AudioDrivers；都缺已签 INF 引用的 KS 安装节所在 INF。此安装输入缺口已确认，**未证实是本次 rc=13 的原因**。[环境与安装证据](<../runtime/README.md#L27>)。不从桌面移植 INF/DLL，不补注册表，不修改签名包。

## 主机复核

```sh
/usr/bin/python3 -B mocha-uefi/av-pe-r6/audio-inventory/build.py
/usr/bin/python3 -B mocha-uefi/av-pe-r6/audio-inventory/replay.py
/usr/bin/python3 -B mocha-uefi/av-pe-r6/audio-inventory/setup_audit.py
```

[构建器](<build.py>)按 SHA-256 固定发布归档、原始 WinRE、原检查器和复用源；只在 `/dev/shm` 私有临时目录提取系统 DLL，不挂载 WIM。[探针源码](<inventory.c#L94>)仅枚举四类板卡 KS 接口、系统所有状态 render MMDevice 和一次原路由预检。[35 项 ARMNT 指令回放](<replay.json>)用模拟的 CfgMgr/COM/窗口/输出接口验证边界、两种不同 rc=13 和默认触控/纯 stdout 的报告。没有运行原生 Windows、测试屏幕排版或接触硬件。[既有发布 SYS 指令回放](<../../build/windows-avwifi-15035-r6-delta/signed-replay/speaker-armnt.json#L24>)的 29 个场景使用模拟的内核、时钟、DMA 等响应，同样不是板上声学证据。
