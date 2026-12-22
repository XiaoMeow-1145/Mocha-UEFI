# Windows 15035 ARM32：Mocha 板测 PE 的运行条件

**交给介质维护者的结论：不向 R6 Setup 注入散件。** 同版 Enterprise 的内置 WinRE 确实带无线恢复栈；R6 Setup 不带。WinRE 是可独立核对来源的**整幅恢复环境**，不是可拆的通用联网功能包。原版 WinRE 与 R6 Setup 均有音频服务和核心库，但都缺少当前签名声卡 INF 明确引用的微软安装节。本机查到的材料中，没有可向 PE 正规添加以补齐这两处的独立包。本报告没有运行 Windows、连接平板、写设备或验收射频/声学功能。

## 镜像证据

以 [R6 已有 Setup 基线](<../../build/windows-touch-15035-0.2.1.0-r6/serviced/boot-r6.wim>)、[原始 Setup 介质](<../../.deps/windows-media/15035-arm32/sources/boot.wim>)、[Enterprise](<../../.deps/windows-media/15035-arm32/sources/install.wim>)、[现存 WinRE](<../../.deps/windows-media/15035-arm32/recovery/winre.wim>) 为只读输入；均为 ARM (5)、en-US、10.0.15035.0。对 Enterprise 索引 1 的 `\Windows\System32\Recovery\Winre.wim` 流式提取并计算 SHA-256，结果与现存 WinRE 一致：**234,655,698 字节**，`8739bb021e28e00d3069192eb37385c9475d3d9153718c187f90f3a48d3adbf1`。[固定输入及摘要](<inventory.json#L48>) · [嵌套成员回执](<inventory.json#L760>)。

| 索引 | 路径数 / servicing MUM 数 | 无线栈¹ | 音频栈² | ks.inf / wdmaudio.inf |
| --- | ---: | --- | --- | --- |
| 原始 PE :1 | 14,510 / 365 | 无 | 有 | 无 / 有 |
| 原始 Setup :2 | 14,962 / 389 | 无 | 有 | 无 / 有 |
| R6 已服务化 Setup :1 | 14,977 / 389 | 无 | 有 | 无 / 有 |
| Enterprise 内置 WinRE :1 | 15,328 / 395 | 有 | 有 | 无 / 有 |
| Enterprise 桌面 :1 | 58,585 / 619 | 有 | 有 | 有 / 有 |

¹ 八个磁盘成员一起比较：wlanapi、wlansvc、wlansvcpal、wlanext、nwifi、vwifibus、vwififlt、netnwifi.inf。² 对照 MMDevAPI、AudioSes、AudioEndpointBuilder、Audiosrv、audiodg、avrt、KS、PortCls、DRMK、SWEnum、KsUser、WinMM、wdmaud 等原始成员，不能据此推断 PnP 绑定或服务正在运行。[完整清单和缺项](<inventory.json#L4>)。

- **WLAN**：WinRE 的 `WinPE-WiFi-Package` 与 `WinPE-OneCoreUAP-WiFi-Package` 都有中性、en-US 的 servicing MUM/CAT 和 CatRoot CAT。CBS 两种语言的 CurrentState 均为 112（0x70，已安装）。包标识为 `<名称>~31bf3856ad364e35~arm~<空或 en-US>~10.0.15035.0`。R6 Setup 两包及 WlanSvc、NativeWifiP 都不在；只有 Ndisuio 本身不够。WinRE 的 WlanSvc Start=2，ServiceDll=wlansvc.dll，依赖 nativewifip/RpcSs/Ndisuio；它不像 Enterprise 的 WlanSvc 那样依赖 Wcmsvc。不要把桌面的服务表复制进 WinRE。[WinRE 离线服务/CBS](<inventory.json#L456>) · [R6 对照](<inventory.json#L286>)。
- **音频**：WinRE 和 R6 的 `WinPE-AudioCore-Package`、`WinPE-AudioDrivers-Package` 也都具备对应身份的中性/en-US MUM、两处 CAT、CBS=112。两者的 AudioEndpointBuilder、Audiosrv 均为 Start=2；Audiosrv 依赖 AudioEndpointBuilder/RpcSs；MMDeviceEnumerator 的 InprocServer32 指向系统 MMDevAPI。Start=2 是启动类型，**不是 RUNNING**。这两种环境有 net.exe、wpeinit.exe、drvload.exe，无 sc.exe；后续应记录 SCM 状态、原生返回码和日志，不能用缺 sc.exe 推断服务不存在。
- **可独立安装的包**：五个索引中均未见名含 WinREWiFi 的成员；四个 PE/WinRE 索引内没有 CAB/MSU。Enterprise 只有 Cortana 的 ConstraintIndex.cab 及其 WinSxS 路径。工程缓存可见的散装 CAB 是另版 ADK 1809 的媒体/工具包；用户下载目录未见独立 CAB/MSU。这里只报告实际检索范围，不排除另有经授权的 OEM 材料。已安装的 MUM/CAT、组件存储及其载荷**不是**可重新投递的原厂 CAB；目录中有 CAT 也不是已运行 DISM 适用性/签名验证。

## 两条边界

**无线的产品支持边界。** [微软 WinPE 可选组件参考：Network/WinPE-WiFi-Package](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/winpe-add-packages--optional-components-reference?view=windows-10#15) 明确此包用于 WinRE 内置恢复功能，已包含在基础 WinRE 中、不随 PE 加载项单独供应，且 PE/RE 不支持通用无线联网。WinRE 原件导出所查全部 10 个 Wlan* API（含 WlanScan、WlanGetNetworkBssList、WlanQueryInterface、WlanConnect）；IP Helper 的 GetAdaptersAddresses、IcmpSendEcho2Ex 等也在，机器类型均为 ARMNT 0x1c4。[原件导出回执](<inventory.json#L534>)。这使逐项报告 API 实际结果的**授权实验**有依据，不是微软支持通用联网或可重新分发 WinRE 的依据。需要受支持的通用网络路径时，用已授权的完整 Windows 桌面。不得用散装 DLL、伪造服务或另版 Wi-Fi CAB 补 Setup。

**音频的安装边界。** [R6 AV 增量包](<../../build/windows-avwifi-15035-r6-delta/r6-avwifi-8e2ed51f-r1/Mocha-R6-AVWiFi-Update.zip>) 的新声卡 0.2.0.0 与回退 0.1.0.0 均声明：

~~~ini
CatalogFile=MochaAud.cat
Include=ks.inf,wdmaudio.inf
Needs=KS.Registration,WDMAUDIO.Registration
~~~

四个 PE/WinRE 索引均带 [WDMAUDIO.Registration]，但全索引找不到 ks.inf、ks.pnf 或 ks.cat。Enterprise 桌面有 INF、DriverStore 和 WinSxS 三个 ks.inf 路径。`Microsoft-Windows-Desktop-Shared-Drivers-onecoreuap-Package` 的 MUM 明确引用 `ks.inf`（arm / 10.0.15035.0 / driverUpdate）；INF 自身没有 CatalogFile，其 [KS.Registration] 要登记拓扑、插件、pin 名称、设备及音频友好名。它属于桌面已安装组件，不是仅缺一个可单投的同版 INF。[所属组件与原节](<inventory.json#L740>) · [两个签名包的 INF 字段及摘要](<inventory.json#L765>)。这证明了安装输入缺项，**未证明**某个实际 drvload 退出码，也不能据此报“板上功放坏”。

- 原件内 MMDevAPI/COM、WinMM waveOut、KsUser 的 KsCreatePin、SetupAPI 的接口枚举入口都在。它们不是可绕过设备安装的替代驱动。仅当原策略下已绑定正确的 ACPI 声卡、其 render 端点及服务实际工作时，才使用 [WASAPI 呈现](https://learn.microsoft.com/en-us/windows/win32/coreaudio/rendering-a-stream)；即使改用 WinMM/KS，仍须能把端点或 pin 归到同一硬件，并取得实际左右出声证据。不得为补节改签名 INF、补注册表、借用 Enterprise 的 KS 安装文件，亦不直接操作寄存器、DMA 或功放。
- 若将来拿到原厂介质，只接受具备许可证/来源、明确适用 WinPE/WinRE、同架构/版本、依赖和匹配语言、完整 catalogs 的正式交付。由维护者在另建的、已授权的测试副本上做原生 DISM 适用性/签名核验、安装和回读；不动已有介质或实体机，不导入新信任，不改 CI/时钟。**本次没有这样的包可以交付。** 本地一整幅 WinRE 只可按现有授权作恢复环境来源；字节一致不是发布授权。

## 下次真机要取得的证据

以下仅为另行授权的板测验收条件，本次未执行。

1. **身份与加载**：确认是原始 Mocha 板，不是 VM；固件确实公布无线 SDMMC1 `ACPI\MOCH0001` 和声卡 `ACPI\MOCH0002`，触控与外置 TF 不受影响。无线 F2 transport / F1 网卡均在同一父链，记录正在使用的版本、实例、问题码（区分已暂存、已绑定、已启动）。保留每个 drvload 原始返回、SetupAPI.dev.log、服务实际状态；错误码、依赖缺失或策略拒绝分开记录，不能把 TIMEOUT、未尝试或已暂存写成成功。
2. **射频与数据**：对板载 F1 的接口 GUID，在自有测试热点旁发起新扫描，记录**同一接口本次扫描完成通知**及匹配热点的新鲜 SSID/BSSID；可用热点开/关或 AP 端记录作独立对照。仅有网卡、空 BSS 列表或缓存列表不算。需要验收联网时，再核对同一 BSSID 的真实关联、该板卡自己的 DHCP 地址及路由，在该接口收发带会话标识的请求/回包，或用自有 LAN 服务做上传/下载；控制 AP 可提供第二侧证据。不要误用有线、USB 或宿主接口。驱动的 F2 状态、模拟 SDIO 事务或板上仅发现 AP 都不表示已双向联网。
3. **声音**：对绑定于这块声卡的内置 render 端点提交低电平、非静音且左右分离的短音，排除耳机、蓝牙、其他路由。记录原始 HRESULT、提交帧、设备时钟和排空，再请人在现场分别确认左、右（或定位外部麦克风逐侧记录）。时钟前进/电平条/设备枚举都不能替代这一步。拿不到端点记录“不可测”；API 已完成而没有听测只记“已提交，左右未验”；有人监测而无声如实记失败。

如 WinRE 环境不满足，现成对照是 [R6 原桌面的只读检查与硬件验收](<../../windows-desktop/AVWIFI-15035-R6.md>)；仅在另有真机授权时使用，保持原卡、原保护策略，不自动安装或回退。旧 [AvCheck 说明](<../../audio-wifi-check/README.md#L41>) 已指出空 BSS 也可能导致 scan 退出 0，故不能照抄退出码作射频通过。已有模型/主机报告不是板上证据。

## 在主机重复审计

在工作区根目录运行：

~~~sh
/usr/bin/python3 -B mocha-uefi/av-pe-r6/runtime/audit.py --check
~~~

[复核脚本](<audit.py>)先固定五个输入文件的 SHA-256，枚举五个 WIM 索引，从原件读 API 导出、INF、服务依赖和 CBS 状态，并与[离线回执](<inventory.json>)比较。不带参数只向 stdout 输出 JSON。嵌套 WIM 只流式散列，未落盘；hive/被查 DLL 在私有 /dev/shm 临时目录中单文件顺序处理，单文件硬限 160 MiB，不写 /home 大临时件、不挂载镜像。未验证微软 catalog 信任链、未启用任何可选功能，也未把主机证据写成板测结果。
