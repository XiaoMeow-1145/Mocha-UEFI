# 只读测量：板载扬声器为何报告 NOTPRESENT

[独立 RAM 镜像](<../../build/windows-triad-r7/ram-passive-audio-presence-1/mocha-triad-passive-audio-presence-1.img>) · [完整读回记录](<../../build/windows-triad-r7/ram-passive-audio-presence-1/verification.json>)。本镜像以冻结的 [refresh-1 镜像](<../../build/windows-triad-r7/ram-passive-audio-refresh-1/mocha-triad-passive-audio-refresh-1.img>) 为输入，不替换它。

**现场只做一步：**用新的独立 RAM 镜像进入主菜单后，按 **8 + Enter**（若当前在触摸日志窗口，点 **Console** 返回即可）。原有日志窗口会自动显示这个启动会话中新建的 `AUPRES.TXT`。在重启前拍下 `EP / GetState、PCM-local / PCM-device / PCM-cache、RawState、末尾状态和 native_exit`。第二次按 8 只重新打开同一份报告，不再测量。若提示 I/O 不完整、拒绝、超时或没有报告，不要使用前次报告。

启动仍使用既有的临时 RAM 启动方式，不刷写，不使用 TF 或旧虚拟机，不改现有系统。这个测量**不需要菜单 3、5、6**。上次 12/12 是已知的 KS 声明检查结果；本次既不重跑它，也不把它当作能播放的证据。

## 报告读法

| 字段 | 能说明什么 |
| --- | --- |
| `EP ... owner=board`、拓扑、初始状态 | 只有唯一一个 render 项、拓扑证明它属于 `ACPI\MOCH0002\0`，且初始公共状态为 NOTPRESENT，才把原始 IMMDevice 传给测量函数。PnP 父节点缺失不单独否定拓扑证据；与拓扑冲突则拒绝。先后两次板卡检查不一致时丢弃整份采样。 |
| `GetState` | 在已确认的对象上重读公共状态；它不是注册表原始值。若与首行状态不同，应按状态变化记录。 |
| `PCM-local / PCM-device / PCM-cache` | 从同一个对象的只读 COM 属性存储读取 PCM 的两个缓存项。前者显示 UI4 本地 part ID；后者只显示非空且有界的 LPWSTR 的长度，不输出或解析拓扑 ID 字符串。TYPED 表示两项类型和值形状符合预期，不表示其身份已经比对、当前 PCM 通路可用或声音正常。EMPTY、WRONG_TYPE、读取错误或不可打开表示该证据尚未建立。 |
| `RawState DWORD=… mapped=… vs_GetState=…` | 读到该端点的四字节 REG_DWORD。按 15035 此路径的规则算出公共状态并与本次 GetState 比较。match 能区分“确有这个 DWORD，按规则映射一致”；differ 表示两个读数不一致，不等同于某个具体根因。两次读不是原子事务。 |
| `RawState … raw=NA` | 不支持的 ID 拼写不碰端点注册表。不存在、无访问、错误类型/大小、二次读取失败或元数据改变均有原生阶段/类型/错误码可区分。NA 不是 0，也不表示一定没有这个值。特定 15035 本地 GetState 路径可在原始值读取失败时回退为 4；这是可能解释，不是现场结论。 |
| `AUPRES status=… / [triad] native_exit=…` | 20 仅表示取到一次快照，仍可有字段缺失；21 不完整，22 拒绝，23 超时。NA 表示没有有效的原生退出码。不报告播放成功或失败。 |

MMDevice ID 不用于建立归属或猜测全局设备路径。先读 COM 缓存；注册表的补充读只接受此版本已核对的本地 render 格式 `{0.0.0.00000000}.{GUID}`（严格花括号、十六进制、连字符和长度），对精确子键只用 KEY_QUERY_VALUE，绝不枚举候选。无可用缓存不会妨碍独立的受限原始值读取。菜单 8 不启动、停止、重启或配置服务，不调用音频客户端、打开 KS pin 或播放。冻结的原启动流程、菜单 5 和菜单 6 及其严格解析器保持原样。

## 成品核验

| 对象 | 字节 | SHA-256 |
| --- | ---: | --- |
| 独立 RAM 镜像 | 269,516,800 | `1e5bb8737d974a9605e78ad81b6ef26588799779839699d1f22ca2f2799c981d` |
| 嵌入 GPT | 268,435,456 | `307530361ae160edd98b1361ea1af933473b1d4e9cde64fdaf7f54f1d1e14b3d` |
| 嵌入 boot.wim | 234,727,833 | `8e0ef5a7ad7b070bebf8eadb1dec1668b59d25c7d690a2a11d68fd3f9775e355` |
| 菜单 TRIAD.EXE | 34,304 | `0b9989264f348088cc3558c4a21451dedc3bfcc9f9aa110350a2b47a23b0976a` |
| 读数程序 AUPRES.EXE | 14,848 | `f40429e168f1cae2575b0b1f593de4b630cd710fd479ab2b5561cd726c366a63` |
| 完整读回记录 | | `76a29ca8f7bb53d071e7732ae58f4d731def27dceb191f6888a0e3034fc26aed` |
| 冻结的 refresh-1 输入 | 269,516,800 | `c88fcbc6736b5dc4585f7c59eb223af0410249913e50ceb27ea61b00ec064243` |

在新进程中从发布的最终镜像头到尾重新读回，以独立测得的镜像及两个 EXE 哈希复核，完整读回记录相同。两个 WIM 都实际解包到普通临时目录并逐文件计算 SHA-256（包括硬链接的每个路径）：12,533 个原文件相同，只替换菜单、只新增读数程序，无删除。15,343 条其余元数据相同，3,834 组硬链接不变；固件、AML、GPT 非 ESP 扇区、BCD、启动项、系统 hive、签名驱动和证书相同。

两个程序均为 ARMNT/Thumb PE32 控制台 6.02，无延迟导入。菜单的 71 个直接导入无新增；读数程序 47 个，仅比 EPOWNER 新增 RegQueryValueExW。逐个解析到从成品提取的 15035 导出。关闭新选项重新编译能逐字节得到原始 PE1、trace、refresh 三代菜单及 EPOWNER。[版本检查](<check_versions.py>)另从已发布 WIM 提取并验证 MMDevAPI.dll 与 AudioEndpointBuilder.dll 都是 10.0.15035.0 ARMNT，与[研究用的固定版本检查](<../audio-presence/verify.py>)完全一致。

主机复核（在项目根目录执行，不挂载磁盘、不启动 Windows）：

~~~sh
/usr/bin/python3 -B triad-r7/audio-presence-field/test.py
/usr/bin/python3 -B triad-r7/audio-presence-field/check_versions.py
/usr/bin/python3 -B triad-r7/audio-presence-field/build.py --verify \
  --expected-sha256 1e5bb8737d974a9605e78ad81b6ef26588799779839699d1f22ca2f2799c981d \
  --expected-menu-sha256 0b9989264f348088cc3558c4a21451dedc3bfcc9f9aa110350a2b47a23b0976a \
  --expected-reader-sha256 f40429e168f1cae2575b0b1f593de4b630cd710fd479ab2b5561cd726c366a63
~~~

这是诊断镜像，不是针对失声的修复。上述成品核验没有运行平板或虚拟机。

## 真机读数（2026-12-03）

[四份现场日志的照片记录](<../2026-12-03-passive-audio-presence.json>)：菜单 8 确认唯一播放端点经拓扑归属本板；公共状态和独立读到的原始 DWORD 都是 4（NOTPRESENT）。两个 PCM 缓存项都是 VT_EMPTY，不能据此确定 Windows 在哪一步停止。会话日志也记录了扬声器检查返回 13，停在 NO_ACTIVE，没有进入播放。最后可见的是 AUPRES 返回 20，照片里没有菜单 6 的服务对照结果。

[启动前注册表对照](<check_preboot.py>)确认所持镜像的原始注册表没有本地播放端点。[15035 格式查询与私有修复结果](<../audio-host-proposal/README.md>)解释了为何直接协商 PCM 成功时，系统仍可能把播放引脚判为不支持。这是独立离线结果，不是对现场状态 4 成因的确认；修复未装入这份镜像。
