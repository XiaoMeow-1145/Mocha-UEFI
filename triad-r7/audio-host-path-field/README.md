# 独立 RAM 诊断镜像：菜单 9，扬声器上游路径

[候选镜像](<../../build/windows-triad-r7/ram-passive-audio-host-path-1/mocha-triad-passive-audio-host-path-1.img>) · [完整离线核验回执](<../../build/windows-triad-r7/ram-passive-audio-host-path-1/verification.json>) · [原生读取器的查询和边界](<../audio-host-path/README.md>)。

本包只增加一次手动路径查询。**没有在平板、Windows 或虚拟机上运行；不是播放测试，也不是驱动修复。** 构建和核验只读已有普通文件，只在主机临时目录处理副本。未改旧发行版、原 TF、启动策略、驱动、签名或信任；未增加网络、设备或安装操作。

## 菜单和报告

主菜单 **9 + Enter** 运行不可变的 [AUPATH](<../audio-host-path/AUPATH.EXE>) 一次，读取 Windows 15035 报告的扬声器上游拓扑和同一连接器对两种 PCM 查询的回答。触摸查看器里的 **Console** 返回已有控制台。菜单 8 仍是独立的扬声器存在性报告；菜单 7 仍打开原日志目录。菜单 9 不自动启动，不需要先选 3、5 或 6，也不启动、停止或配置服务。

新日志只在本启动会话的 `X:\MochaTriad\Logs\AUPATH.TXT` 中。只有通过 RAM 安全检查才尝试；该次尝试先独占新建（不覆盖），检查目录、普通单硬链接文件和第 28 组唯一程序摘要，然后直接把子进程标准输出/错误写入这个文件。启动器不重构原生行。子进程退出后，启动器核对输出末行和退出码，再写自己带 `[triad]` 前缀的行。文件及父目录保持打开，不允许替换。对未提交、已存在、不完整或无法确认的日志，查看器不自动打开，也不在目录里提供这个保留文件名。再次按 9 只重开同一份已提交报告，不重测。若看到“没有经核验的报告”，没有本次结果，不要代用别的日志。

| 原生末行及启动器退出码 | 含义 |
| --- | --- |
| `FORMAT_PAIR_SAMPLED / 20` | 同一输入连接器对 64 字节 PCM 能力查询和 104 字节、48 kHz 双声道格式查询都返回了可读的 BOOL；两个实际行、各自 HRESULT 和路径完成行必须存在。**FALSE 是有效查询回答，不是播放失败；两个 TRUE 也不证明有声音。** |
| `INCOMPLETE / 21` | 没有完整的一对回答；以原始阶段、HRESULT、路径结果为准。NA 不能当成 FALSE。 |
| `REFUSED / 22` | 原生读取器的前置条件未满足，或保护条件改变。不是硬件缺失证据。 |
| `TIMEOUT / 23` | 原生工作线程超时，快照已丢弃。若是外层启动器超时、无法获得原生退出码、写入不完整或末行不匹配，则**不提交报告**，不伪造 23。 |

查看两条 `PCM-capability-64`、`PCM-stereo-48000-104` 行的 HRESULT 和 `supported=` 值，以及 `path_result`、原生末行和 `[triad] native_exit=`。只读格式查询不创建音频客户端、不开播放 pin，不证明声道或听感。

## 固定输入和实测产物

| 项目 | 字节 | SHA-256 |
| --- | ---: | --- |
| [冻结 presence-1 镜像](<../../build/windows-triad-r7/ram-passive-audio-presence-1/mocha-triad-passive-audio-presence-1.img>) | 269516800 | `1e5bb8737d974a9605e78ad81b6ef26588799779839699d1f22ca2f2799c981d` |
| [冻结来源回执](<../../build/windows-triad-r7/ram-passive-audio-presence-1/verification.json>) | | `76a29ca8f7bb53d071e7732ae58f4d731def27dceb191f6888a0e3034fc26aed` |
| 原菜单（关闭本选项，重编后与冻结 WIM 字节相同） | 34304 | `0b9989264f348088cc3558c4a21451dedc3bfcc9f9aa110350a2b47a23b0976a` |
| 新菜单 | 35840 | `6f7737045bc695cf0a82244c0b6321b2ac8c7d849b34311f95b8032adff45dbf` |
| [原生程序，直接复制，未重编](<../audio-host-path/AUPATH.EXE>) | 15872 | `c36bf0708e4b3434227f721e3d55dbce891471d9ff207e3718c4808eac639ffb` |
| 新 RAM 镜像 | 269516800 | `b2718f1448a46bf01949e75b8da5839b7f30e4e216a8eee24540e89e1fb86931` |
| 新镜像内的 GPT | 268435456 | `2bc79e9909564120d68a058ef41afbb3f4390049c792d1374151476df52096be` |
| 从新镜像 FAT 读出的 WIM | 234738113 | `d3ca4c7af415573f369c5ce79a41445f9c27bae18b488e8f6df982f0321ffaa3` |
| 新回执 | | `51fdcde07dfb28f33e1e8229276262014a5610e5cadf8037184f930219378f87` |

## 核验范围

- [构建/读回](<build.py>) 只使用原有离线工具；[临时叠加](<overlay.py>) 对每个原文件固定摘要，对每处替换要求唯一上下文。关闭选项时复现原菜单；打开后程序组只增 28，菜单 1–8、启动命令、标准输出转接、服务和触摸查看器的原路径保留。菜单全部 71 个直接命名导入不变；读取器的 47 个命名导入按目标 WIM 提供程序与[原生允许表](<../audio-host-path/build.json>)实测。和菜单 8 的独立读取器相比，仅多 `msvcrt!memcpy`、少 `advapi32!RegQueryValueExW`。
- Android 外层前后缀逐字节相等；核验原被动 CPU0 发布器和固件表。GPT 解析结果、ESP 以外首尾区相等。FAT 全部 12 个文件/目录名相同，除 WIM 外 5 个普通文件逐个比较：标记、SDI、两个 EFI 程序、BCD。恢复 WIM 仍为 ARM 15035、索引 1；启动配置逐字节相同。
- WIM 条目 15345 → 15346，普通文件 12535 → 12536，仅替换菜单、仅新增读取器、无删除。12534 个其余文件全部解压后逐个比 SHA-256；15344 个保留条目逐条比较[原始 WIM 目录记录](<metadata.py>)（含 100 ns 时间、名称、短名、属性、安全描述符、流和标签）。序列化存放位置和非重解析文件的硬链接编号按逻辑归一；3834 个完整硬链接路径组及安全描述符表不变。
- 原签名触摸包 0.2.1.0、音频包 0.2.0.0、各自目录成员和内嵌 SYS 签名、证书叶、所有注册表 hive、原启动配置与存储保护（SanPolicy=3、NoAutoMount=1）均在回读中比对。没有更改证书或签名，没有添加离线信任。
- 首次写入在私有临时目录；验证完成后才用不可覆盖的原子发布。另用主机 `sha256sum` 实测成品，再以独立新进程按该摘要从已发布的镜像重新提取 GPT、FAT、WIM 和程序并重现完整回执。这里证明的是这一份产物；WIM 封装含文件时间，不承诺另一次全新封装产生相同的整镜像字节。

## 主机上复核

从仓库根目录运行。以下命令不会重新打包、启动 Windows 或接触设备：

~~~sh
/usr/bin/python3 -B triad-r7/audio-host-path-field/test.py
/usr/bin/python3 -B triad-r7/audio-host-path-field/build.py --check-programs
/usr/bin/python3 -B triad-r7/audio-host-path-field/build.py --verify \
  --expected-sha256 b2718f1448a46bf01949e75b8da5839b7f30e4e216a8eee24540e89e1fb86931 \
  --expected-menu-sha256 6f7737045bc695cf0a82244c0b6321b2ac8c7d849b34311f95b8032adff45dbf
~~~

[主机回归](<test.py>) 用 ASan/UBSan 运行实际[菜单处理](<menu.h>)和暂存的查看器代码：[新建/旧日志、四种状态、逐行缺失、句柄/超时/写入失败](<test_capture.c>)、[菜单 7/8/9 的路由、快速连续请求与拒绝未提交日志](<test_viewer.c>)；还复跑原存在性/服务试验回归、触摸日志窗口和 29 个上游遍历用例。测试只模拟 Win32 调用，不是设备运行结果。
