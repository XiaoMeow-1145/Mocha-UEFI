# 小米平板 1：在 R6 原系统卡上检查 Wi-Fi 和内置扬声器

**这轮先检查，不安装。** 适用的是已能用原 TF 卡进入 Windows 10 Enterprise ARM32 15035 桌面、手指可以轻点和拖动的 Mocha 平板。继续使用原卡和[原 R6 桌面启动文件](<../build/windows-touch-15035-0.2.1.0-r6/desktop/mocha-tf-r6.img>)；不刷盘、不换固件、不重装 Windows。若不是这个桌面，停在这里。[已有的真机记录](<../build/windows-touch-15035-0.2.1.0-r6/physical-acceptance.json>)证明了触控，不是 Wi-Fi 联网或扬声器出声的证明。

**R6 不可安装旧 R2b 五驱动离线包。** 它带的是 0.2.0.0 触控驱动，R6 要保留 0.2.1.0。旧四驱动安装器和旧 AV 启动镜像也不是这次的替代品。新包仅涉及扬声器、无线传输（F2）、无线网卡（F1）；不更新触控、外置 TF 控制器 SDMMC3 或无线主控 SDMMC1。

## 先做这三步：不用打开终端

1. 下载 **[R6 增量包（内含 Check）](<../build/windows-avwifi-15035-r6-delta/r6-avwifi-8e2ed51f-r1/Mocha-R6-AVWiFi-Update.zip>)**。在可信电脑上，用已有的文件校验工具选择 **SHA-256**（例如已安装的 7-Zip 的“CRC SHA → SHA-256”），与下一行逐字比对。不会核对时请交给维护人员；不一致不要打开。不要只比文件名或大小。

   **增量 ZIP，845,008 字节：** `c301e89bcdd83d74a3930d90c8d9315dd1cd55b9ce45a1a7757cd5e79b8e4886`。[发布回执](<../build/windows-avwifi-15035-r6-delta/r6-avwifi-8e2ed51f-r1/RECEIPT.json>)

2. 在**平板原卡的 Windows 桌面**，用文件资源管理器长按或右击 ZIP → **全部提取**，选一个新的本地文件夹。在解压出的文件夹里双击 **Check**（完整文件名 [Check.cmd](<avwifi-package/r6-update/Check.cmd>)，系统可能隐藏后缀）。不要在 ZIP 预览里点，不要双击证书或运行更新脚本；不需要输入命令或请求管理员权限。
3. 等窗口停在 `Read-only check exit code: …`。**不要先关窗口**：拍下开头的 `Release` 行、两行 `Protected`、三行 `Role=`、警告和最后的退出码；一屏放不下可向上滚动分几张拍。附上“R6 原卡”和轻点、拖动是否仍正常。若报红字、策略阻止、没看到完整结果或退出码不是 0，拍下原样后停止。**不要为此降低策略、改时间或导入证书。** Check 只观察，不安装、回退、修改启动设置或要求重启；只运行了它就没有驱动需要回退。

### 窗口应该怎么看

| 屏幕文字 | 能说明什么 |
| --- | --- |
| `Protected` | 触控 `ACPI\MCHA0001` 和外置卡 `ACPI\MOCH0003` 的运行服务及驱动文件通过保护检查。任何一项失败都不要更新。 |
| `Role=audio / f2 / f1` | `previousStore`、`candidateStore` 是旧版、新版包在系统中暂存的编号；**暂存不等于设备正使用它**。`binding=R2b` 是绑定旧版，`candidate` 是绑定新版，`absent` 是未枚举，`unbound` 是未绑定。 |
| `new trusted=False`、`previous trusted=False` 或时钟/策略警告 | 只记录，不自行修复。即使检查退出码为 0，也**不表示允许安装**。 |
| `No started SDMMC1 host`、`problem=0` | 前者表示未发现已启动的无线父控制器；R6 固件的[备用分支](<../build/windows-avwifi-mipad-8e2ed51/evidence/board.json>)可能不发布无线设备。后者只是设备管理器没报问题，都不能证明联网或发声。不要改用旧固件。 |

## 用桌面界面做真机验收

先记录 Check 显示的是旧版还是新版；旧版上的结果不能算新版通过。已获同意测试时，用下表分别记 **通过 / 未通过 / 未测**。不需要运行诊断程序才能做这几项。

| 检查 | 如何操作、记录什么 |
| --- | --- |
| 启动和设备 | 确认仍是原 R6 桌面且轻点、拖动正常。长按“开始”→“设备管理器”→“查看”→“按连接显示设备”；在“属性”的“驱动程序”“详细信息 / 硬件 ID”和“常规”页记版本、ID 和问题码。无线父控制器为 `ACPI\MOCH0001`，无线两个子设备分别以 `FN_2`、`FN_1` 结尾；声卡为 `ACPI\MOCH0002`。缺哪个就记哪个，不手动添加。 |
| Wi-Fi | 点任务栏网络图标，查找自己的已知热点，通过 Windows 界面连接。到“网络和共享中心”点 Wi-Fi 连接 → “详细信息”，确认是否通过 DHCP 拿到 IPv4 地址和默认网关。用浏览器或资源管理器从自有局域网服务下载并上传一个小文件，分别记录两个方向；睡眠、唤醒后再做一次。只有热点列表、网卡图标或“已连接”字样不算双向连通。 |
| 扬声器 | 拔下耳机，断开蓝牙/外接音频。长按任务栏音量图标 → “播放设备”（或控制面板 → “声音”→“播放”），选**内置扬声器**。先调低音量，用“配置”里的左右测试音分别听两侧；记录左、右实际听到哪一侧、有无失真，静音/恢复、睡眠/唤醒后再测。若无分声道按钮，记录“左右未测”；无声、异响、发热时停止，不要加大音量反复试。播放进度条不是听感。 |

请回传：Check 全部照片；无线父/子设备及音频版本、问题码；“发现热点 / 取得地址 / 下载 / 上传 / 唤醒后结果”；“左 / 右 / 静音恢复 / 唤醒后结果”。失败时记下具体停在哪一步。不要发 Wi-Fi 密码，可遮住私有网络名、地址或序列号。

## 两个不同的包，不要混用

第一步必须用上面的增量包。**[单独的 AvCheck 诊断 ZIP](<../build/windows-avwifi-15035-r6-delta/diagnostics/Mocha-R6-AvCheck-15035-ARM32.zip>)** 只在维护人员需要定点复查时使用，没有驱动、安装器或 Check 启动按钮。它是 ARM32 用户态工具，不靠双击无参数程序完成检测。ZIP 为 9,015 字节，SHA-256：`a0b653df64711c513ec4a4972040be4b21ccdf52d33e8985f71a394ca16cbb4b`。[中文用法](<../build/windows-avwifi-15035-r6-delta/diagnostics/README.zh-CN.txt>) · [构建与导入回执](<../build/windows-avwifi-15035-r6-delta/diagnostics/build.json>) · [从 ZIP 成员执行的回归](<../build/windows-avwifi-15035-r6-delta/diagnostics/tone-regression.json>)

维护人员先枚举并核对播放端点，再对选定的内置端点播放低电平左右短音；音频时钟前进不是出声证明。无线枚举不代表能连网；扫描是主动操作，命令行连接会改变关联，只限明确授权的开放测试网络。普通用户通过上面的 Windows 界面验证即可。

## 安装或回退：留给维护人员

- **只做 Check 就到此为止。** 若打算更新，须另行授权，先保留可用系统备份、原卡、原 R6 启动文件与本次 ZIP，并把只读结果交维护人员。此包是本地开发签名，不是 WHQL；本次交接没有也不要求改变任何信任。签名、保护设备、证书时间、既有策略或回退基线不满足就停止。
- 使用[包内维护说明](<avwifi-package/r6-update/DESKTOP.md>)和[独立散列回执](<../build/windows-avwifi-15035-r6-delta/r6-avwifi-8e2ed51f-r1/RECEIPT.json>)。安装前须指定新的本地备份目录，校验并导出原 OEM 包；按**扬声器 0.2.0.0 → F2 0.2.0.2 → F1 0.2.0.2** 分次提交，不保证绑定，不是一次性切换。保留备份目录。若系统要求重启（3010），由用户正常重启、仍以原 R6 进原卡，重做 Check，不要刷盘。
- **已安装且需要回退**：把更新前后照片和导出目录交维护人员，按同一份维护说明使用 `Rollback`。它先暂存随包字节一致的 R2b 旧版，只按 **F1 → F2 → 扬声器** 移除与本次新版完全吻合的包，再恢复扬声器/F2 **0.1.0.0**、F1 **0.2.0.1**。随后重做 Check 和触控检查；若设备未出现，按“未枚举”记录。拒绝卸载、部分成功或异常就停止，留存系统驱动安装日志（`%SystemRoot%\INF\setupapi.dev.log`）。不要按别人的 OEM 编号强删驱动、删证书或动启动盘；不能进入桌面时不要尝试在其他系统执行此脚本。

## 哪些已经复验，哪些还没有

[首次交付汇总回执](<../build/windows-avwifi-15035-r6-delta/delivery-receipt.json>)记录了两个 ZIP 的实测大小、散列，以及首发时已有报告的散列。下表的 F2 独立回放和 F1/F2 联合回放都是后续补录，不在首次回执内；发布 ZIP 没有改动。表内结果都是主机验证，不是平板验收。

| 回执或报告 | 验证到的边界 |
| --- | --- |
| [首发签后包复验](<../build/windows-avwifi-15035-r6-delta/signed-replay/release-verify.json>) · [签发回执](<../build/windows-avwifi-15035-r6-delta/r6-avwifi-8e2ed51f-r1/RECEIPT.json>) | 首发时已核对三个角色的签名、目录成员、新旧包及 15035 原版导入。F1 模型里的 F2 回调没有执行 F2 驱动。 |
| **[F2 签后独立回放（补录）](<avwifi-package/f2-signed-replay/report.json>)** · [复现说明](<avwifi-package/f2-signed-replay/README.md>) | 直接执行原增量 ZIP 中 F2 0.2.0.2 的 Thumb 代码；模拟 SD 总线上 **57/57** 个场景通过（15 个正例、42 个负例）。19 次 CMD53 中，发送 6 次成功、2 次按预期失败；接收 6 次成功、5 次按预期失败。已测 D0 退出与重入、释放后拒绝请求；未测物理热拔或传输中的移除竞态。 |
| **[F1/F2 签后联合回放（补录）](<avwifi-package/f1-f2-integration/report.json#L4961>)** · [复验入口](<avwifi-package/f1-f2-integration/run.py>) | 同一个原增量 ZIP 的两份 0.2.0.2 驱动都执行了：F1 发出的 21 个内部请求进入 F2 注册的回调，再由 F1 完成。5 个场景覆盖正常双向收发、发送短传输、接收遇设备移除、F2 释放后拒绝发送，以及父设备不匹配。正常收发预设了“已关联、已授权”，未测试关联、密钥交换、DHCP 或真实热点。F2 释放后拒绝新请求且未再访问总线，不代表卡的功能使能位已经清除。 |
| [F1 网络请求](<../build/windows-avwifi-15035-r6-delta/signed-replay/ndis-regression.json>) · [电源转换](<../build/windows-avwifi-15035-r6-delta/signed-replay/power-armnt.json>) · [SDIO 启动对照](<../build/windows-avwifi-15035-r6-delta/signed-replay/sdio-startup-armnt.json>) | 已有三份签后回执，已核对所执行的 SYS 与发布 ZIP 成员一致：109 次 OID 调用、108 次异步完成；模型中 D3 前后交换数据；三个模拟修订 11/14/15 新旧签名对照。未启动 Windows、未用真实无线电或热点。 |
| [签后扬声器 29 项](<../build/windows-avwifi-15035-r6-delta/signed-replay/speaker-armnt.json>) | 直接执行发布 ZIP 的签名 SYS；与链接产物的映射节一致。模拟时钟、DMA、编解码器和功放响应，用于检查启停、故障静音等。没有板上声压、左右接线或听感证据。 |
| [诊断 ZIP 回读](<../build/windows-avwifi-15035-r6-delta/diagnostics/tone-regression.json>) | 在主机执行包内程序的实际 ARM 音调函数：41 组接受、31 组拒绝，144 次调用，比较 35,124 个预期采样字节。没有启动 Windows 播放或 WLAN 会话。 |

维护者可在**主机工作区根目录**复核补录（平板无需运行）：

```sh
/usr/bin/python3 -B mocha-uefi/windows-desktop/avwifi-package/f2-signed-replay/replay.py --check
/usr/bin/python3 -B mocha-uefi/windows-desktop/avwifi-package/f1-f2-integration/run.py --check
```

原 ZIP 内 `drivers/f2/MochaSdio.sys` 的 SHA-256：`d9b4b170ddf1778ae52db381bf1279eb6967327abd88be5a095f08ddd87a852e`。F2 补录报告的 SHA-256：`dfa4381f282db7c53b5f3bfc760f885ab1f5d449cee32292cfa285af05e71b9c`。

本轮未使用旧虚拟机，未访问平板或 TF 卡，未修改系统信任。**真机 Wi-Fi 联通、睡醒恢复以及内置扬声器实际左右出声仍待按上表验收。**
