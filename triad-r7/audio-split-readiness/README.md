# 拆分版声卡驱动能否进入独立 RAM 听测？

**当前还不能安排听测。** 受测的拆分版驱动为 32,256 字节，SHA-256 以 `a535dab96280` 开头。它配套的 659 字节 DSDT 将声卡的时钟和复位控制器资源分为两段，留下 GPU 使用的六个寄存器。下面三组核对使用同一份驱动。现场仍只有驱动版本 `0.2.0.0`、问题码 0、板载播放端点为 `NOTPRESENT` 的记录。[完整回执](<receipt.json>) · [现场记录](<../2026-12-05-passive-cpu-mp-channel-history.json>) · [资源表配对](<../audio-car-split/table-pair.json>)

## Windows 实际返回了哪些格式结果

从 15035 镜像读取 Windows 系统库，将格式方法发出的请求交给各自驱动注册的 Wave 引脚 0 回调。在同样的七组输入下运行现场签名版和拆分版，共 14 次。现场版复现了 12 月 4 日照片里记录的两次查询。[格式回放](<pcm.py>) · [现场的格式答复](<../2026-12-04-passive-audio-host-path.json>)

| 查询 | 现场签名版 | 拆分版 |
| --- | --- | --- |
| 64 字节 PCM 能力头 | 回调返回 `STATUS_NO_MATCH`，Windows 报告不支持 | 回调返回 `STATUS_NOT_SUPPORTED`，Windows 继续查询范围的长度和内容。取回 96 字节、匹配三个格式 GUID 后报告支持 |
| 104 字节双声道、48 kHz、16 位 PCM | 支持 | 支持 |
| 44.1 或 96 kHz 的双声道 16 位 PCM、48 kHz 前置中央单声道 16 位 PCM、48 kHz 双声道 24 位 PCM、48 kHz 双声道 32 位浮点 | 五项均拒绝 | 五项均拒绝 |

这个改动使 Windows 能继续查找支持的格式。回放在格式方法返回时结束，尚无这份拆分版在平板上激活端点或打开播放流的记录。

## 播放故障和恢复

拆分版通过了 27 个播放中监视用例、8 个缓冲区归还用例和 2 个暂停后恢复用例。37 项结果均与前一份保留故障的连续时钟资源版相符。ARM 回放对拆分版的低段访问 792 次、高段访问 1,116 次。DMA 停转、错误速率或十种右功放健康故障会触发保护，两路模拟功放均进入停机状态。[故障回放](<guards.py>)

新增的恢复用例在暂停后恢复时丢失一次 DMA 周期通知。拆分版返回 `0xc0000186`，立即重试返回 `0xc0000185`。在 D3 归还缓冲区时，它释放了内存并保留故障。断电时的 STOP 和随后回到 D0 都保留故障。回到 D0 后，显式 STOP 才清除故障，同一条流随后可以重新分配缓冲区并 RUN。更早的对照驱动在 D3 归还缓冲区时就清除了故障。寄存器响应、时序、功放状态和内核服务由模型提供。

## 固件怎样交付两张板表

重新读取了 12 月 4 日菜单 9 照片对应的本地 RAM 镜像。整图及固件前缀摘要与现场档案一致，链接偏移处的 2,840 字节 ACPI 安装函数、611 字节 DSDT 模板和 133 字节 GPU 表均与对照相符。[现场照片转录](<../2026-12-04-passive-audio-host-path.json>)

把拆分后的扬声器 AML 放入这个固件的 DSDT 模板，再用原填表函数生成整页。先用旧声明复现档案中的七张 ACPI 表。在两个模拟页基址各重跑一次，沿页首的 RSDP 分别读取 32 位 RSDT 和 64 位 XSDT，再从 FADT 的两个指针读取 DSDT。两条路径均到达与驱动资源测试配对的 659 字节 DSDT，页内偏移均为 `0x2e0`。[板表生成与回读](<publisher.py>) · [两种布局的回执](<publisher.json>)

DSDT 增长 12 字节后，按 16 字节对齐的 GPU SSDT 从页内 `0x570` 移到 `0x580`，两张根表的第四项都指向新位置。GPU 表本身的 133 字节逐字节相同。若保留旧地址，指针会落入新 DSDT 的最后三个字节。把两个根指针故意改回旧值并重算校验和，回读仍能检出错误。单独改错 FADT 的 64 位 DSDT 指针也会被检出。

目标 ARM 对象使用原有板级编译命令。现场对照对象复现了归档链接输入记录的长度和 SHA-256，拆分对象把 623 字节 AML 复制到 DSDT、将表长写为 659，并把 GPU 复制到同一个新偏移。主机核实了写表代码和表内指针。平板上由 UEFI 发布配置表、Windows 接管并分配两段资源仍待实测。[ARM 对象检查](<publisher_object.py>)

## 签名包与上板条件

逐份核对 15035 桌面及两次现场 RAM 镜像后，三份镜像的驱动仓库都没有声明板载声卡型号的功能驱动。两份 RAM 另外附带的均为相同的原现场程序。音频端点、USB 音频和 HD Audio 的命中属于其他设备。[镜像型号与签名包清单](<../audio-store-match/README.md>)

从本地发行目录、已列出的 ZIP 和现场 RAM WIM 重新读取 11 份完整三件套，去重后有 4 套。本地构建树内额外发现的 15 个目录仅含部分文件。四套原 CAT 的主签名和各自具名的 INF、SYS 均通过校验，但没有一套包含拆分版驱动，四个 CAT 也都不覆盖这份 SYS。实际编译出的配套 DSDT 的 SHA-256 为 `75e2728bbcc02daf8019c5203f3eff4fb771ddddc5f224100f5a5e5c1f396ebd`。核对范围限于回执列出的本地副本。[发行包核对](<packages.py>) · [配套板表及回件检查](<../audio-car-split/README.md#L55>)

原 R6 发行工具的只读输入检查接受已批准的旧声卡程序（`23a7e2e2…`），用同一份 INF 换成拆分版（`a535dab9…`）时则拒绝。两者均为未签名的 ARM32 Thumb 程序，且均非回滚版；差异在于旧批准清单固定的 SYS 摘要，不是 INF、版本或架构。[批准检查](<../../windows-desktop/avwifi-package/r6-update/release.py#L98>) · [两项只读回归](<test_release_approval.py>)

对已有发行目录，原工具只复核旧包，不签新文件。新发行会生成新的签名密钥，签发函数只在当次进程中持有私钥，没有复用原密钥的输入。两次实际发行的公开证书也包含不同的公钥。因此重跑这套流程不能交付以原现场公钥签发的拆分版。这个结论限于已核对的工具和发行件，不排除其他已获现行策略信任的发行渠道；本轮未验证这样的渠道。[已有目录的处理](<../../windows-desktop/avwifi-package/r6-update/release.py#L297>) · [签发函数](<../../windows-desktop/avwifi-package/package.py#L45>)

这一版进入真机实验前仍需有现行策略能接受的修正包及匹配板表。届时在独立 RAM 中先核对实际加载身份、Windows 分配的两段资源，以及 `ACPI\MOCH0002\0` 拓扑下的播放端点是否为 `ACTIVE`。三项成立后，在同一个端点分别播放左右声道，由操作者拔下耳机确认机身相应一侧出声。开始设备操作前先通知操作者并等待配合。

在 Mocha 项目根目录运行以下命令，分别复验声卡驱动、固件板表和原发行批准。

~~~sh
/usr/bin/python3 -B -W error triad-r7/audio-split-readiness/check.py --verify
/usr/bin/python3 -B -W error triad-r7/audio-split-readiness/publisher.py --verify
/usr/bin/python3 -B -W error -m unittest discover -v -s triad-r7/audio-split-readiness -p test_release_approval.py
~~~

## 与 12 月 9 日固件链接配对

已用 12 月 9 日音频 RAM 启动的镜像核对固件前、后段及原链接符号。独立构建沿用这条链的 393 个链接输入，仅替换发布 DSDT 的 ARM 对象。候选与未签名的播放流修正版配对，驱动 SHA-256 为 `3fbe96d4821fc5982965ed855249ca78160c715e363c7783273e8e6fdd8e1bbf`。构建输出包括可供 RAM 镜像打包器使用的固件前段、后段和布局。[固件构建与回放](<link_firmware.py>) · [部件布局](<../../build/windows-triad-r7/audio-stream-close-firmware/layout.json>)

主机执行链接后的 ARM 指令，在交给 Windows 引导程序的入口读回 ACPI 页。RSDT 和 XSDT 均可到达与驱动审阅件逐字节相同的 659 字节 DSDT。GPU SSDT 位于页内 `0x580`，内容与现场固件对照一致。MADT 记录一个启用的 GICC。错芯片对照在分配页前返回 `0x80000003`。Windows 给声卡分配的资源、板载端点状态和左右声道实际播放仍待实测。[完整链接回执](<../../build/windows-triad-r7/audio-stream-close-firmware/verification.json>) · [配对驱动](<../audio-stream-close/README.md>)

在工程根目录，首次运行 `/usr/bin/python3 -B triad-r7/audio-split-readiness/link_firmware.py --build` 可生成五个固件交付文件。使用 `--verify` 可在新的临时目录重建并逐字节比对。追加 `--driver-build "$BUILD"` 可把原固件与候选固件实际发布的两张 DSDT 分别交给同一个修正版 ARMNT 驱动。`BUILD` 指向该驱动含 SYS、链接 MAP 和 ARM 布局的已验证构建目录。原声明使驱动在映射前返回 `0xc0000182`。拆分声明通过解析，驱动调用了 14 次映射。随后测试令同步事件创建失败，驱动释放了全部 14 段。[资源解析与清理回放](<../audio-car-split/map_replay.py#L326>)
