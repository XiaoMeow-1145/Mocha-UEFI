# 扬声器：归还播放缓冲区不等于复位故障

上一份未签名候选在模型里能发现 DMA 停转并关闭两侧功放，但应用归还缓冲区会清掉已经记录的故障。调用方没有发出显式 `STOP`，重新分配缓冲区后也能启动播放。新的 ARM32 构建修正了这条恢复路径。**它不是可装包，也没有板上声音结果。**

## 改了什么

[两处源码差异](<cleanup.patch>)：适配器不再把归还缓冲区转换成客户端的 `STOP`；板级释放仍然执行停机、排空回调和释放映射，清理失败则设置故障，清理成功不再消除已有故障。板状态改变时仍唤醒监视线程。由带电状态下成功完成的显式 `STOP` 恢复，同一板级实例的缓存释放、流析构或电源状态变化本身都不是复位。

[独立构建](<build.py#L49>)从早期受保护的 PCM 程序 `e8470763…` 对应的源码清单开始，在临时源码树中只改板级和适配器两个文件。新 [ARMNT 15035 构建记录](<../../build/windows-triad-r7/audio-buffer-latch-1/build.json>)中的 SYS SHA-256 是 `4079747d84cbb3e83b5322a14845c2f031ca5d65af8eb8be4164594be0ee3a35`；INF 和板结构布局保持不变。没有修改已上板 RAM 镜像。

## 离线验证

| 条件 | 旧构建 | 新构建 |
| --- | --- | --- |
| Windows 查询短 PCM、完整 48 kHz、完整 44.1 kHz | 接受、接受、拒绝 | 相同 |
| 健康启动后再注入停转或降速 | 停机，模型中两侧功放关闭 | 相同 |
| 停转后归还缓冲区或销毁流，再分配缓冲区 | 未显式 STOP 也能重新 RUN | 位置查询及 ACQUIRE、PAUSE、RUN 均报 `0xc0000185` |
| 主动播放时归还缓冲区，功放第一次关闭超时 | 隐含 STOP 超时，归还时再次清理成功；重新分配后 RUN 成功 | 归还时记录超时；重新分配后 RUN 仍报 `0xc0000185` |
| 带电状态下显式 STOP 且清理成功，然后 RUN | 能运行 | 能运行 |

[格式与运行监视回执](<comparison.json>)和[生命周期回放](<lifecycle.py>)使用相同的两份 SYS 和各自的链接映射。[16 个生命周期用例](<lifecycle.json#L510>)包括 D0 和 D3 下的缓冲区归还与流析构、活动流归还时的关闭失败，以及断电时发出 STOP。已有排队回调时，驱动先移除并排空回调，再释放 MDL 和公共缓冲区；保留故障并不会留下缓冲区不释放。

只注入一次功放关闭超时（`0xc00000b5`）时，[旧候选的两次清理](<lifecycle.json#L163>)掩盖了第一次失败；[新候选的单次清理](<lifecycle.json#L412>)保留故障。目标桌面 WIM 的板级音频类驱动、内核和 HAL 提供了两份 SYS 直接导入的全部 45 个符号；这只是静态匹配，不代表 Windows 已加载驱动。

从 Mocha 项目根目录复核（主机离线，不连平板）：

```sh
/usr/bin/python3 -B triad-r7/audio-buffer-latch/compare_links.py --verify
/usr/bin/python3 -B triad-r7/audio-buffer-latch/lifecycle.py --verify
/usr/bin/python3 -B triad-r7/audio-buffer-latch/released_links.py --verify
```

## 距离听测还缺什么

上述 Windows 格式方法和驱动入口执行 ARM 指令；外设寄存器、DMA 进度、功放、时钟和内核服务由模型提供。回放没有验证真实板卡的电气时序，也没有建立 Windows ACTIVE 端点。

[逐包比对](<released-links.json#L8>)复核了现有 11 份音频副本，去重后是 4 个签名发布包。每个 CAT 主签名及其原配 INF、SYS 成员摘要均通过；4 个签名 SYS 均不是本次修复程序，4 个 CAT 也都不覆盖新 SYS。范围仅限已核对的副本，不推断其他发布渠道。

后续只考虑由现有信任策略接受的修正发布包。在独立 RAM 中先核对实际加载程序和板载设备归属，再验证同一 ACTIVE 端点在拔下耳机时能从机身左右两侧分别发声。[现场证据与三项目标](<../PASSIVE-FIELD.md#L15>)。

## 收到签名修正版时怎样核对

从 Mocha 项目根目录运行以下命令。第一条复验现有对照；第二条只读检查发布方提供的目录，目录内只应有最终的 CAT、INF、SYS 三个文件。

```sh
/usr/bin/python3 -B triad-r7/audio-buffer-latch/test_return_intake.py -v
/usr/bin/python3 -B triad-r7/audio-buffer-latch/return_intake.py /path/to/signed-audio-return
```

[回件检查器](<return_intake.py#L51>)将 SYS 与已通过生命周期测试的 `4079747d…` 比对，只允许签名封装带来的差异。它还要求原现场 INF、已固定的现场发布者、CAT 主签名及具名 INF/SYS 成员、SYS 内嵌签名全部通过。回件不能指定参考程序或信任证书。

退出码 `2` 表示未通过：完整回件可查看 `failed_checks`，输入无法解析时查看 `reason`。例如现存 0.1.0.0 发布目录的 CAT 有效并覆盖原配文件，但程序、INF 和发布者均不符，所以返回 `2`。[五项回归测试](<test_return_intake.py>)还验证：现场原包通过离线签名检查但不含修复，未签名的新 SYS 匹配修复却不能通过签名检查。

退出码 `0` 只表示主机预检通过。它不证明 15035 会加载该驱动，不更新现场菜单的文件摘要，也不证明端点 ACTIVE 或左右扬声器出声。
