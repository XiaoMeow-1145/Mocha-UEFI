# Mocha ARM32 15035 触控检查

从触控 PE 启动后，等待驱动安装和 PnP 阶段结束。检查窗口会自动最大化，每秒更新。先在无人触碰时拍一张完整窗口，再点按并松开一次、拖动并松开一次，拍第二张。完全没有反应时，第一张照片就能显示故障停在哪一层。PE 将同一组计数及阶段日志保存在 RAM 盘，重启前可从控制台查看。桌面版的日志位于进程的临时目录。 [PE 自动启动](<../../windows-desktop/touch-pe/START.CMD>) · [检查窗口](<touch_check.c>)

| 窗口读数 | 如何判断 |
| --- | --- |
| Firmware、stage、rc | 固件报告的启动阶段和有符号结果。controller ready 表示启动探测完成。新固件同时显示协议、I²C 地址、RMI/mXT 探测结果与证据位，以及 EBS/VA 和 MMIO 映射位。旧固件回退到 16 字节 MTDG。Win32 错误 1314 或 1300 指向权限，203 指向变量缺失。 |
| EFI polls / new / errors | 新固件的只读 64 字节 MTSN 快照。polls 增长表示有读取者，new 增长表示固件产出新样本。手指未碰面板时可以一直是 0。Windows 检查程序读取 MTSN 或 MTDG，并单独查询 R6 的 MTIB 启动采样。查询结束后恢复此前的令牌权限。 |
| I2C boot、Before、After | R6 启动时选中一笔传输，显示阶段、启动 rc、七位地址、是否已入 FIFO、该笔结果和十六进制 flags。Before、After 各显示 P58（包状态）、F60（FIFO）、GPIO 和 IRQ 的完整 32 位值。SCL/SDA 是该次 GPIO 采样第 4、5 位。控制器准备失败时可只有 Before，未取到的行会写明 `no sample`。旧固件缺少该记录时显示 Win32 203，仍可看原来的阶段。 |
| PnP source / problem / HID started | Windows 的 ACPI 源设备、问题码以及已启动的该源 HID 子设备数。如果 ACPI 不存在，检查程序也识别开发用 ROOT 源设备。 |
| VHF D0 / reading、NT、gap | 驱动最近一次固件读状态和实测起始间隔。15035 常见空闲为 C00000A3。此前没有可用缓存时，正常零输入也会得到这个值。长期停在 reading 或 gap 异常增长有助于定位阻塞。 |
| MTCH、Samples、VHF | 驱动的只读 MHVS 快照给出最近有效来源、序号、坐标和 tip。valid 包含重复缓存，fresh 指序号或来源变化。Samples 计数描述解码后的按下和释放，VHF D/M/U/C 描述实际提交成功的按下、更新、释放和取消。sent/fail、NT、retry 帮助识别提交失败。驱动保有唯一的 MTCH 队列读取权。旧驱动会显示计数器不可用。 |
| Mocha raw HID、PT_TOUCH、Completed | 原始 HID 只统计从所选 Mocha 设备派生的匹配集合。tip/lift 是报告数，包括按住期间的重复 tip。指针还要求当前消息的 PT_TOUCH、IMDT_TOUCH、IMO_HARDWARE 和来源设备路径全部匹配。Completed 需要收到同一手势的完整序列，取消序列单独处理。 |
| Excluded、age | 给出注入、无法判定及其他来源的计数，以及两项后台采样自上一次完成后经过的界面刷新次数。任一诊断调用较慢时，另一项继续采样，窗口继续绘制。 |

模型可以通过 RMI4、VHF 和 Windows HID 的正常路径产出同一组消息。fixture 专用的 MTCH 源编号为 127，正式驱动拒绝它。Windows 允许具有 UIAccess 的应用生成带硬件来源标记的输入，因此桌面来源检查用来归属事件。确认实物手指响应需要在平板上复现手势，并把两张照片上的增量关联起来。 [驱动读状态](<../vhf/poll.c>) · [用户态来源判定](<events.h>) · [原始报告判定](<raw.c>)

## R6 实机拍屏

等待窗口出现 `Touch check R6` 和 `I2C boot`。若手指仍无反应，拍一张包含 Firmware、I2C boot、Before、After 到 PnP 的照片即可。若能操作，在窗口内点按松开，再拖动松开，记录 Completed taps 和 Completed drags 的增加量。 [R6 启动 WIM](<../../build/windows-touch-15035-0.2.1.0-r6/serviced/boot-r6.wim>) · [签名包与读回记录](<../../build/windows-touch-15035-0.2.1.0-r6/serviced/service.json>)

R6 WIM 的 SHA-256 为 `c40746ec7567dddfeafeddf2c19f0cf9356f38039b06323a79f709a49c1fdad4`。启动索引 1 内检查程序为 `ebcd830f033de37896300920e924ae2137cc6a1ed3e402dd058594b7537b0e77`。ARM 程序配合 WIM 的 Tahoma 字体检查了 768×1024、1536×2048 和 1280×1024 的完整 17 行、旧固件缺失记录、入队前失败及传输错误。表内的模拟器数值只用于检查解析和排版。 [ARM 窗口回放](<.build/r6/portrait-replay.json>)

## 启动程序和介质版本

- 上次发给平板测试的旧 PE，WIM SHA-256 为 `f6660a6bd94d043af05f8d562fd1fe42e9c05940441d48c503fddefb5380616e`。从 WIM 提取的检查程序为 `984dcf358d1f52cc17710af49a094c3107f48490c85071315c57b089d5cf81af`。这个程序在启动时读一次 MTDG，显示 Windows 数字化器信息及前台指针手势。驱动加载和 PnP 由启动脚本调用的阶段程序处理。 [旧 PE](<../../build/windows-touch-15035/serviced/boot.wim>)
- 0.2.1.0 的 R3 介质内启动程序为 `9c487cc20a9448f63e3212b4a4253091b88202acdf1f972f59016a1f41d5d664`。原生 Windows 15035 模型的无人触碰快照记录了 stage 17、rc 0、HID started 1、SM_DIGITIZER 0x81、读间隔 21 ms、0 次 F12 读取、0 个样本。该次受控运行在面板调度打开前结束。原生屏幕曾在重绘中途显示全空或只显示前三行。 [无人触碰快照](<../../build/touch-pe-acceptance.RUiJPPpb/native-0_u8jwcy/idle-first.json>) · [空白帧](<../../build/touch-pe-acceptance.RUiJPPpb/native-0_u8jwcy/progress-389.png>) · [前三行的帧](<../../build/touch-pe-acceptance.RUiJPPpb/native-0_u8jwcy/progress-422.png>)
- 另一次 R3 原生运行启用面板模型后，Windows 记录了 4 次点按和 4 次拖动。原始 HID 共 92 份，84 份 tip、8 份 lift，与 VHF 的 92 次成功提交相符。源编号 1、48 个新样本和 8 对边沿与模型的 F12 记录一致。注入、未知和其他来源均为 0。 [原生连续事件片段及索引](<../../build/touch-pe-acceptance.RUiJPPpb/native-88falhzw/windows-event-fragments/index.json>)
- R4 启动镜像 SHA-256 为 `4bdb604bb9d67300bebaa7dca8d97cb829fbc1360a03cd32c3d341b4a61e84b5`。从启动索引 1 提取的 ARMNT 窗口程序为 `be46dd3bf8d4edac601ed20ea5fb326dc7f6cd1031c9157674936ce37b7546ac`。它每秒合并两项后台诊断的更新，在复用的兼容位图上绘制整张画面，再一次复制更新区域。位图分配失败时回退到直接绘制。 [R4 启动镜像](<../../build/windows-touch-15035-0.2.1.0-r4/serviced/boot-r4.wim>) · [检查程序](<.build/candidate/TouchCheck.exe>) · [原版 PE 导出核对](<.build/candidate/TouchCheck.json>)

R4 在原版 Windows 15035 PE 的 S7040/F12 面板模型上通过。无人触碰时显示 stage 17、rc 0、HID started 1、轮询间隔 21 ms 和零个样本。开启面板模型后，48 次 F12 读取产生 48 个新样本、8 对按下和释放。VHF 成功提交 92 份，原始 HID 记录 84 份 tip 和 8 份 lift。窗口及 Windows 日志均记录了 4 次点按、4 次拖动，注入、未知和其他来源各为 0。空闲、刷新、接触、读取结束和手势完成五个时刻均能拍到完整 14 行。 [无人触碰照片](<../../build/touch-pe-acceptance.RUiJPPpb/native-3qm4jtu9/idle-first.png>) · [完成手势照片](<../../build/touch-pe-acceptance.RUiJPPpb/native-3qm4jtu9/completed.png>) · [Windows 原始事件片段索引](<../../build/touch-pe-acceptance.RUiJPPpb/native-3qm4jtu9/windows-event-fragments/index.json>) · [原生运行结果](<../../build/touch-pe-acceptance.RUiJPPpb/native-3qm4jtu9/result.json>)

## 构建和验证

在仓库根目录运行。构建工具从本地原版 15035 boot WIM 索引 2 核对 ARMNT 导出。目标指令测试使用本地 Unicorn、pefile 和 Pillow，从同一 WIM 提取字体做字形度量。

~~~sh
python3 touch/check/build.py --output-dir touch/check/.build/candidate
python3 touch/check/test.py
/usr/bin/python3 touch/check/tests/target_window.py --exe touch/check/.build/candidate/TouchCheck.exe \
    --json touch/check/.build/candidate/portrait-replay.json
~~~

ARM 窗口测试执行检查程序的入口、窗口回调和两项工作线程，在 Win32 API 边界提供设备和绘制结果。用 R4 启动索引 1 提取的程序与字体复测，以及用原版 Enterprise 15035 索引 1 的 5 个 DLL 重新链接，均得到同一个程序哈希。以 768×1024、1536×2048 和 1280×1024 三种屏幕测试 14 行信息、非零原点的局部重绘、位图分配失败后的恢复和输入来源归属。两个纵屏尺寸的诊断文字分别以 15 和 31 像素绘制，底端位于客户区 327 和 683 像素。每张图以一次 BitBlt 提交给前台。 [R4 镜像纵屏复核](<.build/candidate/r4-wim-portrait.json>) · [Enterprise 导入复核](<.build/desktop-15035/TouchCheck.json>) · [目标指令测试](<tests/target_window.py>) · [固件、PnP 和事件单测](<tests/test_diagnostics.c>)

可把无人触碰、刷新和完成手势的原生全屏截图传给下面的测试。它在预期的 14 个行框内分别检查文字颜色，报告每张图中缺失的行。测试读取帧缓冲内容，字段的值可从同次 Windows 运行的日志核对。 [原生截屏回归](<tests/native_photo.py>)

~~~sh
/usr/bin/python3 touch/check/tests/native_photo.py "$run_dir/idle-first.png" "$run_dir/idle-updated.png" "$run_dir/completed.png"
~~~
