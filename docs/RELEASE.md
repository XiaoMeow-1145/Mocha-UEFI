**这一版修好了“一开机就蓝屏”。** 用 v0.2.0、v0.2.1、v0.2.2 刷的卡都会这样，和内存卡的容量、牌子没有关系，也不是你刷错了。

蓝屏上写着 `SYSTEM_THREAD_EXCEPTION_NOT_HANDLED`，第一个参数是 `0xC0000094`。原因是本项目自己写的定时器程序 `mochatmr.dll` 少了一张表，Windows 内核开机自检时要查它。证据在 [timer-ext-2](https://github.com/XiaoMeow-1145/Mocha-UEFI/blob/main/triad-r7/timer-ext-2/README.md)。

## 我该下载哪个

| 你的情况 | 下载 |
| --- | --- |
| **卡已经刷好，一开机就蓝屏** | `mocha-bluescreen-patch.zip`。不用重刷，见下面 |
| 还没刷，电脑是 64 位 Windows 10（1703）或更新 | `mocha-flash-tool-windows.zip`，解压，双击“刷系统.exe” |
| 还没刷，电脑是 Ubuntu 24.04 之类的 Linux | `mocha-flash-tool-linux.zip`，解压，运行“刷系统” |

**旧工具做的“系统”文件夹不能再用**，请用新工具重新做。新工具认得出旧的，不会再写进卡里。

## 给已经刷好的卡打补丁

1. 平板完全关机，拔出卡，用读卡器插到电脑上。Windows 问要不要格式化，**一定点“取消”**。
2. 把 `mocha-bluescreen-patch.zip` 全部解压出来。
3. 双击“双击修复.cmd”，在弹出的窗口里点“是”，输入 `y` 再按回车。Linux 电脑看里面的“说明.txt”。
4. 看到“修好了”，安全弹出，再拔卡。

它只换掉卡上的 `Windows\System32\mochatmr.dll`，别的都不动。认不出的文件它不会碰。

## 停在 `Card did not respond to voltage select`

这是另一个问题，**这一版没有修**：固件叫了内存卡，卡没有回答，和容量也没有关系。先拔掉充电器和数据线，完全关机等 10 秒以上（不要用“重启”），把卡擦一下重新插紧，再按音量减和电源键进 fastboot。还是一样，就换一张卡试。

## 使用前请注意

- **修好的文件在电脑上用 Windows 自己的内核代码检查过，还没有在平板上开过机。** 请用一张空卡试。还是蓝屏的话，请拍下整个屏幕，发到 [Issues](https://github.com/XiaoMeow-1145/Mocha-UEFI/issues)。
- 压缩包里**没有 Windows**，要自己准备：ARM32 版，版本号 10.0.15035，企业版，英文，原版。选错了，工具会说哪里不对。一步一步的用法在[首页](https://github.com/XiaoMeow-1145/Mocha-UEFI#下载和使用)。
- 刷卡会清空整张卡，请先备份。只能刷到内存卡，不能刷到平板内部存储。
- 启动固件和 v0.2.2 一样，把处理器定在 1.02 GHz，没有过热保护。平板发烫就关机。
- 工具和补丁的 Windows 版只在虚拟磁盘上测过，没有数字签名，Windows 会提醒“未知发布者”。
- 这是半成品，后果自负。
