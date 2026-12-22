# R7 桌面固件第 4 版（2026-12-22 快照）

这次更新加入了 Windows ARM32 15035 桌面在小米平板 1（Mocha，Tegra K1）上启动所用的 U-Boot/UEFI 固件构建链的文本源码。

## 第 4 版固件包含什么

| 内容 | 位置 |
|---|---|
| 四核：Windows 识别并使用 4 个核心 | `triad-r7/cpu-ap-desk4`、`triad-r7/cpu-ap-win4`、`triad-r7/cpu-ap-launch`、`triad-r7/cpu-hal-mailbox`、`triad-r7/cpu-witness-gate` |
| 关机不再蓝屏（改为复位） | `triad-r7/shutdown-reset` |
| 内存 1.77 GB → 1.94 GB | `triad-r7/mem-top`、`triad-r7/mem-top-2` |
| CPU 696 MHz → 1.02 GHz | `triad-r7/cpu-freq-1020`、`triad-r7/cpu-freq-1020-2` |
| 固件主体、ACPI 表、打包脚本 | 仓库根目录、`windows-desktop/`、`desktop-boot/`、`patches/` |
| 电脑端的临时启动器 | `launcher/` |

声卡驱动（`MochaAud`，WaveRT，RT5671 + 两个 TFA9890）不在固件里，而在 Windows 里。它的各级补丁和检查脚本在 `triad-r7/audio-*`。**声音目前能出但带明显杂音，没有修好。**

## 真机状态（机主报告）

- 能进桌面；任务管理器显示 4 个核心、1.94 GB、1.02 GHz。
- 关机会复位回安卓。
- 触摸可用。Wi-Fi、GPU 未完成。

## 这份快照不包含的

- 任何二进制：固件镜像、驱动、Windows 文件、工具链、QEMU。
- 各模块的 `receipt.json` 等 JSON 回执，以及真机测试记录。因此各脚本的 `--verify` 在这份快照里不能直接通过。
- 签名用的证书和私钥。
- 参考用的上游内核源码副本。

## 占位符

- `YOUR_SERIAL`：设备的 fastboot 序列号。原脚本里写死了作者设备的序列号，这里统一换成了占位符；改了这一处之后，其它脚本里记录的 `fieldboot.py` 哈希不再匹配。
- `<workspace>`、`<home>`：作者本机的路径。

## 注意

这些脚本是为一台特定的设备写的实验记录，很多检查绑定了具体的镜像哈希和设备状态。**不要直接拿去对别的设备执行。** 对平板只做过 `fastboot boot` 临时启动，没有刷写分区。
