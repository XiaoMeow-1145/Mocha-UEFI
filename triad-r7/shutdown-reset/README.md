# shutdown-reset：关机蓝屏的原因和修法方案

**状态：原因在 QEMU 里复现并用反向对照证实；修法已离线实现并链接（2026-12-21 18:54），主机检查和仿真通过。2026-12-21 19:06 经机主授权打包成启动镜像。19:14 上板一次：关机不再蓝屏，平板复位并进安卓【真机，机主口述】。**

## 1. 现象【真机】

2026-12-21，四核桌面固件（`3e8f5c7e…`）下从开始菜单关机，最后出现蓝屏 `KMODE EXCEPTION NOT HANDLED`（照片里没有参数）。机主说明 R6 单核固件下同样如此。记录：`../2026-12-21-ap-desk4-halext-1-field-shutdown.json`。

卡上的证据【主机只读】：没有崩溃转储（系统没有页面文件）；`SYSTEM` 配置单元是干净的（序号 7611/7611）；系统事件日志里 16:10:35 有关机请求（1074）、16:10:43 事件日志服务停止（6006）。蓝屏发生在关机流程的最后。

## 2. 原因

【离线，源码】系统接管后，固件的 `ResetSystem` 运行时服务是 U-Boot 的弱默认实现：直接返回（`build/u-boot-src/lib/efi_loader/efi_runtime.c` 第 444 行，注释写明这个占位实现不能复位系统）。两份桌面固件的符号表里 `efi_reset_system` 都是弱符号（`W`）。

【QEMU】`../qemu-halext-timer/shutdown_repro.py`（`96098f4e308ddd56`），同一份 15035 PE，脚本最后执行 `wpeutil shutdown`：

| 组 | 固件的 `ResetSystem` | 结果 | `result.json` |
|---|---|---|---|
| `shutdown-reset-stub` | 占位实现（QEMU 固件 `fw-ctl` 本来就是这样） | 蓝屏 `SYSTEM THREAD EXCEPTION NOT HANDLED`，一直停到超时（300 秒） | `b59c4c858b326830` |
| `shutdown-reset-gpio` | 真正断电：写这台机器的电源控制线（`fw-ctl-reset`，`df2231eed4fee17e`） | 第 148 秒机器干净地退出，没有蓝屏 | `8ac4f301fd4579fc` |

所以：`ResetSystem` 不生效时，15035 在关机的最后一步出错停机。

限制：
- QEMU 里的停止代码（`0x7E` 一类）和平板上的（`0x1E` 一类）不是同一个，都是内核里未处理的异常。平板上的蓝屏参数没有拿到，"平板上是同一个原因"是【推断】。
- 中间有一次无效的对照（用 `hvc` 做 PSCI 调用）：这台 QEMU 机器开了安全扩展，没有东西接这条指令，仍然蓝屏。它不说明任何问题，结果没有保留。

## 3. 修法【离线，已实现】

`reset.c`（`206c77e9efc8935d`）给固件一个真正的运行时 `ResetSystem`：

1. `efi_reset_system_init()`（启动阶段，由 `efi_init_obj_list` 调用）：把 PMC 的一段（`0x7000e400`，84 字节）登记到触控已有的运行时寄存器清单（`mocha_touch_add_mmio`），这样它进入交给 Windows 的内存映射，并在地址映射切换时被改成虚拟地址。不能用 U-Boot 通用的 `efi_add_runtime_mmio`：本固件自己的 `SetVirtualAddressMap` 遇到那张清单非空就拒绝工作。
2. `efi_reset_system()`（运行时代码段）：按安卓内核 `arch/arm/mach-tegra/common.c` 第 287–323 行，清掉 `PMC_SCRATCH0` 的启动模式位（第 31、30、1 位），再把 `PMC_CNTRL` 的第 4 位置 1。指针为空时直接返回（即原来的行为）。

`build.py`（`14558898be5e09b4`）：原样运行 `../cpu-ap-desk4/build.py`，只在它最后一次链接里多加 `reset.o`。回执 `receipt.json`（`b5874bc6d3f40d7a`），`--write` 后 `--verify` 通过。

| 项目 | 结果 |
|---|---|
| 链接 | 原始固件 1,295,704 字节（比四核桌面固件多 80 字节），SHA-256 `e3d8b60f719c865a00cd65d1b542267f5a761ad6b47d263710e52a752c426b33` |
| 与四核桌面固件的差别 | 链接输入只多 `reset.o`；符号只多 `mocha_reset_pmc`；`efi_reset_system` 和 `efi_reset_system_init` 由弱符号变成强符号 |
| 四核桌面固件原有检查 | 启动链、登记调用指令数、块设备写保护、28 次表发布重放、设备树：与其回执相同 |
| 复位函数 | 在运行时代码段内；14 条指令加一个字面量；没有调用，没有跳出自身 |
| 运行时重定位 | 88 项（原 87），需要修正的 81 项，上限 128 |
| 仿真（真实链接出的代码） | 登记 → 脱离启动服务 → 本固件的 `SetVirtualAddressMap` → 卸掉物理映像后从虚拟地址调用四种复位类型：每次都是读 `+0x50`、写回清位后的值、读 `+0`、写回置位后的值，除此之外只碰自身映像 |
| 仿真：映射里缺 PMC 页 | 指针变空，函数直接返回，不访问任何寄存器 |

行为和限制：
- **关机和重启都是整机复位**：平板会重新开机进安卓，再从安卓关机。真正的断电要通过电源芯片走 I2C，没有做。
- Windows 蓝屏后可能自动重启（进安卓），不再停在蓝屏画面上。
- 触控的清单是"全部成功或全部作废"：如果 Windows 交回的映射里没有 PMC 页，三个触控寄存器窗口也会一起作废（触控失灵）。交给 Windows 的内存映射里有这一页，触控的三页一直是这样被映射的，所以预期不会发生；真机未验证。
- 仿真用内存代替 PMC。"写这一位整机就复位"来自安卓内核源码和 U-Boot 自带的 Tegra 复位驱动，没有在平板的 Windows 下运行过。
- 不涉及前级固件，不改卡。卡上不需要任何改动。

## 4. 启动镜像【主机打包】

`build/windows-triad-r7/tf-ap-desk4-reset-1/mocha-tf-ap-desk4-reset-1.img`，1,327,104 字节，SHA-256 `b9475682318c882ca4dcb4841512e3fdff9eb3db9293cfee29e600695fce4cab`。`pack.py --publish` 一次，`--verify` 通过；`fieldboot.py --check` 通过（不查询任何设备）。打包说明 `verification.json`（`50c8c19dc466461d`）。不是封存镜像，也不是任何一份跑过的镜像。

## 5. 上板【真机】2026-12-21 19:14，一次

结果：`fastboot boot` 一次，`Sending OKAY`、`Booting OKAY`（`../2026-12-21T191459+0800-ap-desk4-reset-1-boot.json`）。机主原话："没蓝屏，进了安卓"（`../2026-12-21-ap-desk4-reset-1-field.json`）。关机判据通过。

随后机主对"触控正常、核心数还是 4 吗"回答"都正常"（`../2026-12-21-ap-desk4-reset-1-field-2.json`）。没有报告的：关机用了多久。没有照片；只关机一次；没有试"重启"。"复位来自新的 `ResetSystem`"是由结果变化推断的，板上没有记录那次寄存器写入。

当时的前提和判据：

前提：改过的 TF 卡在卡槽里；从关机状态按组合键进 fastboot。只执行一次 `fastboot boot`，不刷写。

判据：
- 通过：进桌面，触控正常，`%NUMBER_OF_PROCESSORS%` 为 4；开始菜单关机后**不出蓝屏**，平板自己重新开机并进安卓（这同时就是恢复检查）。
- 失败：关机时蓝屏；关机卡住超过 2 分钟；触控失灵。拍一张照片，长按电源，再正常开机进安卓；进不去就什么都不刷。

## 6. 文件

| 文件 | 说明 |
|---|---|
| `reset.c`、`build.py`、`receipt.json` | 修法的源码、构建检查脚本、回执 |
| `pack.py`、`fieldboot.py` | 打包脚本、上板脚本（由 `../cpu-ap-desk4/` 的同名脚本生成） |
| `build/windows-triad-r7/tf-ap-desk4-reset-1/` | 启动镜像、符号表、打包说明 |
| `build/windows-triad-r7/ap-desk4-reset-1/` | 链接输出：`firmware.bin`、`firmware.nm`、`board-touch.dtb` |
| `../qemu-halext-timer/shutdown_repro.py` | QEMU 复现和对照 |
| `../qemu-halext-timer/fw-ctl-reset/` | 带真正断电函数的 QEMU 固件 |
| `../qemu-halext-timer/runs/shutdown-reset-{stub,gpio}/` | 两组运行，含最后一帧画面 |
| `build/windows-triad-r7/card-desk4/after-desk4-{System,Application}.evtx` | 测试后从卡上只读复制的事件日志（仅本机） |
