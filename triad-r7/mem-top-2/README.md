# 找回顶部内存，第 2 版：修正"只剩一颗核心"（2026-12-22）

状态：**已上板一次：4 颗核心且内存 1.94 GB（机主读数）。这是目前的桌面固件基线。**

## 第 1 版错在哪里【真机，录像取证】

`../mem-top` 在 EFI 初始化时就把 `[0xf1f00000, 0xfd300000)` 释放了，早于发布器申请副核停车页。EFI 从高地址往下分配，
停车页落在 `0xfd2f0000`，而启动代码只接受低于 `MAL_PAGE_HIGH = 0xf1f00000` 的页（`../cpu-ap-launch/ap-launch.c`），
三颗副核全部 `launch=2`（未准备、未上电），Windows 只有 1 颗核心。记录：`../2026-12-22-ap-desk4-memtop-1-field-4.json`。

主机没查出来的原因：仿真截住了 `lmb_free`，从没有在"真的释放之后"运行发布器。

## 这一版的做法

`memtop.c` 的范围计算、逐页测试、释放本身都没变，只改了**什么时候做**：
经 `ld --wrap=efi_set_watchdog`，在第一次调用 `efi_set_watchdog()` 时做一次。那次调用来自 `do_bootefi_exec()`，
紧挨在 `efi_start_image` 之前。此时固件自己的分配（停车页、ACPI 表、引导程序镜像）都已完成，位置与跑出四核的 `b9475682…` 镜像相同。
之后的调用（启动服务、ExitBootServices）不再测试也不再释放。

## 主机校验【离线】

`build.py --write`、`build.py --verify` 通过；链接 `adb7001999aede68abf032d53ab843b31b8bf06e9f867648e6b132d6da82316c`。输出 `build/windows-triad-r7/ap-desk4-memtop-2/`。

- 桌面四核版和关机修复版的全部检查在本次链接上结果不变（含启动器调用序列、发布器回放 27 个场景、复位仿真）。
- 新增：释放函数只被看门狗包装调用；包装的调用者是 `do_bootefi_exec`、`efi_exit_boot_services`、`efi_set_watchdog_timer`，
  不含 `efi_init_obj_list`、`winprobe_install_acpi`、`start_windows`；这三者及主循环包装都够不到本文件的任何函数；
  `do_bootefi_exec` 里看门狗调用排在 `efi_start_image` 之前。
- 仿真 6 种情形结果与第 1 版相同（释放 180 MiB / 坏页不释放 / 布局不符不动 / 分配器拒绝），并且每种都调用两次：第二次不测试、不释放。

## 没有验证的

- **主机上没有运行 EFI 分配器。**"停车页仍低于 `0xf1f00000`"是由先后顺序推出的，要靠真机上的 `WINPROBE` 几行和核心数来确认。
- 释放时引导程序镜像已经装入，在旧的内存顶以下；Windows 是否仍显示 1.94 GB 未验证。
- 第 1 版的其余限制照旧（那段内存长时间使用是否稳定等）。

## 镜像【离线】

`build/windows-triad-r7/tf-ap-desk4-memtop-2/mocha-tf-ap-desk4-memtop-2.img`，1,329,152 字节，
SHA-256 `97b78adf3cf5690f27a2fdf14946046edd8dce244b569b6cd69e45cdb9ea2767`。只用于 `fastboot boot` 临时启动，不刷写。卡不需要改动。
`pack.py --publish`、`pack.py --verify`、`fieldboot.py --check` 通过（未查询设备）。不是封存镜像，也不是此前任何镜像（含第 1 版及建在它上面的两个）。

## 上板结果【真机】2026-12-22 01:04 启动

机主读数：**4 颗核心，内存 1.94 GB**（同一次启动；冷启动进入）。口头报告两个数字，无照片，白字未录。
记录 `../2026-12-22-ap-desk4-memtop-2-field.json`。触摸、关机表现、长时间稳定性尚未报告。

## 上板判据

`WINPROBE CPU1..3` 三行为 `launch=1`，`GICC0` 到 `GICC3` 四行，`mailbox` 地址低于 `f1f00000`；
Windows 显示 4 颗核心**并且**内存约 1.94 GB。两项都要亲眼看到数字。

## 文件

| 文件 | SHA-256 |
|---|---|
| `memtop.c` | `8239df96b8efa38104c23607a69ed3da32a32bb1d1506fba9800742254c3c48d` |
| `build.py` | `8364a1a88c382321d74653a992104bc4136c7789a54e506cdf5168478396325a` |
| `receipt.json` | `9ce23f3ae9ecee940f8b1cca099b688301810af9bb47691d658efabff535d3aa` |
| `pack.py` | `145835ee9a6113fc2ecc01fa039ef10ccf6b46ac4b6ad09d132b7474f4b8ff1f` |
| `fieldboot.py` | `5ddbe65e28aac9687191f7c0f6a0d218b76b008ab098220588755619bf761b20` |
