# timer-halext-board：单核 RAM PE 候选，用 Tegra 计时器扩展代替通用计时器

**状态：【真机】2026-12-21 00:15 上板一次，判定通过：平板在没有 `GTDT` 的情况下进到 15035 PE 的 Mocha 菜单，`1 CPU cores` 报 1 个核并完成。** 结果见第 8 节。本次同意已用完；本目录的任何内容都不构成下一次上板的授权。

映像：`build/windows-triad-r7/ram-timer-halext-1/mocha-triad-timer-halext-1.img`，269,520,896 字节，SHA-256 `a0b5958580b4d3e3a1a34e3aa09261859625eb7d9304b271fd5d885c4b849ab4`。

背景：`../cpu-cntfrq-consumers/README.md`（副核 `CNTFRQ` 为 0，Windows 的通用计时器会因此蓝屏）和 `../qemu-halext-timer/README.md`（QEMU 里 15035 不用 `GTDT`、改用 `HalExtTegra2.dll` 可以启动）。这个候选回答下一个问题：**真实的 Tegra124 计时器能不能被这份扩展驱动。** 它只发布 CPU0，不启动任何副核。

## 0. 相对基线只改了两处

基线是 `../cpu-mp-field` 的映像 `07d8a7bb…8f5b`，【真机】12/05 和 12/07 两次 RAM 启动都进了 Windows 15035 PE（单核）。

| 改动 | 内容 |
|---|---|
| 固件：ACPI 发布器这一个目标文件 | 根表第 3 项由 `GTDT` 换成 `CSRT`（一个资源组：厂商 `NVDA`、设备 `0x000A`，5 个计时器描述符）。不再发布 `GTDT`。源码是固定的 `passive-acpi.c` 加 3 处文本替换，见 `receipt.json` 的 `firmware.publisher.edits` |
| 介质：256 MiB RAM 盘里的 `boot.wim` | 加文件 `\Windows\System32\HalExtTegra2.dll`（Surface RT 8.0 原件，`9235e4b3…cc7331`，一个字节没改）；`SYSTEM` 配置单元加一个键 `ControlSet001\Control\OSExtensionDatabase\VEN_NVDA&DEV_000A`，一个值 `HALExtension = HalExtTegra2.dll` |

没有改的：启动管理器、BCD、`boot.sdi`、PE 里其余 15,347 个文件、注册表其余 9,177 个键、设备树、U-Boot 其余 391 个链接输入、物理块写入/擦除桩（仍然返回 0）。固件没有新增任何寄存器访问、调用指令或副核代码。BCD 是基线原件，没有改任何签名或策略设置。

## 1. 离线检查（`build.py --verify`，回执 `receipt.json` `a4a0fbcf…`）

1. **基线可复现：** 先重做 12/07 那次的链接，原始二进制 `31461f9e…`、符号表、Android 头前后两段都和已发布的一致。
2. **只换了一个目标文件：** 候选链接的 392 个输入里只有发布器不同；符号表只多一个 `csrt_body`。
3. **回放链接后的发布器**（Unicorn，`replay.py`），基线和候选各跑一次并逐表比较：
   - 候选根表是 `FACP, APIC, CSRT, SSDT`，基线是 `FACP, APIC, GTDT, SSDT`；
   - `RSDP`、`FACP`、`APIC`（1 个 GICC）、`SSDT`、`DSDT`、停车页逐字节相同；`RSDT`/`XSDT` 只有第 3 项和校验和不同；
   - `CSRT` 共 120 字节，校验和正确，放在表页末尾原先没用到的位置；
   - `GTDT` 结构仍然被填写，但没有任何根表指向它。
4. **介质读回**（介质只生成一次，之后只读回）：盘上其它启动文件逐字节相同，分区表区域相同；两个 WIM 逐文件比较（属性、安全描述符、时间、内容哈希、硬链接组），只多 1 个文件、只变 1 个文件；注册表逐键逐值比较，只多 1 个键 1 个值。
5. `mp.linked_checks`：没有副核相关符号，启动链调用顺序和基线一致。

## 2. QEMU 交叉检查【QEMU，不是真机】

用 `../qemu-halext-timer/run.py --disk`，整盘当作 USB 盘启动。QEMU 固件不是这里的板级固件，只有 ACPI 的"有无 `GTDT`"和这里对应。每组运行 420 秒。

| 组 | 盘 | 固件 ACPI | 结果 | `result.json` |
|---|---|---|---|---|
| `board-media-csrt` | 本候选的盘 `40946db4…` | `CSRT`，无 `GTDT` | 进到 PE 的 Mocha 菜单；TMR1 从第 40 秒起在用（周期 15.6 ms，进入用户态后在周期和单次模式间切换） | `09ffe26a…` |
| `base-media-csrt` | 基线盘 `921cb428…` | `CSRT`，无 `GTDT` | 停在 Windows 徽标（没有扩展就没有时钟） | `bbf83a51…` |
| `base-media-ctl` | 基线盘 | 带 `GTDT` | 进到 PE 的 Mocha 菜单；Tegra 计时器没被用 | `8715bf83…` |

三组结束时 Tegra RTC 的闹钟和中断屏蔽寄存器（`0x7000e014`–`0x7000e02c`）都是 0：这次运行里 Windows 没有给 RTC 编程。

## 3. 和真实硬件的对照【离线】

| 项 | 扩展里写死的 | 本机源码里的 Tegra124 |
|---|---|---|
| 计时器基址 | `0x60005000` | `tegra124.dtsi` 第 241 行 `timer@60005000`，兼容串包含 `nvidia,tegra30-timer` |
| 计时器中断 | 32、33、73、74 | 同处：SPI 0、1、41、42，加 32 即 32、33、73、74 |
| TMR1/2/3/4 偏移 | `+0x00`、`+0x08`、`+0x50`、`+0x58` | 安卓内核 `arch/arm/mach-tegra/iomap.h` 第 211–224 行 |
| `PTV`/`PCR` 位 | 使能 31、周期 30；清中断 30 | 安卓内核 `wdt-recovery.c` 第 40–44 行 |
| 微秒计数器 | 读 `+0x10` | `TEGRA_TMRUS_BASE 0x60005010` |
| RTC | `0x7000e000`，中断 34 | `tegra124.dtsi` 第 601 行 `rtc@7000e000`，SPI 2 |

扩展自己不设置微秒计数器的分频（`+0x14`），依赖前级已经设好。U-Boot 的延时一直在用这个计数器，所以到 Windows 接手时它是在走的；数值是否正好 1 MHz 没有在真机上读过。

## 4. 这次上板会多出什么风险（相对基线）

- 固件侧没有新增硬件操作。新增的硬件写入都来自 Windows 里的扩展：TMR1 的 `PTV`/`PCR`，`0x6000504c` 写 0，可能还有 RTC 的闹钟和中断屏蔽寄存器（不写 RTC 的时间）。
- 最可能的失败方式是**停在 Windows 徽标**（计时器中断没有送到，或计数器不走）或蓝屏。两种都不写任何存储：长按电源关机，再正常开安卓做恢复检查。
- 证书早已过期（2012-12-19）。QEMU 里 15035 仍然加载；真机上如果被拒绝，表现也是停在徽标或蓝屏。
- 没有核对的：前级固件或别的部件是否占用 TMR1/TMR2；这些中断在真机的中断控制器里能不能被普通世界使用。

## 5. 判据（上板时用，现在不执行）

- **通过：** 进到 PE 的 Mocha 菜单，菜单能响应触摸键盘，`1 CPU cores` 报 1 个核并完成。
- **不通过：** 徽标停留超过 3 分钟、蓝屏、重启、黑屏。拍一张照片，长按电源。
- 通过只说明"Tegra124 上这份扩展能给 15035 提供时钟（单核）"。它不说明多核可行。

## 6. 打包和上板脚本

- `pack.py --publish` 于 2026-12-20 23:45 运行一次，随后 `pack.py --verify` 通过：重新构建并与回执比对，整份映像逐字节读回（前段、256 MiB 介质、后段），Android 头和设备树位置正确，哈希不在封存清单和已列出的旧映像里。
- `fieldboot.py --check` 通过（只查主机上的文件，不查询设备）。`--boot` **没有运行过**，只能在机主同意本次测试之后运行一次，并且要确认原 TF 卡已取出、fastboot 是关机后按组合键进入的。
- 多核没有验证。副核不会被这个全局计时器的初始化挡住，目前只有读 HAL 代码的依据。

## 7. 文件

| 文件 | SHA-256 前 16 位 |
|---|---|
| `build.py` | `c7e4b93f893e1930` |
| `replay.py` | `47ceaacfa816c8d0` |
| `pack.py` | `16d5c221f1b319b8` |
| `fieldboot.py` | `07b654fbf9ad343d` |
| `build/windows-triad-r7/ram-timer-halext-1/mocha-triad-timer-halext-1.img` | `a0b5958580b4d3e3` |
| `build/windows-triad-r7/ram-timer-halext-1/verification.json` | `81a49f0d1895f76a` |
| `receipt.json` | `a4a0fbcfd944097c` |
| `build/windows-triad-r7/timer-halext-board-1/firmware-prefix.bin` | `6931004157de0174` |
| `build/windows-triad-r7/timer-halext-board-1/firmware-suffix.bin` | `984fed659b775553` |
| `build/windows-triad-r7/media/pe1-tegratimer-1/mocha-triad-r7-tegratimer.gpt` | `40946db4ebdba0f6` |
| `build/windows-triad-r7/media/pe1-tegratimer-1/media.json` | `8e76ef104b49ead4` |

复验：`python3 -B triad-r7/timer-halext-board/build.py --verify`（约 40 秒，不联网，不碰设备）。

## 8. 真机结果（2026-12-21）

| 项 | 内容 |
|---|---|
| 同意 | 机主在对话里说"可以开始本次测试"，并确认"都已确认"（原 TF 卡已取出、关机后按组合键进入 fastboot、USB 已连接） |
| 上板前复验 | `pack.py --verify`、`fieldboot.py --check` 通过 |
| 发送 | 00:15，`fastboot boot` 一次：`Sending OKAY`、`Booting OKAY`。回执 `../2026-12-21T001519+0800-timer-halext-1-boot.json` |
| 屏幕 | 机主报告"进到菜单了"，随后一张照片：菜单接受了 `1` 加回车，报告 `active_logical=1`、`madt.gicc_count=1 enabled=1`、`cpu.scheduled_logical=1`、`probe.exit=0`、`[triad] native_exit=0`，然后回到菜单 |
| 转录 | `../2026-12-21-timer-halext-1-field.json`（照片不进项目，只记哈希） |
| 判定 | 按第 5 节：**通过** |
| 恢复检查 | 关机后正常开安卓，机主报告"能进桌面"。`../2026-12-21-timer-halext-1-recovery.json` |

**能说明的：** 真机上 15035 PE 不靠通用计时器也能启动并运行到用户态，触摸键盘可用，单核调度正常。

**【推断】** 时钟来自 Tegra 计时器和这份扩展。依据是 QEMU 的反向对照（没有 `GTDT` 也没有扩展时停在徽标）；真机上没有读计时器寄存器。

**不能说明的：** 多核；长时间的时钟精度；Windows 在真机上用的是哪一路计时器。
