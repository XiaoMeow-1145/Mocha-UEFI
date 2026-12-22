# PSCI 形式调用的探测（不上电）：构建与离线校验

**状态：** 【离线】2026-12-19 实现。`build.py --write` 写出回执，`--verify` 独立复跑，与回执逐字节一致（§6）。
- 2026-12-19 机主同意打包，已在主机上打包（§8）。**没有上过板。**
- 上板要机主为这次测试单独说"可以开始本次测试"。
- 【真机】2026-12-19 18:37 上板一次（回执 `../2026-12-19T183707+0800-ap-psciprobe-1-boot.json`，现场记录 `../2026-12-19-ap-psciprobe-1-field.json` `81ff8f30…`）：判读 **INVALID，调用没走到**。屏幕停在 `WINPROBE unsupported GICv2 or architected timers in FDT` / `Diagnostic stopped at SDMMC3 ACPI EFI=80000003`，没有记录行；触摸行为 `MTCH platform unavailable (stage=5 errno=-34)`。【离线，按源码顺序】这一步先于 `mab_smc()` 失败，所以调用没有发出，没有核上电。对调用本身没有测到任何东西。
- 【真机】2026-12-19 18:48 冷启动后重测（回执 `../2026-12-19T184821+0800-ap-psciprobe-1-boot.json` `aa8c6f0c…`，现场记录 `../2026-12-19b-ap-psciprobe-1-field.json` `154fc453…`，抄录 `field-2026-12-19b-transcription.txt` `b425c89b…`）：判读 **MEASURED，测到：r0 = 0（只记录）**。四个校验和都对得上。
  - `iram steps=4 bad=0 later=0`，`entry=dc8bb800`，`tramp=cc3d7cb0`；
  - `calls=1 fn=84000003 a1=0 a2=40000000 cpsr=600000d3`；
  - 返回 `r0=00000000 r1=00000000 r2=40000000`（r1、r2 与发送时相同）；
  - CPU1–3 槽位全 0：没有核跑过跳板；CPU1 `launch=4`，CPU2/3 `launch=2`，没有上电，没有 SGI；
  - 27 个值与 12/13 逐行相同（`sum=b19040f1`）；触摸行恢复为 `MTCH reader ready`，GIC 行正常。
  - 只记录数值，不解释含义。

## 0. 这是什么

**为什么做：** `../cpu-ap-psci01` 会给 CPU1 上电，而且不看 r0。在那之前，先用一次**不上电**的探测，看清前级固件对 Android 那种调用的回应。做法和 12/13 那几次登记调用探测一样，但调用形式换了：

| | 12/13 的探测（`../cpu-ap-smcarg`、`../cpu-ap-smcpub`） | 本探测 |
|---|---|---|
| r0 | `0x82000001` | `0x84000003`：板上设备树的 `cpu_on` |
| r1 | 入口地址 | `0`：目标 |
| r2 | `0` | `0x40000000`：入口 |
| r3–r7 | 未设置或 0 | 0 |
| IRAM | 原内容，或停驻桩 | iram1 的 256 字节跳板 |
| 上电 | 无 | 无 |

依据：`../cpu-android-smp` §2【离线】。板上 Android 内核开机时只发一次 `(0x84000003, 0, 0x40000000, 0)`，不检查返回值。

**镜像怎么改：** 以 `../cpu-ap-psci01` 为底，在暂存副本上做精确替换，只改两处。

- **`mab_smc()` 的最后一句：** `return bad ? 1 : 0;` 改成 `return 1;`，注释也相应更新。
  - 函数永远返回 1，启动流程把 CPU1 记为 `SMC_REFUSED`（`launch=4`）。
  - 不写 PMC，不发 SGI，什么核都不上电。
  - 这一句之前的流程都不变：
    1. 读 IRAM 原内容并记下校验和；
    2. 写入跳板并读回核对；
    3. 发一次调用；
    4. 调用后再核对 IRAM；
    5. 记录全部写进 `mocha_ap_iram[16]`。
- **观察器（iram1 的 `observe.h`）：** 只换标题和尾行，照片上能一眼认出是探测版：
  - `Mocha R7 | PSCI call probe, nothing powered, then board facts (read only)`
  - `Mocha R7 | PSCI probe done | Windows will not start | hold power to turn off`
  - 记录 7 行、CPU1–3 的 IRAM 槽位 3 行、27 个值，都与 iram1 相同。

**槽位可以当见证。** 跳板只要被任何核执行过，就会在该核的槽位写下标记 `TRM1`（`314d5254`）。所以，如果前级固件在这次调用里自己启动了某个核，照片上能看出来。

## 1. 对象级差别（回执 `object_comparison`）

**与 `../cpu-ap-psci01` 的链接相比：**
- `ap-publisher.o` 只有 `.text.mab_smc` 不同；
- 启动器对象只有 `.text.mocha_show_ap_facts`（观察器）不同；
- `facts.o`、`ap-early.o` 逐字节相同。

**与 12:18 上板的门控镜像相比：** 差别和 iram1 一样，是 `mab_smc`、内联 `mar_cores` 的那个函数、记录区、跳板常量和观察器。

构建时依次复现 cpu-ap-board、cpu-ap-field、cpu-ap-psci01 三份回执，任何一份复现不了就停。

## 2. 回放（`replay.py`）

`replay.py` 由 `../cpu-ap-psci01/replay.py` 复制后修改：删 114 行，加 91 行。

- **调用模型不变：** r0–r7 必须是 `(0x84000003, 0, 0x40000000, 0, 0, 0, 0, 0)`。
- **新增场景设置 `self_start`：** 模拟"调用本身就让某个核从这个地址起跑"。
- **判读改为 MEASURED 或 INVALID。**
- **每次安装都检查：** 没有 PMC 写、没有 SGI、CPU1 停在 `SMC_REFUSED`、CPU2 和 CPU3 不配置。

**19 个场景的结果：** 10 个来自 cpu-ap-board 的基础场景，9 个附加场景。
- 9 个 MEASURED：
  - r0=0 有 5 个；
  - r0=`ffffffe8` 有 2 个；
  - 其他 r0 有 2 个。
- 1 个"调用自己启动了 CPU1"：判为停止路线。
- 其余为 INVALID，分三类：
  - 调用没走到（5 个）；
  - 读回不一致，没有调用；
  - 判据不满足：IRAM 在调用中变化、CPU1 分区本来就开着、CPU2 分区本来就开着。
- **所有场景都没有 PMC 写，也没有 SGI。**

照片判读自检共 16 例；记录行的单字符抄错或缺行，共 3825 处，全部被拒。

## 3. 屏幕（回放得到的样子；数值是合成的，不是预测）

```
Mocha R7 | PSCI call probe, nothing powered, then board facts (read only)
iram steps=00000004 before=… w0=… w1=…
iram bad=00000000 tramp=… later=00000000 entry=…800 sum=…
smc calls=00000001 fn=84000003 a1=00000000 a2=40000000 cpsr=…
smc out r0=… r1=… r2=… sum=…
entry1 mark=00000000 mpidr=00000000 cpsr=00000000 sctlr=00000000
entry2 mark=00000000 …
entry3 mark=00000000 … sum=…
reading 21 registers and 6 CPU values
…（27 个值）
Mocha R7 | PSCI probe done | Windows will not start | hold power to turn off
```

WINPROBE 块里的 CPU 行应当是 `CPU1 launch=4 gate=255`，CPU2 和 CPU3 是 `launch=2 gate=255`；GICC 只有 GICC0。

## 4. 判读（上板前定好，之后不改）

```bash
python3 -B "triad-r7/cpu-ap-psciprobe/replay.py" --judge 抄录文件
```

**MEASURED 要求 8 条全部满足：**
1. 记录行都能读出，各行的 `sum` 对得上；
2. `iram steps=4 bad=0 later=0`，`tramp` 等于按 `entry` 算出的设计校验和，`entry` 是某页 + `0x800`；
3. `calls=1 fn=84000003 a1=0 a2=40000000`；
4. CPU1–3 三个槽位全为 0，说明没有任何核执行过跳板；
5. CPU 行：CPU1 是 `launch=4 gate=255`，CPU2 和 CPU3 是 `launch=2 gate=255`；
6. GICC 只有 GICC0，排在 CPU 行之后，`mpidr=0`，并且 GICC0 的 mailbox + `0x800` = `entry`；
7. 27 个值能读出、校验和正确，PMC 显示 CPU1–3 分区都关着；
8. 尾行可见。

**结论行（r0 只按数值归类，不解释含义）：**

| 情况 | 结论行 |
|---|---|
| MEASURED，r0 = 0 | 测到：r0 = 0（只记录） |
| MEASURED，r0 = `ffffffe8` | 测到：r0 = `ffffffe8`，与 12/13 的 `0x82000001` 调用相同（只记录） |
| MEASURED，r0 为其他值 | 测到：其他 r0（只记录） |
| 任一槽位有内容 | **有核在没有上电请求时跑了跳板：停止这条路线** |
| 记录为空 | 调用没走到 |
| 读回不一致 | 没发调用 |
| `later` ≠ 0 | IRAM 在调用中变化（记录） |
| 其他不满足判据的情况 | 未测到，见失败项 |

另外只记录、不下结论的项：r1、r2 是否原样返回，CPSR 的模式与屏蔽位。

## 5. 限制（回执 `limits`）

- **只做了主机上的检查：** 链接、对象、符号比对和 Unicorn 回放。没有打包，没有上板。
- **探测不给任何核上电，也不发 SGI。** 每个场景都核对过；凡是返回值不是 1 的变异，都被拒绝。
- **IRAM 里放的东西和 Android 不同。** Android 放的是内核自己的复位处理代码，这里放的是 iram1 的跳板。跳板会一直留在 IRAM，直到关机。
- **调用之后的路径没有建模。** 如果调用本身启动了某个核，判读会通过槽位发现它；但那个核执行完跳板以后做什么，只按 `../cpu-ap-launch` 的 AP 模型模拟。
- **调用不返回时：** 后面的代码都不会执行，屏幕会停在观察器之前。这属于停止条件。
- **其余部分的限制同 psci01、iram1。**

## 6. 离线校验

```bash
python3 -B "triad-r7/cpu-ap-psciprobe/build.py" --verify
```

`--write` 用时约 14 分钟；`--verify` 独立复跑的结果见下（与回执逐字节一致才会打印）：
```
OK: 10+9 publisher scenarios, 60 observer runs, 41 mutations rejected; raw 814259aabd0bdc29
```

| 文件 | SHA-256 |
|---|---|
| `build.py` | `463a7533991db17280987f066b4f10deec9171bab7e365258e0a3197e912af0e` |
| `replay.py` | `6c3b26015e3031e54fe95659d42fb94bfe1d513da403836ff6f31da10db72f3d` |
| `receipt.json` | `76c176062f5c6f7ac322ed84b37076c58cfcb9d7acb66a8775c9346e951f9962` |

- 链接后的 firmware.bin：`814259aabd0bdc29e505c9f15ae81d5d7f67f55ce39429476397cffc973de3af`

**变异：**
- 来自 cpu-ap-field 的 13 个；
- 沿用 psci01 的 24 个：psci01 共 27 个，去掉 3 个，因为探测版不写 PMC、返回语句也改了；
- 新增 4 个：
  - 返回 0；
  - 返回 r0；
  - 跳板完好时返回 0，也就是 psci01 镜像本身；
  - 观察器标题换回 CPU1 测试的。

## 7. 没做的事

- 没有碰平板。
- 其他模块的文件和回执都没有改动。
- 没有分析前级固件内部，也没有解释任何返回值。

## 8. 打包与上板脚本（【离线】2026-12-19）

打包配方和 iram1、smcpub 相同：同一个 256 MiB RAM 盘、同一个源镜像、同一个 Android 头，物理块的写和擦除都返回 0。

| 文件 | SHA-256 |
|---|---|
| `build/windows-triad-r7/ram-ap-psciprobe-1/mocha-triad-ap-psciprobe-1.img`（269524992 字节） | `812bb65471f01b38ac87cf4fdb893891e5ee3b8fbae0f50bf58996b5508eeca4` |
| 同目录 `verification.json` | `6d1f7b992b800c91242c4be6cfb8d22942eb728745b950401a71498bfeab2efb` |
| 同目录 `firmware.nm` | `75d7f71fa202defed84f22553865ae61a67fa520195ca8352ec9e34191e71113` |
| `pack.py` | `bd876832c4fcacbcccfde92a445151827f4d32ceb7637e2f42dc081448c839ff` |
| `replay.json`（从打包字节重跑的观察器回放） | `4b7bf472a1914ffa8f672a0ea3e0a24e97524ce03e71d87b6008ed7ebb464bda` |
| `fieldboot.py` | `8ce60327f39015c821ba6015f07237fcf5f9d587c6886f16136c5e3326348a13` |

**`pack.py --publish` 的检查：**
- 不带变异重跑 `build.py`，结果与回执一致；
- 镜像逐字节读回，整张 GPT 与源镜像相同；
- 打包字节里 RAM 盘前后的代码和数据与链接一致；
- 记录区处在初始值，跳板常量正确；
- 用打包字节重跑观察器回放，结果与回执一致；
- 镜像哈希不是 EXPERIMENT-HOLDS 里的两个封存镜像，也不是 12/13 跑过的四个镜像或 iram1 镜像。

**`pack.py --verify`：** 在临时目录完整重建，与发布的每个字节和 `replay.json` 比对。2026-12-19 结果：`PASS mocha-triad-ap-psciprobe-1.img: 269524992 bytes, SHA-256 812bb654…`（rc 0），发布的文件和 `replay.json` 都与重建一致。

**上板（`fieldboot.py`）：**
- `--check`：只在主机上核对，不碰任何设备。2026-12-19 运行结果：`host check OK … sha256 812bb654…`，`no device was queried`。
- `--boot --tf-removed`：**只能在机主为这次测试说"可以开始本次测试"之后运行。**
  - 设备步骤同 smcpub、iram1：
    1. 确认只有一台 fastboot 设备，序列号是 YOUR_SERIAL；
    2. 核对产品名、bootloader 版本和下载上限；
    3. 发送前再核一次镜像哈希和序列号；
    4. 执行一次 `fastboot -s YOUR_SERIAL boot`，不重试，不刷写。
  - 没有前置条件，因为这个镜像不给任何核上电。

**上板时：**
- 屏幕最后停在 `Mocha R7 | PSCI probe done | Windows will not start | hold power to turn off`。拍一张照片，然后长按电源关机。
- 停止条件：同一行停住超过 30 秒还没出现尾行、出现异常、重启或花屏。出现任何一种，都是拍一张照片后长按电源。
- 判读用 `replay.py --judge`，判读表见 §4。

## 9. 18:37 那次失败的离线排查（【离线】2026-12-19）

**设备树本身没问题。**
- 镜像里附带的设备树就是固定的 `passive-board/board-touch.dtb`，哈希 `319a5698…`。`build.py` 会核对这个哈希，12/13 上板的六个镜像用的也是这份字节。
- 板上 U-Boot 的配置是 `CONFIG_OF_SEPARATE=y`，没有用 live tree。它读的就是这份附带的树，不用前级传来的树。
- 用 `dtc` 解出这份树，逐条对照 `winacpi_read_resources()` 的条件，全部满足：
  - 根节点含 `xiaomi,mocha`；
  - 只有一个 `arm,cortex-a15-gic`，reg 的前两项是 `0x50041000` 和 `0x50042000`；
  - `arm,armv7-timer` 的 `interrupt-parent` 指向 GIC，phandle 是 2；
  - 4 个 PPI 依次是 13/14/11/10，标志都是 `0xf08`，即低电平触发。
- 板级代码（触摸、ACPI、AP 启动）里没有任何写设备树的调用。

**所以失败发生在运行时。** 同一份树、同样的代码，这次读出的结果和 12/13 不同。原因【未知】，离线没法确定。

**这次启动和以前不同的地方：**
- 【真机】触摸在 PMIC 步骤报 `-ERANGE`：LDO3 已经开着，电压却不是 3.3 V。12/13 的六次上板都是 `MTCH reader ready`，说明这次上一级留下的电源状态和以前不同。
- 【真机】这次是在 Android 运行时，用 `adb reboot bootloader` 进的 fastboot。机主 12/19 在对话中说明：12/13 那几次都是关机后按组合键进的 fastboot（回执里没有记录这一项）。这是两类启动之间唯一已知的操作差别。

**【推断，未验证】** 刚跑过 Android 的状态可能留下了什么，比如某个还在工作的硬件写坏了 U-Boot 重定位后的那份树副本。离线判断不了是不是这样。

**下一步的建议：** 镜像不用改。下一次上板改成冷启动进 fastboot：先长按电源完全关机，再按组合键开机进 fastboot。如果冷启动后触摸行恢复成 `MTCH reader ready`、GIC 那一行也不再报错，就支持"热重启留下的状态"这个解释；但仍然只能算支持，不算证明。

**冷启动重测（18:48）：** 触摸行恢复成 `MTCH reader ready`，GIC 那一行也正常，探测完整跑完。这支持"从运行中的 Android 热重启进 fastboot 会留下不同状态"的解释，但仍不算证明。以后上板一律关机后按组合键进 fastboot，不用 `adb reboot bootloader`。
