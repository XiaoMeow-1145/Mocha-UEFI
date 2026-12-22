# CPU1–3 的 `CNTFRQ` 见证（阶段 2.5）：构建与离线校验

**状态：** 【离线】2026-12-20 实现。`build.py --write` 写出回执，`--verify` 独立复跑，与回执逐字节一致（§6）。
- 2026-12-20 机主说"授权打包"，已在主机上打包并独立校验（§9）。这次授权已用掉。
- 【真机】2026-12-20 22:24 上板一次（回执 `../2026-12-20T222442+0800-ap-cntfrq3-1-boot.json` `9825cb22…`，现场记录 `../2026-12-20-ap-cntfrq3-1-field.json` `a4b785c0…`，抄录 `field-2026-12-20-transcription.txt` `b5c4e5a2…`）。判读 **FAIL，行"`CNTFRQ` 与 CPU0 不同：不发布"**。这是一次测量结果，不是故障（§10）：
  - `WINPROBE CNTFRQ cpu0=00b71b00 cpu1=00000000 cpu2=00000000 cpu3=00000000`；
  - CPU1、CPU2、CPU3 三行都是 `launch=1 gate=9`；只发布了 GICC0；
  - 其余和 20:07 相同：`calls=1`、`r0=00000000`，三个入口槽都有标记，`pmc status=01fecf5f`，四个校验和都对得上，尾行可见。
  - 这次同意已用掉。只上板一次。
  - 【真机，机主回报】关机后正常开机，能进 Android 桌面（`../2026-12-20-ap-cntfrq3-1-recovery.json` `d5ef929b…`）。主机没有连接平板核对。
- 方案、判据、判读表、风险与恢复路径在 `../cpu-ap-win4/PLAN.md` §3、§6、§7（写成时 `185e2ed7…`）。
- 上板时这是 `../EXPERIMENT-HOLDS.md` 所说的主动 AP 启动实验：会给 CPU1、CPU2、CPU3 分区上电，和阶段 2 相同。不启动 Windows。

## 0. 这是什么

阶段 2 的镜像（`../cpu-ap-psci03g`）【真机 2026-12-20 20:07】通过：CPU1–3 都经 IRAM 跳板进入并通过见证（`../2026-12-20-ap-psci03g-1-field.json` `7ffe2890…`）。

把副核交给 Windows 之前，还差一项见证：四个核读到的计时器频率寄存器 `CNTFRQ` 是否一致。这个寄存器普通世界只能读、不能写。`../cpu-ap-cntfrq`（12/14，回执 `e9c29ff4…`）已离线实现了这项见证，但一直没有接入板级镜像。本模块把它接进阶段 2 的镜像，其余不变。

【未知】这块板子上任何一个核的 `CNTFRQ` 都还没读过。回放里的值是合成的，不是预测。

## 1. 改了什么

以 `../cpu-ap-psci03g` 为底，在暂存副本上做精确替换（每个锚点恰好出现一次）：

| 文件 | 改动 |
|---|---|
| 常驻代码映像 | 换成 `../cpu-ap-cntfrq` 的 v2（在这里按那个模块的命令重新构建，哈希必须等于它回执里的 `1876cb4c…`，1472 字节）。副核在写 ARM1 之前多读一次 `CNTFRQ`，存进自己回执区的 +0xf38 |
| `witness-gate.c` | 换成 `../cpu-ap-cntfrq` 的 v2（`GATE_EDITS`）。副核记下的值必须等于 CPU0 自己读到的值，而且 CPU0 的值不能是 0；否则结果码 `BAD_TIMER`（9），不发 SGI，不发布这个核 |
| `ap-board.c` | 新增一个胶水函数 `mab_cntfrq()`：一条只读的 `mrc p15, 0, r0, c14, c0, 0`，然后返回。并把它填进门控的平台表 |
| `ap-retain.c` | `mwg_qualify()` 多传一个数组接收四个值；门控运行过的话，在三行 CPU 之后多打印一行 `WINPROBE CNTFRQ cpu0=… cpu1=… cpu2=… cpu3=…` |
| `observe.h` | 标题改成 `Mocha R7 \| CPU1-3 with CNTFRQ witness, then board facts (read only)`，尾行改成 `Mocha R7 \| CNTFRQ test done \| Windows will not start \| hold power to turn off` |

不变的部分：
- `mab_smc()`、跳板（256 字节）、记录区、27 个值，与阶段 2 逐字相同；
- `ap-entry.S` 的映像（`70360e42…`）、`ap-launch.c`、`witness-fill.c`、`ap-early.c`、启动器；
- 上电顺序和条件：只有 IRAM 完好并且 r0=0 才上电，PMC 依次写 `0x109`、`0x10a`、`0x10b`，各至多一次。

【离线】目标文件对照（`build.py` 强制要求），对照对象是阶段 2 的链接：

| `ap-publisher.o` | 启动器目标文件 | 其余 |
|---|---|---|
| 只有 `.rodata.mab_resident`、`.text.mwg_poll.constprop.0`、`.text.winprobe_install_acpi` 不同，外加新的 `.text.mab_cntfrq` | 只有观察器不同 | `ap-early.o`、`facts.o` 逐字节相同 |

## 2. `CNTFRQ` 相关的链接后检查

`build.py` 的 `timer_checks()` 在链接好的固件上要求：

- `mab_cntfrq` 是一个独立函数，8 字节，只有 `mrc`、`bx lr` 两条指令，只从 `winprobe_install_acpi` 调用；
- 固件里对通用计时器寄存器（CP15 c14）的读，除了 `mab_cntfrq` 之外，和对照固件完全相同；写则和对照固件完全相同。本模块没有增加任何写。

检查时发现的一个事实【离线】：对照固件（以及以前每一个上板的镜像）里本来就有一处 `CNTFRQ` 写入，是 U-Boot 自己的 `arch_timer_init()`。`board2.c` 只在 `tegra_cpu_is_non_secure()` 为假时调用它，链接后的代码里这次调用紧跟在那个判断之后。板子每次都打印 `CPU is in NS mode`，所以【推断】板上没有执行这次写入。`build.py` 把这三点（写的函数只有它、调用者只有 `board_early_init_f`、调用前紧挨着那个判断）都钉住了。

## 3. 回放脚本相对阶段 2 的改动

`replay.py` 由 `../cpu-ap-psci03g/replay.py`（`9188d3c7…`）复制后修改，删 37 行、加 148 行：

- 文件说明、标题和尾行；
- 副核模型：`CNTFRQ` 的读取由场景给值（默认是合成的 12 MHz `00b71b00`，**不是板上的值**）；允许常驻代码多写 +0xf38 这一个字；
- CPU0：`mab_cntfrq()` 里那一条 `mrc` 由场景给值；找不到恰好一条这样的指令就算失败；
- 每次安装都核对 `CNTFRQ` 行：
  - 门控没运行就没有这一行；
  - CPU0 的值；门控读到了哪个副核的值（结果是 0、6 或 9）就显示它的值，否则显示 0；
  - CPU0 读到 0 时四个都是 0（门控此时什么都不比）；
  - CPU0 每次门控运行恰好读一次；
- 判据加第 9 条：`CNTFRQ` 行恰好一行，在 CPU 行之后，四个值相同且不为 0；
- 判读表加一行：某个核 `gate=9`，记为"`CNTFRQ` 与 CPU0 不同，或 CPU0 读到 0：不发布"；
- 通过行的文字改成"CPU1–3 通过见证；四个核的 `CNTFRQ` 相同且不为 0"。

值本身只记录，只互相比较、只和 0 比较。它是不是这块板子"应该的"频率，不判断。

## 4. 发布器回放的场景

33 个：`../cpu-ap-board` 的 10 个、阶段 2 的 17 个，加 6 个新的。

| 新场景 | 结果 |
|---|---|
| CPU2 读到的值和别的核不同 | CPU2 `gate=9`，不发 SGI，不发布；CPU1、CPU3 通过。部分通过 |
| CPU3 读到 0 | CPU3 `gate=9`；其余通过。部分通过 |
| CPU1–3 的值相同，但和 CPU0 不同 | 三个核都是 `gate=9`，只发布 CPU0 |
| CPU0 读到 0 | 三个核都是 `gate=9`，不发 SGI，只发布 CPU0；屏幕上四个值都是 0 |
| 四个核都读到 0 | 同上 |
| 四个核都读到同一个别的值 | 通过 |

33 个里：通过 5 个，r0 不为 0 而不上电 4 个，部分通过 10 个，全部 `gate=9` 的 3 个；有 PMC 写入的 21 个。

旧场景里值得注意的一点：副核已上电但没有运行的那几个场景，`CNTFRQ` 行仍然会显示 CPU0 的值（副核显示 0）。所以即使这次副核出了问题，只要门控运行过，屏幕上也能读到 CPU0 的 `CNTFRQ`。

## 5. 变异

共 59 个，每个都重新链接，全部被拒绝：`../cpu-ap-field` 的 13 个，阶段 2 的 32 个，新加 14 个。拒绝来源（一个变异可以被多处拒绝）：链接后检查 18 个，观察器回放 19 个，发布器回放 38 个。

门控类的 4 个变异和"v1 常驻代码配 v2 门控"必须由发布器回放按行为拒绝，否则构建失败。原因：第一轮里"门控不比较 `CNTFRQ`"只是因为编译出的函数名变了而被链接检查拦下，回放没有跑到。现在被链接检查拒绝的变异照样跑回放；这个变异的回放结论是它给读数不同的 CPU2 也发了 SGI。

新加的 14 个：

| 变异 | 位置 |
|---|---|
| 门控不比较 `CNTFRQ` | `witness-gate.c` |
| CPU0 读到 0 时门控照常继续 | `witness-gate.c` |
| 门控读错了回执字（+0xf34） | `witness-gate.c` |
| 门控只在相等时才报告看到的值 | `witness-gate.c` |
| `mab_cntfrq` 读的是别的寄存器 | `ap-board.c` |
| `mab_cntfrq` 返回常数 | `ap-board.c` |
| `mab_cntfrq` 把值写回 `CNTFRQ` | `ap-board.c` |
| `CNTFRQ` 行把 CPU1 的值显示在 CPU2 的位置 | `ap-retain.c` |
| `CNTFRQ` 行不打印 | `ap-retain.c` |
| 门控没运行也打印 `CNTFRQ` 行 | `ap-retain.c` |
| `CNTFRQ` 行排在 CPU 行之前 | `ap-retain.c` |
| 观察器标题是阶段 2 的 | `observe.h` |
| 观察器尾行是阶段 2 的 | `observe.h` |
| v1 常驻代码配 v2 门控 | 映像 |

阶段 2 的变异里有两个（标题、尾行是阶段 1 的）锚在阶段 2 的文字上，这里用上表倒数第二、三行代替。

## 6. 回执与复验

| 文件 | SHA-256 |
|---|---|
| `build.py` | `aa3f23d5263b9dd17f04742598ed37de5b37f766b6ef88a74b72f1da535804b8` |
| `replay.py` | `036f9cf493e14b57025067cf340747536147dad0afaccd41bc0d06d8c704eda7` |
| `receipt.json` | `9d935a598b6135bede00e46a9bc84a7cdf1d0d1103b2dae9beb985d45589ff58` |

- 链接出的固件：`4a66ee344b8801cae57bc85762b8356b41ef7df7274fb9aa9d54adbad46bff0e`（394 个输入；`mab_cntfrq` 在 `0x80a81da8`）。
- 同一次构建里先重现了三个旧链接，各自与回执一致：`../cpu-ap-board`、12/13 12:18 的现场链接、12/20 20:07 的阶段 2 链接（`6cfa2a71…`）。
- 判读自测 37 例；抄录错误（单个错位、缺行）5100 例全部被拒绝。
- `python3 -B build.py --write`：写出回执。
- `python3 -B build.py --verify`：`OK: 10+23 publisher scenarios, 80 observer runs, 59 mutations rejected; raw 4a66ee344b8801ca`（独立复跑，与回执逐字节一致）。

## 7. 屏幕上会多出什么

和 12/20 20:07 相比只多一行，在三行 CPU 之后、`GICC performance` 之前：

```
WINPROBE CPU1 launch=1 gate=0
WINPROBE CPU2 launch=1 gate=0
WINPROBE CPU3 launch=1 gate=0
WINPROBE CNTFRQ cpu0=xxxxxxxx cpu1=xxxxxxxx cpu2=xxxxxxxx cpu3=xxxxxxxx
WINPROBE GICC performance GSIV=176
```

标题和尾行的文字也变了（§1）。20:07 的屏幕是 41 行，这次是 42 行。

判读：把照片逐行抄成文本，`python3 -B replay.py --judge 文件`。9 条判据全满足才是 PASS。

## 8. 范围与限制

- 【离线】以上全部是主机上的链接、目标文件、符号和 Unicorn 检查。没有任何东西在设备上运行过。
- v2 常驻代码和 v1（板上运行过的）相比，在 ARM1 之前多两条指令（一条 `mrc`，一条写自己回执区的 `str`），外加回执长度常数。它还没有在板上运行过。
- 【未知】板上四个核的 `CNTFRQ` 各是多少。如果不一致或 CPU0 是 0，这个镜像会比阶段 2 少发布核，这是设计如此，不是故障。
- 【未知】Windows 在副核上是否读 `CNTFRQ`。本模块不测这一点。
- 不启动 Windows，不把表交给它（观察器检查：启动器到不了 `do_bootefi_exec`）。
- 其余限制同 `../cpu-ap-psci03g`、`../cpu-ap-psci01g`、`../cpu-ap-psci01`、`../cpu-ap-iram1`（各自回执里列着）。

## 9. 打包（2026-12-20，机主"授权打包"）

【离线】只在主机上做，没有查询或接触任何设备。

| 文件 | SHA-256 |
|---|---|
| `build/windows-triad-r7/ram-ap-cntfrq3-1/mocha-triad-ap-cntfrq3-1.img`（269524992 字节） | `000796e6bfc0bef96776adefee6685be79bb72fb72eccbb63521479e92de95a5` |
| 同目录 `verification.json` | `c504fa0115ab908a8db961d212e9b40c63f9f5287ff6b52ed14bd6db41418ca9` |
| 同目录 `firmware.nm` | `ea55deac9de017cbda3b6f72a95692693878404e7e106905e6bd877a529510d0` |
| `replay.json` | `ea7e3edcfbc819c9f9e6812c915f98ad68ff4fa98eccb7a1f63af59b795132e5` |
| `pack.py` | `182b7fee672c18116101b178948738a579fbc7c581d9ab2f8b7622715643f938` |
| `fieldboot.py` | `b62984fb5c45a02de3d0e2860c7ae0c2240b4bf1992a27338af7002d4e3a2021` |

- `pack.py` 由 `../cpu-ap-psci03g/pack.py` 复制后修改。配方不变：同一个 256 MiB RAM 盘、同一个 Android 头，物理块写和擦除桩返回 0。
- 打包前重新跑一遍不含变异的 `build.py`，结果必须等于回执。
- 打包后的检查：
  - 整个 GPT 与源镜像相同；RAM 盘前后的代码和数据与校验过的链接相同；
  - 记录区和跳板常量在各自地址上，内容是初始值和设计值；
  - `mab_cntfrq` 在它的地址上，就是 `ee1e0f10`、`e12fff1e` 两个字（读 `CNTFRQ`，返回）；
  - 从打包后的字节再跑一遍观察器回放，结果等于回执；
  - 镜像哈希不是封存的两个镜像，也不是以前任何一个 AP 镜像（含今天 19:06、20:07 上板的两个）。
- `python3 -B pack.py --publish`：`PASS`。
- `python3 -B pack.py --verify`：`PASS`（在临时目录里重新构建一遍，与已发布的每个字节和 `replay.json` 相同）。
- `python3 -B fieldboot.py --check`：`host check OK`，`no device was queried`。

`fieldboot.py` 由 `../cpu-ap-psci03g/fieldboot.py` 复制后修改：换了镜像和各回执的哈希；多核对打包回执里的常驻代码是 v2、没有新增 `CNTFRQ` 写入；"以前的镜像"名单加上 20:07 那个。上板步骤不变：`--boot --tf-removed --cold-start`，只执行一次 `fastboot boot`，不重试，不刷写。

## 10. 上板结果（2026-12-20 22:24）

【真机】一张照片，逐行抄录后用 `replay.py --judge` 判读。四个带校验和的块都对得上；`WINPROBE` 那几行没有校验和，是照片上直接读的。

| 核 | `launch` | `gate` | 门控读到的 `CNTFRQ` |
|---|---|---|---|
| CPU0 | | | `00b71b00` |
| CPU1 | 1 | 9 | `00000000` |
| CPU2 | 1 | 9 | `00000000` |
| CPU3 | 1 | 9 | `00000000` |

9 条判据里 6 条满足，3 条不满足：三行 CPU 不是 `gate=0`；GICC 只有 GICC0 一行；四个 `CNTFRQ` 值不相同。判读表的行是 `../cpu-ap-win4/PLAN.md` §3.3 的"某个副核 `gate=9`，它的值和 CPU0 不同"。

能确定的：
- 三个副核都上电了，都跑了跳板（槽有标记，状态和 20:07 相同），都进了新版常驻代码并写了回执。依据：门控是在回执的状态、字段和代码比对都通过之后才比 `CNTFRQ` 的。
- 副核记下的 `CNTFRQ` 是 0，CPU0 读到的是 `00b71b00`。
- 门控按设计没有发布这三个核，没有给它们发 SGI。

不能确定的：
- `00b71b00` 是不是这块板子应该的频率（只记录，不判断）。回放里用的合成值恰好也是这个数；板上这个值是 `mab_cntfrq()` 那条 `mrc` 读出来的，打包检查确认过镜像里这个函数只有"读、返回"两条指令。
- CPU0 的 `CNTFRQ` 是谁设置的。【离线】U-Boot 的 `arch_timer_init()` 在非安全态下不被调用（§2）。
- Windows 在副核上是否读 `CNTFRQ`。
- 只有一次启动。

对后续的含义：普通世界写不了 `CNTFRQ`。阶段 3 不能照 `../cpu-ap-win4/PLAN.md` §1 说的"直接用同一套代码"往下走，要先回离线重新评估（那份方案 §3.3 事先写的下一步就是这个）。
