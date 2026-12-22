# CPU1–3 三核上电见证（阶段 2）：构建与离线校验

**状态：** 【离线】2026-12-20 实现。`build.py --write` 写出回执，`--verify` 独立复跑，与回执逐字节一致（§6）。
- 2026-12-20 机主说"授权打包"，已在主机上打包并独立校验（§8）。
- 【真机】2026-12-20 20:07 上板一次（回执 `../2026-12-20T200742+0800-ap-psci03g-1-boot.json` `e2c64811…`，现场记录 `../2026-12-20-ap-psci03g-1-field.json` `7ffe2890…`，抄录 `field-2026-12-20-transcription.txt` `5b1762e6…`）：判读 **PASS，CPU1–3 都经 IRAM 进入并通过见证**。8 条判据全满足，四个校验和都对得上。
  - `iram steps=4 bad=0 later=0`，`tramp=cc3d7cb0`，`entry=dc8bb800`；
  - `calls=1 fn=84000003 a1=0 a2=40000000`，返回 `r0=00000000 r1=00000000 r2=40000000`；
  - 三个入口槽都是 `mark=314d5254`，`mpidr=80000001/80000002/80000003`，`cpsr=200001d3 sctlr=00c50078`；
  - CPU1、CPU2、CPU3 三行都是 `launch=1 gate=0`；GICC0–3 四行，mailbox 为 `dc8bb000`、`dc8bc000`、`dc8bd000`、`dc8be000`；
  - `pmc toggle=0000000b status=01fecf5f`（第 9、10、11 位都是 1）；`flow cpu1/2/3 csr=00000000`；
  - 尾行可见。
  - 进入方式：第一次执行时平板在 Android 里，脚本在发送前停下，什么都没发。之后主机用 `adb shell reboot -p` 关机，机主按组合键进 fastboot（机主确认），再执行一次。
  - 范围：没有启动 Windows，没有把表交给它；不是真四核结果（没有调度过的负载，没有计时器和一致性检查）。只上板一次。
  - 这次同意已用掉。
  - 【真机，机主回报】关机后正常开机，能进 Android 桌面（`../2026-12-20-ap-psci03g-1-recovery.json` `1abff110…`）。主机没有连接平板核对。
- 方案、判据、判读表、风险与恢复路径在 `PLAN.md`（写成时 `b442bd9f…`，之后加了一行更新说明）。
- 上板时这是 `../EXPERIMENT-HOLDS.md` 所说的主动 AP 启动实验：会给 CPU1、CPU2、CPU3 分区上电。

## 0. 这是什么

阶段 1 的镜像（`../cpu-ap-psci01g`）【真机 2026-12-20 19:06】通过：CPU1 经 IRAM 跳板进入并通过见证（`../2026-12-20-ap-psci01g-1-field.json` `afe12024…`）。本模块在它的基础上把 CPU2、CPU3 也配置上，其余不变。仍然不启动 Windows。

## 1. 改了什么

以 `../cpu-ap-psci01g` 为底，在暂存副本上做精确替换：

| 文件 | 改动 |
|---|---|
| `ap-retain.c` | `mar_cores()` 用原样的一行 `generation = n ? MAR_GENERATION \| n : 0;`，不再套用 iram1 那行"只配 CPU1"的改动 |
| `observe.h` | 标题改成 `Mocha R7 \| IRAM entry, CPU1-3, then board facts (read only)`，尾行改成 `Mocha R7 \| CPU1-3 test done \| Windows will not start \| hold power to turn off` |

不变的部分：
- `mab_smc()`：与阶段 1 逐字相同。调用 `(0x84000003, 0, 0x40000000, 0)` 只发一次；只有 IRAM 完好并且 r0=0 才返回 0，之后才会上电；
- 跳板（256 字节）、记录区、27 个值；
- 启动流程和见证门控（`../cpu-ap-launch`、`../cpu-ap-board` 原样）。

上电顺序是 CPU1、CPU2、CPU3，PMC 依次写 `0x109`、`0x10a`、`0x10b`，每个至多一次；分区已开的不写。

【离线】目标文件对照（`build.py` 强制要求）：

| 对照对象 | `ap-publisher.o` | 启动器目标文件 | 其余 |
|---|---|---|---|
| 12/13 12:18 的链接 | 只有 `.text.mab_smc` 不同，外加记录区和跳板两个新对象 | 只有观察器不同 | `ap-early.o`、`facts.o` 相同 |
| 阶段 1 的链接 | 只有 `.text.winprobe_install_acpi` 不同（`mar_cores()` 内联在里面） | 只有观察器不同 | `ap-early.o`、`facts.o` 逐字节相同 |

## 2. 回放脚本相对阶段 1 的改动

`replay.py` 由 `../cpu-ap-psci01g/replay.py`（`d0b55644…`）复制后修改，删 107 行、加 168 行：

- 文件说明、标题和尾行；
- 槽位样本：新增三核都有标记的一组（`all3`），用作默认样本；
- 发布器回放的期望改成三核：
  - `../cpu-ap-board` 的基础场景本来就是三核的，这里只把调用换成 PSCI 形式；
  - 附加场景重写为 17 个（§3）；
  - 总检查改成：PMC 写入只能是 `0x109`、`0x10a`、`0x10b`，各至多一次，顺序不变；有 PMC 写入或 SGI 的场景，r0 必须是 0；
- 判据（`PLAN.md` §4）改成三核：三个槽都有标记，三行 `launch=1 gate=0`，GICC0–3 四行且 mailbox 各不相同，三个分区都开；
- 判读表（`PLAN.md` §5）：
  - 每个核单独判读，结果在 `core_rows` 里；
  - 新增"部分通过"和"没有核通过且各核表现不同"两行；
  - "没上电的核跑了跳板"改成按核判断：槽不为 0 而该核的 `launch` 不是 1；
- 照片判读自检重写，28 个用例，包括"阶段 1 的屏幕"（判为部分通过）。

## 3. 回放场景（27 个）

【离线】`../cpu-ap-board` 的 10 个基础场景加 17 个附加场景。`build.py` 强制要求的计数：

| 项 | 数量 |
|---|---|
| 场景总数 | 27 |
| 通过（三核都经 IRAM 进入并通过见证） | 4 |
| r0 ≠ 0，不上电 | 4 |
| 部分通过 | 8 |
| 有 PMC 写入的场景 | 15 |

附加场景覆盖：
- r0 为 `ffffffe8`（地址接受或不接受）、r0 为 1：都不上电；
- r0 为 0 但地址没被接受：三个分区上电，没有核执行跳板；
- IRAM 写不进去、调用期间 IRAM 被改：都不上电；
- CPU1 分区已开、三个分区都已开；
- 某个核入口状态不对（CPU2 的 FIQ 没屏蔽、CPU3 的 MMU 开着）、三个核都不对；
- 某些核上电后不运行（CPU1；CPU2 和 CPU3；全部）；
- 发给 CPU1 的 SGI 丢失。

这些是模型，不是预测：回放里的调用和各核的行为按场景设定，无法预知板子的行为。

## 4. 变异

每个变异都重新链接并回放，必须被拒绝：
- `../cpu-ap-field` 的 13 个；
- 阶段 1 的变异，去掉 2 个（它们的锚点是 iram1 那行"只配 CPU1"，这里已不存在）：`CPU2 configured as well`、`no AP configured (CPU0 only)`；
- 新增 6 个：

| 变异 | 改成 |
|---|---|
| 只配 CPU1（即阶段 1 的镜像） | `generation = n == 1 ? …` |
| 不配 CPU3 | `generation = n && n < 3 ? …` |
| 不配 CPU1 | `generation = n > 1 ? …` |
| 不配任何副核 | `generation = n == 4 ? …` |
| 标题仍是阶段 1 的 | 观察器标题 |
| 尾行仍是阶段 1 的 | 观察器尾行 |

## 5. 判据与判读表

以 `PLAN.md` §4、§5 为准（上板前定好，看到结果后不改）。`replay.py --judge` 输出总判读行和每个核的 `core_rows`。

## 6. 文件与哈希

| 文件 | sha256 |
|---|---|
| `build.py` | `fc76a04b7b93d8cd1c84f7340eb5eda07505fdb8db473f3789e6fd586e4150f4` |
| `replay.py` | `9188d3c74f24eda7a6fad85398681cf70c2e1881bcd5c263fe6bc2d6f5fda067` |
| `receipt.json` | `500ab74677a2069315fccd78b715cc1c5c589ecbd3b353d7d2728769e7c9eacc` |
| `pack.py` | `fe0fd9ccad3d03d91121f20c013ead19fd1c0d8ba0ce4fa5fda4dcd8f98de88c` |
| `fieldboot.py` | `9d7c5c6a5368b7303dce7896ebf0f1552468c595df706d19e5b8248d293f8c33` |
| `replay.json` | `4c495309dee446dec271924f46ae052758a1328d5f1a204469ec986728b7b9fc` |
| 链接产物 `firmware.bin`（回执里的 `link.raw_sha256`） | `6cfa2a71d02d945b8db846042ad1b34afb23b226e3b5d66e3fa5eb553c78968d` |

钉住的输入：`../cpu-ap-psci01g/build.py` `a04bc060…`、`replay.py` `d0b55644…`、`receipt.json` `ad2de6f2…`（阶段 1 的三个文件都没有改动）。

校验结果：
```
OK: 10+17 publisher scenarios, 80 observer runs, 47 mutations rejected; raw 6cfa2a71d02d945b
```

## 7. 限制

- 只有主机上的链接、打包、整镜像回读、目标文件、符号和 Unicorn 检查。没有任何东西在设备上运行过。
- 【真机】按这种方式上过电的只有 CPU1，一次（12/20 19:06）。CPU2、CPU3 从没被我们上过电。
- 【推断】"同一次调用对 CPU2、CPU3 也有效"来自 Android 内核的做法（`../cpu-android-smp`），不是测量值。这正是这次上板要测的。
- 【未知】三个分区连着上电时的供电和发热没有测过，模型里也没有。镜像不启动 Windows，三个核通过见证后在停车页里等待。
- 四个 GICC 由原样的、带见证门控的发布器发布，只显示在屏幕上；启动器不会走到 `do_bootefi_exec`（观察器检查强制要求），所以没有表交给 Windows。这不是封存的"无见证门控的四 GICC"镜像。

## 8. 打包与上板脚本

【离线】2026-12-20，机主"授权打包"后在主机上完成。配方与阶段 1 相同。

| 产物（`build/windows-triad-r7/ram-ap-psci03g-1/`） | sha256 |
|---|---|
| `mocha-triad-ap-psci03g-1.img`（269524992 字节） | `976cf5e65876b7c05099a902d304f4570aa40220d0d882bff5434c2e5c4c49fb` |
| `verification.json` | `aaef123e6efcc49cfa7f6dc57b44bd59b4df47044489c1a7ddd7a0c26b33b573` |
| `firmware.nm` | `bd6cf76119e5ae487aaf3c052e37bb21308b0d190485a63856b1adb49415e3ea` |

- `pack.py --publish`：PASS。打包前不带变异重跑 `build.py`，结果与回执一致；打包后整镜像回读，GPT 与源镜像相同，RAM 盘前后的代码和数据与已校验的链接相同，从打包后的字节重放观察器，结果与回执相同。
- `pack.py --verify`：PASS（独立重建，逐字节比较已发布的产物和 `replay.json`）。
- 镜像身份检查：不是封存的两个镜像，不是 12/13 的四个镜像，不是 iram1，不是探测版，不是阶段 1 的镜像（`360f861b…`）。
- `fieldboot.py --check`：`host check OK`，`no device was queried`。
- `fieldboot.py --boot` 需要 `--tf-removed` 和 `--cold-start` 两个确认参数。只执行一次 `fastboot -s YOUR_SERIAL boot`，不重试，不刷写。

## 9. 下一步（需机主单独同意）

按 `PLAN.md` §6：
1. 长按电源完全关机，取出原装 TF 卡，按组合键进 fastboot；
2. 机主说"可以开始本次测试"；
3. 上板一次，屏幕停住后拍一张照片，长按电源关机；
4. 正常开机进 Android，确认能进桌面（恢复确认）；
5. 用 `replay.py --judge` 判读照片。
