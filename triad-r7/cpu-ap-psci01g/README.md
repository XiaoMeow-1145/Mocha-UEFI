# CPU1 单核上电见证，r0 门控版（方案 A）：构建与离线校验

**状态：** 【离线】2026-12-20 实现。`build.py --write` 写出回执，`--verify` 独立复跑，与回执逐字节一致（§6）。
- 2026-12-20 机主说"授权打包"，已在主机上打包并独立校验（§8）。
- 【真机】2026-12-20 19:06 上板一次（冷启动进 fastboot，TF 卡已取出；回执 `../2026-12-20T190646+0800-ap-psci01g-1-boot.json` `4b733acc…`，现场记录 `../2026-12-20-ap-psci01g-1-field.json` `afe12024…`，抄录 `field-2026-12-20-transcription.txt` `a0602d19…`）：判读 **PASS，CPU1 经 IRAM 进入并通过见证**。8 条判据全满足，四个校验和都对得上。
  - `iram steps=4 bad=0 later=0`，`tramp=cc3d7cb0`，`entry=dc8bb800`；
  - `calls=1 fn=84000003 a1=0 a2=40000000`，返回 `r0=00000000 r1=00000000 r2=40000000`；
  - `entry1 mark=314d5254 mpidr=80000001 cpsr=200001d3 sctlr=00c50078`；CPU2、CPU3 槽全 0；
  - `CPU1 launch=1 gate=0`；CPU2/3 `launch=2 gate=7`；GICC0（`dc8bb000`）和 GICC1（`dc8bc000`）两行；
  - `pmc toggle=00000009 status=01fec35f`（第 9 位为 1，第 10、11 位为 0）；`flow cpu1 csr=00000000`；
  - 尾行可见。
  - 范围：只有 CPU1；没有启动 Windows；CPU2、CPU3 没有上电；不是四核结果。只上板一次。
  - 这次同意已用掉。
  - 【真机，机主回报】关机后正常开机，能进 Android 桌面（`../2026-12-20-ap-psci01g-1-recovery.json` `574de479…`）。主机没有连接平板核对。
- 方案、判据、风险与恢复路径在 `../cpu-ap-psci01/PLAN.md`（写成时 `b5b54d26…`，12/20 加了一行更新说明后为 `17a320eb…`），本模块是其中的方案 A。
- 上板时这是 `../EXPERIMENT-HOLDS.md` 所说的主动 AP 启动实验：会给 CPU1 分区上电。

## 0. 这是什么

`../cpu-ap-psci01` 的镜像只看 IRAM 是否完好就给 CPU1 上电，不看调用的返回值。探测版（`../cpu-ap-psciprobe`）【真机 2026-12-19 18:48】测到 `r0 = 0`（`../2026-12-19b-ap-psciprobe-1-field.json` `154fc453…`）。本模块在 psci01 的基础上加一道门槛：

| | `../cpu-ap-psci01` | 本模块 |
|---|---|---|
| 上电条件 | IRAM 完好 | IRAM 完好，**并且** r0 = 0 |
| 当天 r0 ≠ 0 | 仍然上电 | 不上电，记为 `SMC_REFUSED`（`launch=4`），不写 PMC，不发 SGI |

r0 只和 0 比较，不解释它的含义。

## 1. 改了什么

以 `../cpu-ap-psci01` 的 `mab_smc()` 文本为底，在暂存副本上做精确替换（每个锚点必须恰好出现一次）：

- **最后一句：** `return bad ? 1 : 0;` 改成 `return (bad || out0) ? 1 : 0;`
- **注释末尾三行：** 相应改写。

不变的部分：
- 调用本身：`r0=0x84000003, r1=0, r2=0x40000000, r3–r7=0`，只发一次；
- iram1 的 256 字节跳板、记录区 `mocha_ap_iram[16]`、`ap-retain.c`、`observe.h`（屏幕标题和尾行与 psci01 相同）；
- 只配置 CPU1；最多写一次 PMC `PWRGATE_TOGGLE = 0x109`。

【离线】目标文件对照（`build.py` 强制要求）：
- 和 psci01 的链接相比，`ap-publisher.o` 只有 `.text.mab_smc` 一节不同；
- `diagnostic-ap-field.o`、`facts.o`、`ap-early.o` 逐字节相同。

## 2. 回放脚本相对 psci01 的改动

`replay.py` 由 `../cpu-ap-psci01/replay.py`（`c99bb25f…`）复制后修改，删 21 行、加 38 行：

- 文件说明；
- 新增判读行 `R_REFUSED`：`r0 != 0: recorded only, nothing powered`；
- `../cpu-ap-board` 的"拒绝"基础场景：期望从"上电但没跑跳板"改成"不上电"，判读行改成 `R_REFUSED`；
- 附加场景：
  - "返回 ffffffe8，地址未被接受"：期望改成不上电，`R_REFUSED`；
  - "返回 ffffffe8，地址被接受"：期望改成不上电，`R_REFUSED`（psci01 里这个场景是通过）；
  - 新增"返回 1"：不上电，`R_REFUSED`；
- 发布器回放新增一条总检查：任何有 PMC 写入或 SGI 的场景，记录里的 r0 必须是 0；
- 判据第 3 条加上 `r0=0`；
- `row()`：r0 ≠ 0 时，`launch=4` 且三个槽全 0 记为 `R_REFUSED`，否则记为 `other`；
- 照片判读自检：psci01 的两个"r0=ffffffe8 仍上电"用例改成必须判为失败（`other`），新增三个用例（r0=ffffffe8 不上电、r0=1 不上电、r0≠0 但 CPU1 槽有标记）。

## 3. 回放场景（23 个）

【离线】`../cpu-ap-board` 的 10 个基础场景加 13 个附加场景。`build.py` 强制要求的计数：

| 项 | 数量 |
|---|---|
| 场景总数 | 23 |
| 通过（CPU1 经 IRAM 进入并通过见证） | 5 |
| r0 ≠ 0，不上电 | 4 |
| 分区上电但跳板没跑 | 2 |
| 有 PMC 写入的场景 | 11 |

r0 ≠ 0 的四个场景（r0 分别为 `ffffffff`、`ffffffe8`、`ffffffe8`、`00000001`）都没有 PMC 写入，没有 SGI。

这些是模型，不是预测：回放里的调用按场景设定回答，无法预知板子的行为。

## 4. 变异

每个变异都重新链接并回放，必须被拒绝：
- `../cpu-ap-field` 的 13 个；
- psci01 的变异，去掉 2 个（它们的锚点是 psci01 的返回语句，这里已不存在）：`r0 gates the power again (iram1)`、`the check after the call is ignored`；
- 新增 5 个，都改返回语句：

| 变异 | 改成 |
|---|---|
| r0 不控制上电（即 psci01 镜像） | `return bad ? 1 : 0;` |
| 忽略调用后的 IRAM 检查 | `return out0 ? 1 : 0;` |
| 两项检查都忽略 | `return 0;` |
| r0 门槛写反 | `return (bad \|\| !out0) ? 1 : 0;` |
| 只拒绝 `ffffffe8` | `return (bad \|\| out0 == 0xffffffe8u) ? 1 : 0;` |

## 5. 判据与判读表

以 `../cpu-ap-psci01/PLAN.md` §4、§5 为准（上板前定好，看到结果后不改）。本模块的 `replay.py --judge` 实现的是方案 A 的版本：第 3 条要求 `r0=0`，判读表含"r0 ≠ 0，`launch=4`：只记录，什么都没上电"一行。

## 6. 文件与哈希

| 文件 | sha256 |
|---|---|
| `build.py` | `a04bc060d2c90390f1b70630246e5529e759f4552329e629f59bcfb61ac7b645` |
| `replay.py` | `d0b55644b268889066341f79e821781e639c59f59d7b9582f188fb5c9b0c7587` |
| `receipt.json` | `ad2de6f2d3d682c93262e7eb70e72ce8e333d85637beadbe66fabd21a4946dc8` |
| `pack.py` | `09f4f44a9e63591ed716c38ef16abf06d5d7d3d7d328d8d6fee2ff911a5b5e40` |
| `fieldboot.py` | `e52056ce7217c0e1f61692882920edb10a9c88b678e6ab6df531d74747671749` |
| `replay.json` | `5f5afe195b9fb2b514b0f72a7a3a20f46e75838690e79cecdb85250be23ce972` |
| 链接产物 `firmware.bin`（回执里的 `link.raw_sha256`） | `d124ea28b926f1b2a6ffc93611bde1af2adfaa95415636f3d25298a13ee67b47` |

钉住的输入：`../cpu-ap-psci01/build.py` `0769ac6a…`、`replay.py` `c99bb25f…`、`receipt.json` `d597ba13…`（psci01 的三个文件都没有改动）。

校验结果：
```
OK: 10+13 publisher scenarios, 60 observer runs, 43 mutations rejected; raw d124ea28b926f1b2
```

## 7. 限制

- 只有主机上的链接、打包、整镜像回读、目标文件、符号和 Unicorn 检查。没有任何东西在设备上运行过。
- 【真机】r0 = 0 只读到过一次（12/19 18:48，冷启动）。
- 【推断】"r0 = 0 表示入口地址已被接受"来自 Android 内核的做法（`../cpu-android-smp`），不是测量值。如果地址没被接受，CPU1 分区会上电但不执行跳板，之后它做什么模型里没有。这正是这次上板要测的。
- 镜像身份：不是封存的两个镜像，不是 12/13 的四个镜像，不是 iram1（`232fe071…`），不是探测版（`812bb654…`）。

## 8. 打包与上板脚本

【离线】2026-12-20，机主"授权打包"后在主机上完成。配方与探测版相同：同一个 256 MiB RAM 盘、同一个 Android 头，物理块写和擦除桩返回 0。

| 产物（`build/windows-triad-r7/ram-ap-psci01g-1/`） | sha256 |
|---|---|
| `mocha-triad-ap-psci01g-1.img`（269524992 字节） | `360f861beda6441869f400b89277a9d982f4a29557bbe7cfd3eed77a72a2d474` |
| `verification.json` | `f08ecbf38e496bb124edaaa492f2a679d618dd146b6a747ee3858bd8ce8a2f13` |
| `firmware.nm` | `ff1c64d66dbe19ff781092d3982b83089cfb924b4fae91cd4b934da2e76ce4b7` |

- `pack.py --publish`：PASS。打包前不带变异重跑 `build.py`，结果与回执一致；打包后整镜像回读，GPT 与源镜像相同，RAM 盘前后的代码和数据与已校验的链接相同，从打包后的字节重放观察器，结果与回执相同。
- `pack.py --verify`：PASS（独立重建，逐字节比较已发布的产物和 `replay.json`）。
- 镜像身份检查：不是封存的两个镜像，不是 12/13 的四个镜像，不是 iram1，不是探测版。
- `fieldboot.py --check`：`host check OK`，`no device was queried`。
- `fieldboot.py --boot` 需要两个确认参数：`--tf-removed`（原装 TF 卡已取出）和 `--cold-start`（关机后按组合键进的 fastboot，不是 `adb reboot bootloader`）。只执行一次 `fastboot -s YOUR_SERIAL boot`，不重试，不刷写。

## 9. 下一步（需机主单独同意）

按 `../cpu-ap-psci01/PLAN.md` §6：
1. 长按电源完全关机，取出原装 TF 卡，按组合键进 fastboot；
2. 机主说"可以开始本次测试"；
3. 上板一次，屏幕停住后拍一张照片，长按电源关机；
4. 正常开机进 Android，确认能进桌面（恢复确认）；
5. 用 `replay.py --judge` 判读照片。
