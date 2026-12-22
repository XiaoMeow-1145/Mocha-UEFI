# CPU1 单核上电见证：按 Android 的调用形式（上板方案）

**状态：** 【离线】2026-12-19 写成，待机主审阅。没有实现方案里的改动，没有打包，没有上板。

**更新（2026-12-20）：** 机主选了方案 A 并说"开始实现"。【离线】已实现在 `../cpu-ap-psci01g`（回执 `ad2de6f2…`，`--verify` 通过）。仍然没有打包，没有上板。

**更新（2026-12-20 19:06）：** 【真机】方案 A 上板一次，判读 PASS（`../2026-12-20-ap-psci01g-1-field.json`）。详见 `../cpu-ap-psci01g/README.md`。

- 本方案是 `../EXPERIMENT-HOLDS.md` 所说的主动 AP 启动实验。按约定，上板前必须有书面方案和恢复路径，并取得机主同意。本文就是这份方案。
- 本方案只涉及普通世界一侧的代码，不分析前级固件内部，返回值只记录、不解释。
- 实现、打包、上板三步，各需机主单独同意（§10）。

## 0. 依据（都带出处）

1. **【离线】Android 的做法**（`../cpu-android-smp` §2–§4，回执 `85a7614c…`）。板上 Android 内核开机时：
   - 先把自己的复位处理代码拷进 IRAM；
   - 再发一次 `CPU_ON(r0=0x84000003, r1=0, r2=0x40000000)`，不看返回值；
   - 之后每个副核都只用 PMC `PWRGATE_TOGGLE` 上电：CPU1 写 `0x109`。
2. **【真机】Android 下四核都起来了**（`../cpu-psci-field-1`，dmesg 显示 PSCI v0.1 路径，4 个 CPU 上线）。
3. **【真机】探测版的结果**（`../cpu-ap-psciprobe`，2026-12-19 18:48，现场记录 `../2026-12-19b-ap-psciprobe-1-field.json` `154fc453…`）：
   - 从 U-Boot 发同样形式的调用，IRAM 里放 iram1 的跳板：判读 MEASURED，`r0=00000000`，r1、r2 原样返回；
   - 调用前后 IRAM 不变，CPU1–3 槽位全 0（调用本身没有让任何核跑起来）；
   - 27 个值与 12/13 相同。
4. **【真机】进入方式很重要：** 18:37 那次是从运行中的 Android `adb reboot bootloader` 进的 fastboot，镜像没走到调用（`../2026-12-19-ap-psciprobe-1-field.json`）；冷启动重测才正常。原因未知（`../cpu-ap-psciprobe/README.md` §9）。

**和封存原因的关系：** `EXPERIMENT-HOLDS.md` 说缺的是"与原厂引导状态匹配的交接约定"。本方案用的交接，就是这块板子上的 Android 内核实际使用的那一套（依据 1、2）。这是我们目前最接近"匹配的交接约定"的依据，但仍有两处不同：
- 调用由 U-Boot 发出，不是由 Android 内核发出；
- IRAM 里放的是我们的跳板，不是 Android 的复位处理代码。

所以本方案不等于解除封存：封存的两个镜像照样不碰。

## 1. 要回答的问题与范围

**问题：** 先发 Android 形式的调用（已测得 r0=0），再只用 PMC 给 CPU1 上电，CPU1 能不能从 IRAM 跳板进入我们现有的入口和常驻代码，并通过见证门控（ARM1 → SGI → RDY1）。

**不回答：**
- 不启动 Windows，观察器显示完结果就停住；
- CPU2、CPU3 的分区不上电；
- 不是四核结果，也不验证一致性、计时器或性能。

**上板前提（已满足）：** 探测版在同一镜像配方下判读 MEASURED，`r0=0`。

## 2. 镜像：要先做一处改动（建议），再打包

现有 `cpu-ap-psci01` 的 `mab_smc()` 只看 IRAM 是否完好：`return bad ? 1 : 0;`，**不看 r0**。这样写是照搬 Android 的做法（Android 也不看）。但探测版已经测到 r0=0，所以建议上板版本加回一道门槛：

| | 方案 A（建议） | 方案 B |
|---|---|---|
| 上电条件 | IRAM 完好，**并且** r0 = 0 | 只要 IRAM 完好 |
| 当天 r0 和探测时不同 | 不上电，记为 `SMC_REFUSED`，等同于又做了一次探测 | 仍然上电，之后 CPU1 做什么模型里没有 |
| 改动 | `mab_smc()` 最后一句改成 `return (bad \|\| out0) ? 1 : 0;`；同时删掉 psci01 里"r0 重新控制上电"这条变异，再加反向变异 | 不改，直接打包现有 psci01 |
| 需要重做 | 构建、回执、变异、`--verify`（约 30 分钟） | 只需打包 |

**建议选 A。** 它只是多加了一个条件，判读表多出一行"r0 ≠ 0：什么都没上电"。另外，如果当天板子的状态和 18:48 不同，它能自己停住，不上电。

两个方案都不改的部分：
- 跳板（iram1 的 256 字节）；
- 记录区和观察器；
- 只配置 CPU1：`mar_cores()` 把 CPU2/3 的代数设为 0；
- 只写一次 PMC `PWRGATE_TOGGLE = 0x109`；
- 不写 EVP、CAR、流控、钳位；
- 见证门控、ACPI 发布、停车页规则照原样；
- 不调用 `do_bootefi_exec`；
- 物理块的写和擦除桩返回 0。

## 3. 屏幕（成功时）

```
WINPROBE CPU1 launch=1 gate=0
WINPROBE CPU2 launch=2 gate=7
WINPROBE CPU3 launch=2 gate=7
WINPROBE GICC0 parking v1 mailbox=… mpidr=0
WINPROBE GICC1 parking v1 mailbox=… mpidr=1
…
Mocha R7 | IRAM entry, CPU1 only, then board facts (read only)
iram steps=00000004 … bad=00000000 tramp=… later=00000000 entry=…800 sum=…
smc calls=00000001 fn=84000003 a1=00000000 a2=40000000 cpsr=…
smc out r0=00000000 r1=… r2=… sum=…
entry1 mark=314d5254 mpidr=80000001 cpsr=… sctlr=…
entry2 mark=00000000 …
entry3 mark=00000000 … sum=…
…（27 个值）
Mocha R7 | CPU1 test done | Windows will not start | hold power to turn off
```

## 4. 判据（事先定好，看到结果后不改）

由 `replay.py --judge` 判定，同一张照片，以下 8 条**全部满足**才算通过：
1. 记录行都能读出，各行校验和对得上；
2. IRAM：`steps=4 bad=0 later=0`，`tramp` 等于设计值，`entry` 是某页 + `0x800`；
3. 调用：`calls=1 fn=84000003 a1=0 a2=40000000`。方案 A 还要求 `r0=0`；
4. 入口槽：CPU1 的标记是 `314d5254`，`mpidr=80000001`；CPU2、CPU3 的槽全 0；
5. `CPU1 launch=1 gate=0`；CPU2、CPU3 都是 `launch=2 gate=7`；
6. 只有 GICC0 和 GICC1 两行，在 CPU 行之后，mpidr 分别是 0 和 1；GICC0 的 mailbox + `0x800` = `entry`；
7. 27 个值能读出、校验和正确；`pmc status` 第 9 位是 1，第 10、11 位是 0；
8. 尾行可见。

## 5. 结果判读（事先定好；每一行的下一步都是回到离线）

| 照片上看到的 | 记为 |
|---|---|
| 8 条全满足 | **通过**：CPU1 经 IRAM 进入并通过见证 |
| 记录为空 | 没走到调用 |
| `bad` ≠ 0 | 跳板没写进去，没发调用，什么都没上电 |
| `later` ≠ 0 | 调用期间 IRAM 被改动，什么都没上电 |
| （方案 A）r0 ≠ 0，`launch=4` | 只记录，什么都没上电 |
| `launch=1 gate=2`，CPU1 槽有标记 | CPU1 到了跳板，但没走到常驻代码：拿槽里的 CPSR、SCTLR 对照 `ap-entry.S` |
| `launch=1 gate=2`，CPU1 槽为 0 | 分区上了电，但 CPU1 没有执行跳板：对照 `pmc status` 和 `flow cpu1` |
| `launch=5/6/7` | PMC 这一步不符合预期 |
| `gate=6` | 看到 ARM1，但发 SGI 之后没有 RDY1 |
| `gate=3/4/5` | 常驻代码的状态或字段不对 |
| CPU2 或 CPU3 的槽不为 0 | **没上电的核跑了跳板：停止这条路线** |
| 停在某一行 | 那一步没有返回，以照片上最后一行为准 |

## 6. 上板步骤与停止条件

1. **冷启动进 fastboot（依据 4）：** 长按电源完全关机，取出原装 TF 卡，确认卡槽为空，再按组合键开机进 fastboot。**不用 `adb reboot bootloader`。**
2. `fieldboot.py --check`：只在主机上核对，然后 `--boot --tf-removed` 执行一次 `fastboot -s YOUR_SERIAL boot`，不重试，不刷写。
3. 屏幕停在尾行，或者出现下面任一停止条件时，拍一张照片，然后长按电源关机：
   - 同一行停住超过 30 秒还没有尾行；
   - 出现异常、自己重启或花屏；
   - `fieldboot.py` 有任何一项不符，或 fastboot 没回 OKAY：不发送、不重试。
4. **关机后的恢复确认（见 §7）：** 正常开机进 Android，确认能进桌面。之后才算这次测试结束。

## 7. 风险与恢复路径

**会发生的硬件动作，范围只有这些：**
- 一次调用；
- 写一次 PMC `0x109`，打开 CPU1 分区；
- CPU1 执行 IRAM 跳板，写 IRAM 里它自己那一格的 16 字节，再进入 DRAM 停车页里的现有入口；
- 检查不符时，CPU1 停在 `cpsid if; dsb; wfi` 循环里。

**不写持久存储：**
- 只用 `fastboot boot`，镜像只在 RAM 里；
- eMMC 的块写和擦除桩返回 0；
- 原装 TF 卡不在卡槽里；
- 不启动 Windows。

**恢复路径：**
1. 长按电源键强制关机。PMIC 断电以后，IRAM、CPU1 分区的状态和这次调用的效果都会消失。依据：12/13 和 12/19 每次 RAM 启动后都是这样关机的，之后平板都能正常开机或重进 fastboot。
2. 正常开机进 Android，作为这一步的确认。
3. 如果长按电源无法关机：一直按住电源键直到断电，或者等电池耗尽。eMMC 没有写入，所以重新开机后仍是原系统。
4. 如果开机进不了 Android：先进 fastboot，用 `getvar` 核对。**不刷写任何东西**，停下来离线排查。项目里已有的 eMMC 备份只用于核对，不能拿来写回；要写回必须另外征得机主同意。

**剩余风险（如实写出）：**
- 某一步硬件访问不返回，U-Boot 停住：关机处理。
- CPU1 做出模型以外的事。比如前级固件在 CPU1 上电后另有动作，这一点没有任何建模。我们只知道 Android 用同一套做法时，四个核都正常。
- 方案 B 在 r0 ≠ 0 时仍会上电。所以建议选 A。

## 8. 镜像身份

打包时，`pack.py` 必须确认新镜像的哈希不是下面任何一个：
- `EXPERIMENT-HOLDS.md` 里封存的两个；
- 12/13 上过板的四个；
- iram1 的镜像；
- 探测版镜像 `812bb654…`。

## 9. 之后的路线（每一步单独写方案、单独同意）

1. 本方案：只启动 CPU1，见证；
2. 通过后：CPU1–3 三核，同一个跳板、同一套见证门控，仍然不启动 Windows；
3. 再通过后：让 Windows 继续，用停车协议唤醒副核。在那之前要先补上副核 `CNTFRQ` 的见证；
4. 最后按交接文档 §11 的判据验证四核调度。

## 10. 顺序与同意

1. 机主审阅本方案，并选 A 或 B；
2. 选 A：机主说"开始实现"之后，实现、跑离线检查和 `--verify`、更新 README，然后停下；
3. 机主说"授权打包"之后：打包、`pack.py --verify`、写 `fieldboot.py`，然后停下；
4. 机主为这次测试说"可以开始本次测试"，并确认已冷启动进 fastboot、TF 卡已取出之后，才上板，只启动一次；
5. 照片判读完以后，回到离线。不论结果如何，都不顺手做下一步。
