# CPU1 单核上电见证：照公开做法从 IRAM 入口启动（方案）

**状态：** 【离线】2026-12-13 写成的方案；同日按机主"开始实现"实现并通过离线复验（`README.md` §9，`receipt.json` `80ff4cc0…`）。实现中发现的几处不准确已在本文改正，见 `README.md` §1。同日按机主"授权打包"打包，镜像 `232fe0719e5144b7b07b2d25e116a6f31a2a2d43c6b2208f4efbea7ac8a1160c`（`README.md` §11）。**未上板；** smcpub 探测 2026-12-13 23:52 的【真机】结论是 P3，下面的上板前提不满足，本镜像不上板（`README.md` 状态行）。实现、打包、上板各需机主分别同意。**上板还有一个前提：** `../cpu-ap-smcpub` 那次探测必须先上板，结果是 MEASURED，并且结论是 P1 或 P2（见 §1）。本方案只涉及我们自己这一侧（普通世界）的代码，照搬公开调用方的做法，不分析安全层内部，返回值只记录、不解释。

## 0. 依据

公开 Mocha Linux 移植在同型号实机上已经跑通四核（`../cpu-ap-smcpub/PUBLIC-STUDY.md` §3）。它在普通世界一侧只做三件事：
1. 把一小段代码拷进 IRAM `0x40000000`，然后发登记调用：`0x82000001`，r1 = `0x40000000`，其余参数都是 0；
2. 只用 PMC 打开副核所在 CPU 分区的电源（主线 Tegra124 冷启动路径）；
3. 副核从 IRAM 里那段代码开始执行，读核号，再跳进 DRAM。

我们现有的启动流程（`../cpu-ap-launch`、`../cpu-witness-gate`、`../cpu-ap-retain`、`../cpu-ap-board`，2026-12-13 12:18 上板的门控镜像）在第 2 步上已经和它一致：只写 PMC `PWRGATE_TOGGLE`，不碰 EVP、CAR、流控和钳位。**唯一的结构差别在第 1 步：** 我们直接登记 DRAM 里的入口（`CPU0 页 + 0x800`），它登记的是 IRAM 里的一段跳板。

本方案只改这一处，并且只给 CPU1 上电。

## 1. 目的、前提与范围

**要回答的问题：** 照公开做法登记 IRAM 跳板后，CPU1 能不能在 U-Boot 阶段被拉起来，走到我们现有的入口和常驻代码，并通过见证门控（ARM1 → SGI → RDY1）。

**上板前提：** `../cpu-ap-smcpub` 的上板结果：
- P1（调用 A 返回 0）或 P2（调用 B 返回 0）：本方案可以上板；
- P3（两次都还是 `ffffffe8`）或其他：本方案搁置，不上板。调用的写法已经和两个公开调用方一致，再往下需要另找依据，不在本方案范围内。

实现和离线检查可以在 smcpub 上板之前做（需要机主说"开始实现"）。

**不回答的问题：**
- 不启动 Windows。观察器显示完结果就停住。
- 不碰 CPU2/3：它们的分区不上电。
- 不是四核结果，也不验证一致性、计时器或性能。

## 2. 镜像：在 12:18 门控镜像的基础上改三处

基础是 `../cpu-ap-field` 的链接（2026-12-13 12:18 上板的门控镜像，`32dd1f18…`）。和 `../cpu-ap-smcret`、`../cpu-ap-smcarg`、`../cpu-ap-smcpub` 一样，`build.py` 只对暂存副本做精确的文本替换，不改其他模块的任何文件。

### 2.1 改动一：`ap-board.c` 的 `mab_smc()`

`mal_launch()` 调用 `mab_smc(ctx, 0x82000001, entry, 0)`，其中 `entry` = `CPU0 页 + 0x800`，这一点不变。新的 `mab_smc()` 做这几件事：

1. 读 IRAM `0x40000000` 起的 64 个字，记下校验和与前两个字（只为和 smcpub 的 `before` 对照；之后**不写回**，见 §2.2 末尾）；
2. 写入 256 字节：跳板代码，加上 `entry` 这个字面量，其余全为 0；然后 `dsb`，读回，统计差异；
3. 差异不为 0：**不发调用**，返回非 0，启动流程记为 `SMC_REFUSED`，什么都不上电。记录里的调用次数为 0，可以和真正被拒绝区分开；
4. 差异为 0：按 smcpub 调用 B 的写法发一次调用：r0 = `0x82000001`，r1 = `0x40000000`，r2 = 0，r3–r7 = 0，只有一条 `smc`；
5. 把 r0–r2 和调用前的 CPSR 记进记录区；调用返回后再把 IRAM 和设计比一遍，差异数记为 `later`。`later` 不为 0 就返回 1，不上电；否则**返回 r0**。返回 0 时，`mal_launch()` 照原样继续走 PMC 上电。

和 smcpub 唯一不同的是第 5 步：smcpub 总是返回 1；这里返回 r0，所以登记被接受后真的会上电，但只给 CPU1（见 §2.3）。

### 2.2 IRAM 跳板（ARM 状态，在副核上运行，MMU 关闭）

```
0x40000000  mrs   r1, cpsr               @ 入口 CPSR，原样记录，不修改
            mrc   p15, 0, r2, c1, c0, 0  @ SCTLR
            mrc   p15, 0, r3, c0, c0, 5  @ MPIDR
            and   r0, r3, #3             @ 核号
            adr   ip, slots              @ 0x40000080
            add   ip, ip, r0, lsl #4     @ 每核 16 字节
            str   r3, [ip, #4]           @ MPIDR
            str   r1, [ip, #8]           @ CPSR
            str   r2, [ip, #12]          @ SCTLR
            ldr   r0, mark
            str   r0, [ip]               @ 标记最后写
            dsb   sy
            ldr   r0, entry
            bx    r0                     @ 进入现有的 ap-entry.S，不改
mark:       .word <固定标记>
entry:      .word <CPU0 页 + 0x800>      @ CPU0 在调用前写好
            ...（0）
slots:      @ +0x80：4 个槽 × 16 字节，开始时全为 0
```

设计取舍：
- **跳板不修改 CPU 状态**，只记录，然后跳进现有的 `ap-entry.S`。`ap-entry.S` 原有的检查（CPSR、MIDR、SCTLR、MPIDR、页描述符、ACTLR.SMP 回读）照常起作用，不符就停在 WFI。公开 Linux 的复位代码第一条是 `cpsid aif, 0x13`，会强行设成 SVC 并关中断；这里不这样做，是为了让见证反映副核到达时的真实状态。如果 `ap-entry.S` 因为状态检查停住，跳板记下的 CPSR 和 SCTLR 会显示原因（见 §5）。是否改成强制设置状态，留到看到结果后再决定，那时需要另写方案。
- `ap-entry.S`、常驻代码、见证门控都**不改**，它们的离线检查和回执继续有效。
- 跳板留在 IRAM 里直到断电，不写回原值：副核出复位后需要它。U-Boot 只在很早的初始化（`arch/arm/mach-tegra/ap.c` 的 `init_pmc_scratch()` → `get_odmdata()`）读 IRAM 开头，之后不再读；公开 Linux 也把 IRAM 开头 1 KiB 永久留给复位代码。Windows 不启动。

### 2.3 改动二：只让 CPU1 可用（`ap-retain.c` 的 `mar_cores()`）

只改一行：CPU2/3 的 `generation` 设为 0，CPU1 的不变。效果（都是现有代码的原样行为，无需改其他模块）：
- `mwg_core_ok()` 要求代数非 0，所以 `mal_launch()` 把 CPU2/3 记为 `MAL_BAD_CONFIG`（`launch=2`）；
- 不准备它们的停车页，入口表里填 0（就算 CPU2/3 到达 `ap-entry.S` 也会停住），**分区不上电**；
- 见证门控把它们记为 `BAD_CONFIG`（`gate=7`），不去等它们；MADT 只会发布 CPU0，以及通过见证的 CPU1。（只有 CPU1 上电后才会进门控；如果什么都没上电，三个核都是 `gate=255`。）

### 2.4 改动三：观察器

和 smcpub 一样，先显示记录，再读 27 个值，最后停在 WFI。新增的内容：
- 一行 IRAM（原值校验和、前两个字、跳板校验和、读回差异数），一对调用行（同 smcpub 的格式）；
- 三行"入口槽"，直接从 IRAM `0x40000090..0x400000bf` 读出 CPU1–3 的标记、MPIDR、CPSR、SCTLR，最后一行带一个总校验和。观察器只读 IRAM，不写；
- 27 个值照旧。其中 `pmc status` 能看出分区 9（CPU1）的电源状态，`flow cpu1 halt/csr` 能看出流控状态。

每行不超过 78 个字符（控制台是 96 列，见 `../cpu-ap-smcpub/README.md` §10.3）。

### 2.5 不变的部分

- 只写 PMC `PWRGATE_TOGGLE`，并且只写一次 `0x109`（CPU1 分区）。不写 EVP、CAR、流控、钳位。
- 见证门控、ACPI 发布、停车页生命周期规则，全部照原样。
- 不调用 `do_bootefi_exec`，不启动 Windows。
- 物理块写和擦除桩照旧返回 0。

## 3. 屏幕（草案，数值待回放定）

```
（U-Boot 行）
WINPROBE CPU1 launch=1 gate=0
WINPROBE CPU2 launch=2 gate=7
WINPROBE CPU3 launch=2 gate=7
WINPROBE GICC performance GSIV=…
WINPROBE GICC0 parking v1 mailbox=… mpidr=0
WINPROBE GICC1 parking v1 mailbox=… mpidr=1
WINPROBE ACPI RSDP=… GICD=… GICC=… timer=…
（加载器行）
Mocha R7 | IRAM entry, CPU1 only, then board facts (read only)
iram steps=… before=… w0=… w1=…
iram bad=… tramp=… later=… entry=… sum=…
smc calls=00000001 fn=82000001 a1=40000000 a2=00000000 cpsr=…
smc out r0=… r1=… r2=… sum=…
entry1 mark=… mpidr=… cpsr=… sctlr=…
entry2 mark=… mpidr=… cpsr=… sctlr=…
entry3 mark=… mpidr=… cpsr=… sctlr=… sum=…
reading 21 registers and 6 CPU values
begin schema=board-facts/1
…（12 行）
end result=read sum=…
Mocha R7 | CPU1 entry test done | Windows will not start | hold power to turn off
```

以上是成功时应该看到的样子。具体行文以实现时的回放为准。

## 4. 单一判据（事先定好，看到结果后不改）

只看同一次启动的同一张照片。**通过**必须全部满足：
1. 记录行全部能读出，校验和都对得上；
2. IRAM：`steps=4`，读回差异 `bad=0`，调用后差异 `later=0`，`tramp` 等于按 `entry` 算出的设计校验和，`entry` 是某页 + `0x800`；
3. 调用：`calls=1`、`fn=82000001`、`a1=40000000`、`a2=0`，并且 `r0=00000000`；
4. 入口槽：CPU1 的标记正确，`mpidr=80000001`；CPU2、CPU3 的槽全为 0；
5. `WINPROBE CPU1 launch=1 gate=0`，CPU2、CPU3 都是 `launch=2 gate=7`；
6. 只有 `GICC0`、`GICC1` 两行，在 CPU 行之后，`mpidr` 分别为 0、1；`GICC0` 的 `mailbox` + `0x800` 等于 `entry`；
7. 27 个值能读出，校验和正确；`pmc status` 的第 9 位为 1，第 10、11 位为 0；
8. 尾行可见。

其他任何结果都算不通过。判读脚本按这 8 条给出 PASS 或 FAIL，并给出 §5 的行号。

## 5. 结果判读（事先定好）

| 照片上看到的 | 记为 | 下一步（都是离线） |
|---|---|---|
| 8 条全满足 | **通过** | 写"CPU1–3 三核见证"的方案（§9） |
| `steps=0`（记录为空） | 没走到登记调用（例如只发布 CPU0 的几种情况） | 看 CPU0 only 的原因行 |
| `calls=0`，`bad` 不为 0 | 跳板没写进去，什么都没上电 | 复查 IRAM 写入 |
| `calls=1`，`later` 不为 0 | 调用期间 IRAM 被改动，什么都没上电 | 记录，回到离线 |
| `r0` 不为 0（`launch=4`） | 只记录，什么都没上电 | 和 smcpub 的结果对照，回到离线 |
| `launch=1 gate=2`，CPU1 槽有标记 | CPU1 到了跳板，但没有走到常驻代码，或 ARM1 没被看到 | 看槽里的 CPSR 和 SCTLR，对照 `ap-entry.S` 的检查（CPSR 低 10 位应为 `1d3`；SCTLR 的 `0x1005` 位应为 0） |
| `launch=1 gate=2`，CPU1 槽为 0 | 分区上电了，但没看到 CPU1 执行跳板 | 对照 `pmc status`、`flow cpu1 halt/csr` |
| `launch=5/6/7` | PMC 那一步不符合预期 | 对照 27 个值里的 PMC 读数 |
| `gate=6`（`NO_READY`） | 有 ARM1，但发 SGI 之后没有 RDY1 | 复查 SGI 投递 |
| `gate=3/4/5` | 到了常驻代码，但状态或字段不对 | 复查常驻代码和描述符 |
| CPU2 或 CPU3 的槽不为 0 | 有一个没上电的核执行了跳板：**不通过**，记录 | 停止这条路线，回到离线 |
| 卡在某一行 | 那一步没有返回 | 以照片上最后一行为准 |

## 6. 停止条件

出现下面任何一种情况，就拍一张照片，然后长按电源键关机，不再做任何操作：
- `fieldboot.py` 核对设备时有任何一项不符：不发送；
- `fastboot` 没有回 `OKAY`：不重试；
- 屏幕停在某一行超过 30 秒，没有出现尾行；
- 出现异常、重启、花屏；
- 出现尾行（正常结束）。

## 7. 风险与恢复

- 只走 `fastboot boot`（RAM 启动），不刷写，不改原 TF 卡，卡槽为空。长按电源键关机后，登记、IRAM 内容、CPU1 的状态全部消失。
- 只给 CPU1 一个分区上电。CPU1 在 DRAM 停车页里运行；`ap-entry.S` 和常驻代码的检查不符时，停在 `cpsid if; dsb; wfi` 循环里。
- 跳板只写 IRAM 里它自己那一格的 16 字节，不写 DRAM。
- 从发出调用开始，四个停车页就一直保留，不还给分配器（`ap-retain.c` 原有规则）。
- 不启动 Windows。
- 剩余风险：某一步硬件访问不返回，U-Boot 停住；或者 CPU1 做出没预料到的事。处理办法都是关机，不会留下持久状态。

## 8. 与封存记录（`../EXPERIMENT-HOLDS.md`）的关系

封存记录指出：旧的发布器先登记、先上电，后检查见证；见证缺失只会限制发布给 Windows 的条目，不能撤销已经发生的硬件动作；而且没有和原厂引导状态匹配的交接约定。

本方案的处理：
- 交接约定改用公开、已在同型号实机上验证过的普通世界做法：登记 IRAM 跳板，只用 PMC 上电，副核从跳板进入（§0）；
- 只给一个核上电，并且不启动 Windows，所以硬件动作的范围只有 CPU1 一个分区；
- 镜像哈希不能是封存的两个，不能是 12/13 已上板的三个（12:18、13:37、14:33），也不能是 smcpub 的镜像（`b776910c…`）。

这不等于解除封存：封存的两个镜像照样不碰。

## 9. 之后的路线（每一步单独写方案、单独征得同意）

1. 本方案：只启动 CPU1，见证；
2. 通过后：CPU1–3 三核，同一个跳板、同样的见证门控，仍然不启动 Windows；
3. 再通过后：让 Windows 继续，用停车协议唤醒副核。那时要先补上副核 `CNTFRQ` 的见证（`../cpu-ap-field/PLAN.md` §8 第 2 项），因为它会牵动常驻代码；
4. 最后按交接文档 §11 的判据，验证四核调度。

## 10. 实现要点（离线检查，仿照 smcpub）

- **身份：** 先原样复现 `../cpu-ap-board`、`../cpu-ap-field`（12:18）、`../cpu-ap-smcpub` 的回执，再做本探测的链接。
- **对象级最小差异：** 和 12:18 的链接相比：
  - `ap-publisher.o` 里只有 `mab_smc`、`mar_cores`（或它被内联进去的函数）改变，另外新增跳板常量和记录区；
  - 启动器对象里只有观察器改变；
  - `ap-early.o`、`facts.o` 逐字节相同；
  - `ap-entry.S` 和常驻代码的镜像逐字节相同。
- **跳板单独检查：** 反汇编，确认它只读 CPSR、SCTLR、MPIDR，只写 `0x40000080..0x400000bf` 里本核那一格，最后一条是 `bx` 到字面量，没有其他分支，没有协处理器写。在 Unicorn 里以 MMU 关闭的 A15 上下文、MPIDR 1/2/3 各跑一次，确认写入的位置、内容和跳转目标都正确。
- **发布器回放：** `../cpu-ap-board` 的 10 个场景，加新场景：
  - 登记被接受：只有 CPU1 上电，只写一次 `PWRGATE_TOGGLE = 0x109`；CPU2/3 是 `launch=2`；
  - 登记被拒绝：什么都不上电；
  - 跳板读回不符：不发调用；
  - CPU1 经跳板到达入口：用 `../cpu-handoff` 的常驻代码夹具，从 IRAM 跳板一路执行到 ARM1，再走 SGI 和 RDY1；
  - 入口状态不符：`ap-entry.S` 停住，结果是 `NO_ARM`，槽里的记录正确。
- **观察器回放：** 读值和记录的组合，IRAM 槽的读取，以及抄错一位、缺行等用例。
- **变异：** 至少覆盖：
  - 跳板修改 CPSR；
  - 跳板写到别的核的槽；
  - 字面量写错；
  - r3–r7 不为 0；
  - 登记 DRAM 入口而不是 IRAM；
  - CPU2 的代数不为 0；
  - 第二次写 `PWRGATE_TOGGLE`；
  - 观察器写 IRAM；
  - 返回常数 0（读回不符时也上电）。
- **打包和上板脚本：** 仿照 smcpub 的 `pack.py`、`fieldboot.py`；判读脚本按 §4 的 8 条判定。

## 11. 顺序与同意

1. 机主审阅本方案；
2. 机主说"开始实现"后：实现，跑离线检查，写 README，停下；
3. 机主授权打包后：打包、复验，停下；
4. smcpub 上板的结果是 P1 或 P2，并且机主说"可以开始本次测试"之后，才上板，只启动一次。
