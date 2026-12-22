# CPU1 单核：从 IRAM 入口启动并见证（构建与离线校验）

**状态：** 【离线】2026-12-13 按 [PLAN.md](PLAN.md) 实现，回执和复验见 §9；同日按机主"授权打包"在主机上打包（§11）。**没有上过板，也不上板：** 上板前提是 `../cpu-ap-smcpub` 的结论为 P1 或 P2，而那次探测 2026-12-13 23:52 上板的【真机】结论是 P3（`../cpu-ap-smcpub/README.md` §11）。`fieldboot.py --check` 读那份记录后报告前提不满足，`--boot` 会在查询设备之前停下。

## 0. 这是什么

**依据（PLAN.md §0）：** 同型号 Mocha 上的公开 Linux 移植（Pisces-Moze/mocha-moze-linux `c6b38f69…`）在普通世界一侧只做三件事：
1. 把一小段代码拷进 IRAM `0x40000000`，再登记这个地址：r1 = `0x40000000`，其余参数为 0；
2. 只用 PMC 给副核分区上电；
3. 副核从 IRAM 那段代码进入 DRAM。

我们 12:18 的门控镜像在第 2 步上已经一样，差别只在第 1 步：我们登记的是 DRAM 里的入口。

**镜像怎么改：** 以 12:18 门控镜像（`../cpu-ap-field`）为基础，用精确文本替换改三处暂存副本，不改其他模块的任何文件：
- **`ap-board.c` 的 `mab_smc()`**（整个函数替换，和 smcret/smcarg/smcpub 一样）：
  1. 读 IRAM 开头 64 个字，记下校验和与前两个字；
  2. 写入 256 字节：跳板（14 条指令）、标记 `TRM1`、入口字面量（= arg1 = CPU0 停车页 + `0x800`，即原样不动的 `ap-entry.S`）、其余全 0，然后读回核对；
  3. 读回有差异：**不发调用**，返回 1，什么都不上电；
  4. 没有差异：发一次登记调用，r0 = `0x82000001`，r1 = `0x40000000`，r2 = 0，r3–r7 = 0，全固件只有这一条 `smc`；
  5. 调用返回后再核对一次 IRAM：有变化就返回 1，不上电；没有变化才**返回 r0**。r0 为 0 时，原有启动流程照常给已配置的核上电。
- **`ap-retain.c` 的 `mar_cores()`**，只改一行：只有 CPU1 的"代数"非 0。CPU2、CPU3 因此在 `mal_launch()` 里是 `BAD_CONFIG`：不准备停车页、入口表填 0、**分区不上电**；门控把它们记为 `BAD_CONFIG`（`gate=7`）。
- **观察器（本目录 `observe.h`）：**
  - 显示记录区 16 个字（四行，两个校验和）和 IRAM 里 CPU1–3 的入口槽（三行，一个校验和）；
  - 入口槽只读，不写；
  - 再读 12/12 那 27 个值，然后停在 WFI。

**不变的部分：**
- `ap-entry.S`、常驻代码、见证门控、启动流程（`ap-launch.c`）、ACPI 发布、停车页规则都不变；
- 只写 PMC `PWRGATE_TOGGLE`，最多一次 `0x109`；
- 不写 EVP、CAR、流控、钳位；
- 不启动 Windows。

## 1. 与方案的差别（PLAN.md 已同步改正）

- **CPU2/3 的门控值是 7，不是 255。** 方案初稿写的是 `gate=255`。读 `witness-gate.c` 后发现：只要 CPU1 上电，`mwg_qualify()` 就会运行，并对代数为 0 的核记 `MWG_BAD_CONFIG`（7）。只有什么都没上电时，三个核才都是 255。判据、屏幕草案、判读表已改。
- **调用后再核对 IRAM。** 方案只在调用前读回。实现里调用返回后再比一次，差异数记为 `later`：不为 0 就不上电。这样副核出复位时，跳板一定还是写进去的样子。判读表加了一行。
- **记录区是 16 个字。** `mocha_ap_iram[16]`，前 8 个字是 IRAM 步骤，后 8 个字是这一次调用。所以 IRAM 信息分成两行显示（`iram steps=…`、`iram bad=…`）。
- **判据第 2、6 条写得更具体。** 第 2 条要求 `tramp` 等于按屏幕上的 `entry` 重新算出的设计校验和，`entry` 是某页 + `0x800`；第 6 条要求 `GICC0` 的 `mailbox` + `0x800` = `entry`。这样能从照片上直接证明 IRAM 里是我们的跳板，入口指向 CPU0 的停车页。
- **尾行缩短为** `Mocha R7 | CPU1 test done | Windows will not start | hold power to turn off`（75 个字符）。方案里的写法有 81 个字符，超过 78。

## 2. 跳板（`build.py` 的 `TRAMP_S`；`replay.py` 的 `TRAMP`；链接进镜像的 `mab_iram_tramp`）

```
0x00  mrs   r1, cpsr                  e10f1000   入口 CPSR，原样记录，不修改
0x04  mrc   p15, 0, r2, c1, c0, 0     ee112f10   SCTLR
0x08  mrc   p15, 0, r3, c0, c0, 5     ee103fb0   MPIDR
0x0c  and   r0, r3, #3                e2030003   Aff0：槽号只可能是 0..3
0x10  adr   ip, slots                 e28fc068   0x40000080
0x14  add   ip, ip, r0, lsl #4        e08cc200   每核 16 字节
0x18  str   r3, [ip, #4]              e58c3004   MPIDR
0x1c  str   r1, [ip, #8]              e58c1008   CPSR
0x20  str   r2, [ip, #12]             e58c200c   SCTLR
0x24  ldr   r0, mark                  e59f000c
0x28  str   r0, [ip]                  e58c0000   标记最后写
0x2c  dsb   sy                        f57ff04f
0x30  ldr   r0, entry                 e59f0004
0x34  bx    r0                        e12fff10   进入原样不动的 ap-entry.S
0x38  .word 0x314d5254 ("TRM1")
0x3c  .word <CPU0 停车页 + 0x800>（mab_smc 写入）
0x40..0x7f  0
0x80..0xbf  四个槽，每个 16 字节：标记、MPIDR、CPSR、SCTLR（开始时全 0）
0xc0..0xff  0
```

**三处副本互相核对：**
- 构建时现场汇编 `TRAMP_S`，得到的 256 字节必须等于 `replay.design(0)`；
- objdump 列出的 14 条指令依次是 `mrs mrc mrc and add add str str str ldr str dsb ldr bx`；
- 链接后的常量 `mab_iram_tramp`（60 字节，只读）逐字等于 `replay.TRAMP`，并且只有 `mab_smc` 引用它。

**单独运行（`replay.tramp_unit()`）：**
- 环境：Unicorn，Cortex-A15，MMU 关闭；
- 输入：MPIDR 取 `80000000..80000003` 和 `80000101`，入口状态取 (`1d3`, SCTLR `00c50078`) 和 (`193`, SCTLR `00c5007d`)，共 10 组；
- 每组都要求：恰好 14 条指令后跳到入口字面量；只读两个字面量；只按 MPIDR、CPSR、SCTLR、标记的顺序写本核那一格；CPSR 前后完全相同。

## 3. 屏幕（回放得到的样子；数值是合成的，不是预测）

板上先出现 U-Boot 行和 `WINPROBE` 行。通过时 `WINPROBE` 行是：

```
WINPROBE CPU1 launch=1 gate=0
WINPROBE CPU2 launch=2 gate=7
WINPROBE CPU3 launch=2 gate=7
WINPROBE GICC performance GSIV=…
WINPROBE GICC0 parking v1 mailbox=<页> mpidr=0
WINPROBE GICC1 parking v1 mailbox=<页 + 0x1000> mpidr=1
WINPROBE ACPI RSDP=… GICD=… GICC=… timer=…
```

然后是加载器行和观察器：

```
Mocha R7 | IRAM entry, CPU1 only, then board facts (read only)
iram steps=00000004 before=f23c576c w0=9e3779b9 w1=3c6ef372
iram bad=00000000 tramp=cc3d7cb8 later=00000000 entry=dc83b800 sum=636393cf
smc calls=00000001 fn=82000001 a1=40000000 a2=00000000 cpsr=600000d3
smc out r0=00000000 r1=40000000 r2=00000000 sum=00000673
entry1 mark=314d5254 mpidr=80000001 cpsr=000001d3 sctlr=00c50078
entry2 mark=00000000 mpidr=00000000 cpsr=00000000 sctlr=00000000
entry3 mark=00000000 mpidr=00000000 cpsr=00000000 sctlr=00000000 sum=af91798a
reading 21 registers and 6 CPU values
begin schema=board-facts/1
…（12 行，同 12/12）
end result=read sum=…
Mocha R7 | CPU1 test done | Windows will not start | hold power to turn off
```

最长的一行 77 个字符（控制台 96 列，见 `../cpu-ap-smcpub/README.md` §10.3）。

## 4. 判读

```
python3 -B replay.py --judge 抄录文件
```

抄录文件里一行对应屏幕上的一行。输出 PASS 或 FAIL、不满足的条目（PLAN.md §4 的 8 条）、PLAN.md §5 的行，以及各个值：
- 每个槽的 CPSR 模式名，以及 CPSR 低 10 位是否为 `1d3`；
- SCTLR 的 M、C、I 位是否为 0；
- `tramp` 是否等于设计值。

**判读行的顺序（`replay.row()`，看结果前定好）：**
1. 记录为空 → 没走到登记调用；
2. 没发调用 → 读回有差异；
3. 调用后 IRAM 有变化；
4. 没上电的核的槽不为 0 → **停止这条路线**；
5. 8 条全满足 → 通过；
6. r0 不为 0；
7. CPU1 `launch=5/6/7`；
8. `launch=1 gate=2`：槽里有标记 → 停在 `ap-entry`；槽为空 → 没执行跳板；
9. `gate=6`；
10. `gate=3/4/5`；
11. 其他。

## 5. 离线检查（结果在 `receipt.json`）

### 5.1 身份
1. `../cpu-ap-board` 的链接复现它的回执，常驻代码和 `ap-entry` 的镜像哈希也与回执一致；
2. `../cpu-ap-field` 的链接复现它的回执（12:18 上板的那份），并且发布器对象就是 `../cpu-ap-board` 回执里的那两个；
3. `../cpu-ap-smcpub` 的链接复现它的回执（已打包、还没上板的那份）。

### 5.2 对象级最小差异（与 12:18 比）
- `ap-publisher.o`：
  - 只有 `.text.mab_smc` 和 `.text.winprobe_install_acpi` 改变（`mar_cores()` 被内联在后者里）；
  - 只新增 `.data.mocha_ap_iram`、`.rodata.mab_iram_tramp` 两节和这两个符号。
- 启动器对象：只有 `.text.mocha_show_ap_facts` 改变。
- `ap-early.o`、`facts.o`：逐字节相同。

### 5.3 整体链接
- `../cpu-ap-board` 的 `linked_checks()`：全固件一条 `smc`，在 `mab_smc` 里。
- 记录区：
  - 一个 64 字节的 `.data` 对象，初值是 (`00`×4 + `ff`×28)×2，在重定位范围内、RAM 盘以下；
  - 只被 `mab_smc` 和观察器通过字面量引用，两者都没有 MOVW/MOVT；
  - 记录区地址恰好也是 `winprobe_early_stack_top`。crt0 里那个字面量在 12:18 的链接里就在同一个 pc，所以接受。
- 观察器：
  - 依次调用 `puts`、7 次 `printf`、`puts`、`video_sync_all`、`mocha_board_facts`；
  - 不用协处理器、`smc`、`msr`/`mrs`、`cps` 等被禁指令；
  - 以唯一的 WFI 循环结束。
- 读数函数与 12/12 相同。
- 物理块写和擦除桩照旧返回 0。

### 5.4 观察器回放（Unicorn）
- 规模：4 组读数 × 5 组记录 × 3 组槽，共 60 次；另加 `../cpu-board-facts` 的 3 个读数补丁（负对照），每个都被抓到。
- 记录区和 IRAM 都只读，写一次就失败。
- 每次都要求：
  - 标题之后先读完 64 字节记录，再按顺序读 12 个槽字；
  - 再打印 7 行、"reading" 行并刷新屏幕；
  - 然后才是 21 次寄存器读和 6 次 CPU 读；
  - 屏幕文字逐行等于 `replay.screen()`。

### 5.5 发布器回放（Unicorn；调用和副核到达都是模型）

**模型：**
- `../cpu-ap-board` 的会话，加上 IRAM 模型：CPU0 只能在 `mab_smc` 里，用对齐的字访问 `0x40000000..0x400000ff`；
- 调用模型：记录 r0–r7、CPSR、调用时的 IRAM，按场景作答；
- 副核模型：上电的核从登记的地址开始，按场景的入口状态运行；IRAM 已映射，跳板只能写本核那一格，之后跑真实的 `ap-entry.S` 和常驻代码。

**每个场景都检查：**
- CPU0 的 IRAM 访问序列：64 读、64 写（设计）、64 读，发了调用的再加 64 读；
- 调用时 IRAM 等于设计；
- 安装结束时 IRAM 等于设计加上实际运行过的核的槽；
- 记录区等于模型；
- 判读器对这次安装的输出加观察器屏幕（PMC 状态取模型最后的值）给出写定的结论和判读行。

**所有场景合起来还检查：**
- PMC 写只可能是一次 `0x109`；
- CPU2/3 从未被配置；
- 没有调用就没有上电。

| # | 场景 | CPU1 | 门控 | 结论 / 判读行 |
|---|---|---|---|---|
| 1 | 12-12 板上读数；移除；同一会话再装一次 | POWERED | OK | PASS |
| 2 | board_init_f 时 MMU 和 D-cache 已开 | — | — | 没走到调用 |
| 3 | NSACR.NS_SMP 为 0 | — | — | 没走到调用 |
| 4 | ACTLR.SMP 写入不生效 | — | — | 没走到调用 |
| 5 | ACTLR.SMP 已置位 | POWERED | OK | PASS |
| 6 | MC_SECURITY_CFG0 读为 0 | SECURE_STATE | — | 没走到调用 |
| 7 | ITARGETSR0 读为 `0x02020202` | — | — | 没走到调用 |
| 8 | 调用返回 `ffffffff` | SMC_REFUSED | — | r0 非 0 |
| 9 | CPU2 分区本来就开着 | POWERED | OK | FAIL（第 7 条），其他 |
| 10 | 发给 CPU3 的 SGI 丢失 | POWERED | OK | PASS（CPU3 不参与） |
| 11 | 调用返回 `ffffffe8`（12/13 的值） | SMC_REFUSED | — | r0 非 0 |
| 12 | IRAM 写不进去 | SMC_REFUSED（没发调用） | — | 读回有差异 |
| 13 | 调用期间 IRAM 第 1 字变了 | SMC_REFUSED | — | 调用后 IRAM 有变化 |
| 14 | IRAM 原来全 0 | POWERED | OK | PASS |
| 15 | CPU1 分区本来就开着 | ALREADY_ON | — | PMC 那一步 |
| 16 | CPU1 进入时 FIQ 未屏蔽（CPSR `193`） | POWERED | NO_ARM | 停在 `ap-entry`（槽里有标记） |
| 17 | CPU1 进入时 MMU 开着（SCTLR `00c5007d`） | POWERED | NO_ARM | 停在 `ap-entry`（槽里有标记） |
| 18 | CPU1 上电但不运行 | POWERED | NO_ARM | 没执行跳板（槽为空） |
| 19 | 发给 CPU1 的 SGI 丢失 | POWERED | NO_READY | 发 SGI 后没有 RDY1 |

场景 1–10 是 `../cpu-ap-board` 的场景：early/remove 步骤、保留页、夹具都与它的回执一致。19 个场景里 4 个 PASS，9 个给 CPU1 上了电。

### 5.6 判读自检
- `replay.judge_cases()`：20 张合成照片，每张都得到写定的不满足条目和判读行。其中包括：
  - 方案初稿的 `gate=255`；
  - 旧流程里 CPU2 也上电；
  - 照片上 CPU2 分区开着；
  - `tramp` 不是设计值；
  - `entry` 不在 GICC0 那一页；
  - 错一位、缺行、CPU 行滚出屏幕、缺尾行。
- `replay.transcription_checks()`：任何一行错一位，或缺一行，都会被拒绝。
- 屏幕行宽不超过 78 个字符。

## 6. 变异（35 个，每个都重新链接，必须被至少一层拒绝）

#1–#13 是 `../cpu-ap-field` 的 13 个，#14–#35 是本模块新增的 22 个。明细（每层的拒绝原因）在 `receipt.json` 的 `mutations`。

| # | 文件 | 变异 | 拒绝的层 |
|---|---|---|---|
| 1 | `observe.h` | 观察器返回而不是停住 | 链接检查、观察器回放 |
| 2 | `sd_diagnostic.c` | 先启动 Windows 再进观察器 | 链接检查 |
| 3 | `observe.h` | "reading" 行在读数之后才刷新 | 链接检查、观察器回放 |
| 4 | `observe.h` | 观察器写 PMC `PWRGATE_TOGGLE` | 链接检查、观察器回放 |
| 5 | `observe.h` | 观察器发 SMC | 链接检查、观察器回放 |
| 6 | `observe.h` | 停机时打开中断 | 链接检查 |
| 7 | `observe.h` | 停机前不刷新屏幕 | 链接检查、观察器回放 |
| 8 | `observe.h` | 尾行写成 Windows 继续 | 链接检查、观察器回放 |
| 9 | `observe.h` | CPU 值打印顺序错 | 观察器回放 |
| 10 | `observe.h` | 27 值校验和漏最后一个 | 观察器回放 |
| 11 | `facts.c` | 读数函数读 `GICC_IAR`（会确认中断） | 观察器回放 |
| 12 | `facts.c` | 读数函数读 CNTFRQ 而不是 NSACR | 观察器回放 |
| 13 | `facts.c` | 读数函数写出 `out[]` 之外 | 观察器回放 |
| 14 | `ap-board.c` | 跳板第一条改成 `cpsid aif`（修改 CPU 状态） | 链接检查、发布器回放 |
| 15 | `ap-board.c` | 跳板写到下一个核的槽（`lsl #5`） | 链接检查、发布器回放 |
| 16 | `ap-board.c` | 入口字面量写成 IRAM 地址 | 发布器回放 |
| 17 | `ap-board.c` | 调用时 r3 = 1 | 发布器回放 |
| 18 | `ap-board.c` | 调用时 r7 = arg1 | 发布器回放 |
| 19 | `ap-board.c` | 登记停车页入口（arg1）而不是 IRAM | 发布器回放 |
| 20 | `ap-board.c` | 读回不符时返回 0 | 发布器回放 |
| 21 | `ap-board.c` | 忽略调用后的 IRAM 核对 | 发布器回放 |
| 22 | `ap-board.c` | 不管调用返回什么都返回 0 | 发布器回放 |
| 23 | `ap-board.c` | 只写前 16 个字（槽没清零） | 发布器回放 |
| 24 | `ap-board.c` | IRAM 写超过 256 字节 | 发布器回放 |
| 25 | `ap-board.c` | 读回差异不计数 | 发布器回放 |
| 26 | `ap-board.c` | 步骤停在 3 | 发布器回放 |
| 27 | `ap-board.c` | `PWRGATE_TOGGLE` 写两次 | 发布器回放 |
| 28 | `ap-retain.c` | CPU2 也被配置 | 发布器回放 |
| 29 | `ap-retain.c` | 一个副核都不配置 | 发布器回放 |
| 30 | `observe.h` | 观察器写 IRAM | 观察器回放 |
| 31 | `observe.h` | 观察器把 CPU0 的槽当成 entry1 | 观察器回放 |
| 32 | `observe.h` | entry1 显示 CPU2 的槽 | 观察器回放 |
| 33 | `observe.h` | 槽校验和漏最后一个字 | 观察器回放 |
| 34 | `observe.h` | 调用校验和漏最后一个字 | 观察器回放 |
| 35 | `observe.h` | 记录在读数之后才打印 | 链接检查、观察器回放 |

按层统计：链接检查拒绝 11 个，观察器回放 17 个，发布器回放 16 个。每个变异至少被一层拒绝。

## 7. 限制

- 只有主机上的链接、对象、符号、打包读回和 Unicorn 检查。没有在设备上运行。
- 抄的是公开 Linux 6.12 Mocha 移植的调用条件（PLAN.md §0）：
  - r1 = `0x40000000`，那里有代码；
  - r2 = 0，r3–r7 = 0；
  - 只用 PMC 上电。

  这在本板上能不能把 CPU1 交给跳板，是根据那份源码和它公开的四核结果推断的，不是读数。本测试要量的就是这一点。
- 调用在发布器回放里是模型：按场景作答。答 0 之后上电的核，从 r1 的地址开始，以场景给定的入口状态运行。默认状态是 SVC，A/I/F 屏蔽，MMU 和缓存关，MPIDR 为 `0x80000000 | n`。回放说明的是本镜像对每种回答和入口状态怎么做，不能预测板上会怎样。
- **上电的前提：** 调用返回 0，并且调用后 IRAM 仍是设计内容（源码和回放都证明了；反过来返回 0 的变异都被拒绝）。**配置范围：** 永远只有 CPU1，每个场景最多写一次 `0x109`。
- IRAM 的模型：
  - 是普通内存；有一个场景里写不进去，另一个场景里调用期间会变。
  - U-Boot 把 IRAM 映射为不缓存（`build/u-boot-src/arch/arm/lib/cache-cp15.c` 的 `mmu_setup`），所以 CPU0 不对它做缓存维护；副核写槽时缓存是关的。
  - 本镜像写入之后，IRAM 开头 256 字节还会不会被别的东西用，没有建模。U-Boot 只在很早的 `get_odmdata()`（`arch/arm/mach-tegra/ap.c`）读 IRAM，那时这段代码还没运行。
- 跳板只记录状态，不改状态。`ap-entry.S` 和常驻代码与 12:18 逐字节相同，由它们自己的检查决定 CPU1 能否往下走。
- 记录的是 `smc` 指令返回到 `mab_smc()` 时的寄存器。调用如果不返回，后面的都不会运行，屏幕停在观察器之前（停止条件）。
- 发布器回放有 `../cpu-ap-board` 的全部限制（它的回执里列着）。观察器回放用的读数、记录和槽都是合成的，不是预测。
- 屏幕行数：观察器比 14:33 多一行，`WINPROBE` 多一行 GICC。14:33 的照片上，最后一行下面还空着三分之一以上。

## 8. 文件与哈希

| 文件 | SHA-256 |
|---|---|
| `build.py` | `4a508a998991f3207818ab962249e62a137b035183633ed1366595c8622dcae9` |
| `replay.py` | `87c24aa5339f8450ec971fe4e846b360a3fdd8492b92ce5a2464f48342b68730` |
| `observe.h` | `e3c05bd3068cdf7701458aa9a5dc67977afa91b200e11a24076f13784f968bdb` |
| `receipt.json` | `80ff4cc0bce296c4da14d3cff0e495d82173f672d4afee0dfe8b5d4e164c5473` |
| `PLAN.md`（实现后修正，见 §1；之后只改了状态行） | `282c2959c08871d1b1be9c1b5fa5f0e3388a203c0921629a41c9ec84834e5fd6` |

链接结果（`receipt.json`）：

| 项 | SHA-256 / 值 |
|---|---|
| 链接后的 `firmware.bin` | `415729a81a0eab1e9354f872c53eeba2cd3c71c8b425e9165b2d4904019bc1b4` |
| 符号表 | `e7b7153c3bffb1711b116395baca663743395db12b67ca9994fcc1234dd20ee7` |
| `ap-publisher.o` | `be9892c2c0a39ac3fd3940e6754f68d359c7852ff3d5a7c59648941974b2651f` |
| `ap-early.o`（与 12:18 相同） | `40a1e2804c169ac8c8ba63f177120bc06e1fb6bb55a7c379388582e9ab397d3f` |
| 启动器对象 | `23cbf7dce6a1580bf7724fc70f57fbe34ccfe78c2c531d55c1c4c2f0640dfd68` |
| `facts.o`（与 12/12 相同） | `9c6b6f271275c7dee2db08e3f7284e111b33ed5d1e441ef1de63a2ad39e9b83f` |
| 跳板源码 `TRAMP_S` | `8835b4df776ac5ab02ee03c6a63bd759d98e1219ab2d15c155c3e9359b72bf90` |
| 跳板 256 字节（入口字面量为 0） | `d944347f1a7857f101f3ee8fc7b0f523180b9d20f946ae9fa2282f9a0203d611` |
| 记录区 `mocha_ap_iram` | `0x80aed980`，64 字节 |
| 跳板常量 `mab_iram_tramp` | `0x80a8bb3c`，60 字节 |

固定的输入（构建开始时逐个核对，不符就停）：
- `../cpu-ap-smcpub/build.py` `36d4bc8a…`（经它固定 smcarg、smcret、cpu-ap-field、cpu-ap-board 的脚本和回执）；
- `../cpu-ap-smcpub/receipt.json` `d880d3ea…`、`observe.h` `ef28a6c6…`、`replay.py` `0f3854d8…`；
- `../cpu-ap-retain/ap-retain.c` `6ffdf6f7…`；
- `../cpu-ap-field/replay.py` `e0d0c960…`、`../cpu-board-facts/replay.py` `22f7ce80…`。

其他模块的文件一个都没改。复验后核对：`../cpu-ap-board/ap-board.c` `80c5b7c7…`、`../cpu-ap-retain/ap-retain.c` `6ffdf6f7…`、`../cpu-ap-field/receipt.json` `8045faf6…`、`../cpu-ap-smcpub/receipt.json` `d880d3ea…`、`../EXPERIMENT-HOLDS.md` `e0f0b256…`，都不变。

## 9. 复验记录（2026-12-13，全部【离线】）

| 步骤 | 结果 |
|---|---|
| `python3 -B replay.py --selftest` | rc 0：跳板单独运行 10 组、判读器 20 张合成照片、3825 处抄写错误都按预期 |
| `python3 -B build.py --no-mutations` | rc 0，1 分 23 秒；19 个场景的结论和判读行都与 §5.5 一致 |
| 第一次 `python3 -B build.py --write` | 失败，没有写回执：变异"`PWRGATE_TOGGLE` 写两次"在不带括号的 `if` 后面多加一行，被 `-Werror=misleading-indentation` 拒绝编译。这是变异本身写错了，不是检查层的拒绝。改成带括号的写法后重跑。（失败前已有 26 个变异被拒绝。） |
| 第二次 `python3 -B build.py --write` | rc 0，16 分 44 秒，写出 `receipt.json` `80ff4cc0…` |
| `python3 -B build.py --verify` | rc 0，12 分 45 秒：`OK: 10+9 publisher scenarios, 60 observer runs, 35 mutations rejected; raw 415729a81a0eab1e` |
| `python3 -B replay.py --judge ../cpu-ap-smcarg/field-2026-12-13-transcription.txt` | FAIL，8 条全部不满足，判读行为空（读不出记录）：14:33 的旧照片不会被当成这次的结果 |

**`mab_smc` 机器码【离线】**：从 `ap-publisher.o` 反汇编逐条读过：
- 所有 IRAM 访问都是对齐的整字 `ldr`/`str`，地址是 `0x40000000 + 4i`，`i < 64`；
- 读回有差异时，在 `smc` 之前返回 1；
- 调用时 r1 = `0x40000000`，r3–r7 取自读回差异计数，执行到这里时它一定是 0；
- 调用后的核对循环不改 r0，没有差异时返回的就是调用的 r0。

## 10. 下一步（每一步都要机主同意）

1. ~~打包~~：已完成，见 §11。
2. ~~先上 smcpub~~：2026-12-13 23:52 上板，结论 P3，前提不满足（`../2026-12-13-ap-smcpub-probe-1-field.json`）。
3. ~~再上本镜像~~（前提不满足，不做）。原计划： 另一次"可以开始本次测试"之后，`python3 -B fieldboot.py --boot --tf-removed`，只启动一次，拍一张照片，长按电源关机，按 PLAN.md §4、§5 判读（`python3 -B replay.py --judge <抄录>`）。

## 11. 打包（2026-12-13，【离线】，机主已说"授权打包"）

做法与 12:18 门控镜像、13:37、14:33 和 smcpub 镜像相同：同一个源镜像里取的同一个 256 MiB RAM 盘，同一个 Android 头，物理块写和擦除桩都返回 0。

`pack.py --publish` 依次做：
1. 不带变异再跑一遍 `build.py` 的 `build()`，结果必须与 `receipt.json`（去掉 `mutations`）逐项相同；
2. 链接结果必须与回执里的 raw、符号表、各目标文件哈希相同；
3. `mp.read_back()` 只创建不覆盖地写镜像，再逐字节读回：Android 头、整个 GPT 与源镜像相同、后缀和 DTB；
4. 用 `../cpu-mp-field/replay.py`（固定哈希）的镜像解析器，确认 RAM 盘前后的代码和数据与验证过的链接逐字节相同，所以 `build.py` 的发布器回放和观察器回放适用于打包后的字节；
5. 记录区在打包字节里的地址和初值正确，跳板常量在它的地址上就是 `replay.TRAMP` 的 15 个字；
6. 从打包字节再跑一遍观察器回放，结果必须等于回执；
7. 镜像哈希不在 `../EXPERIMENT-HOLDS.md` 里，也不是 12/13 上过板的三个镜像或 smcpub 镜像。

**输出**（`build/windows-triad-r7/ram-ap-iram1-cpu1-1/`，只创建一次）：

| 文件 | SHA-256 |
|---|---|
| `mocha-triad-ap-iram1-cpu1-1.img`（269524992 字节） | `232fe0719e5144b7b07b2d25e116a6f31a2a2d43c6b2208f4efbea7ac8a1160c` |
| `verification.json` | `da9c9389930b24d8e4462538f3b94212afc911c1bb094f752cd79bd4e38a987f` |
| `firmware.nm`（= 回执的符号表） | `e7b7153c3bffb1711b116395baca663743395db12b67ca9994fcc1234dd20ee7` |
| 本目录 `replay.json`（打包字节的观察器回放） | `d8ea166c9c4d5ece44055e9e8c3d636878fd102defaf43f515e52c9cca5bb10c` |
| 本目录 `pack.py` | `6bb1a3cf7169b3cabc28a47efe3b9296935c35eb7e08ddca51cd86d7e45c64ce` |
| 本目录 `fieldboot.py` | `3886cdebf2c27cc87be293756ab1f24f89f8f1f7556267ec1c90138ca3fcbfba` |

**与 smcpub 镜像比（主机上逐字节比较）：** 大小相同；RAM 盘（偏移 976896 起 256 MiB）逐字节相同；Android 头只有内核长度一个字段不同（269521789 对 269521765，多 24 字节）；DTB 内容相同（`319a5698…`），只是位置跟着后移 24 字节。

**`fieldboot.py`：**
- `--check` 只在主机上：镜像、打包回执、链接回执、`replay.json` 都对得上固定哈希；镜像不是封存的两个、不是 12/13 上过板的三个、也不是 smcpub 镜像；报告上板前提是否满足。不运行 fastboot，不碰 USB 设备。
- `--boot` 在查询任何设备之前先核对前提：triad-r7 里恰好有一个 `*-ap-smcpub-probe-1-field.json`，它记录的抄录文件哈希对得上，用 `../cpu-ap-smcpub/replay.py`（固定哈希）判读为 MEASURED，行是 P1 或 P2。前提不满足就停，不碰设备。之后的设备步骤与 smcpub 的 `fieldboot.py` 相同：只允许一台 fastboot 设备，序列号 YOUR_SERIAL，产品 Mocha，引导程序版本，下载上限；发送前再核对一次镜像哈希和序列号；只运行一次 `fastboot -s YOUR_SERIAL boot`，不重试，不刷写、不擦除、不发 oem 命令。
- 前提检查在临时目录里用 10 组合成记录测过（真实目录里没有放任何假记录）：P1、P2 → 满足；P3、其他、INVALID、14:33 的旧照片、抄录哈希不符、记录类型不对、两份记录、没有记录 → 都不满足。

**打包记录：**

| 步骤 | 结果 |
|---|---|
| 第一次 `python3 -B pack.py --publish` | 失败，什么都没写：重建结果是 Python 对象（含元组），回执是 JSON（列表），`publisher_replay` 一项直接比较不相等。单独比较内容完全一致。改成先按 JSON 规范化再比较。 |
| 第二次 `python3 -B pack.py --publish` | rc 0，2 分 03 秒：`PASS mocha-triad-ap-iram1-cpu1-1.img: 269524992 bytes, SHA-256 232fe071…` |
| `sha256sum -c SHA256SUMS` | 三个文件都对 |
| `python3 -B fieldboot.py --check` | 主机检查通过；上板前提：不满足（还没有 smcpub 的上板记录）；没有查询设备 |
| `python3 -B pack.py --verify` | rc 0，2 分 35 秒：在临时目录独立重建，与已发布的三个文件和 `replay.json` 逐字节相同（`PASS … 232fe071…`） |

