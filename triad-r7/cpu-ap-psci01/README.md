# CPU1 单核 IRAM 入口：按 Android 的 PSCI 形式发调用（构建与离线校验）

**状态：** 【离线】2026-12-19 实现。`build.py --write` 写出回执，`--verify` 独立复跑与回执逐字节一致（§6）。
- **没有打包，也没有上过板。**
- 这是**主动启动副核的实验镜像**，在板上属于 `../EXPERIMENT-HOLDS.md` 所说的那一类：在见证之前先请求上电（§5）。
- 任何上板使用都要先另写方案、备好恢复路径，并取得机主同意。
- 【离线，12/19】先做的不上电探测版在 `../cpu-ap-psciprobe`：同一个调用，只记录，不给任何核上电。
- 【真机，12/19 18:48】探测版测到 `r0=0`（MEASURED，`../2026-12-19b-ap-psciprobe-1-field.json`）。
- 【离线，12/19】上板方案见 `PLAN.md`（待机主审阅）：建议上板前先加回"r0=0 才上电"这道门槛（方案 A）。本目录的镜像没有打包。
- 【离线，12/20】方案 A 已实现在 `../cpu-ap-psci01g`（回执 `ad2de6f2…`，链接产物 `d124ea28…`，43 个变异被拒绝）：只有 IRAM 完好并且 r0=0 才上电。没有打包，没有上板。

## 0. 这是什么

**依据：** `../cpu-android-smp`（12/19，【离线】反汇编板上 Android 内核 `c06557dd…`）。那个内核：
1. 把自己的复位处理代码复制到 IRAM `0x40000000`；
2. 用 PSCI 0.1 `CPU_ON` 交出这个地址，一次，寄存器为 `(0x84000003, 0, 0x40000000, 0)`，**不检查返回值**；
3. 副核只用 PMC `PWRGATE_TOGGLE` 上电。

我们 12/13 从 U-Boot 发的是 `(0x82000001, 地址, 0)`。四次调用覆盖三种地址，其中包括 `0x40000000`，返回值都是 `ffffffe8`。见 `../cpu-ap-smcarg` §11 和 `../cpu-ap-smcpub` §11。

**镜像怎么改：** 以 `../cpu-ap-iram1` 为底。那份镜像已经具备：
- 256 字节的 IRAM 跳板；
- 只配置 CPU1；
- 只用 PMC 上电；
- 见证门控；
- 观察器。

本目录**只改 `mab_smc()` 一个函数**，在 iram1 那段函数文本上做精确替换。`ap-retain.c` 和 `observe.h` 都直接用 iram1 的，不改。

```diff
+#define MAB_PSCI_CPU_ON		0x84000003u	/* cpu_on of the board's device tree */
+	(void)fn;	/* the registration call id mal_launch() passes is not sent */
+	(void)arg2;
-		register u32 r0 asm("r0") = fn;
-		register u32 r1 asm("r1") = MAB_IRAM;
-		register u32 r2 asm("r2") = arg2;
+		register u32 r0 asm("r0") = MAB_PSCI_CPU_ON;
+		register u32 r1 asm("r1") = 0;
+		register u32 r2 asm("r2") = MAB_IRAM;
-	rec[1] = fn;
-	rec[2] = MAB_IRAM;
-	rec[3] = arg2;
+	rec[1] = MAB_PSCI_CPU_ON;
+	rec[2] = 0;
+	rec[3] = MAB_IRAM;
-	return bad ? 1 : out0;	/* 0 only if the call returned 0 and the trampoline is intact */
+	return bad ? 1 : 0;	/* r0 recorded only; 0 if the trampoline is intact */
```

函数前的说明注释也重写了。

**改动后的行为：**
- **调用：** `r0=0x84000003`（板上设备树的 `cpu_on`）、`r1=0`（目标）、`r2=0x40000000`、`r3–r7=0`。r3–r7 沿用 iram1，清零。
  - 全固件仍只有一条 `smc`。
  - 调用时机和 iram1 相同，没有改。
- **记录：** 屏幕上的 `smc calls=… fn=… a1=… a2=…` 依次显示发出的 r0、r1、r2，所以应当读到 `fn=84000003 a1=00000000 a2=40000000`。
- **返回值只记录。** IRAM 跳板在调用前读回一致、调用后也没变时，`mab_smc()` 就返回 0，启动流程随即给 CPU1 上电：写一次 `PWRGATE_TOGGLE=0x109`。
  - 这一点与 iram1 不同：iram1 只有在 r0=0 时才上电。
  - 这样改是照 Android 的做法。代价见 §5。

## 1. 与 iram1 的对象级差别（回执 `object_comparison`）

- 与 iram1 的链接相比：
  - `ap-publisher.o` 33 个节中**只有 `.text.mab_smc` 不同**，没有增减节或符号；
  - `diagnostic-ap-field.o`（观察器）、`facts.o`、`ap-early.o` 逐字节相同。
- 与 12:18 上板的门控镜像相比：差别和 iram1 一样，仍是 `mab_smc`、内联了 `mar_cores` 的函数、记录区和跳板常量。

构建时依次复现三份回执，复现不了就停：
1. `../cpu-ap-board`；
2. `../cpu-ap-field`（12:18 上板的镜像）；
3. `../cpu-ap-iram1`。

## 2. 回放（`replay.py`）

`replay.py` 由 `../cpu-ap-iram1/replay.py`（`87c24aa5…`，在 `build.py` 里固定了哈希）复制而来，改了 20 处：删 33 行、加 49 行。改动是：

- **调用模型变严。** r0–r7 必须恰好是 `(0x84000003, 0, 0x40000000, 0, 0, 0, 0, 0)`，否则报错。
  - 返回的 r0 由场景给定，默认 0；r1、r2 默认原样返回，场景可以改。
  - "地址是否被接收"是单独的场景设置 `takes`，默认等于"r0 为 0"。
  - 只有地址被接收，上电的 CPU1 才会从 `0x40000000` 起跑；没被接收，CPU1 上电了但什么都不跑。
- **判读表删掉了"返回非 0、不上电"那一行。** 判据第 3 条改为 `calls=1, fn=84000003, a1=0, a2=40000000`，不再要求 r0=0。
- **基础场景"监视器拒绝"。** cpu-ap-board 原有 10 个基础场景，这一个的预期改了：原来不上电，现在是"CPU1 上电但没跑跳板"。
- **附加场景。** 原有一个附加场景被替换成 4 个，附加场景从 9 个变为 12 个：
  - `ffffffe8` 且地址未被接收 → 上电、未跑，判 FAIL，行"CPU1 partition on, trampoline not run"；
  - `ffffffe8` 但地址被接收 → **PASS**（r0 只记录）；
  - 返回 0 但地址未被接收 → 上电、未跑；
  - 返回 0，r1、r2 被改写 → PASS，记录如实显示改写后的值。
- **照片判读自检。** 共 22 例，比 iram1 多 2 例，包括"旧登记调用 `fn=82000001` 被判为不符"。

**全部 22 个场景的结果：**
- 6 个 PASS；
- 4 个"上电但未跑"；
- 14 个给 CPU1 上了电；
- 每次上电都只写一次 `0x109`，并且都在调用之后；
- CPU2、CPU3 从不配置。

逐个场景的记录和判读见回执 `publisher_replay`。

## 3. 屏幕

与 iram1 完全一样：标题、7 行记录、27 个值、尾行。区别只在调用那一行：

```
smc calls=00000001 fn=84000003 a1=00000000 a2=40000000 cpsr=…
smc out r0=… r1=… r2=… sum=…
```

r0 原样显示，不作解释。

## 4. 判读

```bash
python3 -B "triad-r7/cpu-ap-psci01/replay.py" --judge 抄录文件
```

判据与 iram1 的 PLAN.md §4 相同，只有第 3 条换成上面的写法。行表与 iram1 §5 相同，去掉了"返回非 0"那一行。

## 5. 限制与风险（回执 `limits`）

- **只做了主机上的链接、对象、符号和 Unicorn 回放。** 没有打包，没有上板。
- **调用形式是照 Android 内核抄的。** 从 U-Boot 发同样的调用能不能把 CPU1 交给我们的跳板，是【推断】，正是这个实验要测的。
  - Android 是在内核里发的，IRAM 里放的是内核自己的处理代码；我们放的是 iram1 的跳板。
- **r0 不再拦住上电。** 如果前级固件没有接收这个地址，CPU1 仍然会上电，之后它做什么，模型里没有。
  - 这正是 `../EXPERIMENT-HOLDS.md` 封存的原因：在见证之前先请求上电。
  - 见证门控只能限制发布给 Windows 的核数，撤销不了已经做过的硬件动作。
- **调用模型只是模型。** 它按场景回答，预测不了板子的行为。
- **其余部分的限制同 iram1。** 跳板、IRAM 处理、记录、观察器都是 iram1 的。

## 6. 离线校验

```bash
python3 -B "triad-r7/cpu-ap-psci01/build.py" --verify
```

`--write` 用时约 14 分钟；之后 `--verify` 独立复跑，与回执逐字节一致，输出：
```
OK: 10+12 publisher scenarios, 60 observer runs, 40 mutations rejected; raw b9031b57bacfe814
```

| 文件 | SHA-256 |
|---|---|
| `build.py` | `0769ac6aef2c8f8bd069250b4b07ec572e26ebaa15e57602afd42eab4e26ab7d` |
| `replay.py` | `c99bb25fbcf48bf903a70ef0d4b7c5565d07616b2223942b95c04338c3ff6da7` |
| `receipt.json` | `d597ba1321a69e37639110e7c7478c69f9ab6680a033731c281c529547020cb5` |

- 链接后的 firmware.bin：`b9031b57bacfe814af8c0693c4ff153373615d9959b2032cc4fbd578189a9ab8`
- ap-publisher.o：`3b1eed27eabbd4366240d8b6102a17031c8da2a2439aae3f8c17abb7e66e6182`

**变异：** 共 40 个，每个都重新链接，全部被拒绝：
- cpu-ap-field 的 13 个；
- 沿用 iram1 的 19 个；
- 本目录新增的 8 个：
  - 发出的是传进来的登记调用号；
  - 目标写成 1；
  - 入口写成停车页；
  - r1 与 r2 对调；
  - 恢复"r0 决定上电"；
  - 忽略调用后的 IRAM 复核；
  - 记录里 a1 与 a2 对调；
  - 不记录 r0。

## 7. 没做的事

- 没有碰平板，没有打包。
- `../cpu-ap-iram1`、`../cpu-ap-board` 等模块的文件和回执都没有改动。
- 没有分析前级固件内部，也没有解释任何返回值。
