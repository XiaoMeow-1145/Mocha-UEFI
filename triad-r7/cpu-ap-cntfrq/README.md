# 副核 CNTFRQ 见证（离线实现与复验）

**状态：【离线】2026-12-14 按机主"按方案实现"完成，并通过复验。** 方案是 [PLAN.md](PLAN.md)，回执是 [receipt.json](receipt.json)，SHA-256 `e9c29ff4217577508f040ed66c4240552b537f57692c68b2506a3125fe3c1a16`。

范围：
- **没有接入任何板级构建，没有打包，没有碰设备**，也没有用 VM 或 Windows。
- 已有模块的文件和回执一个都没改：`../cpu-handoff`、`../cpu-witness-gate`、`../cpu-ap-launch`、`../cpu-ap-board` 等仍然使用 v1。
- **CPU1–3 在板上的状态不变。** 2026-12-13 上板的结论仍是 P3，副核仍然不会启动。

## 0. 做了什么

**常驻代码 v2：** 副核在写 ARM1 之前，把自己读到的 `CNTFRQ` 记在回执的第 7 个字（`+0xf38`）。它只读这个值、记下来，不做判断。

**门控 v2：**
- 启动核先读自己的 `CNTFRQ`，记为 f0。
- 在 ARM1 和 RDY1 两次检查中，原有比对都通过后，再比较副核记下的值是否等于 f0。不等就记为新结果码 `BAD_TIMER`（9）：不发 SGI，也不发布这个核。
- f0 为 0 时，三个副核都不发布。
- 每个核读到的值都记进 `seen_cntfrq[4]`，只作记录。

两份 v2 源码都不放进项目，做法与 `../cpu-ap-iram1` 相同：`check.py` 在 `/var/tmp` 的临时目录里暂存原文件的副本，用精确文本替换改出 v2。每条替换的原文在副本里必须恰好出现一次。跑完后临时目录自动删除。v2 源码的哈希记在回执的 `staged_sources` 里：

| 暂存副本 | SHA-256 |
|---|---|
| 常驻 v2 `resident.S` | `b910f1e83455ae4125409d8cd1765bea06e78c869a757404af750f39eb7c1324` |
| 门控 v2 `witness-gate.c` | `8203d260f9a8494d34066e87d49fc44f4fbe848712408e71d041e2aa1acc6382` |
| 夹具 v2 `resident_tests.py` | `1c8a2770f7fddfa937d13a2ca76111f2cc7dbb4922e8240b6bd9256c395d33bd` |

## 1. 实现时对 PLAN 的更正

1. **常驻代码的长度。** PLAN §2.1 说总长从 1472 字节变成 1480 字节，这不对。`../cpu-handoff/resident.ld` 把 `.enter` 和 `.late` 固定在 `0xb00` 和 `0xc00`，所以只有 `.park` 变长，从 508 字节变成 516 字节，仍在 `0x300` 的上限之内。拷贝的总长度仍是 1472 字节，`.enter`、`.late` 的字节与 v1 完全相同。
2. **夹具的改动处数。** PLAN §3.1 说只改三处，实际是 9 处文本替换，多出来的两样是：
   - 新增夹具默认值 `CNTFRQ = 0x00b71b00`（合成值）；
   - 初始页里清零的回执范围从 24 字节扩到 28 字节。不扩的话，`+0xf38` 是填充字节 `0xa5`，v2 会按"回执有残留"拒绝进入。真实启动时 `../cpu-ap-launch/ap-launch.c:101` 会清零到页尾，所以这一处与真实布局一致。
3. **门控新增用例第 7 项。** 做成了两部分：一是对全部 45 个用例逐个检查 `seen_cntfrq`；二是新增一个"三个副核读到三个不同值"的用例。
4. **`seen_cntfrq` 的一条细则。** f0 为 0 时，门控在扫描任何页面之前就拒绝三个副核，所以这时副核的 `seen_cntfrq` 是 0，虽然结果码是 `BAD_TIMER`。检查脚本按这条规则验证。
5. **门控变异 6 的写法。** "不比 `CNTFRQ`"写成 `if (0 && *seen != f0)`。如果直接删掉整段比较，f0 参数就没人用了，`-Werror` 下编译不过，那样就成了"编译失败"，而不是"被检查发现"。

## 2. 复现

在项目根目录下运行：

~~~sh
python3 -B triad-r7/cpu-ap-cntfrq/check.py --verify
~~~

2026-12-14 实测约 16 秒，rc 0，输出：

```
OK: resident v2 1876cb4c4db1234a (50 tests), 45 gate cases, 10 mutations rejected
```

- 任何一个固定输入的哈希变了，脚本都直接拒绝运行。固定输入的清单见 §6。
- `--write` 只在回执不存在时才写。

## 3. 常驻代码 v2【离线】

### 3.1 构建与对比

- **v1 重建：** 用与 `../cpu-handoff/build.py` 的 `resident()` 相同的命令，从源码重建 v1，结果必须与固定的 `resident.bin`（`5baedc5e…`）和 `resident.nm` 逐字节相同。实测相同。
- **v2：**

  | 项 | 值 |
  |---|---|
  | `resident.bin` | `1876cb4c4db1234a8b6d9d2b141345853d3ec02d3b138c03e24e78967c74dd68`，1472 字节 |
  | 符号表 | `1db9fd9e83039cf393cc2fe8946a8c8bf09db4bcf6b504cc1fc9e376dacf7e32` |
  | 入口 | `0xb00`（不变） |
  | 等待点 `resident_wait` | `0x8cc` → `0x8d4` |
  | `CNTFRQ` 所在的字 | `+0xf38` |

- **逐条指令对比：** 把 v1 和 v2 的 `.park` 反汇编，分支和 ADR 的目标换成指令序号后逐条比较。v1 有 127 条指令，v2 有 129 条，差别只有以下三处：
  - `0x874`：`cmp r4, #24` 改成 `cmp r4, #28`，冷检查覆盖到 `+0xf38`；
  - `0x8b8`：插入 `mrc p15, 0, r4, c14, c0, 0`；
  - `0x8bc`：插入 `str r4, [r9, #24]`。

  这两条插在写 WFI 地址之后、写 ARM1 之前。其余指令在平移 8 字节后逐字相同，`.enter` 和 `.late` 的字节完全相同。

### 3.2 指令模型用例

模型是 Unicorn A15，CP15 读数由夹具注入。

| | 用例 | 入口拒绝且零写入 |
|---|---|---|
| v1（固定的 `resident.bin`） | 49 | 27 |
| v2 | 50 | 28 |

- v2 的用例清单等于 v1 加上 `stale_receipt_word6`，即 `+0xf38` 非 0 时必须拒绝进入。
- `arm()` 要求依次写入 7 个字：代数、MPIDR、GIC 接口、页地址、WFI 地址、`CNTFRQ`，最后是 ARM1。除了这 7 个字，页面上不能有其他变化。

**记录值用例：** `CNTFRQ` 分别取 `0`、`0x00b71b00`、`0xffffffff`，三个都是合成值。每个值都原样记在 `+0xf38`，之后完成一次正常的唤醒和交接（`arm`），交接后这个字也不变。

## 4. 门控 v2【离线】

测试台是固定哈希的 `../cpu-witness-gate/check.py` 的 `Bench`，只加了两样东西：读 f0 的回调，以及 `seen_cntfrq` 输出。副核侧执行的是 v2 常驻代码。门控编译成主机共享库，用 ctypes 调用。

- **结果码：** 已有 9 个编号不变，`BAD_TIMER` 排在最后，编号 9。
- **原有 38 个用例：** 每个副核的 `CNTFRQ` 都等于 f0。它们的结果、掩码、每核 SGI、副核结束状态和 MADT 行，都与 `../cpu-witness-gate/receipt.json`（`35df1fc4…`）逐项相同。
- **ACPI 表：** 8 种掩码的 MADT/DSDT 哈希、反编译出的设备列表和 `_UID`，与 v1 回执完全相同。填表代码没有改。
- **每个用例都额外检查以下几点：**
  - 启动核最多读一次 f0，在读完 `ITARGETSR0` 之后、第一次扫描页面之前；
  - 启动核自检不过，或常驻配置不对时，不读 f0；
  - `seen_cntfrq` 由门控自己清零；
  - 副核的值只在门控做过比较时才记，记的是门控看到的那个值。

**新增 7 个用例：**

| 用例 | 掩码 | CPU1/2/3 | SGI | `seen_cntfrq` |
|---|---|---|---|---|
| CPU2 的值与启动核不同 | `0xa` | OK / BAD_TIMER / OK | 只发给 CPU1、3 | f0, f0, `0x0124f800`, f0 |
| 三个副核都读到 0 | `0x0` | BAD_TIMER ×3 | 无 | f0, 0, 0, 0 |
| 启动核读到 0，副核也是 0 | `0x0` | BAD_TIMER ×3 | 无 | 0, 0, 0, 0 |
| CPU3 的值在 SGI 之后变了 | `0x6` | OK / OK / BAD_TIMER | 三个都发了 | f0, f0, f0, `f0^1` |
| CPU1 的 WFI 地址和计时器值都变了 | `0xc` | CHANGED / OK / OK | 只发给 CPU2、3 | f0, 0, f0, f0 |
| 启动核自检不过，同时 f0 为 0 | `0x0` | BAD_BOOT_IFACE ×3 | 无 | 0, 0, 0, 0 |
| 三个副核读到三个不同的值 | `0x0` | BAD_TIMER ×3 | 无 | f0, `0x111`, `0x222`, `0x333` |

表中 f0 指 `0x00b71b00`。

**ARM 交叉编译：** 用 `-O2 -Werror -march=armv7-a` 编译。门控只引用 `memcmp`；没有协处理器、系统或屏障指令（`CNTFRQ` 由回调读，门控自己不读）；也没有构造 `0x40000000–0x7fffffff` 范围的常量。代码段 1320 字节。

## 5. 变异（必须全部被发现）

| 位置 | 变异 | 被什么发现 |
|---|---|---|
| 常驻 | 不读 `CNTFRQ`，直接存 0 | `arm()`：回执字段或顺序不对 |
| 常驻 | 在 ARM1 之后才写 `CNTFRQ` | `arm()`：回执字段或顺序不对 |
| 常驻 | 冷检查长度仍是 24 | 入口拒绝用例 `stale_receipt_word6` |
| 常驻 | 写到 `+0xf3c` | 写入越出约定范围 |
| 常驻 | 读成 `CNTKCTL` | 夹具报告意外的 CP15 读取 `(0,14,1,0)` |
| 门控 | 不比 `CNTFRQ` | "CPU2 的值不同"：掩码成了 `0xe` |
| 门控 | 只在 ARM1 时比 | "CPU3 的值在 SGI 之后变了"：掩码成了 `0xe` |
| 门控 | 先发 SGI 再比 | "CPU2 的值不同"：CPU2 也收到了 SGI |
| 门控 | f0 为 0 时不拒绝 | "启动核读到 0"：三个核都被发布 |
| 门控 | `BAD_TIMER` 插在 `BAD_CONFIG` 前面 | 结果码编号检查 |

常驻代码的变异只交给行为用例去判，不经过 §3.1 的指令对比，因为指令对比会把它们全部拒掉，看不出用例本身有没有效。

## 6. 范围与限制

- **常驻代码只在指令模型里跑过。** CP15 读数由夹具注入，所有 `CNTFRQ` 值都是合成的，对板子上的实际值说明不了什么。
- **没有接入。** `../cpu-ap-launch`、`../cpu-ap-board` 及之后的模块仍然使用 v1 常驻代码和 v1 的 `mwg_qualify()`（4 个参数）。要接入，需要另做一步，涉及这些模块的回执。
- **不改变 P3。** 登记调用和上电步骤都不在这份代码里。
- **两个未知量仍未解决：**
  - Windows 是否会在副核上读或检查 `CNTFRQ`；
  - CPU0 的 `CNTFRQ` 从没在板上记录过。
- **没做 PLAN §3.4 的可选项**，即 3 vCPU 的 QEMU 回归。

## 7. 文件

| 文件 | SHA-256 |
|---|---|
| [PLAN.md](PLAN.md) | `0ab0d2d9242d247c2ea5f51f1e7300d3437d682f1943470a8d5eff80740205c9` |
| [check.py](check.py) | `0220f8175a348e60f0c425cc3ecc8c4c16fbb523f32bae4eb5943db8ef1b9d6b` |
| [receipt.json](receipt.json) | `e9c29ff4217577508f040ed66c4240552b537f57692c68b2506a3125fe3c1a16` |

固定输入（完整哈希见 `check.py` 的 `PINS` 和回执的 `pinned_inputs`）：

| 文件 | SHA-256 |
|---|---|
| `../cpu-handoff/resident.S` | `f143e153…` |
| `../cpu-handoff/resident.ld` | `a226a0b1…` |
| `../cpu-handoff/resident_tests.py` | `e9906c12…` |
| `../cpu-handoff/build.py` | `6376f29b…` |
| `../../cpu-r6/firmware/tegra124_late.S` | `3c6cd2c9…` |
| `build/windows-triad-r7/cpu-handoff/resident.bin` | `5baedc5e…` |
| `build/windows-triad-r7/cpu-handoff/resident.nm` | `a64664cf…` |
| `../cpu-witness-gate/witness-gate.c` | `80d3c47e…` |
| `../cpu-witness-gate/witness-fill.c` | `ee539faa…` |
| `../cpu-witness-gate/check.py` | `c53902ff…` |
| `../cpu-witness-gate/receipt.json` | `35df1fc4…` |
| `../cpu-mp-madt/passive-acpi-4cpu.c` | `d63b28bd…` |
