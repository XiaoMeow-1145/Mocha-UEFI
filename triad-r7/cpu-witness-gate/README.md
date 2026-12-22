# Mocha R7：逐核见证门控的 GICC 发布器

**【离线】这里是交接文档 §9.1.3 要求的"只发布已见证核"发布器：只有在启动核亲眼看到某个副核完成 ARM1 → 本核发 SGI → RDY1 的完整握手后，才把这个副核写进 MADT 和 DSDT。** 主机检查覆盖 38 个门控用例（副核侧执行的是哈希钉住的真实常驻代码）、8 种发布掩码的 ACPI 表，以及 14 个必须失败的源码变异。

**它没有接入任何板级构建。** 板级发布器 [board-publisher.c](../cpu-handoff/board-publisher.c) 仍然只发布 CPU0，定义 `CONFIG_MOCHA_AP_OWNER` 会直接编译失败。这里也没有副核启动代码：没有 SMC 登记，没有 PMC 上电，也不做复位。全程未接触设备，未运行 VM 或 Windows。这仍然不是四核结果。

## 文件

| 文件 | 内容 |
| --- | --- |
| [witness-gate.c](witness-gate.c) | 门控本体 `mwg_qualify()`。源码片段，**不含任何寄存器地址**：时钟、屏障、缓存失效，以及对 GIC 分发器的两次访问（读 `ITARGETSR0`、写 `SGIR`），都通过 `struct mwg_platform` 的回调完成。 |
| [witness-fill.c](witness-fill.c) | `winacpi_fill_witnessed()`：即生产代码 `winacpi_fill()`，只改两处。一是 GICC 行和 `Device (CPUn)` 跟随见证掩码；二是每行使用该核自己的 GIC 接口号和停泊页地址。 |
| [check.py](check.py) | 主机检查，结果写入 [receipt.json](receipt.json)。 |

## 发布规则（[`mwg_inspect`](witness-gate.c#L81)、[`mwg_qualify`](witness-gate.c#L151)）

页面布局沿用 [cpu-handoff 的隔离常驻代码](../cpu-handoff/README.md)：

- `+0x000`：OS 邮箱；
- `+0x800`：常驻代码；
- `+0xf00`：描述符；
- `+0xf20`：回执（状态、代数、MPIDR、GIC 接口、页物理地址、WFI 所在 PC）。

启动核按下列顺序处理：

1. **启动核自检。** 读本核的 `GICD_ITARGETSR0`，四个字节必须相同，并且等于"预期启动核接口"对应的独热掩码。否则三个副核一律不发布，也不发出任何 SGI。
2. **配置检查。** 对每个副核：
   - 页地址非零，按 4 KiB 对齐，且不与其他核共用；
   - GIC 接口号 ≤7，且与其他核（含 CPU0）都不相同；
   - 代数非零；
   - SCTLR.Z 字只能是 0 或 0x800；
   - 唤醒令牌只能用 bit 12:10 和 3:0，来源字段必须等于启动核接口。

   任何一项不满足，该核记为 `BAD_CONFIG`，不扫描。
3. **等待 ARM1。** 时限为门控开始后 500 ms，至少扫描一次；在恰好 500 ms 时到达的不算。每次读取前都先做缓存失效，状态字与其余字之间插入屏障。看到 ARM1 后，要求以下内容与启动核的预期完全一致，任何不同都记为 `CHANGED`：
   - 描述符的 8 个字；
   - 回执的 5 个字；
   - 冷邮箱（`+0` 为 `0xffffffff`，`+8`、`+12` 为 0）；
   - 常驻代码的全部字节。

   如果这时看到的已经是 RDY1，说明 RDY1 出现在我们发 SGI 之前，记为 `EARLY_READY` 并拒绝。FAIL、GONE 或其他状态字记为 `BAD_STATE`。
4. **发 SGI。** 先执行屏障，再写一次 `GICD_SGIR`：目标列表过滤为 0，只指向该核的接口，NSATT 为 0，INTID 取自令牌。
5. **等待 RDY1。** 时限为发出 SGI 后 500 ms。RDY1 出现后，第 3 步的全部比对重新做一遍，任何不同仍是 `CHANGED`，超时记为 `NO_READY`。
6. **生成 ACPI 表。** CPU0 总会发布。副核必须同时满足两个条件才进表：DT 拓扑门控给出 4 核（`res->cpu_count`），并且见证掩码中该核的位已置上。

门控不会写任何停泊页。所有页面数据都来自缓存失效之后的读取。

## 检查结果（2026-12-12，`check.py --verify` 两次一致）

**门控用例共 38 个。** 副核侧使用 [resident_tests.py](../cpu-handoff/resident_tests.py) 的 `AP` 夹具，在 Unicorn 中执行哈希钉住的 `resident.bin`（`5baedc5e…`），每个副核一个独立的 A15 上下文。启动核的 SGI 由测试台按 GIC 语义投递给对应副核：IAR 的来源字段取发送者接口。

为了覆盖非恒等映射，夹具故意采用以下接口号：启动核为 5，CPU1/2/3 为 3/1/2。

| 类别 | 用例 | 结果 |
| --- | --- | --- |
| 副核子集 | 8 种启动组合（无、单核、两核、三核） | 掩码恰好等于实际启动的核；每个启动核只收到 1 次 SGI |
| 时限 | CPU1 在 490 ms 时完成 ARM1 / 在 500 ms 时完成 ARM1 | 前者发布 / 后者 `NO_ARM` |
| 副核入口拒绝 | GIC 接口回读不符 | `NO_ARM`，不发 SGI |
| SGI 丢失 | 投递给 CPU3 的 SGI 被丢弃 | `NO_READY` |
| SGI 被抢占 | 唤醒时 IAR 里是一个非 SGI 中断 | 副核写 FAIL，结果为 `BAD_STATE` |
| 提前就绪 | 门控开始前副核已是 RDY1 | `EARLY_READY`，不发 SGI |
| 状态字异常 | 门控开始前已是 FAIL；状态字为 GONE | `BAD_STATE` |
| 篡改 | 常驻代码 1 字节；回执的 5 个字段（各 1 例）；发 SGI 前写邮箱；RDY1 后写邮箱；RDY1 后改唤醒令牌；代数过期 | 全部 `CHANGED` |
| 启动核接口 | `ITARGETSR0` 读到 0 / 同时含两个接口 / 接口为 4 而非 5 / 四个字节不一致 | 全部不发布，0 次 SGI |
| 配置错误 | 与 CPU0 共页、页未对齐、两核共用接口、令牌来源不对、令牌带保留位、代数为 0、SCTLR.Z 非法、WFI PC 落在代码外 | `BAD_CONFIG` |

每个用例还会检查以下几点：

- SGI 前一个事件必须是屏障；
- 发 SGI 时，门控看到的必须是 ARM1；
- SGIR 的值只使用目标和 INTID 字段；
- 被发布的核在副核内存里确实是 RDY1；
- 门控从未写过停泊页；
- 生成的 MADT 行与发布的核一一对应，接口号和页地址都取自该核的配置。

**ACPI 表：**

| 比较 | 结果 |
| --- | --- |
| 空掩码 vs 生产代码 1 核 `winacpi_fill` | 7 张表逐字节相同 |
| 全掩码 vs 生产代码 4 核 `winacpi_fill`（恒等映射、连续页） | 7 张表逐字节相同 |
| DT 只给 1 核，但掩码为全满 | 结果与 1 核相同 |
| 掩码 `0xff`（含 CPU1–3 之外的位） | 结果与全掩码相同 |

另外，8 种掩码的 DSDT 都经过 `iasl -d` 反编译：设备顺序为 `CPU0, SDC3, MTCH, AUD0` 再加上已发布的 `CPUn`，每个处理器设备的 `_UID` 都等于 n。CPU 作用域的字节数分别为 0/34/35/63/35/63/64/93（掩码 0x0–0xe），全满时与生产代码中的 `cpu_extra_aml` 完全相同。

**14 个变异全部被拒。** 每个变异只改一处源码，然后重新编译、重跑全部检查，必须至少有一项失败。变异内容如下：

- 接受提前出现的 RDY1；
- 不发 SGI；
- 不做缓存失效；
- 时限改成含等号；
- 跳过描述符比对；
- 跳过回执比对；
- 跳过邮箱比对；
- 跳过代码比对；
- 启动核接口只排除 0；
- 跳过逐核配置检查；
- 生成表时忽略见证掩码；
- 生成表时忽略 DT 门控；
- 生成表时假设停泊页连续；
- 生成表时假设接口号等于核号。

每个变异被哪一项拒绝，回执里都有记录。

**ARM 编译检查：** 使用 `arm-linux-gnueabihf-gcc 13.3.0`，选项为 `-march=armv7-a -marm -mfloat-abi=soft -O2 -Wall -Wextra -Werror -ffreestanding`。门控目标文件的结果：

- `.text` 共 1,156 B；
- 唯一的外部符号是 `memcmp`；
- 不含 `smc/mcr/mrc/msr/cps/wfi/dsb/dmb` 等指令；
- 文字池、MOVT 和旋转立即数中都没有 `0x40000000–0x7fffffff`（IRAM、GIC、PMC、Flow Controller 所在范围）的常量。

ACPI 生成部分也能通过编译，外部符号只有 `memcpy/memset/memcmp`。

## 接入前必须满足的条件【推断】

以下条件这里都没有实现，也没有验证：

- **副核启动代码。** 按 [cpu-stock-release](../cpu-stock-release/README.md) 的流程表：用 SMC `0x82000001` 登记 NS 入口；读 `PWRGATE_STATUS` 后，只对断电的分区写 `PWRGATE_TOGGLE`。NS 入口按 MPIDR 选页，以 `r0` 等于页地址的方式进入 `resident_enter`。启动前，启动核必须写好以下内容并清理缓存：常驻代码、描述符、清零的回执、冷邮箱。
- **GIC 准备。** 常驻代码的 owner 义务（[cpu-handoff 合约](../cpu-handoff/README.md)）：
   - SGI 只能分到对应的组和优先级；
   - 使用 EOImode=0；
   - 不能有残留的、符合令牌的 SGI。

   门控无法检查副核那一侧的分组寄存器。
- **页面生命周期。** 只要有任何副核被启动过，它的页就必须一直保持保留状态，不论最后是否发布。现有的 [`winprobe_uninstall`](../cpu-mp-madt/passive-acpi-4cpu.c#L549) 会释放全部停泊页，接入时必须改掉。
- **耗时。** 门控是阻塞的，最坏约 2 s（500 ms 等 ARM1，加上每核 500 ms 等 RDY1）。

## 未覆盖

- 副核在 Unicorn 中执行，CP15 读值、GIC 寄存器和唤醒都是注入的；SGI 投递、缓存一致性和时序都是模型，不是观测。
- Windows 15035 能否接受非连续的处理器集合（例如只有 CPU0 和 CPU2）没有测试。
- 与板级发布器的集成、真实的启动核 `ITARGETSR0` 读数、副核真实到达，均未做。

## 复验

在 `mocha-uefi/` 下执行（需要系统 Python 的 Unicorn 2.1.4、`cc`、`.deps/acpica` 中的 iasl，以及 `.deps/sysroot` 中的 ARM 工具链）：

```sh
/usr/bin/python3 -B triad-r7/cpu-witness-gate/check.py --verify
```

脚本先核对三个钉住输入的哈希：

| 输入 | SHA-256 |
| --- | --- |
| `cpu-mp-madt/passive-acpi-4cpu.c` | `d63b28bd…` |
| `resident.bin` | `5baedc5e…` |
| `resident.nm` | `a64664cf…` |

全部检查耗时约 30 s。临时文件放在 `/var/tmp`，运行结束后自动删除。不带参数运行时打印回执；`--write` 只在回执不存在时创建。

| 文件 | SHA-256 |
| --- | --- |
| witness-gate.c | `80d3c47e…0b9a44f6` |
| witness-fill.c | `ee539faa…6671f819` |
| check.py | `c53902ff…8c6b7435` |
| receipt.json | `35df1fc4…6cc3ebf1` |
