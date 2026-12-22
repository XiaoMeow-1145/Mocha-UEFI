# 副核入口登记调用的返回值探测：方案（草案）

**状态：** 方案 2026-12-13 写成；同日经机主同意实现，【离线】构建、回执和独立复验通过（[README.md](README.md)，差别见 README §1）；经授权打包，镜像 `c6269e5d…`（README §9）。【真机】13:37 经机主同意上板一次，判读 **MEASURED**：`r0=ffffffe8`，r1、r2 原样返回（README §11，`../2026-12-13-ap-smcret-probe-1-field.json`）。这次同意已用掉。

## 1. 为什么要做，只回答什么

【真机】2026-12-13 12:18，`../cpu-ap-field` 的门控镜像上板一次：
- 镜像 `32dd1f18c18aeb20b3748853a42298c2ed5bd053d4552cae63ed07147f1a8061`；
- 抄录 `../cpu-ap-field/field-2026-12-13-transcription.txt`，`d686cc80399b199e8a840c57bb9dd65eff34c233e7cfeb27aa8854ae352dd132`。

三个副核都是 `launch=4 gate=255`，即 `MAL_SMC_REFUSED`：CPU0 向监视器登记副核入口的调用（`0x82000001`）返回了非 0，于是什么都没有上电。可是屏幕上不显示返回值本身，所以无法判断问题出在哪一层。

这次探测**只回答一个问题**：同一个调用在真机上返回的原始寄存器值是多少。具体记录：
- 返回后的 r0、r1、r2；
- 调用时的 CPSR；
- 调用次数和三个入参。

这次探测**不回答**下面这些问题：
- 不解释为什么被拒。拿到数值以后，离线再定下一步。
- 不改启动流程，不改判据之外的任何行为。
- 不启动 Windows。

## 2. 与 12/13 镜像的差别（只有两处，加一处文字）

基准是 12/13 上板的那份链接，也就是 `../cpu-ap-field/receipt.json` 记录的 raw `1bb71a36…`。

### 2.1 `ap-board.c` 的 `mab_smc()`：调用后把寄存器写进一个记录

调用指令、r0–r2 的输入和 clobber 列表都不变；只多一次 `mrs` 读 CPSR，调用返回后做 8 次普通存储。

实现时有一处调整：CPSR 在设置 r0–r2 **之前**单独读取，调用放在内层块里。原因是 GCC 的寄存器局部变量只保证在用到它的那条 asm 处位于指定寄存器；中间夹一条 `mrs`，编译器可能挪用 r0–r2。实际编进去的是下面这段（`build.py` 的 `NEW_SMC`）：

```c
extern u32 mocha_ap_smc[8];
u32 mocha_ap_smc[8] = { 0, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u };

/* The stock TLK monitor saves the caller's r0-r12 and lr and writes r0 back. */
MAB_FN u32 mab_smc(void *ctx, u32 fn, u32 arg1, u32 arg2)
{
	u32 cpsr, out0, out1, out2;

	(void)ctx;
	asm volatile("mrs %0, cpsr" : "=r"(cpsr));
	{
		register u32 r0 asm("r0") = fn;
		register u32 r1 asm("r1") = arg1;
		register u32 r2 asm("r2") = arg2;

		asm volatile(".arch_extension sec\n\tsmc\t#0"
			     : "+r"(r0), "+r"(r1), "+r"(r2)
			     : : "r3", "ip", "lr", "memory", "cc");
		out0 = r0;
		out1 = r1;
		out2 = r2;
	}
	mocha_ap_smc[0] += 1;
	mocha_ap_smc[1] = fn;
	mocha_ap_smc[2] = arg1;
	mocha_ap_smc[3] = arg2;
	mocha_ap_smc[4] = cpsr;
	mocha_ap_smc[5] = out0;
	mocha_ap_smc[6] = out1;
	mocha_ap_smc[7] = out2;
	return out0;
}
```

关于这个记录：
- 放在已初始化的 `.data` 里，和 `mocha_ap_early` 一样，落在重定位复制的范围内。
- 初值是 `0, ff…ff × 7`。所以如果没有调用，屏幕上会显示 `calls=00000000`，其余各项全是 `ffffffff`。
- 只有观察器读它，发布器不读，所以 `launch=` 的取值逻辑不变。

### 2.2 观察器（`observe.h` 的探测版）：先显示记录，再读那 27 个值

- 记录块放在读 27 个值**之前**，并且先刷新到屏幕。这样即使读寄存器时 CPU 停住，返回值也已经显示出来了。
- 读记录只是普通内存读，不含特权指令。
- 标题行去掉开头的空行，块内只占 3 行（12/13 是空行加标题 2 行），所以整屏比 12/13 只多 1 行（见 §6 风险一）。

```
Mocha R7 | SMC return probe, then board facts (read only)
smc calls=00000001 fn=82000001 a1=dc8bb800 a2=00000000 cpsr=600000d3
smc out r0=XXXXXXXX r1=XXXXXXXX r2=XXXXXXXX sum=XXXXXXXX
reading 21 registers and 6 CPU values
begin schema=board-facts/1
...（与 12/13 相同的 12 行）
end result=read sum=XXXXXXXX
Mocha R7 | SMC probe done | Windows will not start | hold power to turn off
```

`sum` 是对 8 个记录字按观察器原有算法计算的：`sum=(sum<<1|sum>>31)^v`。它用来发现抄录错误。

### 2.3 尾行文字

尾行改成 `SMC probe done`，看照片就能分清跑的是哪一份镜像。整行 76 个字符，不超过 12/13 尾行的 78 个，避免折行。

### 2.4 保持不变的部分

- `ap-launch.c`、门控、停车页、ACPI 发布、启动器链、`facts.c`，三者都和 12/13 镜像字节一致；对象级比较见 §4。
- 如果这次调用返回 0，流程会照常给 CPU1–3 上电并跑门控，和 12/13 那次已审过的方案完全一样，屏幕上的判读也照 `../cpu-ap-field/PLAN.md` §2。这样做是为了让"这一次"和"12/13 那一次"只差一个记录。

另有一种做法是"只登记、不上电"的变体。它需要改 `ap-launch.c`，会牵动 4 份已有回执，而且与 12/13 不再可比，所以不采用。

### 2.5 不修改任何已有模块

两处改动都放在本目录新写的 `build.py` 里，用文本替换施加，每个锚点必须恰好出现一次（与现有变异机制相同）。`../cpu-ap-board`、`../cpu-ap-field` 的源文件和回执都不动，也不需要重写。

## 3. 判读（一张照片，一个结论）

结论只有两种：**MEASURED（测到了）**和 **INVALID（无效）**。这次探测不设"通过/不通过"。

判 MEASURED 要同时满足：
1. 两行 `smc` 都能完整读出，`sum` 与抄录的 8 个值对得上。
2. `calls=00000001`、`fn=82000001`、`a2=00000000`。
3. `a1` 等于 `GICC0 parking v1 mailbox=` 的值加 `0x800`，因为 CPU0 页的 PA 就是停车页基址。构建时会用回放确认这个对应关系。
4. 一致性：`r0≠0` 当且仅当三行 CPU 都是 `launch=4 gate=255`。
5. 27 个值的块能读出，校验和正确；尾行可见。

做不到上面任意一条，就判 INVALID，并写明是哪一条。

MEASURED 之后还要记录这些附带信息，只记录、不下结论：
- r0 的原值；
- r1、r2 是否等于入参 `a1`、`a2`（即是否原样返回）；
- CPSR 的模式位和中断屏蔽位；
- 27 个值与 12/13 的差别。

如果 `r0=0`，再按 `../cpu-ap-field/PLAN.md` §2 判门控。

## 4. 离线检查（实现时都要做，结果写进 `receipt.json`）

### 4.1 身份
先原样复现两份回执：
- `../cpu-ap-board/receipt.json`（`8f1c5047…`）；
- `../cpu-ap-field/receipt.json`（`8045faf6…`，raw `1bb71a36…`）。

再在同一个暂存目录里做探测链接。

### 4.2 最小差异（对象级）
逐函数比较反汇编，去掉地址列：
- `ap-publisher.o` 里只有 `mab_smc` 不同，并且只多出一个全局 `.data` 符号 `mocha_ap_smc`；
- 启动器对象里只有 `mocha_show_ap_facts` 不同，外加字符串常量；
- `ap-early.o` 和 `facts.o` 与基准字节一致，其中 `facts.o` 仍等于 12/12 的读取对象。

### 4.3 整体链接
- 照搬 `../cpu-ap-board` 的 `linked_checks()`：整个固件仍然只有一条 `smc`，在 `mab_smc` 里；MCR 只在 `mach_cpu_init`；胶水函数只被发布器调用。
- 新增：`mocha_ap_smc` 在 `.data`、在 `__image_copy_start..__image_copy_end` 之内，原始字节是 `00×4 + ff×28`；除了 `mab_smc` 和 `mocha_show_ap_facts`，没有别的函数引用它。

### 4.4 观察器
沿用 `../cpu-ap-field` 的观察器检查，并按新顺序调整：
- 先读记录、打印、刷新屏幕，再调用 `mocha_board_facts`；
- 仍然只有一个 WFI 循环，不返回；
- 不含 SMC、MCR、MRC、MSR、MRS、CPS 等指令；
- 启动器不再调用 `do_bootefi_exec`。

### 4.5 回放（Unicorn）
把 `../cpu-ap-board/replay.py` 的 SMC 模型在子类里扩展到 r0–r2。被固定的原脚本不改。场景：

（实现时按下表落实：板级回执的 10 个场景原样重跑，结果必须与回执相同；另加 3 个只改监视器模型返回值的场景。）

| 场景 | 模型返回 r0 / r1 / r2 | 期望 |
|---|---|---|
| 板级回执的 5 个"调用了"的场景（接受、SMP 位已置、CPU2 分区已开、CPU3 的 SGI 丢失、拒绝 `ffffffff`） | 回执原样 | 发布器输出与回执一致；记录等于模型；判 MEASURED |
| 板级回执的 5 个"没调用"的场景（MMU 已开、NSACR.NS_SMP 清零、SMP 写不生效、安全态、ITARGETSR0 不对） | — | `calls=0`，其余全是 `ffffffff`；判 INVALID |
| 新增：寄存器原样返回 | `82000001` / 入参 / 入参 | 三核 `launch=4`；记录 r0=82000001；判 MEASURED |
| 新增：返回 `ffffffea` 并清 r1 | `ffffffea` / `0` / 入参 | 三核 `launch=4`；记录 r1=0；判 MEASURED |
| 新增：接受但改写 r1、r2 | `0` / `0` / `5a5a5a5a` | 与"接受"相同地上电并通过门控；记录如实；判 MEASURED |

每个场景都要满足：屏幕上的记录块等于模型值，判读结果符合预期，CPSR 字段等于回放时的 CPSR。

### 4.6 判读自检
- 至少 10 个照片用例；
- 对记录块做单字符抄录错误枚举，必须全部被 `sum` 或交叉检查拒绝。

### 4.7 变异
继承 `../cpu-ap-field` 的 13 个变异（新观察器保留了它们的锚点），再新增下面 8 个，共 21 个。每个都要被发布器回放、观察器回放或链接检查拒绝：
1. 记录写在调用之前，r0 记的是入参；
2. 记录把 r1 记成 r0；
3. `sum` 漏掉最后一个字；
4. 记录块打印在读 27 个值之后；
5. `mab_smc` 发两次调用；
6. `mab_smc` 返回常数 0，忽略真实 r0（一致性检查应能抓到）；
7. 观察器读完记录后把它清零（对记录的写入）；
8. 记录变成未初始化（落进 `.bss`）。

## 5. 打包与上板（以后，每一步分别取得同意）

- **打包：** 本目录的 `pack.py` 照 `../cpu-ap-field/pack.py` 的做法。
  - 要满足：两次独立构建字节一致；镜像哈希不在 `../EXPERIMENT-HOLDS.md` 里；`SHA256SUMS` 能通过校验。
  - 输出目录 `build/windows-triad-r7/ram-ap-smcret-probe-1/`。
- **上板：** 本目录的 `fieldboot.py` 照 `../cpu-ap-field/fieldboot.py`，按交接文档 §11 执行：
  - 核对序列号、产品名、bootloader 版本；
  - 先取出原 TF 卡；
  - 镜像 SHA 必须与回执一致；
  - 只用 `fastboot boot`，只发送一次；
  - 拍一张照片，然后关机。
- **停止条件：**
  - 出现下面任何一种情况，就关机保留照片，不重试：屏幕停在 `reading` 行；没有出现尾行；或者出现任何预期之外的内容。
  - 不管结论是 MEASURED 还是 INVALID，这次同意都随之用完。

## 6. 风险与未知

1. **【推断】屏幕行数。** 12/13 照片的第一行是 `CPU is in NS mode`，说明更早的内容已经滚出屏幕。
   - 本方案整屏多 1 行。如果屏幕正好只能显示 12/13 那么多行（抄录共 32 行，三行 `WINPROBE CPU` 在第 7–9 行），顶部的 `CPU is in NS mode` 会滚出去，三行 `WINPROBE CPU` 移到第 6–8 行。
   - 实现时用回放统计行数，和 12/13 的 32 行对比。
   - 即使三行 CPU 被滚掉，`smc` 两行本身仍然足以判 MEASURED，只是没法做 §3 第 4 条的一致性检查。届时这一条记为"不可见"，不算 INVALID。
2. 如果这次返回 0，CPU1–3 会被上电。这和 12/13 已审方案的风险相同，没有新增风险。
3. 一切离线检查都只能证明"镜像会忠实显示调用返回的寄存器"，不能预言返回值是多少。

## 7. 不做的事

- 不刷写设备，不改原 TF 卡，不新做备份，不新建安装入口。
- 不改 `../cpu-ap-launch`、`../cpu-ap-board`、`../cpu-ap-field` 的任何文件或回执。
- 不写 EVP、CAR、流控或钳位寄存器；也不增加任何新的寄存器访问，只增加对 `mocha_ap_smc` 这一块 RAM 的读写。
- 不用 `../EXPERIMENT-HOLDS.md` 里封存的镜像，也不用"无见证门控的四 GICC"镜像。

## 8. 实现顺序（同意后再做）

1. 【已做】编写 `build.py`、`replay.py` 和 `observe.h`（探测版），在 `--no-mutations` 下先跑通。
2. 【已做】`build.py --write` 写出 `receipt.json`（8 分 25 秒），再跑 `--verify` 通过（7 分 18 秒）。
3. 【已做】写 `README.md`，写明哈希和复验记录。
4. 【已做】机主授权打包后写了 `pack.py` 和 `fieldboot.py`，`pack.py --publish`、`--verify` 和 `fieldboot.py --check` 都通过。
5. 【已做】机主说"可以开始本次测试"并确认原 TF 卡已取出，13:37 上板一次，结果见 README §11。
