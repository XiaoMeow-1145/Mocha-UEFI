# 副核入口登记调用的返回值探测：构建与离线校验

**状态：** 【离线】2026-12-13 按 [PLAN.md](PLAN.md) 实现，回执经独立复验（§8）；经授权打包，镜像 `c6269e5d…`，两次独立构建逐字节一致（§9）。【真机】13:37 经机主同意上板一次，判读 **MEASURED**：入口登记调用返回 `r0=ffffffe8`（有符号 −24），r1、r2 原样返回（§11）。这次同意已用掉；再上板必须机主重新明确说"可以开始本次测试"。

## 0. 这是什么

【真机】2026-12-13 12:18 上板的门控镜像（`32dd1f18…`，抄录 `../cpu-ap-field/field-2026-12-13-transcription.txt`）三核都是 `launch=4`：CPU0 的入口登记调用（`0x82000001`）返回了非 0，但屏幕上看不到返回值本身。

本目录在那份镜像上只加两处，其余逐字节相同（§4.2 有对象级证明）：
- `ap-board.c` 的 `mab_smc()`：调用前读 CPSR，调用后把调用次数、三个入参、CPSR 和返回的 r0–r2 记进 `mocha_ap_smc[8]`。调用指令和寄存器约定不变。
- 观察器（本目录 `observe.h`）：先显示这份记录并刷新屏幕，再读 12/12 那 27 个值，最后停在 WFI 循环。

如果这次调用返回 0，后面照常上电、跑门控，与 12/13 已审方案完全相同。改动以文本替换的方式施加在构建时暂存的副本上；`../cpu-ap-board`、`../cpu-ap-field` 的文件和回执一个都没动。

## 1. 与方案的差别

| 方案（PLAN.md 初稿） | 实现 | 原因 |
|---|---|---|
| `mrs` 夹在 r0–r2 赋值与调用之间 | 先读 CPSR，r0–r2 的寄存器变量和调用放进内层块 | GCC 的寄存器局部变量只在用到它的 asm 处保证位于该寄存器 |
| 尾行 `SMC return probe done` | `Mocha R7 \| SMC probe done \| Windows will not start \| hold power to turn off`（76 字符） | 不超过 12/13 尾行的 78 字符，避免折行 |
| 新增 7 个变异 | 新增 8 个，共 21 个 | 加了"记录落进 `.bss`"；"观察器写记录"具体化为"读完后清零" |
| 回放场景 5 个 | 板级回执 10 个原样重跑 + 3 个新返回值 | 直接复用回执场景，结果必须与回执一致 |

另有两点实现时才看到的事实，都写进了检查：
- 记录落在 `0x80aed980`，正是 12/13 镜像里 `mocha_ap_early` 的位置，也是 `winprobe_early_stack_top`：重定位前那 256 KiB 栈的**顶端**（`build/mocha15035-storage/objects/stack.S` 是 `.space 0x40000` 后接这个标号；`patches/0004-winprobe-mocha-early-stack.patch` 让 crt0 从这里开始用栈，向下长）。记录从顶端开始，二者不重叠。构建脚本显式检查：记录地址不低于栈顶，栈顶以下 256 KiB 内没有任何符号。
- crt0 的一个字面量（pc `0x80a03f24`，objdump 把它算在 `_start_ofs` 名下）值也是 `0x80aed980`，它指的是栈顶，不是记录。只在"同一函数、同一 pc、同一值在 12/13 链接里也存在，且该地址另有符号"时才放行，其余任何引用都判失败。

## 2. 屏幕（回放得到的样子；数值是合成的，不是预测）

板上会先出现与 12/13 相同的 U-Boot 和 `WINPROBE` 行，然后是：

```
Mocha R7 | SMC return probe, then board facts (read only)
smc calls=00000001 fn=82000001 a1=dc8bb800 a2=00000000 cpsr=600000d3
smc out r0=ffffffff r1=dc8bb800 r2=00000000 sum=579f899e
reading 21 registers and 6 CPU values
begin schema=board-facts/1
cpu cpsr=a0000000 midr=a0010111 mpidr=a0020222
...（与 12/12、12/13 同格式的 12 行）
end result=read sum=e74b4bb7
Mocha R7 | SMC probe done | Windows will not start | hold power to turn off
```

观察器块 19 行，12/13 是 18 行（去掉了标题前的空行，多了两行记录）。

## 3. 判读

```bash
python3 -B replay.py --judge 抄录文件
```

结论只有 **MEASURED**（测到了）和 **INVALID**（无效）。MEASURED 要求：
1. 两行 `smc` 能读出，`sum` 对得上；
2. `calls=1`、`fn=82000001`、`a2=0`；
3. `a1` 等于 `GICC0 parking v1 mailbox=` 加 `0x800`（回放确认了这个对应关系，见 §4.5）；
4. `r0≠0` 当且仅当三行 CPU 都是 `launch=4 gate=255`；一行 CPU 都看不到时记为"不可见"（`None`），不算失败；
5. 27 个值的块能读出，校验和正确；
6. 尾行可见。

另外输出（只记录，不下结论）：r0 是否为 0、r1/r2 是否原样返回、CPSR 的模式与屏蔽位、27 个值的解码。`r0=0` 时再附上 `../cpu-ap-field` 的门控判读。

## 4. 离线检查（结果在 `receipt.json`）

### 4.1 身份
同一个暂存目录里先原样复现两份回执：
- `../cpu-ap-board/receipt.json`（raw `d1eaed28…`）；
- `../cpu-ap-field/receipt.json`（raw `1bb71a36…`，即 12/13 上板镜像里的那份链接）。

### 4.2 对象级最小差异
逐节比较（重定位解析成符号名或字符串内容后再比）：
- `ap-publisher.o`：31 节中只有 `.text.mab_smc` 变了；只多出 `.data.mocha_ap_smc` 一节、`mocha_ap_smc` 一个符号；
- 启动器对象：只有 `.text.mocha_show_ap_facts` 变了（字符串按引用处的内容比较）；
- `ap-early.o`、`facts.o` 与基准字节一致，`facts.o` 仍等于 12/12 的读取对象。

### 4.3 整体链接
- `../cpu-ap-board` 的 `linked_checks()`：全固件唯一的 `smc` 仍在 `mab_smc`；MCR 写 ACTLR 仍只在 `mach_cpu_init`；胶水函数只被发布器调用；
- 记录：32 字节 `.data` 对象，在 `__image_copy_start..__image_copy_end` 内、RAM 盘之下，初值 `00×4 + ff×28`，与早期栈不重叠；只有 `mab_smc` 和观察器通过字面量引用它，二者都没有 MOVW/MOVT；
- 观察器：启动器链末端是它，不再调用 `do_bootefi_exec`；调用顺序 `puts, printf, printf, puts, video_sync_all, mocha_board_facts, …, video_sync_all`；唯一的 WFI 循环；不含 SMC、MCR、MRC、MSR、MRS、CPS。

### 4.4 观察器回放（Unicorn）
4 组读值 × 4 组记录 = 16 次：标题之后恰好读记录的 32 字节，两行记录和 `reading` 行在任何寄存器读取之前打印并刷新；屏幕文字、两个校验和、停在 WFI 都符合设计；对记录的任何写入判失败。`../cpu-board-facts` 的 3 个读取器补丁全部被抓到。

### 4.5 发布器回放（Unicorn，监视器是模型）
`../cpu-ap-board/replay.py` 的会话在子类里扩展：模型可以改写 r1/r2，并保存调用时的 CPSR。

| 场景 | 记录（calls fn a1 a2 cpsr r0 r1 r2） | 判读 | 门控 |
|---|---|---|---|
| 12/12 板值；移除；同会话再装一次 | `1 82000001 dc83b800 0 200001d3 0 dc83b800 0` | MEASURED | PASS |
| MMU 与 D-cache 在 board_init_f 已开 | `0` + `ffffffff×7` | INVALID | — |
| NSACR.NS_SMP 清零 | 同上 | INVALID | — |
| ACTLR.SMP 写不生效 | 同上 | INVALID | — |
| ACTLR.SMP 已置位 | `1 … r0=0 …` | MEASURED | PASS |
| MC_SECURITY_CFG0 读 0（安全态） | `0` + `ffffffff×7` | INVALID | — |
| ITARGETSR0 读 `0x02020202` | 同上 | INVALID | — |
| 监视器拒绝（`ffffffff`） | `1 … r0=ffffffff r1=dc83b800 r2=0` | MEASURED | — |
| CPU2 分区已开 | `1 … r0=0 …` | MEASURED | FAIL |
| CPU3 的 SGI 丢失 | `1 … r0=0 …` | MEASURED | FAIL |
| 新增：返回调用号，r1/r2 原样 | `1 … r0=82000001 r1=dc83b800 r2=0` | MEASURED | — |
| 新增：返回 `ffffffea` 并清 r1 | `1 … r0=ffffffea r1=0 r2=0` | MEASURED | — |
| 新增：接受但改写 r1、r2 | `1 … r0=0 r1=0 r2=5a5a5a5a` | MEASURED | PASS |

前 10 个场景的发布器输出与 `../cpu-ap-board/receipt.json` 完全相同；每个场景的记录都等于模型给出的值；判 MEASURED 恰好对应"调用了一次"。凡是调用了的场景，`a1` 都等于该次安装的 GICC0 停车页加 `0x800`，判读第 3 条据此成立。

### 4.6 判读自检
- 15 个照片用例，结论和失败项全部符合预期；
- 记录两行的单字符抄录错误与缺行：296 个全部被拒；
- 沿用的 `../cpu-ap-field` 判读自检：948 个全部被拒。
- 拿 12/13 的真机抄录（`../cpu-ap-field/field-2026-12-13-transcription.txt`，`d686cc80…`）来判：INVALID（没有记录行、尾行不同），三核照样读成 `SMC_REFUSED / not checked`，27 个值的块照常解析。旧照片不会被当成探测结果。

## 5. 变异（21 个，每个重新链接，必须被至少一层拒绝）

三层是：发布器回放（只在 `ap-publisher.o` 变了时跑）、观察器回放、链接检查（板级 `linked_checks` + 观察器检查 + 记录检查）。21 个全部被拒绝。

| # | 变异 | 文件 | 拒绝它的层 |
|---|---|---|---|
| 1 | 观察器返回而不是停住 | `observe.h` | 观察器回放（没有 WFI）、链接检查 |
| 2 | 先启动 Windows 再进观察器 | 启动器 | 链接检查（启动器仍调用 `do_bootefi_exec`） |
| 3 | `reading` 行在读值之后才刷新 | `observe.h` | 观察器回放、链接检查 |
| 4 | 观察器写 PMC `PWRGATE_TOGGLE` | `observe.h` | 观察器回放（外设写）；链接检查也拒绝，但直接原因是常量地址编成了 MOVW/MOVT（记录使用者不允许），属于附带 |
| 5 | 观察器发调用 | `observe.h` | 观察器回放、链接检查（`smc` 不止在 `mab_smc`） |
| 6 | 停住前打开中断 | `observe.h` | 链接检查（`cpsie`） |
| 7 | 停住前不刷新屏幕 | `observe.h` | 观察器回放、链接检查 |
| 8 | 尾行说 Windows 继续 | `observe.h` | 观察器回放、链接检查 |
| 9 | CPU 值打印顺序错 | `observe.h` | 观察器回放 |
| 10 | 27 个值的校验和漏掉最后一个 | `observe.h` | 观察器回放 |
| 11 | 读取器读 `GICC_IAR`（会确认中断） | `facts.c` | 观察器回放 |
| 12 | 读取器读 CNTFRQ 而不是 NSACR | `facts.c` | 观察器回放 |
| 13 | 读取器写到 `out[]` 之外 | `facts.c` | 观察器回放 |
| 14 | 记录写在调用之前（r0 槽存的是调用号） | `ap-board.c` | 发布器回放（记录与模型不符） |
| 15 | 记录把 r1 存进 r0 槽 | `ap-board.c` | 发布器回放 |
| 16 | `mab_smc` 发两次调用 | `ap-board.c` | 链接检查（`mab_smc` 里有两条 `smc`）；发布器回放因此未运行 |
| 17 | `mab_smc` 不管返回什么都返回 0 | `ap-board.c` | 发布器回放（"监视器拒绝"场景照样上电） |
| 18 | 记录未初始化（落进 `.bss`） | `ap-board.c` | 三层都拒绝（记录不在 RAM 盘之下、类型不是 `D`） |
| 19 | 记录的 `sum` 漏掉最后一个字 | `observe.h` | 观察器回放 |
| 20 | 记录在读完 27 个值之后才打印 | `observe.h` | 观察器回放、链接检查 |
| 21 | 观察器读完记录后把它清零 | `observe.h` | 观察器回放（对记录的写入） |

1–13 继承自 `../cpu-ap-field`，14–21 是本目录新增。每个变异的拒绝信息原文在 `receipt.json` 的 `mutations` 里。

## 6. 限制

- 只做了主机上的链接、对象、符号、打包回读和 Unicorn 检查，没有在设备上运行任何东西。
- 发布器回放里的监视器是模型，返回什么由场景决定。回放只能证明"调用返回什么，记录和屏幕就显示什么"，不能预言板上会返回什么。
- 记录保存的是 `mab_smc()` 在调用指令返回之后看到的寄存器。如果调用不返回，后面的一切都不会执行，屏幕会停在观察器之前（这是停止条件之一）。
- 发布器回放沿用 `../cpu-ap-board` 的限制（其回执逐条列出）；观察器回放的读值和记录都是合成的。
- 对记录的引用通过字面量查找；两个使用者都没有 MOVW/MOVT。crt0 的同值字面量的放行条件见 §1。
- 【推断】屏幕行数：观察器块比 12/13 多 1 行。顶行会不会因此滚出屏幕取决于控制台尺寸，这一点没有测过。即使三行 CPU 被滚掉，两行 `smc` 也足以判 MEASURED，只是第 4 条记为"不可见"。

## 7. 文件与哈希

| 文件或产物 | SHA-256 |
|---|---|
| `build.py` | `2193acade5b5a83f213dd5c0d4b8809ca2ea5a50c5f82480a27edc2f501c36f1` |
| `replay.py` | `c4fd9346adcc413f0188c366a7f16d66e5cf7340788c60cf4112f4f3f9287829` |
| `observe.h` | `da5dc86c92e9244805476cb2fd270e4aebaba23fc5637076d3814e0310311188` |
| `receipt.json` | `b12d8d9e5651953de36dfd6856ca8df865fe14214e80745674fd60fa2c5d7f6a` |
| `PLAN.md` | `889141c8b7ad369085bb4f097e80bb4f12b7461d645cd8769e27ae4d12e68773` |
| 探测链接 raw（`firmware.bin`，不单独保存；打进了 §9 的镜像） | `18c40680bf306fe2349e9fb60247c225148e63f1a3e43d86ffa3e4d54e23d782` |
| 探测链接符号表（`nm -n`） | `7bfa2bdab937a353eb2aeeff5da7d4c8d79cca0fc4108961bfe15ab8b5ccdfae` |
| 探测 `ap-publisher.o` | `5a5bfb04d91145994c774286cff0755d95d0c6123b5b8e86225bb906f2cd6da2` |
| `ap-early.o`（与基准相同） | `40a1e2804c169ac8c8ba63f177120bc06e1fb6bb55a7c379388582e9ab397d3f` |
| 探测启动器对象 | `ffea232b74ba8cc2153cc67469a04b0918a98a8bf343f23ed321cf4645382ac2` |
| `facts.o`（与 12/12 相同） | `9c6b6f271275c7dee2db08e3f7284e111b33ed5d1e441ef1de63a2ad39e9b83f` |
| 暂存的 `ap-board.c`（已施加改动） | `14b19127d19445d7256f1cd6e0c1339d6fa87e86a91a9bbed028133c91226dc5` |
| 复现的 `../cpu-ap-board` raw | `d1eaed28b62596cd7612b7a06176731b37ed7b092491cf6a0be7193972f82375` |
| 复现的 `../cpu-ap-field` raw（12/13 上板镜像里的链接） | `1bb71a36ae626c8d9322303e2b36f093133653dd584209bffeb028063663a971` |

固定输入（含 `../cpu-ap-field/build.py` `58b4ccbd…`、`../cpu-ap-field/replay.py` `e0d0c960…`、`../cpu-ap-board/ap-board.c` `80c5b7c7…`、两份基准回执）的完整清单在 `receipt.json` 的 `pinned_inputs`。

## 8. 复验记录

| 时间（2026-12-13） | 命令 | 结果 | 耗时 |
|---|---|---|---|
| 12:56 | `python3 -B replay.py --selftest` | 15 个判读用例符合预期；记录抄录错误 296 个、沿用判读 948 个全部被拒（同样的自检也写进回执，`--verify` 复跑过） | — |
| 13:10–13:18 | `python3 -B build.py --write` | 写出 `receipt.json`（`b12d8d9e…`）；21 个变异全部被拒 | 8 分 25 秒 |
| 13:19–13:26 | `python3 -B build.py --verify` | `OK: 10+3 publisher scenarios, 16 observer runs, 21 mutations rejected; raw 18c40680bf306fe2` | 7 分 18 秒 |
| 13:2x | `python3 -B replay.py --judge ../cpu-ap-field/field-2026-12-13-transcription.txt` | INVALID（旧屏幕没有记录行），见 §4.6 | — |

链接时 `facts.o` 有一条"variable-size enums"的链接器警告；该对象与 12/12、12/13 两份镜像里的字节相同，警告同样出现在 `../cpu-ap-field` 的构建里。

## 9. 打包（2026-12-13 机主授权）

`pack.py` 照 `../cpu-ap-field/pack.py` 写成，配方相同：同一个源镜像里的 256 MiB RAM 盘、同样的 Android 头、物理块写和擦除桩返回 0。打包前先不带变异再跑一遍 `build.py` 的 `build()`，**整个结果**必须等于 `receipt.json`（去掉变异部分）。打包后：
- 以只创建的方式写出镜像，再逐字节读回：Android 头、整个 GPT 与源镜像相同、尾段和 DTB；
- 用 `../cpu-mp-field/replay.py` 的镜像解析器（固定哈希）从打包字节里取出 RAM 盘前后的代码和数据，与验证过的链接相同；
- 记录在镜像里的地址是 `0x80aed980`，初值是 `00×4 + ff×28`；
- 从打包字节重跑观察器回放（16 次），结果等于回执；
- 哈希不在 `../EXPERIMENT-HOLDS.md` 里，也不是 12/13 的门控镜像 `32dd1f18…`。

| 产物 | SHA-256 |
|---|---|
| `build/windows-triad-r7/ram-ap-smcret-probe-1/mocha-triad-ap-smcret-probe-1.img`（269524992 字节） | `c6269e5d8b82594b61297dc366fea171f56886d7294d0aceebcfd15a63239c1b` |
| 同目录 `verification.json` | `6fced979a65f2acee11512f6d69ec5e30867b32118c8a2f2bfefcb72954ffd9a` |
| 同目录 `firmware.nm`（= 回执的符号表） | `7bfa2bdab937a353eb2aeeff5da7d4c8d79cca0fc4108961bfe15ab8b5ccdfae` |
| 本目录 `replay.json`（打包字节上的回放） | `017f4698954afb65f1ef3d1875bed2a9c26303596fdb4c6d3d8f1e7489904746` |
| `pack.py` | `3df8c4831a70bd1dfff6978e9d3fe22ceb3979b588844ce081a86b4a003b6f9f` |
| `fieldboot.py` | `64619f79a45f483aecab27af91b47fac6beda7f289c7dcf0be701f05081dbf45` |

| 时间（2026-12-13） | 命令 | 结果 | 耗时 |
|---|---|---|---|
| 13:29–13:30 | `python3 -B pack.py --publish` | `PASS mocha-triad-ap-smcret-probe-1.img: 269524992 bytes, SHA-256 c6269e5d…` | 1 分 12 秒 |
| 13:31 | `sha256sum -c SHA256SUMS`（输出目录内） | 3 个文件全部"成功" | — |
| 13:31 | `python3 -B fieldboot.py --check` | `host check OK …`；`no device was queried` | — |
| 13:31–13:32 | `python3 -B pack.py --verify`（第二次独立构建） | 同一行 PASS；所有已发布字节和 `replay.json` 相同 | 1 分 18 秒 |

**与 12/13 门控镜像 `32dd1f18…` 的逐字节比较**（两份镜像都是 269524992 字节）：
- 中间 256 MiB 的 RAM 盘（`0xee800..0x100ee800`）字节完全相同；
- 差异只在三处：Android 头里的内核大小字段（偏移 8；多了记录的 32 字节）、RAM 盘之前的固件代码、RAM 盘之后的固件尾段；
- DTB 内容哈希相同，位置后移 32 字节（`269494896 → 269494928`），与记录的 32 字节一致。

`fieldboot.py` 和 `../cpu-ap-field/fieldboot.py` 的设备步骤一模一样（逐行比过）：只认一台 fastboot 设备，序列号 `YOUR_SERIAL`、产品 Mocha、bootloader `tegra-19r15.1-android-4.4-98-gbf89846`、下载上限够用；发送前重查镜像哈希和序列号；只跑一次 `fastboot -s YOUR_SERIAL boot`，没有重试、刷写、擦除或 oem。另外拒绝封存镜像和 12/13 门控镜像。回执只创建、不覆盖，名为 `triad-r7/<时间>-ap-smcret-probe-1-boot.json`。

## 10. 上板步骤（已执行一次）

1. 机主说"可以开始本次测试"，并确认原 TF 卡已取出、平板在 fastboot；`python3 -B fieldboot.py --boot --tf-removed` 只跑一次。
2. 抄录照片，`python3 -B replay.py --judge 抄录文件` 判读，按 PLAN.md §3 记录。

## 11. 真机结果（2026-12-13 13:37）

【真机】一次 `fastboot boot`，发送和启动都得到确认；设备核对：序列号 `YOUR_SERIAL`、产品 Mocha、bootloader `tegra-19r15.1-android-4.4-98-gbf89846`，只有一台 fastboot 设备。机主拍照后长按电源关机。

| 记录 | 路径 | SHA-256 |
|---|---|---|
| 上板回执 | `../2026-12-13T133738+0800-ap-smcret-probe-1-boot.json` | `0bda120ae9676e920c56e3cbf93a272be776dfecb4870448b3b2eac335d86999` |
| 照片（机主提供，未存入项目） | — | `5d1aec4dcefd18159368b9b1d6969fe3923d72ed6718d98c228fa3dd40a543fe` |
| 抄录 | `field-2026-12-13-transcription.txt` | `0f3e6131e0a97e4a2537a7c6856703fdebb5757c9c9d911abc22a8d5c4028243` |
| 现场结论 | `../2026-12-13-ap-smcret-probe-1-field.json` | `5836b50f400dc82a9d23d838b55b72742a448ba134416267ab28f7ca6dcfc99f` |

屏幕上的记录两行：

```
smc calls=00000001 fn=82000001 a1=dc8bb800 a2=00000000 cpsr=200000d3
smc out r0=ffffffe8 r1=dc8bb800 r2=00000000 sum=579f89c0
```

**判读：MEASURED**（`replay.py --judge`，6 条全部满足）：
- 记录两行能读出，`sum` 对得上。照片上 r0 有一位不好认，按校验和定为 `ffffffe8`（`ffffffe0`、`fffffff8`、`ffffffea` 算出的 sum 都不同）；
- 只调用了一次，`fn=82000001`，`a2=0`；
- `a1=dc8bb800` 等于 `GICC0 parking v1 mailbox=dc8bb000` 加 `0x800`；
- r0 非 0，三行 CPU 都是 `launch=4 gate=255`，二者一致；
- 27 个值的块能读出、校验和正确，并且与 12/13 12:18 那次逐行相同（`sum=b19040f1`）；
- 尾行可见。

**只记录、不下结论：**
- 返回值 `r0=ffffffe8`，按有符号 32 位是 −24。它既不是 0，也不是回放模型假设的 `ffffffff`，也不是调用号本身；
- `r1`、`r2` 原样返回（等于 `a1`、`a2`）；
- 调用时 CPSR 是 `200000d3`：SVC 模式，IRQ、FIQ 已屏蔽；
- 跟 12/13 一样：三核都没有上电，Windows 没有启动，只发布了 GICC0。

这次测试只测到了这个值，**没有确定它的含义**。下一步怎么做另定，每一步仍分别取得同意。

后续【离线】方案：[../cpu-ap-smcarg/PLAN.md](../cpu-ap-smcarg/PLAN.md)。它把我们的调用和原厂 Linux 的调用逐项比对，唯一的差别是入口地址：原厂用 IRAM `0x40000000`，我们用 DRAM `0xdc8bb800`。方案是一次上板连发三次登记调用，记录每次的返回值，不给任何副核上电。目前只有方案，没有实现。
