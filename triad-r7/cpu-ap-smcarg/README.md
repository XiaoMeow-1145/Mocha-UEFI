# 入口登记调用的参数比对探测：构建与离线校验

**状态：** 【离线】2026-12-13 按 [PLAN.md](PLAN.md) 实现；`--write` 写出回执，`--verify` 独立复跑与回执逐字节一致（§8）。同日经机主授权打包，打包和第二次独立构建都通过（§9）。【真机】14:33 上板一次，判读 MEASURED，按 PLAN.md §4 记为 H3（§11）。这次上板的同意已用完。

## 0. 这是什么

【真机】13:37 那次探测（`../cpu-ap-smcret`，`../2026-12-13-ap-smcret-probe-1-field.json`）测得：入口登记调用 `(0x82000001, 0xdc8bb800, 0)` 返回 `r0=ffffffe8`。原厂 Linux 发同一个调用时，入口地址用的是 IRAM `0x40000000`（PLAN.md §0–§1）。这一点是两边调用唯一的不同。

本目录在 13:37 的镜像上只改两处，其余逐字节相同（§4.2 有对象级证明）：
- **`ap-board.c` 的 `mab_smc()`：** 同一条 `smc` 指令放在不展开的循环里，连发三次。三次的入口地址依次是：
  - 原值（CPU0 页 + `0x800`）；
  - 同一页按 4 KiB 对齐；
  - `0x40000000`。

  每次都记进 `mocha_ap_smc[8k..8k+7]`。**`mab_smc()` 总是返回 1**：启动流程因此记为 `SMC_REFUSED`，不给任何副核上电，也不发 SGI。
- **观察器（本目录 `observe.h`）：** 先按调用顺序显示三条记录，每条两行，各带校验和；再读 12/12 那 27 个值，最后停在 WFI。

改动以文本替换的方式施加在构建时暂存的副本上，其他模块的文件和回执一个都没动。不写 IRAM、EVP、PMC、流控、GIC。

## 1. 与方案的差别

- 每条记录的两行沿用 13:37 的格式（`smc calls=… fn=… a1=… a2=… cpsr=…` 和 `smc out r0=… r1=… r2=… sum=…`），一共三对，用 `calls=1/2/3` 区分。方案里说"每次一行，另加一行总校验和"。实际改成每对带自己的校验和：这样屏幕不会超宽，看不清的某一位也能逐对核对。
- `calls` 从记录里最后一条的计数接着往上数。如果 `mab_smc()` 被调用了第二次，屏幕上会出现 4、5、6，判读能识别出来。
- 方案说"三次调用连续发出，中间不做别的事"。实现里，相邻两次之间只有寄存器搬运、写记录和读 CPSR。

## 2. 屏幕（回放得到的样子；数值是合成的，不是预测）

板上会先出现与 13:37 相同的 U-Boot 和 `WINPROBE` 行，然后是：

```
Mocha R7 | SMC argument probe, then board facts (read only)
smc calls=00000001 fn=82000001 a1=dc8bb800 a2=00000000 cpsr=600000d3
smc out r0=ffffffe8 r1=dc8bb800 r2=00000000 sum=579f89c2
smc calls=00000002 fn=82000001 a1=dc8bb000 a2=00000000 cpsr=600000d3
smc out r0=ffffffe8 r1=dc8bb000 r2=00000000 sum=579e9842
smc calls=00000003 fn=82000001 a1=40000000 a2=00000000 cpsr=600000d3
smc out r0=ffffffe8 r1=40000000 r2=00000000 sum=fffff8d0
reading 21 registers and 6 CPU values
begin schema=board-facts/1
...（与 12/12、12/13 同格式的 12 行）
end result=read sum=…
Mocha R7 | arg probe done | Windows will not start | hold power to turn off
```

观察器块共 23 行，13:37 是 19 行。13:37 的照片里，最后一行下面还空着三分之一以上的屏幕。

## 3. 判读

```bash
python3 -B replay.py --judge 抄录文件
```

结论只有 **MEASURED**（测到了）和 **INVALID**（无效）两种。MEASURED 要求以下 6 条全部满足：
1. 三对记录行都能读出，每对的 `sum` 都对得上；
2. `calls` 依次为 1、2、3，每次 `fn=82000001`、`a2=0`；
3. 三次的 `a1` 依次为：`GICC0 parking v1 mailbox=` 加 `0x800`、mailbox 本身、`40000000`；
4. 三行 CPU 都是 `launch=4 gate=255`；一行 CPU 都看不到时记为"不可见"（`None`），不算失败；
5. 27 个值的块能读出，校验和正确；
6. 尾行可见。

MEASURED 时，再按 PLAN.md §4 事先定好的表给出一行结论：

| 三次的 r0 | 结论 |
|---|---|
| `ffffffe8`、`ffffffe8`、`0` | H1：差别在地址区域 |
| `ffffffe8`、`0`、任意 | H2：差别在对齐；第 3 次只记录 |
| `ffffffe8` ×3 | H3：与地址无关 |
| 第 1 次不是 `ffffffe8` | 与 13:37 不一致，只记录 |
| 其他 | 只记录 |

每次调用另外记录（只记录、不下结论）：r0 的原值和有符号值、r1/r2 是否原样返回、CPSR 的模式与屏蔽位。

## 4. 离线检查（结果在 `receipt.json`）

### 4.1 身份
同一个暂存目录里，先原样复现三份回执：
- `../cpu-ap-board/receipt.json`（raw `d1eaed28…`）；
- `../cpu-ap-field/receipt.json`（raw `1bb71a36…`，12:18 上板的门控镜像）；
- `../cpu-ap-smcret/receipt.json`（raw `18c40680…`，13:37 上板的探测）。

### 4.2 对象级最小差异（与 13:37 的探测比）
- `ap-publisher.o`：32 节中只有 `.text.mab_smc` 和 `.data.mocha_ap_smc` 变了，没有增删任何节或符号；
- 启动器对象：只有 `.text.mocha_show_ap_facts` 变了；
- `ap-early.o`、`facts.o` 字节相同，`facts.o` 仍等于 12/12 的读取对象。

### 4.3 整体链接
- **`../cpu-ap-board` 的 `linked_checks()`：** 全固件唯一的 `smc` 仍在 `mab_smc`，而且只有一条。
- **记录：** 96 字节的 `.data` 对象，地址 `0x80aed980`（与 13:37 相同）。它在复制范围内、RAM 盘之下、早期栈顶以上；初值是 `(00×4 + ff×28)×3`。只有 `mab_smc` 和观察器通过字面量引用它，二者都没有 MOVW/MOVT。crt0 里有一个同值字面量（栈顶），按 13:37 的同样条件放行。
- **观察器：** 启动器链的末端是它，不再调用 `do_bootefi_exec`。调用顺序是 `puts`，然后 `printf`×2（循环体，执行 3 次），然后 `puts, video_sync_all, mocha_board_facts`。只有一个 WFI 循环；不含 SMC、MCR、MRC、MSR、MRS、CPS。

### 4.4 观察器回放（Unicorn）
4 组读值 × 5 组记录，共 20 次。检查内容：
- 标题之后恰好读一遍记录的 96 字节；
- 6 行记录和 `reading` 行在读任何寄存器之前打印并刷新；
- 屏幕文字、三个逐对校验和、27 值校验和、停在 WFI，都符合设计；
- 对记录的任何写入都判失败。

`../cpu-board-facts` 的 3 个读取器补丁全部被抓到。

### 4.5 发布器回放（Unicorn，监视器是模型，逐次应答）
`../cpu-ap-board` 的 10 个场景都跑了一遍：
- 凡是在原回执里走到登记调用的场景（5 个），现在都是"三次设计好的调用，然后 `SMC_REFUSED`"。这些场景都没有 PMC 写、没有 SGI、没有副核运行，只发布 CPU0；
- 其余场景，以及所有场景的早期步骤、移除步骤、保留页和夹具，都与原回执相同。

另加 6 个逐次应答的场景：
- 与 13:37 相同（三次都是 `ffffffe8`）；
- 只有 IRAM 地址被接受；
- 对齐地址被接受；
- 三次都被接受；
- 只有第 1 次被接受；
- 其他应答，其中第 2 次改写了 r1、r2。

16 个场景里，有 8 个模型至少接受一次，5 个三次全接受。**任何场景都没有给副核上电或发 SGI。** 每个场景的记录都等于模型给出的值。判读结论是 MEASURED 当且仅当三次调用都发出了，第 4 节表中的那一行也与模型的应答一致。

### 4.6 判读自检
- 16 个合成照片用例，结论、失败项、结论行全部符合预期；
- 记录行的单字符抄录错误与缺行：1110 个全部被拒；
- 沿用的 `../cpu-ap-field` 判读自检：948 个全部被拒；
- 拿 13:37 的真机抄录（`../cpu-ap-smcret/field-2026-12-13-transcription.txt`）来判：INVALID（只有一对记录、尾行不同）。旧照片不会被当成这次的结果。

## 5. 变异（27 个，每个重新链接，必须被至少一层拒绝）

三层是：发布器回放（只在 `ap-publisher.o` 变了时跑）、观察器回放、链接检查（板级 `linked_checks` + 观察器检查 + 记录检查）。27 个全部被拒绝。

| # | 变异 | 文件 | 拒绝它的层 |
|---|---|---|---|
| 1 | 观察器返回而不是停住 | `observe.h` | 观察器回放、链接检查 |
| 2 | 先启动 Windows 再进观察器 | 启动器 | 链接检查 |
| 3 | `reading` 行在读值之后才刷新 | `observe.h` | 观察器回放、链接检查 |
| 4 | 观察器写 PMC `PWRGATE_TOGGLE` | `observe.h` | 观察器回放（外设写）；链接检查也拒绝，但直接原因是常量地址编成了 MOVW/MOVT，属于附带 |
| 5 | 观察器发调用 | `observe.h` | 观察器回放、链接检查 |
| 6 | 停住前打开中断 | `observe.h` | 链接检查（`cpsie`） |
| 7 | 停住前不刷新屏幕 | `observe.h` | 观察器回放、链接检查 |
| 8 | 尾行说 Windows 继续 | `observe.h` | 观察器回放、链接检查 |
| 9 | CPU 值打印顺序错 | `observe.h` | 观察器回放 |
| 10 | 27 个值的校验和漏掉最后一个 | `observe.h` | 观察器回放 |
| 11 | 读取器读 `GICC_IAR` | `facts.c` | 观察器回放 |
| 12 | 读取器读 CNTFRQ 而不是 NSACR | `facts.c` | 观察器回放 |
| 13 | 读取器写到 `out[]` 之外 | `facts.c` | 观察器回放 |
| 14 | 第 2、3 次的地址对调 | `ap-board.c` | 发布器回放（调用参数与设计不符） |
| 15 | 第 2 次按 2 KiB 而不是 4 KiB 对齐 | `ap-board.c` | 发布器回放 |
| 16 | 第 3 次比原厂地址高一页 | `ap-board.c` | 发布器回放 |
| 17 | 记录把 r1 存进 r0 槽 | `ap-board.c` | 发布器回放（记录与模型不符） |
| 18 | 记录写在调用之前（r0 槽存的是调用号） | `ap-board.c` | 发布器回放 |
| 19 | `mab_smc` 返回第 3 次的 r0（于是可能上电） | `ap-board.c` | 发布器回放（模型接受时出现 PMC 写 `0x109/0x10a/0x10b`） |
| 20 | `mab_smc` 里多一条 `smc` | `ap-board.c` | 链接检查；发布器回放因此未运行 |
| 21 | 发第四次调用 | `ap-board.c` | 发布器回放 |
| 22 | 调用前写 IRAM | `ap-board.c` | 发布器回放（写未映射地址） |
| 23 | 记录未初始化（落进 `.bss`） | `ap-board.c` | 三层都拒绝 |
| 24 | 观察器只显示两次调用 | `observe.h` | 观察器回放、链接检查 |
| 25 | 某一对的 `sum` 漏掉最后一个字 | `observe.h` | 观察器回放 |
| 26 | 记录在读完 27 个值之后才打印 | `observe.h` | 观察器回放、链接检查 |
| 27 | 观察器读完记录后把它清零 | `observe.h` | 观察器回放（对记录的写入） |

1–13 继承自 `../cpu-ap-field`，14–27 是本目录新增。每个变异的拒绝信息原文在 `receipt.json` 的 `mutations` 里。

## 6. 限制

- 只做了主机上的链接、对象、符号和 Unicorn 检查。本脚本不打包，没有在设备上运行任何东西。
- 回放里的监视器是模型，回放只能证明"每次调用返回什么，记录和屏幕就显示什么；无论返回什么，都不上电"。它不能预言板上会返回什么。
- "不上电"有两重依据：源码里 `mab_smc()` 返回常数 1；发布器回放在模型接受调用的场景里也没有任何上电动作。把返回值改成某次调用 r0 的变异会被发布器回放拒绝。
- 某次登记被接受时，对方记下的地址会保持到断电。本镜像不给副核上电，用不到这个地址。被接受的调用还有没有别的作用，不知道，也没有建模。
- 某次调用如果不返回，后面的一切都不会执行，屏幕会停在观察器之前。这是停止条件。
- 【推断】屏幕行数：观察器块比 13:37 多 4 行，控制台尺寸没有测过。

## 7. 文件与哈希

| 文件或产物 | SHA-256 |
|---|---|
| `build.py` | `bd912562a03800179faadcac1c822bdd06fd8d82977122513cf9bd4948e3999e` |
| `replay.py` | `24fe7088ea527d8a3fff4e8b2fd02a9e1c57b6e712d60fc860b3a781a2c8e819` |
| `observe.h` | `74ec31dcc1559d39590585f1ba73cb23447d88ba956cd59073919157b466f7db` |
| `receipt.json` | `e80c1b6aaae3dac41869f6573af253ae3014ab295149e89414274b16b5db1298` |
| `PLAN.md` | `f9fc393a502377ff0025cffc1441435485418c2485bf4fe09f2ea1372c8e2f4d` |
| 探测链接 raw（`firmware.bin`，`build.py` 只在临时目录里链接；打包后的镜像见 §9） | `22dba4262948b2190bc05619e94ba9b68cf62824a289e062d8395f01917fcc65` |
| 探测链接符号表（`nm -n`） | `b8bd284369ba0940275bcc9e95aa34f9084e89dc9c6e718575fa1eb3e9a69408` |
| 探测 `ap-publisher.o` | `38096f101ada7927f2b295a4696e5ba137ab693eccc0eac2927b763295bb777b` |
| `ap-early.o`（与基准相同） | `40a1e2804c169ac8c8ba63f177120bc06e1fb6bb55a7c379388582e9ab397d3f` |
| 探测启动器对象 | `4f85aa1d4df34636464e3ee678a5665ccb329b2ba859621d00eb58b61095a34c` |
| `facts.o`（与 12/12 相同） | `9c6b6f271275c7dee2db08e3f7284e111b33ed5d1e441ef1de63a2ad39e9b83f` |
| 暂存的 `ap-board.c`（已施加改动） | `953b768fe28437568997cb64e880cee99381cb7192b92e64eb8d3af03a712537` |
| 复现的 `../cpu-ap-board` raw | `d1eaed28b62596cd7612b7a06176731b37ed7b092491cf6a0be7193972f82375` |
| 复现的 `../cpu-ap-field` raw（12:18 上板） | `1bb71a36ae626c8d9322303e2b36f093133653dd584209bffeb028063663a971` |
| 复现的 `../cpu-ap-smcret` raw（13:37 上板） | `18c40680bf306fe2349e9fb60247c225148e63f1a3e43d86ffa3e4d54e23d782` |

固定输入的完整清单（含 `../cpu-ap-smcret/build.py` `2193acad…`、其回执 `b12d8d9e…`、`../cpu-ap-board/ap-board.c` `80c5b7c7…`）在 `receipt.json` 的 `pinned_inputs` 里。

## 8. 复验记录

| 时间（2026-12-13） | 命令 | 结果 | 耗时 |
|---|---|---|---|
| 13:53 | `python3 -B replay.py --selftest` | 16 个判读用例符合预期；记录抄录错误 1110 个、沿用判读 948 个全部被拒（之后 `replay.py` 只改了与回执比较前的类型规整；同样的自检写进了回执，`--verify` 复跑过） | — |
| 13:57–13:58 | `python3 -B build.py --no-mutations` | 通过（第一次失败在与回执比较时元组与列表不等，已修正） | 1 分 9 秒 |
| 13:59–14:09 | `python3 -B build.py --write` | 写出 `receipt.json`（`e80c1b6a…`）；27 个变异全部被拒 | 10 分 27 秒 |
| 14:09–14:20 | `python3 -B build.py --verify` | `OK: 10+6 publisher scenarios, 20 observer runs, 27 mutations rejected; raw 22dba4262948b219` | 11 分 2 秒 |
| 约 14:00 | `python3 -B replay.py --judge ../cpu-ap-smcret/field-2026-12-13-transcription.txt` | INVALID（只有一对记录），见 §4.6 | — |

链接时 `facts.o` 那条"variable-size enums"链接器警告与 12/12、12/13 的构建相同（对象字节相同）。

## 9. 打包（2026-12-13 机主授权）

`pack.py` 照 `../cpu-ap-smcret/pack.py` 写成，配方相同：
- 同一个源镜像里的 256 MiB RAM 盘；
- 同样的 Android 头；
- 物理块写和擦除桩返回 0。

打包前，先不带变异再跑一遍 `build.py` 的 `build()`，**整个结果**必须等于 `receipt.json`（去掉变异部分），其中包括三次身份复现。打包后：
- 以只创建的方式写出镜像，再逐字节读回：Android 头、整个 GPT 与源镜像相同、尾段和 DTB；
- 用 `../cpu-mp-field/replay.py` 的镜像解析器（固定哈希）从打包字节里取出 RAM 盘前后的代码和数据，与验证过的链接相同；
- 记录在镜像里的地址是 `0x80aed980`，96 字节，初值是 `(00×4 + ff×28)×3`；
- 从打包字节重跑观察器回放（20 次），结果等于回执；
- 哈希不在 `../EXPERIMENT-HOLDS.md` 里，也不是 12/13 上过板的两份镜像（12:18 门控镜像 `32dd1f18…`、13:37 探测 `c6269e5d…`）。

| 产物 | SHA-256 |
|---|---|
| `build/windows-triad-r7/ram-ap-smcarg-probe-1/mocha-triad-ap-smcarg-probe-1.img`（269524992 字节） | `40e9c18b8c50bb984014b695e1a531b5b9ca2ceb349628d914355f557020fc39` |
| 同目录 `verification.json` | `b734c677fe4d7f11bb613021b18a1701e0a3f2f26500c7197e8699786aafc62e` |
| 同目录 `firmware.nm`（= 回执的符号表） | `b8bd284369ba0940275bcc9e95aa34f9084e89dc9c6e718575fa1eb3e9a69408` |
| 本目录 `replay.json`（打包字节上的回放） | `b360cb36692ccb7a349a74a7984b75e00b10a094afdf80a682227aaf9baa8c38` |
| `pack.py` | `72a82a2fee5378b2ac2bc4a7c3c834daa0edb55a1d9e3b3333170f7aeced85c6` |
| `fieldboot.py` | `4020d477bc294e740c4c6994ee06ea2a4d449f95256d5c0d820437bb5d07a2be` |

| 时间（2026-12-13） | 命令 | 结果 | 耗时 |
|---|---|---|---|
| 14:22–14:24 | `python3 -B pack.py --publish` | `PASS mocha-triad-ap-smcarg-probe-1.img: 269524992 bytes, SHA-256 40e9c18b…` | 1 分 38 秒 |
| 14:24 | `sha256sum -c SHA256SUMS`（输出目录内） | 3 个文件全部通过 | — |
| 14:24–14:26 | `python3 -B pack.py --verify`（第二次独立构建） | 同一行 PASS；所有已发布字节和 `replay.json` 相同 | 1 分 50 秒 |
| 约 14:25 | `python3 -B fieldboot.py --check` | `host check OK …`；`no device was queried` | — |

**与 13:37 探测镜像 `c6269e5d…` 的逐字节比较**（两份都是 269524992 字节）：
- Android 头的 2048 字节完全相同：记录在 `.data` 里，内核大小字段不变；
- 中间 256 MiB 的 RAM 盘（`0xee800..0x100ee800`）字节完全相同；
- DTB 位置（`269494928`）和内容都相同，之后的字节也相同；
- 差异只在 RAM 盘之前的固件代码和数据（`mab_smc` 变长，其后的代码地址后移），以及 RAM 盘之后的固件尾段。对象级的最小差异见 §4.2。

`fieldboot.py` 的设备步骤和 `../cpu-ap-smcret/fieldboot.py` 一模一样（逐行比过，只有回执名和判读提示不同）：
- 只认一台 fastboot 设备：序列号 `YOUR_SERIAL`、产品 Mocha、bootloader `tegra-19r15.1-android-4.4-98-gbf89846`，下载上限要够用；
- 发送前重查镜像哈希和序列号；
- 只跑一次 `fastboot -s YOUR_SERIAL boot`，没有重试、刷写、擦除或 oem。

另外它会拒绝封存镜像和 12/13 上过板的两份镜像，并要求打包回执写明三项：三次调用、`mab_smc` 返回非零、不上电。回执只创建、不覆盖，名为 `triad-r7/<时间>-ap-smcarg-probe-1-boot.json`。

## 10. 上板步骤（已执行一次）

1. 机主说"可以开始本次测试"，并确认原 TF 卡已取出、平板在 fastboot；`python3 -B fieldboot.py --boot --tf-removed` 只跑一次。
2. 拍一张照片：从第一行 `WINPROBE` 到尾行 `Mocha R7 | arg probe done | …`；然后长按电源关机。
3. 停止条件：屏幕停在观察器之前、尾行没出现、出现异常重启，一律只拍照、关机，不重试。
4. 抄录照片，`python3 -B replay.py --judge 抄录文件` 判读，按 PLAN.md §4 的表记录。无论哪一行成立，下一步都另做方案。

## 11. 真机结果（2026-12-13 14:33）

**过程：**
- 机主说"可以开始本次测试"，确认原 TF 卡已取出、卡槽空着。
- 第一次运行 `fieldboot.py --boot --tf-removed` 时主机看不到平板（`fastboot devices` 为空，`lsusb` 里没有平板），脚本在核对设备的第一步停下，没有发送，也没有写回执。
- 机主重新连好后再运行一次：设备核对全部通过，`Sending` 和 `Booting` 都是 OKAY（14:33:45–14:33:58）。
- 机主拍了一张照片，然后关机。

**判读：** `replay.py --judge` 给出 **MEASURED**，6 条判据全部满足。按 PLAN.md §4 事先定好的表，这一行是 **H3**：三次 r0 都是 `ffffffe8`。

| 次 | a1 | 调用前 CPSR | r0 | r1、r2 | 对的 `sum` |
|---|---|---|---|---|---|
| 1 | `dc8bb800`（CPU0 页 + `0x800`） | `200000d3` | `ffffffe8` | 原样返回 | `579f89c0`（与 13:37 那次逐字相同） |
| 2 | `dc8bb000`（同一页） | `600000d3` | `ffffffe8` | 原样返回 | `579e9842` |
| 3 | `40000000`（原厂 Linux 用的地址） | `200000d3` | `ffffffe8` | 原样返回 | `fffff8d2` |

只记录、不解释的几点：
- 三次都在 SVC 模式，IRQ、FIQ 都屏蔽。第 2 次调用前 CPSR 的条件标志位与另外两次不同（`6` 和 `2`），模式位和屏蔽位相同。
- `mab_smc()` 返回 1，三个副核都停在 `launch=4 gate=255`，没有上电，只发布了 GICC0。
- 27 个值与 13:37 的读数逐行相同（`sum=b19040f1`）；照片开头 14 行与 13:37 相同。
- Windows 没有启动。

**用校验和确定的数字：** 照片里有几位数字不好认。把下列任意一项换成看起来相近的值，对应的校验和都不成立：
- r0 写成 `ffffffe0` 或 `fffffff8`；
- 第 2 次 CPSR 写成 `200000d3`，或第 3 次写成 `600000d3`；
- 第 3 次 `sum` 写成 `fffff8d0`；
- `flow cluster` 写成 `84004000`。

| 记录 | SHA-256 |
|---|---|
| 照片（未复制进项目；1080×1920，330659 字节） | `c054c047f5c33ed96b90166be2f2a2ab001961f7d621aea88c91d4f67c633aab` |
| `field-2026-12-13-transcription.txt`（37 行） | `2e62fac13d8e310b5cfbb9e32bb3300b40a0b18e01a1abe5790124e0db4bd239` |
| `../2026-12-13T143345+0800-ap-smcarg-probe-1-boot.json`（上板回执） | `3ca0433c5fd01988c9a238955c8710d84fe59a8e39871ba7aff7468f9de7a6f3` |
| `../2026-12-13-ap-smcarg-probe-1-field.json`（现场记录） | `8739b821f16211d6ff2cde0f1e5b70488c7d7f8cfde2411cb1a12fc1d61ac7f1` |

**这次测试能说明的只有一点：** 在这块板上，用这条调用、这三种地址，返回值都一样。它不说明这个返回值的含义，也不涉及副核能不能起来。按 PLAN.md §4，参数比对到此为止，下一步要另做方案。
