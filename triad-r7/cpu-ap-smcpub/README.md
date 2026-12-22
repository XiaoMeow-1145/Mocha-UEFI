# 入口登记：照公开调用方的写法探测（构建与离线校验）

**状态：** 2026-12-13 按 [PLAN.md](PLAN.md) 实现，回执和复验见 §8；同日经机主授权打包，见 §9。**同日 23:52 经机主"可以开始本次测试"上板一次，【真机】结论 MEASURED，P3 行，见 §11。** 这次同意已用完。

## 0. 这是什么

**为什么做：**
- 【真机】13:37 和 14:33 两次探测：我们从 U-Boot 发出的入口登记调用，三种地址都返回 `ffffffe8`（见 `../cpu-ap-smcarg/README.md` §11）。
- 【公开源码】同型号 Mocha 上有一个公开的 Linux 6.12 移植（Pisces-Moze/mocha-moze-linux `c6b38f69…`），四核已在实机上跑通。它发同一个调用前做了两件事：先把代码拷进 IRAM `0x40000000`，再把 r3–r7 全部清零。我们这一侧和它只差这两点（PLAN.md §0–§1）。

**镜像怎么改：** 以 14:33 那份镜像为基础，只改两处，其余逐字节相同（对象级证明见 §4.2）。
- **`ap-board.c` 的 `mab_smc()`：**
  - 同一条 `smc` 指令放在一个既不展开、也不拆开的循环里，发两次；两次都按公开调用方的写法：r0 = fn，r1 = `0x40000000`，r2 = 0，r3–r7 = 0。
  - 调用 A 之前，先保存 IRAM 开头 256 字节的原值。
  - 两次调用之间写入 256 字节的停驻桩：`e320f002`（`wfe`）、`eafffffd`（跳回 `wfe`），其余全 0。写完读回核对。
  - 调用 B 之后，把原值写回 IRAM，再读回核对。
  - 每一步都记进 `mocha_ap_smc[24]`。
  - **`mab_smc()` 总是返回 1**，所以启动流程记为 `SMC_REFUSED`，不给任何副核上电，也不发 SGI。
- **观察器（本目录 `observe.h`）：** 先显示 IRAM 的 8 个字（两行，共用一个校验和），再显示两次调用（各两行，各带一个校验和）；然后读 12/12 那 27 个值，最后停在 WFI。

没有 EVP、PMC、流控、GIC 写。其他模块的文件和回执一个都没动。

## 1. 与方案的差别

- 方案 §3 里，IRAM 的两行分别放在两次调用的前后。实现里两行都放在调用之前，内容相同。这样 8 个字可以共用一个校验和，两行要么都对、要么都不对。
- 为了保证全固件只有一条 `smc`，循环里加了一句空汇编 `asm volatile("" : "+r"(k))`，让编译器看不到计数值。不加的话，`if (k == 1)` 会让 GCC 把循环拆成两份，出现两条 `smc`（实测如此，也是变异 #24）。
- 观察器的两次调用改成直线打印，没用循环。用两次的循环时，编译器会把循环的回跳块放到 WFI 停机循环之后，过不了"观察器以唯一的 WFI 循环结束"这项检查。我选择改写法，没有放宽检查。

## 2. 屏幕（回放得到的样子；数值是合成的，不是预测）

板上会先出现与 14:33 相同的 U-Boot 和 `WINPROBE` 行，然后是：

```
Mocha R7 | SMC public-caller probe, then board facts (read only)
iram steps=00000005 before=… w0=… w1=…
iram stub=00000000 restore=00000000 after=… bytes=00000100 sum=…
smc calls=00000001 fn=82000001 a1=40000000 a2=00000000 cpsr=…
smc out r0=… r1=40000000 r2=00000000 sum=…
smc calls=00000002 fn=82000001 a1=40000000 a2=00000000 cpsr=…
smc out r0=… r1=40000000 r2=00000000 sum=…
reading 21 registers and 6 CPU values
begin schema=board-facts/1
...（与 12/12、12/13 同格式的 12 行）
end result=read sum=…
Mocha R7 | pub probe done | Windows will not start | hold power to turn off
```

观察器块共 23 行，与 14:33 相同。`steps` 的含义：
- 1：已保存原值；
- 2：调用 A 已返回；
- 3：桩已写入；
- 4：调用 B 已返回；
- 5：原值已写回。

## 3. 判读

```bash
python3 -B replay.py --judge 抄录文件
```

结论只有 **MEASURED**（测到了）和 **INVALID**（无效）两种。MEASURED 要求以下 6 条全部满足：
1. IRAM 两行和两对调用行都能读出，校验和都对得上；
2. IRAM：`steps=5`、`stub=0`、`restore=0`、`after` 等于 `before`、`bytes=256`；
3. 两次调用的 `calls` 依次为 1、2，每次 `fn=82000001`、`a1=40000000`、`a2=0`；
4. 三行 CPU 都是 `launch=4 gate=255`。一行 CPU 都看不到时记为"不可见"，不算失败；
5. 27 个值的块能读出，校验和正确；
6. 尾行可见。

MEASURED 时，按 PLAN.md §4 事先定好的表给出一行结论：

| 调用 A 的 r0 | 调用 B 的 r0 | 结论 |
|---|---|---|
| `0` | 任意 | P1：差别在 r3–r7（调用 B 只记录） |
| `ffffffe8` | `0` | P2：差别在"目标地址处已有代码" |
| `ffffffe8` | `ffffffe8` | P3：照搬后返回值仍相同（只记录） |
| 其他 | | 只记录 |

另外照例只记录、不解释：r0 的有符号值、r1 和 r2 是否原样返回、CPSR 的模式与屏蔽位、IRAM 原来的前两个字和校验和。

## 4. 离线检查（结果在 `receipt.json`）

### 4.1 身份
同一个暂存目录里，先原样复现三份回执：
- `../cpu-ap-board/receipt.json`；
- `../cpu-ap-field/receipt.json`（12:18 上板的门控镜像）；
- `../cpu-ap-smcarg/receipt.json`（14:33 上板的探测，raw `22dba426…`）。

### 4.2 对象级最小差异（与 14:33 的探测比）
- `ap-publisher.o`：32 个节里只有 `.text.mab_smc` 变了，另外只新增了桩常量的 `.rodata.mab_iram_stub` 节和 `mab_iram_stub` 符号。记录 `.data.mocha_ap_smc` 的大小和初值都没变。
- 启动器对象：只有 `.text.mocha_show_ap_facts` 变了。
- `ap-early.o`、`facts.o` 字节完全相同；`facts.o` 仍等于 12/12 的读取对象。

### 4.3 整体链接
- `../cpu-ap-board` 的 `linked_checks()`：全固件唯一的 `smc` 仍在 `mab_smc`，而且只有一条。反汇编确认，`smc` 之前 r1 = `0x40000000`，r3–r7 都置为 0。
- 记录检查沿用 `../cpu-ap-smcarg` 的 `record_checks()`，原样未改：
  - 96 字节，在 `0x80aed980`，初值 `(00×4 + ff×28)×3`；
  - 只有 `mab_smc` 和观察器通过字面量引用它，两者都没有 MOVW/MOVT。
- 桩检查：`mab_iram_stub` 是 8 字节只读数据，内容 `e320f002 eafffffd`，只有 `mab_smc` 引用它。
- 观察器检查：
  - 不调用 `do_bootefi_exec`；
  - 调用顺序是 `puts`、`printf`×6、`puts`、`video_sync_all`、`mocha_board_facts`；
  - 唯一的 WFI 循环在最后；
  - 不含 SMC、HVC、SVC、MCR/MCRR、MRC/MRRC、MSR、MRS、CPSID/CPSIE、WFE、SEV、BX/BLX，也不写 pc。

### 4.4 观察器回放（Unicorn）
- 4 组读值 × 5 组记录，共 20 次。
- 标题之后恰好读一遍记录的 96 字节。6 行记录和 `reading` 行要在读任何寄存器之前打印并刷新到屏幕。屏幕文字、三个校验和、27 个值的校验和、停在 WFI，都符合设计。
- `../cpu-board-facts` 的 3 个读取器补丁全部被抓到。

### 4.5 发布器回放（Unicorn；监视器和 IRAM 都是模型）
**IRAM 模型：**
- 256 字节原值由场景给定，默认是合成图样；有一个场景里写入不生效。
- 访问超出 `0x40000000..0x400000ff`，或不是 `mab_smc` 发起的，一律判失败。
- 每次调用时都要确认 r3–r7 为 0。

**`../cpu-ap-board` 的 10 个场景：**
- 原回执里走到登记调用的 5 个场景，现在都是两次设计好的调用，之后记 `SMC_REFUSED`。
- 这 5 个场景里，IRAM 依次是：调用 A 时为原值，调用 B 时为桩，结束后恢复原值。写入顺序是先写桩、再写回原值，共 128 次写、192 次读。
- 都没有 PMC 写、SGI 或副核运行，只发布 CPU0。
- 另外 5 个场景完全不碰 IRAM。早期步骤、移除步骤、保留页和夹具，都与原回执相同。

**另加 7 个场景：**
- 两次都返回 `ffffffe8`（同 14:33）；
- 两次都被接受；
- 模型只在目标处不是原值时才接受；
- 只接受调用 A；
- 其他应答，其中调用 B 改写了 r1、r2；
- IRAM 写入不生效；
- IRAM 原值全是 0。

**这 17 个场景里：**
- 模型至少接受一次的有 7 个，两次都接受的有 5 个；**没有一个场景给副核上电或发 SGI。**
- 每个场景里，记录都等于模型给出的值。
- 判读结论是 MEASURED，当且仅当调用发出了、并且 IRAM 写入生效；结论表那一行也与模型的应答一致。写入不生效的场景判 INVALID。

### 4.6 判读自检
- 19 个合成照片用例，结论、失败项、结论行全部符合预期；
- 记录行的单字符抄录错误和缺行：1110 个全部被拒；
- 沿用的 `../cpu-ap-field` 判读自检：948 个全部被拒；
- 拿 14:33 的真机抄录来判：INVALID（没有 IRAM 行，尾行也不同）。旧照片不会被当成这次的结果。

## 5. 变异（31 个，每个重新链接，必须被至少一层拒绝）

三层：**链** = 链接检查（`linked_checks`、观察器、记录、桩）；**观** = 观察器回放；**发** = 发布器回放。✗ 表示拒绝，· 表示通过，— 表示没跑（改的是观察器，发布器对象就是探测本身；或胶水符号没过链接检查）。

| # | 文件 | 变异 | 链 | 观 | 发 |
|---|---|---|---|---|---|
| 1 | observe.h | 观察器返回而不是停住 | ✗ | ✗ | — |
| 2 | sd_diagnostic.c | 观察器之前启动 Windows | ✗ | · | — |
| 3 | observe.h | `reading` 行在读值之后才刷新 | ✗ | ✗ | — |
| 4 | observe.h | 观察器写 PMC PWRGATE_TOGGLE | ✗ | ✗ | — |
| 5 | observe.h | 观察器发 SMC | ✗ | ✗ | — |
| 6 | observe.h | 停住时开中断 | ✗ | · | — |
| 7 | observe.h | 停住前不刷新屏幕 | ✗ | ✗ | — |
| 8 | observe.h | 尾行说 Windows 会继续 | ✗ | ✗ | — |
| 9 | observe.h | CPU 值打印顺序错 | · | ✗ | — |
| 10 | observe.h | 校验和漏掉最后一个值 | · | ✗ | — |
| 11 | facts.c | 读取器确认中断（GICC_IAR） | · | ✗ | — |
| 12 | facts.c | 读取器读 CNTFRQ 代替 NSACR | · | ✗ | — |
| 13 | facts.c | 读取器写出 `out[]` 之外 | · | ✗ | — |
| 14 | ap-board.c | IRAM 不写回 | · | · | ✗ |
| 15 | ap-board.c | 写回值错（`save[i] ^ 1`） | · | · | ✗ |
| 16 | ap-board.c | 调用 A 之前就写桩 | · | · | ✗ |
| 17 | ap-board.c | 桩多写一个字（超出 256 字节） | · | · | ✗ |
| 18 | ap-board.c | 桩的读回差异不计数 | · | · | ✗ |
| 19 | ap-board.c | 调用时 r3 = 1 | · | · | ✗ |
| 20 | ap-board.c | 调用时 r7 = arg1 | · | · | ✗ |
| 21 | ap-board.c | 调用地址用停驻页（arg1）而不是 IRAM | · | · | ✗ |
| 22 | ap-board.c | 调用 B 用 arg2 + 1 | · | · | ✗ |
| 23 | ap-board.c | `mab_smc` 返回调用 A 的 r0（之后可能上电） | · | · | ✗ |
| 24 | ap-board.c | 去掉空汇编，循环被拆开（两条 `smc`） | ✗ | · | — |
| 25 | ap-board.c | `steps` 停在 4（写回不标记） | · | · | ✗ |
| 26 | ap-board.c | IRAM 原值校验和漏掉最后一个字 | · | · | ✗ |
| 27 | observe.h | 观察器只显示调用 A | · | ✗ | — |
| 28 | observe.h | IRAM 校验和只算 7 个字 | · | ✗ | — |
| 29 | observe.h | 一对调用行的校验和漏掉最后一个字 | · | ✗ | — |
| 30 | observe.h | 记录在读完 27 个值之后才打印 | ✗ | ✗ | — |
| 31 | observe.h | 观察器读完记录后把它清零 | · | ✗ | — |

1–13 是 `../cpu-ap-field` 原有的 13 个，14–31 是本探测新增的 18 个。合计：链接检查拒 10 个，观察器回放拒 16 个，发布器回放拒 12 个。

## 6. 限制

- 只做了主机上的链接、对象、符号和 Unicorn 检查。本脚本不打包，没有在设备上运行任何东西。
- 照搬的是公开调用方的普通世界条件。它在 IRAM 里放的是 Linux 的复位处理代码，这里放的是 8 字节的停驻桩加 0。"公开调用方得到 0"是推断：它的源码在返回非 0 时会停机，而它公布的四核结果是通过的。我们没有读到过它实际得到的值。
- 监视器在回放里是模型，回放只能证明"返回什么，记录和屏幕就显示什么；无论返回什么，都不上电"，不能预言板上会返回什么。
- "不上电"有两重依据：源码里 `mab_smc()` 返回常数 1；发布器回放里，模型接受调用的场景也没有任何上电动作。把返回值改成某次调用 r0 的变异，会被发布器回放拒绝。
- IRAM 在回放里按普通内存建模，有一个场景按"写入不生效"建模。U-Boot 把 IRAM 映射为不缓存（`build/u-boot-src/arch/arm/lib/cache-cp15.c` 的 `mmu_setup()`），所以不做缓存维护。那一刻还有没有别的东西在用 IRAM，没有建模。
- 某次调用如果不返回，后面的一切都不会执行：屏幕停在观察器之前，IRAM 里的桩一直保留到断电。这属于停止条件。

## 7. 文件与哈希

| 文件 | SHA-256 |
|---|---|
| `build.py` | `36d4bc8ae798ac67fad9c68dc5a96d82ed40069c5c988e5d6125a95b2b059ed0` |
| `replay.py` | `0f3854d8b520dc2350e15d0af50186831502931472a01bccecbff60b40133f98` |
| `observe.h` | `ef28a6c6c39b394e3c090697002bdf4c75e9d457542b7ec4a592be3cbacdddb3` |
| `receipt.json` | `d880d3ea04633a79b7b6044edf9211ce53357b0231793c30cf31841b15931ebb` |
| `PLAN.md`（打包后更新了状态和 §8） | `e08e77576eea77d5f8e1916faeae416359090a7327d8a58f3a59a6a8c1f4e58f` |

链接产物（来自回执）：

| 产物 | SHA-256 |
|---|---|
| raw `firmware.bin` | `96ef30c871e5e3b0ec13a82ed1c7f0d8a808fa0093ab1c9978047bf09e7003c5` |
| 符号表 | `02d6bb1e3d8b8291641bd37c367a60f905b36788b95fd0abd31568781ac3df5a` |
| `ap-publisher.o` | `412f00f1c7f4982fcfd460eb3cfc0fd5a3ce3529d937e511b87689a91521eea1` |
| `ap-early.o`（与 14:33 相同） | `40a1e2804c169ac8c8ba63f177120bc06e1fb6bb55a7c379388582e9ab397d3f` |
| 启动器对象 | `8b24071b594e062a238c5d443130ad0eddd2e37dfe58cc0491ee134e9cbbcc33` |
| `facts.o`（与 12/12 相同） | `9c6b6f271275c7dee2db08e3f7284e111b33ed5d1e441ef1de63a2ad39e9b83f` |

固定的输入（`build.py` 开头校验）：`../cpu-ap-smcarg/build.py` `bd912562…`、其 `receipt.json` `e80c1b6a…`、`observe.h` `74ec31dc…`、`replay.py` `24fe7088…`，以及它沿用的全部固定输入（见回执 `pinned_inputs`）。

## 8. 复验记录（2026-12-13，全部【离线】）

| 步骤 | 结果 |
|---|---|
| `python3 -B build.py --no-mutations`（修正后最后一次） | rc 0，1 分 54 秒 |
| `python3 -B build.py --write` | rc 0，10 分 53 秒，写出 `receipt.json` `d880d3ea…` |
| `python3 -B build.py --verify` | rc 0，12 分 58 秒：`OK: 10+7 publisher scenarios, 20 observer runs, 31 mutations rejected; raw 96ef30c871e5e3b0` |
| `python3 -B replay.py --judge ../cpu-ap-smcarg/field-2026-12-13-transcription.txt` | INVALID：IRAM 行和两对调用行读不出、IRAM、调用顺序、CPU 行、尾行，5 项不满足（14:33 的旧照片不会被当成这次的结果） |

实现过程中改过三次（都在第一次 `--write` 之前）：
1. GCC 把循环拆成两份，出现两条 `smc`，被 `linked_checks` 拒绝。加了空汇编（§1）。
2. 观察器用两次循环时，回跳块排在 WFI 之后，被观察器检查拒绝。改成直线打印（§1）。
3. LIMITS 里"模型接受"的场景数从草稿里的 8/6 改为实测的 7/5，并由 `build.py` 断言。

复核时以下文件哈希未变：`../cpu-ap-smcarg/receipt.json` `e80c1b6a…`、`../cpu-ap-smcarg/build.py` `bd912562…`、`../EXPERIMENT-HOLDS.md` `e0f0b256…`、`../cpu-ap-board/ap-board.c` `80c5b7c7…`。

## 9. 打包（2026-12-13，机主说"授权打包"后）

打包沿用 14:33 的 `pack.py` 结构：同一个源镜像取出的 256 MiB RAM 盘、同一个 Android 头、物理块写和擦除桩都返回 0。不同之处只有 §0 的两处。

| 步骤 | 结果 |
|---|---|
| `python3 -B pack.py --publish` | PASS，1 分 30 秒 |
| `sha256sum -c SHA256SUMS`（在镜像目录里） | 3 个文件都通过 |
| `python3 -B pack.py --verify`（临时目录重建，逐字节比对） | PASS，1 分 42 秒 |
| `python3 -B fieldboot.py --check` | host check OK，没有查询任何设备 |

`pack.py` 在打包前后做的检查：
- 先不带变异重跑一遍 `build.py`，结果必须等于 `receipt.json`（不含变异部分）。
- 写出镜像后逐字节读回：Android 头、整个 GPT 与源镜像相同，后缀和 DTB 也核对。
- 用 `../cpu-mp-field/replay.py` 的镜像解析器从镜像里取出代码和数据，必须等于链接产物。
- 记录在镜像里的地址和初值正确；桩常量在 `0x80a8bb2c`，内容是 `e320f002 eafffffd`。
- 从镜像字节重跑观察器回放，结果必须等于回执里的。
- 镜像哈希不在 `EXPERIMENT-HOLDS.md` 里，也不是 12/13 已上板的三份镜像（12:18、13:37、14:33）之一。

**与 14:33 镜像（`40e9c18b…`）逐字节对比：**
- 大小相同，都是 269524992 字节。
- RAM 盘（偏移 976896 起，256 MiB）字节完全相同。
- DTB 相同：28861 字节，`319a5698…`。因为固件长了 24 字节，DTB 的位置后移了 24 字节。
- Android 头只有偏移 8 的内核长度字段不同（269521741 → 269521765）。
- 其余差别都在固件里。

**产物**（`build/windows-triad-r7/ram-ap-smcpub-probe-1/`）：

| 文件 | SHA-256 |
|---|---|
| `mocha-triad-ap-smcpub-probe-1.img`（269524992 字节） | `b776910ca5b882c6990dbfd944ecb76e6b636c4997f09176d28febd8c2ff5430` |
| `verification.json` | `87a753bb1346e8de1afbb7666bbd0c89a89db59dbb3f4d7cf751657e8a844d39` |
| `firmware.nm` | `02d6bb1e3d8b8291641bd37c367a60f905b36788b95fd0abd31568781ac3df5a` |
| `SHA256SUMS` | `c2925cea0fa4fdc77c34775fc996d823d7df23ff84a015b2340c05774498fa72` |

本目录新增的文件：

| 文件 | SHA-256 |
|---|---|
| `pack.py` | `e919b7bf61c5d43c8694fc6405724fb2ce79165900efbd2bd8d2610b4c07e1f1` |
| `replay.json` | `ec8e75228c7839f2256b7df9730f078041ea7dd7c4c723b473a32690d1613c21` |
| `fieldboot.py` | `2db062e8bb2e7ad3329c1b632fb5fa09d7a968a1a05499eabc5f913ce23001fa` |

**上板步骤**（与 14:33 相同，必须等机主说"可以开始本次测试"之后才做）：
1. 确认原 TF 卡已取出、卡槽为空，平板处于 fastboot 模式。
2. 运行 `python3 -B fieldboot.py --boot --tf-removed`：只执行一次 `fastboot boot`，不刷写、不擦除、不发 oem 命令。
3. 从第一行 `WINPROBE` 拍到尾行"Mocha R7 | pub probe done | …"，拍一张照片，然后长按电源关机。
4. 用 `replay.py --judge` 判读抄录。

停止条件：如果屏幕停在"Mocha R7 | SMC public-caller probe"标题之前，拍一张照片后长按电源关机。这种情况下 IRAM 里的桩会保留到断电。

## 10. 离线审查（2026-12-13，实机暂停期间）

本节只核对我们自己这一侧的代码和公开的普通世界调用方源码，没有改镜像，也没有重新打包；§7、§9 的哈希都没变。

### 10.1 公开调用方再核对【公开源码】

`TEGRA_IRAM_RESET_BASE + tegra_cpu_reset_handler_offset` 这个偏移，之前没有核对过。两份源码的 `__tegra_cpu_reset_handler_start` 和 `__tegra_cpu_reset_handler` 之间都只有注释、`.arm` 和 `.align L1_CACHE_SHIFT`，而前一个标号本身已经按同样的边界对齐，所以偏移是 0，传给调用的地址就是 `0x40000000`。

| | 公开 Linux 6.12 移植 | 原厂内核 mocha-kk-oss | 本探测（调用 B） |
|---|---|---|---|
| 出处 | mocha-moze-linux `c6b38f69…` `reset.c` 第 58–97 行 | MiCode/Xiaomi_Kernel_OpenSource `79b4898e…` `arch/arm/mach-tegra/reset.c` 第 39–77 行 | `build.py` `PUB_SMC` |
| r0 | `0x82000001` | `0x82000001` | `0x82000001` |
| r1 | `0x40000000` + 0 | `0x40000000` + 0（`iomap.h`：`TEGRA_RESET_HANDLER_BASE = TEGRA_IRAM_BASE = 0x40000000`） | `0x40000000` |
| r2 | 0 | 0 | 0 |
| r3–r7 | 0（`arm_smccc_smc` 的参数全为 0） | **不设置**：`drivers/platform/tegra/tegra_sm_interface.c` 的 `__generic_smc` 只绑定 r0–r2，其余寄存器是编译器留下的值 | 0 |
| 调用前的 IRAM | `memcpy_toio` 拷入复位处理代码 | `memcpy` 拷入复位处理代码（两种配置分支都会拷） | 停驻桩（只在调用 B 前） |

关于这张表：
- 我们的写法和公开移植逐项一致；和原厂调用方相比，r0–r2 以及"调用前 IRAM 里已有代码"一致。
- "r3–r7 为 0"只出自公开移植，原厂调用方并不保证这一点。这只是调用方一侧的事实，不据此推测任何含义；PLAN §4 的结论表是事先定好的，不改。
- 原厂内核在原厂固件上运行时，会从普通世界写 IRAM 开头的 1 KiB。这说明本探测在普通世界读写 IRAM 开头 256 字节这件事，原厂调用方本身就在做。

下载的源码放在 scratch 目录，只读、没有执行，也没有拷进项目：

| 文件 | git blob | SHA-256（前 16 位） |
|---|---|---|
| moze `arch/arm/mach-tegra/reset.h` | `51265592cb1ae7d2dd88a29c0c207e20e27db992` | `775e9c609d11cb0b` |
| moze `arch/arm/mach-tegra/reset-handler.S` | `0ea456264f3e9d856306dddcebbb76b2110f4eff` | `50c803cd9bc191fc` |
| moze `arch/arm/mach-tegra/irammap.h` | `a945a1c38aa50a640d69260c19e0f0d9e1992e0e` | `d82a22435432ebfe` |
| 原厂 `arch/arm/mach-tegra/reset.c` | `d6ca89d99bdcecd4876175749620e083bdf1034a` | `c58f3e49b1a52a78` |
| 原厂 `arch/arm/mach-tegra/headsmp.S` | `417dbc9a7c5b075b8138e7f965f165a749ffe820` | `a16d65b4f11631d8` |
| 原厂 `arch/arm/mach-tegra/iomap.h` | `ca65a767e9a246910b04a47fec6ad7833f3f169d` | `35ab72d5943e748f` |
| 原厂 `drivers/platform/tegra/tegra_sm_interface.c` | `815b1f7589dd15bcf9f6d2dba2d698a0e2440812` | `001d524cb2e8320e` |
| 原厂 `include/linux/tegra_sm.h` | `b87d4b6a5b7b440f944f12d7b052d2bbe785202f` | `c2a16ce1e105d5f4` |

### 10.2 `mab_smc` 机器码逐条读【离线】

保存的反汇编共 129 个字，与打包镜像里同地址的字节对比，只有字面量池里桩常量的地址不同：调试链接时是 `0x80a8b7ac`，打包镜像里是 `0x80a8bb2c`，因为后来观察器的字符串改过，`.rodata` 跟着移了位置。其余 128 条指令逐字相同。

逐条读的结论：
- **保存：** 64 次按字的 `ldr`，同时算校验和（`eor r2, r0, r2, ror #31`，即左移 1 位后异或）。
- **写桩：** 只在 k==1 时执行，64 次按字的 `str`，之后 `dsb`，读回并统计差异。
- **调用：** 先 `dsb`，再读 CPSR。随后 r3–r7 置 0，r1 = `0x40000000`，r0 和 r2 从栈上取回，执行唯一的一条 `smc`。
- **记录：** 8 个字写入 `mocha_ap_smc[8(k+1)..]`，然后 `io[0] = 2k+2`。
- **循环条件：** 用的是 `cmp fp, #1` 设置的标志，它和 `bls` 之间没有改标志的指令，所以循环恰好两次。
- **写回：** 64 次按字的 `str`，之后 `dsb`，读回、统计差异并算校验和，最后 `io[0]=5`，返回 1。

所有 IRAM 访问都是对齐的 4 字节 `ldr`/`str`，范围是 `0x40000000..0x400000ff`。

### 10.3 屏幕行宽【离线】

本探测最长的一行（`iram stub=… sum=…`）是 78 个字符。12:18 尾行同样是 78 个字符，在真机上显示为一行，`../cpu-ap-smcret/README.md` 就是把它定为"避免折行"的上限。本探测正好等于这个上限。

补充（同日，见 [PUBLIC-STUDY.md](PUBLIC-STUDY.md) §6）：打包镜像的固件段里只有 `16x32` 这一个字体名，没有 `8x16`。面板宽 1536 像素，按 16 像素一列算是 96 列，78 字符还剩 18 列富余（【推断】）。

### 10.4 判读的边界情况【离线】

用 14:33 真机抄录的 U-Boot 行、`WINPROBE` 行和 27 个值做底稿，换上本探测的观察器块来测：

| 抄录 | 结论 |
|---|---|
| P1、P2、P3、"其他"四种真机格式的屏幕 | 都是 MEASURED，行号正确 |
| 停在加载器那一行（停止条件） | INVALID，6 项全不满足 |
| 加载器行之后是 U-Boot 的 data abort 和 `Resetting CPU` | INVALID，6 项全不满足 |
| 只有标题，后面没有（调用没有返回） | INVALID，6 项全不满足 |
| 照片缺了 27 个值和尾行 | INVALID（facts、尾行 2 项不满足） |
| 每行末尾多出空格 | MEASURED（不影响） |
| 一行记录里的十六进制写成大写 | MEASURED（数值相同，不影响） |
| 78 字符的那一行照屏幕折成两行抄 | **INVALID** |

**抄录规则（补充）：** 屏幕上自动折行的一行，抄录时要接回一行，因为判读要求每次 `printf` 对应一行。折成两行时只会把有效结果错判为无效，不会错判为有效。

另外记一条：如果 U-Boot 报异常后自动重启，平板会走原厂正常开机流程。这个过程不写任何东西，长按电源关机即可，处理方式和其他停止条件相同。

### 10.5 结论

没有发现需要改镜像的问题。PLAN §2 的设计、源码、机器码和打包产物彼此一致；r0–r2 和"目标地址有代码"这两点同时符合两个公开调用方。

## 11. 上板结果（2026-12-13 23:52，【真机】）

**过程：**
- 机主说"可以开始本次测试"，并确认原装 TF 卡已取出、平板在 fastboot。
- `python3 -B fieldboot.py --boot --tf-removed` 只发了一次 `fastboot -s YOUR_SERIAL boot`，发送和启动都得到确认（`OKAY`）。没有刷写、擦除或 oem 命令。
- 屏幕停在尾行。机主拍了一张照片，然后按要求长按电源关机。

**判读：** `python3 -B replay.py --judge field-2026-12-13-transcription.txt` 判为 **MEASURED**，6 条判据全部满足。按 PLAN.md §4 事先定好的表，结论是 **P3：照搬后返回值仍相同（只记录）**。

| 项 | 屏幕上的值 |
|---|---|
| IRAM | `steps=5`；原内容校验和 `before=f2d47cc6`，前两个字 `00400001 00400001`；桩读回差异 0，写回差异 0，`after=f2d47cc6` 等于 `before`；`bytes=256` |
| 调用 A（IRAM 是原内容） | `fn=82000001 a1=40000000 a2=0`，`cpsr=800000d3`；返回 `r0=ffffffe8`，r1、r2 原样 |
| 调用 B（IRAM 是 256 字节桩） | `fn=82000001 a1=40000000 a2=0`，`cpsr=600000d3`；返回 `r0=ffffffe8`，r1、r2 原样 |
| CPU1–3 | 都是 `launch=4 gate=255`，没有上电 |
| 27 个值 | 与 13:37、14:33 逐行相同（校验和 `b19040f1`） |

两次调用前 CPSR 的条件标志位不同（`800000d3` 和 `600000d3`），模式和屏蔽位相同。这里只记录，不解释。

**两处难读的字符，靠校验和与字形定下来：**
- 调用 A 的 CPSR 首位：只有 `800000d3` 能让这一对的校验和 `fffff9d7` 对上。
- IRAM 第二行：校验和先读成 `5cb7cb01`。能让这一对一致的单字符读法只有两种，`sum=5cb7cb81` 或 `bytes=00000180`。拿校验和已确定的 8 和 0 对比字形（这个字体里 8 有上下两个孔，0 中间是一道斜线），`sum` 那一位是 8，`bytes` 那一位是 0；而且 `bytes` 是 `mab_smc()` 写入的常数 256。所以定为 `sum=5cb7cb81`、`bytes=00000100`。

**记录文件：**

| 文件 | SHA-256 |
|---|---|
| `field-2026-12-13-transcription.txt` | `d9dc16c023d5a247b9296f7763293eaca395a066ac7220b3ae27f16169513270` |
| `../2026-12-13-ap-smcpub-probe-1-field.json` | `70354fcac94b49e5f1d2db7a341f22fc2c03f14cdc98e588b76507da534a8c9c` |
| `../2026-12-13T235224+0800-ap-smcpub-probe-1-boot.json` | `17ebf4ae3ab906c7517421d20c997140b315d72ae4a0703fffd77ff639c3f917` |
| 照片（没有拷进项目） | `2cf72a2d577767b5dca1e863cc739409d47c334392e64f8b8a88b6fad9e2f97c`，348456 字节，1080×1920 |

**对后续的影响：** `../cpu-ap-iram1` 的上板前提（P1 或 P2）不满足，那份镜像不上板。它的 `fieldboot.py --check` 读这份记录后报告"前提不满足"，`--boot` 也会在查询设备之前停下。
