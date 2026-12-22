# CPU1–3 见证门控上板镜像（阶段 ②）

**状态：【真机】2026-12-13 12:18 上板一次，判定不通过：三个副核都是 `launch=4`（`SMC_REFUSED`），门控没有检查任何核（`gate=255`）。** 结果见第 0 节。本次同意已用完；本目录的任何内容都不构成下一次上板的授权。

方案、判据、停止条件和判读表都在 [PLAN.md](PLAN.md)。本文件只说明镜像是怎么做出来的、做了哪些检查、怎么判读照片。

## 0. 真机结果（2026-12-13）

| 项 | 内容 |
|---|---|
| 同意 | 机主在对话里选择"可以开始本次测试"，同时确认已取出原 TF 卡、平板在 fastboot 画面、USB 已连接 |
| 当天复验 | `../cpu-ap-board/build.py --verify`、本目录 `build.py --verify`（12:1x 重跑，`OK: 10 publisher scenarios, 4 observer fixtures, 13 mutations rejected; raw 1bb71a36ae626c8d`）、`pack.py --verify`、`fieldboot.py --check` 都通过 |
| 启动 | `fieldboot.py --boot --tf-removed` 于 12:18:25 执行一次：serial、product、bootloader 都相符，只有一台设备；发送 263,208 KB 用时 10.58 s，返回 OKAY，Booting 返回 OKAY。启动回执 `../2026-12-13T121825+0800-ap-gate-field-1-boot.json`（`6437dbef…`） |
| 照片 | 1 张，1080×1920，506,459 B，SHA-256 `c57d4f3c0a20da1e8832b5bea5b80fa14360e7ff275a142a8c291bb4962a706d`。照片只在会话图片目录里，没有复制进工程 |
| 抄录 | [field-2026-12-13-transcription.txt](field-2026-12-13-transcription.txt)（`d686cc80…`）；现场记录 `../2026-12-13-ap-gate-field-1-field.json`（`42530de7…`） |
| 判读 | `replay.py --judge` 判为 **FAIL**。满足的判据只有两项：三行 CPU 依次出现；观察器块能解析，且校验和 `b19040f1` 与 27 个值一致 |

照片上的发布器各行：

```
WINPROBE CPU1 launch=4 gate=255
WINPROBE CPU2 launch=4 gate=255
WINPROBE CPU3 launch=4 gate=255
WINPROBE GICC performance GSIV=176
WINPROBE GICC0 parking v1 mailbox=dc8bb000 mpidr=0
WINPROBE ACPI RSDP=dc8bf000 GICD=50041000 GICC=50042000 timer=29/30/27/26
```

按 PLAN.md §7，`launch=4` 表示监视器对登记入口的调用 `0x82000001` 返回了非 0。`ap-launch.c` 在这种情况下直接返回，不写 PMC，不上电，也不发 SGI，所以门控没有检查任何核，MADT 只发布了 CPU0。观察器的读数与此一致：27 个值里只有 ACTLR 与 12/12 不同（`00000000` → `00000040`，SMP 位是 `mach_cpu_init()` 置上的）；`PWRGATE_STATUS=01fec15f`（CPU1–3 的位 9–11 都是 0）、`PWRGATE_TOGGLE=00000012`、流控、GIC、`MC_SECURITY_CFG0` 都与 12/12 相同。之前担心的 CPU0 SMP 位问题（PLAN.md §7 第 2 行）没有出现；见证门控这次也没有被测到。

这与 [../cpu-stock-monitor](../cpu-stock-monitor/README.md) 的静态结论矛盾。那份分析认为，原厂 TLK 的 `0x82000001` 处理函数只记下地址、总是返回 0。可能的原因是下面几种之一（都是【推断】，尚未核实）：
- 平板上 TOS 分区里的监视器不是分析用的那个 `tos.img`；
- 分发到处理函数之前还有没被建模的前提条件；
- RAM 启动 U-Boot 时，SMC 并不是由这个监视器处理的。

照片上看不出返回值本身是多少，因为发布器不打印它。

## 1. 镜像做什么

镜像的基础是 `../cpu-mp-field` 逐字节复现的对照链接，包括同一块 256 MiB RAM 盘和原厂加载器的外壳。在它上面只改了两处：

| 部分 | 改动 | 依据 |
|---|---|---|
| 发布器 | `ownerless-acpi.o` → `ap-publisher.o`，再加 `ap-early.o` | `../cpu-ap-board/build.py` 的 `link()`。本构建先用它链接一次，要求原始链接 `d1eaed28…`、符号表和两个目标文件都与 `../cpu-ap-board/receipt.json` 相同 |
| 启动器 | `diagnostic.o` 换成一个改过的启动器；后面加上 `../cpu-board-facts/facts.c` 编出的 `facts.o` | `facts.o` 与 12/12 上板镜像里的读取器目标文件逐字节相同（`9c6b6f27…`），且没有重定位 |

启动器只改了调用 Windows 的那两行：

```c
/* 原来 */
printf("Starting signed Windows diagnostics from %s (%lu bytes RAM)\n", actual, bytes);
video_sync_all();
status = do_bootefi_exec(image, NULL);
/* 现在 */
printf("Windows loader verified at %s (%lu bytes RAM); not starting it\n", actual, bytes);
video_sync_all();
mocha_show_ap_facts();
```

`mocha_show_ap_facts()`（[observe.h](observe.h)）按以下顺序执行：
1. 打印标题和 "reading" 行，并先刷新到屏幕；
2. 读取 12/12 那 27 个只读值，用 12/12 的行格式打印；
3. 打印结尾提示，再刷新一次屏幕；
4. 停在 `wfi` 循环里，不返回。

所以这个镜像**不启动 Windows**。Windows 加载器仍会像正常启动一样从 RAM ESP 读出并校验，但不会被执行。

## 2. 屏幕上应该依次看到

1. U-Boot 启动信息，`CPU is in NS mode`。
2. 发布器各行（格式来自 `../cpu-ap-retain/ap-retain.c`）。三核都通过时是：
   ```
   WINPROBE CPU1 launch=1 gate=0
   WINPROBE CPU2 launch=1 gate=0
   WINPROBE CPU3 launch=1 gate=0
   WINPROBE GICC performance GSIV=…
   WINPROBE GICC0 parking v1 mailbox=… mpidr=0
   WINPROBE GICC1 parking v1 mailbox=… mpidr=1
   WINPROBE GICC2 parking v1 mailbox=… mpidr=2
   WINPROBE GICC3 parking v1 mailbox=… mpidr=3
   WINPROBE ACPI RSDP=… GICD=… GICC=… timer=…
   ```
3. `Windows loader verified at … ; not starting it`。
4. 观察器块：
   ```
   Mocha R7 | board facts after the CPU1-3 launch (read only)
   reading 21 registers and 6 CPU values
   begin schema=board-facts/1
   cpu cpsr=… midr=… mpidr=…
   …（与 12/12 相同的 12 行）
   end result=read sum=…
   Mocha R7 | AP gate test done | Windows will not start | hold power to turn off
   ```
   屏幕停在最后一行。拍照后长按电源键关机。

如果屏幕停在 "reading 21 registers and 6 CPU values"，说明是某个读值卡住了。这时照片上的最后一行就是卡住的位置（PLAN.md §6）。

## 3. 照片判读

把照片抄成文本，一行对应屏幕上的一行，然后运行：

```bash
python3 -B "triad-r7/cpu-ap-field/replay.py" --judge 抄录.txt
```

脚本按 PLAN.md §2 输出 `PASS` 或 `FAIL`，并列出每一项判据是否满足。判据有四项：
- 三行 CPU 依次出现，并且 `launch=1`、`gate=0`；
- 随后有四行 GICC，`mpidr` 依次为 0..3，mailbox 各不相同；
- 观察器块能解析出来；
- `end` 行的校验和与抄录的数值一致。

脚本还会：
- 把启动码和门控码换成 §7 判读表里的名字，例如 `ALREADY_ON`、`NO_READY`、`not checked`；
- 列出 "CPU0 only" 的原因行和 `board_init_f` 那一行；
- 解码 27 个值，包括 CPU1–3 分区的上电位和每个核的流控字。

`--selftest` 用 11 张合成照片检查判读脚本：每张照片的判定结果，以及哪几项判据不满足，都必须与预期完全一致。另外，观察器块里任意一位数字抄错、或者漏掉任意一行，都必须被拒绝；四组数值下共测了 948 处，全部被拒。

## 4. 做了哪些检查【离线】

全部由 [build.py](build.py) 完成，结果写在 [receipt.json](receipt.json) 里。

| 检查 | 结果 |
|---|---|
| AP 链接复现 `../cpu-ap-board` 回执 | 原始链接 `d1eaed28…`、符号表、`ap-publisher.o`、`ap-early.o` 全部相同 |
| `../cpu-ap-board` 的链接后检查，在新链接上重跑 | 只有 `mab_smc` 含 SMC；新增的 MCR 只有 `mach_cpu_init` 里写 ACTLR 那一条；D-cache 开启路径和 SCTLR 写入点与对照相同；胶水函数只被发布器调用；常驻代码和入口镜像逐字节嵌入 |
| `../cpu-ap-board` 的 Unicorn 发布器回放，在新链接上重跑 | 10 个场景全部通过，结果与 `../cpu-ap-board/receipt.json` 完全相同。回放中 CPU1–3 运行真实的入口和常驻代码 |
| 观察器链接检查 | `__wrap_main_loop` 的调用链依次是 `SOURCE_CHAIN` 去掉最后一项，再接 `video_sync_all`、`mocha_show_ap_facts`，不再调用 `do_bootefi_exec`（仍调用它的只有 U-Boot 自带的 `efi_binary_run_dp`、`efi_bootmgr_run`，启动器路径到不了）；观察器只调用 `puts`/`printf`/`video_sync_all`/`mocha_board_facts`，结尾是唯一的 `wfi` 加跳回自身，没有任何写 pc 的指令，没有 MRC/MCR/SMC/MSR/CPS；读取器不调用任何函数，没有特权指令、屏障指令或多寄存器存储；物理块写和擦除桩函数返回 0 |
| 观察器回放（[replay.py](replay.py)） | 4 组合成数值（各不相同、取反、全 0、全 1）。21 次读取按设计顺序进行，没有写外设；只有 CPSR 和 5 个 CP15 读取；"reading" 行先刷新到屏幕；屏幕文字和校验和与数值一致；最后刷新屏幕后到达 `wfi`（`0x80a837d0`），没有延时，也没有返回。3 个读取器补丁全部被抓到：读改成写、HPPIR 改成 IAR、MIDR 读改成 CP15 写 |
| 判读脚本对发布器回放的屏幕 | 10 个场景各取第一次安装的屏幕，加上观察器块。判为 `PASS` 的恰好是两个三核都通过的场景 |

### 变异（13 个，全部被拒）

| 变异 | 拒绝它的检查层 |
|---|---|
| 观察器返回、不停住 | 回放（没有 WFI）＋链接检查（有写 pc 的返回指令） |
| 先启动 Windows 再进观察器 | 链接检查（启动器仍调用 `do_bootefi_exec`） |
| "reading" 行在读值之后才刷新 | 回放＋链接检查 |
| 观察器写 PMC `PWRGATE_TOGGLE` | 回放（外设写） |
| 观察器发 SMC | 回放（CPU 异常）＋链接检查（SMC 不只在 `mab_smc` 里） |
| 停住前打开中断 | 链接检查（出现 `cpsie`） |
| 停住前不刷新屏幕 | 回放＋链接检查 |
| 结尾提示改成 Windows 会继续 | 回放＋链接检查（标记文字缺失） |
| CPU 值打印顺序错 | 回放 |
| 校验和漏掉最后一个值 | 回放 |
| 读取器读 GICC_IAR（会确认中断） | 回放（意外读取） |
| 读取器把 NSACR 换成读 CNTFRQ | 回放（意外 CP15 读取） |
| 读取器写到 `out[]` 之外 | 回放（存储越界） |

后三个改的是 `facts.c`，目标文件因此不再与 12/12 的相同，回执里也记录了这一点。

## 5. 打包【离线】

[pack.py](pack.py) 先重做两次链接，要求逐字节复现 `receipt.json`，并重跑相同的链接检查。之后：
- 按 12/12 的方法打包：同一块 RAM 盘、整个 GPT 与源镜像相同、Android 头、后缀、DTB 都逐字节回读；
- `../cpu-mp-field/replay.py` 的镜像解析器确认，RAM 盘前后的代码和数据与验证过的链接相同，所以链接上做过的两种回放也适用于镜像本身；
- 从镜像字节再跑一次观察器回放，结果与回执相同；
- 镜像哈希不在 `../EXPERIMENT-HOLDS.md` 里。

12/12 等镜像用过的"被动 ACPI 对照回放"在这里不适用，因为发布器不再是只发布 CPU0 的那个。发布器的回放见第 4 节。

`--publish` 只创建、不覆盖；`--verify` 在临时目录里从头再构建一次，然后逐字节比对。这就是 PLAN.md §3 要求的"两次独立构建"。

## 6. 上板（需要机主当次同意）

[fieldboot.py](fieldboot.py)：
- `--check`：只在主机上核对镜像、三份回执和封存清单的哈希，不查询任何设备。
- `--boot --tf-removed`：只能在机主说"可以开始本次测试"之后运行。它依次核对：只有一台设备处于 fastboot 模式、serial `YOUR_SERIAL`、product `Mocha`、bootloader 版本、下载上限；发送前再核对一次镜像哈希和 serial。然后只执行一次 `fastboot -s YOUR_SERIAL boot <image>`，不重试，不执行 flash、erase 或 oem 命令，并写一份只能创建、不能覆盖的启动回执。

PLAN.md §4 要求当天 `../cpu-ap-board/build.py --verify` 和镜像的 `--verify` 都通过。上板当天需要重跑这些复验。

**关于 `../EXPERIMENT-HOLDS.md`：** 这份镜像的哈希不在封存清单里。但清单里那段说明讲的是"主动拉起副核的实验"，并指出没有经过验证的、与原厂引导状态匹配的交接约定。这一点同样适用于本镜像，因为本镜像确实会给 CPU1–3 上电。本镜像和被封存的两个镜像有三点不同：
- 每个副核先通过见证门控，然后才会被发布；
- 不启动 Windows；
- 只走 RAM 启动，关机后不留下任何状态（PLAN.md §9）。

这些都是【离线】论证，不是那段说明要求的交接约定。是否上板，由机主权衡后决定。

## 7. 局限

- 回放里的数值是合成的，不是预测。12/12 那次读这 27 个值时，副核还没有上电；副核上电之后，这些值是否都还能这样读出来，目前不知道。
- 发布器回放的局限与 `../cpu-ap-board` 相同（见它的回执）：EFI 服务、控制台、时钟、缓存维护，以及 HIDREV、MC、PMC、GICD 寄存器都是模型；监视器返回时的状态是固定的。
- 停住用的是 CPU0 上的 `wfi` 循环，中断屏蔽状态保持 U-Boot 原样。CPU0 等待期间屏幕内容不变，这是从 12/12、12/13 两次 30 秒延时内拍到的照片推出来的【推断】。CPU1–3 会一直停在常驻代码的等待循环里，直到断电。
- 副核上的 `CNTFRQ` 本次不测（PLAN.md §8.2）。

## 8. 文件与哈希

| 文件 | SHA-256 |
|---|---|
| `build/windows-triad-r7/ram-ap-gate-field-1/mocha-triad-ap-gate-field-1.img`（269,524,992 B） | `32dd1f18c18aeb20b3748853a42298c2ed5bd053d4552cae63ed07147f1a8061` |
| 同目录 `verification.json`（打包回执） | `5367ca67ef4998e8baa1775b2a7910aa30025e116592f193b7fdf800de60a194` |
| 同目录 `firmware.nm` | `12053ea54d4616fd235334b700d4c2ad017f3284ef6f25a72fc2f4ff8e48881d` |
| `receipt.json`（链接回执） | `8045faf656c4b231f381b052a24ba749056e2a3540e5a9c80533c52d1814e860` |
| `replay.json`（镜像字节上的观察器回放） | `bdb76e73f002a3f1c08c68ec3ae4d205253ad09fd07d2c2a2b04f96fdbdab8f6` |
| `build.py` | `58b4ccbd097050a5ad315e61f4b52bffdd1847315edccf364717142032eb1d68` |
| `replay.py` | `e0d0c960707f752f078480974e082d237db3e08a614984c568001b81280e2fae` |
| `observe.h` | `f5574f806d0337d00784ac20b3b0ac483540843f151504d68ac23ed3f47fafc6` |
| 原始链接 `firmware.bin`（不落盘，只记在回执里） | `1bb71a36ae626c8d9322303e2b36f093133653dd584209bffeb028063663a971` |

`pack.py` 和 `fieldboot.py` 不在任何回执里，哈希见下面的复验记录。

## 9. 复验记录

| 时间（2026-12-13） | 命令 | 结果 |
|---|---|---|
| 02:2x | `build.py --write` | 写出 `receipt.json`（`8045faf6…`），13 个变异全部被拒 |
| 02:3x | `pack.py --publish` | 镜像 `32dd1f18…`，269,524,992 B，不在封存清单里 |
| 02:3x | `pack.py --verify` | 第二次独立构建，所有已发布的字节与 `replay.json` 都相同 |
| 12:1x | `build.py --verify` | `OK: 10 publisher scenarios, 4 observer fixtures, 13 mutations rejected; raw 1bb71a36ae626c8d` |
| 12:1x | `fieldboot.py --check` | 通过，没有查询任何设备 |

`pack.py` `92b0a27ff14d1be13d5e9f30868bc3e01a83412e55f632ba2c3110d4e525b1c5`；`fieldboot.py` `21c483a3e5dee8bb617c563e136070c64435e01ede3fa35d0115c5cd35e17516`。
