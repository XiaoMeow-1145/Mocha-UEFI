# Mocha R7：上板前的只读寄存器探测镜像

**状态：【真机】2026-12-12 已上板一次，读数完整，校验和吻合，7 项前提全部成立。** 机主明确同意后，用 `fastboot boot` 临时启动了一次，未刷写。主机侧回执见 [../2026-12-12T151841+0800-board-facts-1-boot.json](../2026-12-12T151841+0800-board-facts-1-boot.json)，现场记录见 [../2026-12-12-board-facts-1-field.json](../2026-12-12-board-facts-1-field.json)，照片 SHA-256 为 `7f091965…`。

## 上板结果（2026-12-12）

照片上从 `begin` 到 `end` 共 12 行，抄录在 [field-2026-12-12-transcription.txt](field-2026-12-12-transcription.txt)。抄录值算出的校验和与屏幕上的 `sum=a19040f1` 一致。

| 值 | 读数 | 含义 |
|---|---|---|
| CPSR / MIDR / MPIDR | `600000d3` / `413fc0f3` / `80000000` | SVC 模式，IRQ/FIQ 已屏蔽；Cortex-A15 r3p3；启动核亲和值为 0 |
| SCTLR / ACTLR / NSACR | `10c5107d` / `00000000` / `00060c00` | MMU 和数据/指令缓存开着，Z=0；**ACTLR.SMP=0**；NSACR 与监视器静态读取的 `|= 0x60c00` 完全一致，NS_SMP=1 |
| HIDREV / MC_SEC0 | `00014017` / `ffffffff` | 芯片号 0x40（T124）；U-Boot 这次同样打印了 `CPU is in NS mode` |
| PWRGATE TOGGLE / STATUS | `00000012` / `01fec15f` | START 位为 0；CPU1–3（第 9–11 位）断电，CPU0（第 14 位）和 C0NC（第 15 位）上电，C1NC（第 16 位）断电 |
| FLOW cluster / CPU1–3 | `04004000` / halt `0` csr `00420000` ×3 | 第 0 位为 0，即 G 集群；三个副核的流控状态相同（其余位未解读） |
| GICD ctlr / typer / iidr | `1` / `0000fc65` / `0000043b` | 已使能；4 个 CPU 接口，192 条中断线，带安全扩展；实现者 ARM |
| GICD isen0 / itgt0 | `0000ffff` / `01010101` | 本视角下 SGI 0–15 都已使能；CPU0 是接口 0 |
| GICC ctlr / pmr / bpr / hppir / iidr | `41` / `f0` / `3` / `3ff` / `0002043b` | Group 1 已使能，EOImodeNS=0；PMR 0xf0；没有挂起中断；架构版本 2 |

7 项前提全部成立：
- 启动核亲和值为 0；
- SVC 模式；
- G 集群；
- PMC 切换空闲；
- CPU1–3 断电；
- `ITARGETSR0` = `0x01010101`；
- NS_SMP 已置位。

需要注意两点：

- **【推断】NSACR 的值说明 CPU0 走的就是静态读到的那条监视器出口路径。** `0x00060c00` 与 ../cpu-stock-monitor 读到的 `NSACR |= 0x60c00`（`0x480006b4`）逐位相同，`ACTLR` = 0 也与 `0x48000544` 处的清零一致。由此推断，副核经过同一路径时也会得到 NS_SMP。这是推断，副核一侧没有读到过。
- **新的待定项：CPU0 的 `ACTLR.SMP` 是 0。** 副核入口会把自己的 SMP 位置 1（ap-entry.S），而 CPU0 运行在 U-Boot 下，MMU 和缓存都已打开，SMP 位却是 0。按 Cortex-A15 技术手册对这一位的描述（原文待核对），SMP=0 的核不接收其他核广播的 TLB、指令缓存和 BTB 维护操作。Windows 是否会自己在 CPU0 上置这一位，目前不知道。由于 NS_SMP=1，非安全代码可以写这一位。接入时需要决定：是否在 ExitBootServices 之前给 CPU0 置 SMP。
  - 2026-12-12 的决定【离线】：在发 SMC 之前置位并读回，读回失败就只发布 CPU0。
  - 同日修订【离线】：置位挪到 U-Boot `board_init_f()` 的 `mach_cpu_init()` 里，在 MMU 打开之前完成；发 SMC 前只读回。那时 MMU 关着是推断，本次上板读到的 `SCTLR` 是 U-Boot 开 MMU 之后的值。实现与风险见 [../cpu-ap-board](../cpu-ap-board/README.md#cpu0-的-actlrsmp)。

照片上探测之前的几行（没有校验和覆盖）也与预期一致：
- `MMC: no card present`，与"原 TF 已取出"相符；
- 只有一行 `WINPROBE GICC … mailbox=dc8c0000`，与这个只发布 CPU0 的镜像相符。

这张照片没有拍到 Windows 是否继续启动。

## 为什么要读这些值

[../cpu-ap-launch](../cpu-ap-launch/README.md) 和 [../cpu-ap-retain](../cpu-ap-retain/README.md) 对 CPU0 走到 `winprobe_install_acpi` 时的板子状态做了几项假设。目前只有一项有间接证据：12 月 7 日的现场照片上，U-Boot 打印了 `CPU is in NS mode`。这是它对 `MC_SECURITY_CFG0` 第 0 位的判断，见 [../cpu-mp-field/ns-mode.json](../cpu-mp-field/ns-mode.json)。

下面几项在板上还没读过：

- CPU1–3 分区是否断电；
- CPU0 读到的 `ITARGETSR0`；
- `NSACR.NS_SMP`；
- 当前是哪个集群；
- GIC 两侧的控制寄存器。

这个镜像只读这些值，把它们显示在屏幕上，然后照 12 月 7 日的路径继续启动 Windows（只有 CPU0）。

## 镜像

| 项 | 值 |
|---|---|
| 文件 | `build/windows-triad-r7/ram-passive-board-facts-1/mocha-triad-passive-board-facts-1.img` |
| 大小 | 269,516,800 字节 |
| SHA-256 | `9d8ba2c6f29a42c5b01a05f7e2c5d13d9292ab94834efd5fe6d7a644a6f5640e` |
| 符号表 `firmware.nm` | `7b20e291182800dd488c4da7b7f5473693b978eda4b7323b3aac241cfeb5828e` |
| 构建回执 `verification.json` | `82ae5dc4b142516108bc9c91c91d8c5aa7b24b2a568a4f43e240f9edfb96b85b` |

这个镜像和 12 月 7 日的现场镜像（[../cpu-mp-field](../cpu-mp-field/README.md)，`07d8a7bb…`）共用以下部分：

- 同一构建流程：[build.py](build.py) 直接加载 `cpu-mp-field/build.py`，并固定它的哈希；
- 同一 256 MiB RAM 盘：GPT `921cb428…`，整盘与来源镜像逐字节相同；
- 同一个只发布 CPU0 的被动 ACPI 发布器；
- 物理块设备的写入和擦除桩同样返回 0。

唯一的区别是 Windows 分派前的观察器。12 月 7 日的镜像在这里调用 EFI MP 查询，这里换成 [observe.h](observe.h) 和 [facts.c](facts.c)。链接输入从 392 个变成 393 个：替换了 `diagnostic.o`，新增了 `facts.o`。镜像里没有副核代码，也没有 MP 查询。构建脚本会检查链接后的符号表，确认这两点。

链接后的调用顺序（见 `verification.json` 的 `linked_calls`）：

```
… winprobe_install_acpi → blkmap_create_ramdisk → efi_load_image → … → video_sync_all
  → mocha_show_facts → do_bootefi_exec
mocha_show_facts: puts ×2 → video_sync_all → mocha_board_facts → puts/printf … → video_sync_all → udelay(30 s)
```

## 读哪些值

[facts.c](facts.c) 只在 CPU0 上运行。它不调用任何函数，没有外部符号，只往调用方的 `out[27]` 里存值。链接后的指令种类只有 `bx ldr mov mrc mrs str`（见 `verification.json` 的 `reader_opcodes`）。

| 行 | 值 | 来源 | 用途 |
|---|---|---|---|
| `cpu` | cpsr / midr / mpidr | MRS、CP15 | 模式；启动核亲和值是否为 0 |
| `cp15` | sctlr / actlr / nsacr | CP15（NS PL1 可读） | ACTLR.SMP（第 6 位）；NSACR.NS_SMP（第 18 位） |
| `soc` | hidrev / mc_sec0 | `0x70000804` / `0x70019070` | 芯片号；U-Boot 判断 NS 用的原始值 |
| `pmc` | toggle / status | `0x7000e430` / `0x7000e438` | START 位；CPU1–3 分区（第 9–11 位） |
| `flow` | cluster；cpu1–3 halt / csr | `0x6000702c`；`0x60007014`–`0x60007028` | 当前集群；副核流控状态 |
| `gicd` | ctlr / typer / iidr / isen0 / itgt0 | `0x50041000` 起 | 本视角的使能位；接口数；SGI 使能；`ITARGETSR0` |
| `gicc` | ctlr / pmr / bpr / hppir / iidr | `0x50042000` 起 | 本视角的 CPU 接口状态；读 HPPIR，不读 IAR |

**不做的事：**

- 不读 `GICC_IAR`，因为读它会确认一个中断。
- 不读 EVP、SB、IRAM，这些区域可能只允许安全态访问。
- 没有 SMC，没有屏障，没有缓存或电源操作，不写任何外设。

## 屏幕输出

```
Mocha R7 | board facts before Windows (read only)
reading 21 registers and 6 CPU values
begin schema=board-facts/1
cpu cpsr=xxxxxxxx midr=xxxxxxxx mpidr=xxxxxxxx
cp15 sctlr=xxxxxxxx actlr=xxxxxxxx nsacr=xxxxxxxx
soc hidrev=xxxxxxxx mc_sec0=xxxxxxxx
pmc toggle=xxxxxxxx status=xxxxxxxx
flow cluster=xxxxxxxx
flow cpu1 halt=xxxxxxxx csr=xxxxxxxx
flow cpu2 halt=xxxxxxxx csr=xxxxxxxx
flow cpu3 halt=xxxxxxxx csr=xxxxxxxx
gicd ctlr=xxxxxxxx typer=xxxxxxxx iidr=xxxxxxxx
gicd isen0=xxxxxxxx itgt0=xxxxxxxx
gicc ctlr=xxxxxxxx pmr=xxxxxxxx bpr=xxxxxxxx
gicc hppir=xxxxxxxx iidr=xxxxxxxx
end result=read sum=xxxxxxxx
Mocha R7 | read only | Windows continues in 30 seconds
```

`reading` 这一行会先刷新到屏幕上，然后才开始读寄存器。因此，如果某次读取让 CPU 停住，屏幕最后一行就是 `reading`。所有读取完成后才打印 `begin`。`sum` 是 27 个值的循环左移异或，用来检查照片抄录有没有抄错。

## 判读

把照片上的各行抄进一个文本文件，然后运行：

```bash
python3 -B triad-r7/cpu-board-facts/replay.py --decode "抄录.txt"
```

如果缺行、某个值不是 8 位十六进制，或者校验和不符，命令会直接报错。通过后会输出全部字段、字段含义和下面 7 项前提检查：

| 检查 | 不成立时，发射设计会怎样 |
|---|---|
| 启动核 MPIDR 亲和值为 0 | 停车页和接口编号的前提不成立，需要重新设计 |
| CPU0 处于 SVC 模式（CPSR.M = 0x13） | 与回放模型的假设不同，需要复核 |
| G 集群（流控集群控制第 0 位 = 0） | 副核停在入口，不进入常驻代码 |
| PMC 切换空闲（TOGGLE 第 8 位 = 0） | 发射时最多等 2 ms，超时记为 `PMC_BUSY` |
| CPU1–3 分区断电（STATUS 第 9–11 位 = 0） | 对应的核记为 `ALREADY_ON`，门控给出 `BAD_CONFIG`，只有 CPU0 |
| CPU0 在 GIC 接口 0（`ITARGETSR0` = `0x01010101`） | `mar_start` 不发 SMC，只有 CPU0 |
| CPU0 的 `NSACR.NS_SMP` 已置位 | 仅供参考。副核的 NS_SMP 由监视器的副核路径设置（`0x480006b4`，见 ../cpu-stock-monitor）。CPU0 的值说明这条路径是否也作用于启动核 |

7 项全部成立，只能说明板子状态与发射设计的前提一致，不说明四核能工作。下一步仍是离线工作：接入时需要的板级配置和 `mar_board()`。见 ../cpu-ap-retain。

【推断】探测点在 `winprobe_install_acpi` 之后，也就是发射代码将来运行的位置之后。按链接顺序，两者之间只有建 RAM 盘、加载并检查 Windows 启动管理器，不涉及上电。这一点是从调用链推断的，没有在板上验证。

## 上板（必须机主同意）

2026-12-12 按下面的步骤执行过一次，结果见上文。再次上板仍然要求机主重新明确同意。

前置条件引自交接文档 §11，缺一不可：

- 机主明确说"可以开始本次测试"；
- 核对设备：serial `YOUR_SERIAL`，product `Mocha`，bootloader `tegra-19r15.1-android-4.4-98-gbf89846`；
- 原 TF 卡取出，卡槽为空；
- 镜像 SHA-256 与上表一致；只用 `fastboot boot`，**不执行 `flash`**。

**单一判据：** 照片上能读出从 `begin schema=board-facts/1` 到 `end result=read sum=…` 的完整 12 行，并且 `--decode` 的校验和通过。

步骤：

1. 主机自检（不访问设备）：`python3 -B triad-r7/cpu-board-facts/fieldboot.py --check`。它核对镜像、构建回执、回放回执和所用 fastboot 辅助代码的哈希。
2. 平板进入 fastboot 画面，用 USB 连上电脑，原 TF 卡已取出。然后运行 `python3 -B triad-r7/cpu-board-facts/fieldboot.py --boot --tf-removed`。[fieldboot.py](fieldboot.py) 依次核对：
   - fastboot 下只有 `YOUR_SERIAL` 一台；
   - product 为 `Mocha`；
   - bootloader 版本与记录一致；
   - 下载上限够用；
   - 发送前再查一次序列号。

   然后执行一次 `fastboot -s YOUR_SERIAL boot <镜像>`，不重试。主机侧回执以只新建的方式写到 `triad-r7/<时间>-board-facts-1-boot.json`。
3. 屏幕出现 `begin` 到 `Windows continues in 30 seconds` 后，在 30 秒内拍照，建议拍两张。
4. 拍到后可以长按电源断电。不需要等 Windows 启动完；之后的路径与 12 月 7 日相同，只有 CPU0。
5. 照 [transcription-template.txt](transcription-template.txt) 抄录，然后运行 `--decode`。

停止条件。以下任何一种情况发生，都断电并结束本次测试，不重试，不换别的命令：

- `fastboot boot` 返回错误。
- 120 秒内没有出现 `Mocha R7 | board facts` 横幅：说明在探测之前就停了。拍下当时的屏幕。
- 出现了 `reading 21 registers…`，但 10 秒内没有出现 `begin`：说明某次读取让 CPU 停住了。拍照；如果屏幕上有 abort 信息，记下 `pc` / `reloc pc`，之后可以对照 `firmware.nm` 中的 `mocha_board_facts`（`0x80a82ed8`）找出是哪一次读取。
- 任何异常发热或花屏。

## 离线检查

在项目根目录运行：

```bash
python3 -B triad-r7/cpu-board-facts/build.py --verify
```

```bash
python3 -B triad-r7/cpu-board-facts/replay.py --verify
```

**`build.py --verify`**（约 45 秒，临时目录放在 `/var/tmp`，结束时清理）：

- 从固定输入重新构建，与已发布的四个文件逐字节比较；
- 构建时检查：
  - 链接输入只差一个替换和一个新增；
  - 没有副核或 MP 查询符号；
  - 块设备写入和擦除桩返回 0；
  - 调用链顺序正确，并且 `mocha_show_facts` 和 `do_bootefi_exec` 各只调用一次；
  - 读取函数不调用任何函数，不含 `mcr/smc/msr/dsb/stm/push/strb/strh/...`；
- 读回完整镜像，核对整块 GPT；
- 被动 ACPI 回放结果与身份对照相同。

**`replay.py --verify`**（约 5 秒）用 Unicorn（Cortex-A15）执行已发布镜像里链接好的 `mocha_show_facts` 和 `mocha_board_facts`，结果写在 [replay.json](replay.json)：

- 两组合成数值下，恰好按设计顺序做 21 次 32 位外设读取，没有外设写入；
- CPSR 以及 5 个 CP15 寄存器各读一次，没有 CP15 写入；
- 读取函数只往 `out[27]` 里存值；
- `reading` 行先打印并刷新，27 次读取连续完成，之后才有其他输出；
- 屏幕文本和校验和与输入数值一致；最后两步是刷新显示，然后 `udelay(30000000)`；
- 3 个负对照全部被拦下：
  - 把一次读改成写 → 报"外设写"；
  - 把 HPPIR 改成 IAR → 报"意外读取"；
  - 把 MIDR 读取改成 CP15 写 → 报"CP15 写"；
- 判读：7 项前提检查中，每项单独扰动只翻转对应那一行；
- 抄录：两组数值的 432 个单个数位错误和 24 个缺行，全部被拒绝。

| 文件 | SHA-256 |
|---|---|
| [facts.c](facts.c) | `410893e6f06493af33f51cd37feff6b40064103cb92743bfad47ed1e62905d29` |
| [observe.h](observe.h) | `29dd8c3a039656a423d715904a51261eb31d94d6d2d8e63e7888d52ae0bbc003` |
| [build.py](build.py) | `6c9f7b3ab9f081d3da92b9a6ee29815de301fa598cdb4a044aaa88ddc6aecc43` |
| [replay.py](replay.py) | `22f7ce80bc03e5bc98bbf139e442dae0a6e4cb35b52c0d341b5b7c8866397b02` |
| [replay.json](replay.json) | `e8f12d591345ad80926ad082bdccbb36ce8c01d9224b969b0daec919b5f99da5` |
| [fieldboot.py](fieldboot.py) | `397b6eab9fa50126c4c50e110ea4b2efe4f6215a04d43b5f2446030ff32a9c6a` |
| [transcription-template.txt](transcription-template.txt) | `986eb37c73f973c13eea06a7420f9d62d7784d1206f2f59a23a07b0ceb1bdc58` |
| [field-2026-12-12-transcription.txt](field-2026-12-12-transcription.txt) | `02e327c12de70256568a69d95e19bcb432ba6e9af05079310bf90d8e281c8f9e` |

## 局限

- **回放里的数值都是合成的，不是预测。** 回放只能说明代码读哪些地址、按什么顺序读、怎样显示。
- **回放不能证明这些地址在本板的非安全态下可读。** 现有依据如下：
  - 原厂非安全 Linux 二进制里有写 PMC `PWRGATE_TOGGLE` 和流控 CSR/HALT 的代码（静态读取，见 ../cpu-stock-secondary）；
  - 12 月 7 日那次启动中，U-Boot 读过 `MC_SECURITY_CFG0`；被动发布器也运行过，按主机回放，它每次安装读一次 `HIDREV`；
  - GIC 的这些寄存器按 GICv2 架构在非安全视角下可读。

  其余寄存器在本板上是否可读，以上板结果为准。
- **安全状态不能直接读。** SCR 在非安全态不可访问。`GICD_CTLR` 和 `GICC_CTLR` 在两种视角下的位布局不同，只能作为辅助判断。
