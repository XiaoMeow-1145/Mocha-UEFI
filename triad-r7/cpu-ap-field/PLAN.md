# CPU1–3 首次真机门控测试：方案（草案）

**状态：** 镜像已于 2026-12-13 经机主授权在主机上构建并打包（`32dd1f18…`）。**【真机】同日 12:18 按本方案上板一次，判定不通过：三个副核都是 `launch=4`（`SMC_REFUSED`）**，详见 [README.md](README.md) 第 0 节。那次同意已用完。本文件不构成上板授权：必须等机主在对话里明确说"可以开始本次测试"，并且同意只用于这一次测试。

## 1. 目的与范围

这次测试只回答一个问题：在真机上，U-Boot 阶段能不能把 CPU1–3 拉起来，并让它们通过见证门控（阶段 ②）。

拉起和门控用的是已经离线验证过的组合：
- `../cpu-ap-board`：`ap-publisher.c`、`ap-board.c`、`ap-early.c`；
- `../cpu-ap-launch`：入口与上电；
- `../cpu-witness-gate`：ARM1 → SGI → RDY1 见证门控；
- `../cpu-ap-retain`：停车页生命周期。

这次测试**不**回答下面这些问题：
- 不是交接文档 §11 的 CPU 成功判据，即"四个核各自完成绑定运算"。
- **不启动 Windows。** 观察器显示完结果后就停住，见 §3。Windows 能否用停车协议唤醒副核、副核计时器是否正常，留给以后另做测试，另取同意。
- 不验证一致性、性能或稳定性。

## 2. 单一判据

只看同一次启动的同一张照片。**通过**必须同时满足：

1. 屏幕上依次出现这三行：
   ```
   WINPROBE CPU1 launch=1 gate=0
   WINPROBE CPU2 launch=1 gate=0
   WINPROBE CPU3 launch=1 gate=0
   ```
   `launch=1` 表示 `MAL_POWERED`，`gate=0` 表示 `MWG_OK`。
2. 随后有四行 `WINPROBE GICC0..3 parking v1 mailbox=… mpidr=0..3`。
3. 观察器块里 `end` 行打印的校验和，与照片上抄录的数值算出的一致。

其他任何结果都算**不通过**。不通过时，按 §6 判读原因，不当场重试。

## 3. 镜像（已构建，见 README.md）

做法是在 12/12 已上板的板上事实镜像（`../cpu-board-facts`，SHA-256 `9d8ba2c6…`）的基础上，只做下面几处改动：

| 部分 | 内容 |
|---|---|
| 基础 | `../cpu-mp-field` 逐字节复现的对照链接，包括同一块 256 MiB RAM 盘和原厂加载器的外壳 |
| 发布器 | `ownerless-acpi.o` 换成 `ap-publisher.o`，再加一个 `ap-early.o`，与 `../cpu-ap-board` 回执（`8f1c5047…`，原始链接 `d1eaed28…`）里的链接完全相同 |
| 观察器 | 沿用板上事实镜像的 27 个只读值（`facts.c`），在发布器之后、Windows 之前打印，这样能看到副核启动之后的 PMC、流控、GIC、CP15 状态 |
| 结尾 | 打印 `Mocha R7 | AP gate test done | Windows will not start | hold power to turn off` 后停住，**不调用** `do_bootefi_exec` |

构建要求，与以前的现场镜像一致：
- 只用主机上的普通文件，两次独立构建逐字节相同，回执里写明镜像 SHA-256；
- 镜像哈希不能在 `../EXPERIMENT-HOLDS.md` 里；
- 链接后的回放要覆盖观察器：读值只读，不发 SMC，不写 PMC 或 GIC；
- 另写一份 `fieldboot.py`，仿照 `../cpu-board-facts/fieldboot.py`：
  - `--check` 只在主机核对哈希；
  - `--boot` 只在机主同意后运行，逐项核对设备，然后只执行一次 `fastboot -s YOUR_SERIAL boot <image>`，不重试；
  - 写一份只能创建、不能覆盖的启动回执。

## 4. 上板前置条件（缺一不可）

- [ ] 机主在对话里明确说"可以开始本次测试"，并且针对的就是这一次 CPU1–3 门控测试。12/12 那次的同意已经用掉。
- [ ] 设备核对：serial `YOUR_SERIAL`、product `Mocha`、bootloader `tegra-19r15.1-android-4.4-98-gbf89846`、只有一台设备处于 fastboot 模式。发送前再核对一次 serial。
- [ ] 原 TF 卡已取出，卡槽为空，由机主确认。
- [ ] 镜像 SHA-256 与构建回执一致，并且不在封存清单里。
- [ ] 主机上 `../cpu-ap-board/build.py --verify` 和镜像构建的 `--verify` 当天都通过，`fieldboot.py --check` 通过。
- [ ] 只用 `fastboot boot`，**不执行任何 `flash`、`erase`、`oem` 命令**。

## 5. 步骤

1. 机主让平板进入 fastboot 画面，确认卡槽为空，说"可以开始本次测试"。
2. 我运行 `fieldboot.py --boot --tf-removed`。它依次核对设备，然后只发送一次。
3. 屏幕上依次应出现：U-Boot 启动信息 → `CPU is in NS mode` → `WINPROBE …` 发布器各行 → 观察器块 → 结尾停住的提示。整个副核启动加门控，按代码里的上限算不到 4 秒：每个核上电等待最多 2 + 25 ms，ARM1 与 RDY1 各等最多 500 ms。
4. 机主拍一张照片，范围从第一行 `WINPROBE` 到结尾提示，交给我。
5. 机主长按电源键关机。这一次同意到此用完，不做第二次启动。

## 6. 停止条件

出现下列任何一种情况，就拍照，然后长按电源键关机，不再做任何操作：

| 情况 | 处理 |
|---|---|
| `fieldboot.py` 核对设备时任何一项不符 | 不发送，结束 |
| `fastboot` 发送或启动没有回 `OKAY` | 不重试，结束 |
| 屏幕停在某一行超过 30 秒，没有出现结尾提示 | 拍照，关机。照片上最后一行就是卡住的位置 |
| 出现异常、重启循环、花屏 | 拍照，关机 |
| 出现结尾提示 | 拍照，关机（正常结束） |

## 7. 结果判读

| 照片上看到的 | 含义 | 下一步（都是离线） |
|---|---|---|
| 三行 `launch=1 gate=0`、四行 GICC | **通过**：三个副核都到了常驻代码，回应了 SGI | 再准备一次让 Windows 继续的测试，另取同意 |
| `WINPROBE boot CPU ACTLR.SMP is clear, CPU0 only` | CPU0 的 SMP 位没置上，没有发 SMC，也没给副核上电 | 看它上一行 `WINPROBE board_init_f SCTLR=… ACTLR=… NSACR=…`：`SCTLR` 的 M/C 位置位，说明 MMU 当时已开；`NSACR` 第 18 位为 0，说明不允许写；两者都正常，说明写了没生效；三个值都是 `ffffffff`，说明 `mach_cpu_init()` 根本没运行 |
| `WINPROBE boot CPU is not GIC interface 0, CPU0 only` | `ITARGETSR0` 不是 `0x01010101`，与 12/12 读数不一致 | 对比观察器里的 `itgt0` |
| `launch=4`（`SMC_REFUSED`） | 监视器拒绝登记入口 | 回到监视器分析，核对镜像与板上 TOS 的对应关系 |
| `launch=3`（`SECURE_STATE`） | 发布器认为自己在安全态 | 对比观察器里的 `mc_sec0` |
| `launch=5/6/7`（`ALREADY_ON`/`PMC_BUSY`/`POWER_TIMEOUT`） | PMC 那一步不符合预期 | 对比观察器里的 PMC `toggle/status` 和 12/12 基线 |
| `launch=1 gate=2`（`NO_ARM`） | 上电了，但 500 ms 内没看到 ARM1：副核没有到达入口，或者入口检查不符停在 WFI，或者 CPU0 没看到它写的内容 | 对比流控 `halt/csr` 与 12/12 基线；逐项复查入口检查与监视器出口状态 |
| `gate=4/5`（`BAD_STATE`/`CHANGED`） | 副核到了常驻代码，但报告的状态或字段不对 | 复查常驻代码与描述符 |
| `gate=6`（`NO_READY`） | 有 ARM1，但发 SGI 之后没有 RDY1 | 复查 SGI 投递：分组、优先级、副核 GIC 接口状态 |
| `gate=3`（`EARLY_READY`） | 在 CPU0 发 SGI 之前就看到了 RDY1 | 复查常驻代码的等待条件 |
| `gate=255` | 这个核没有上电，门控没检查它 | 看同一行的 `launch` 值 |
| 卡在某一行 | 那一步的硬件访问没有返回 | 以照片上最后一行为准定位 |

部分通过，例如 CPU1、2 通过、CPU3 `NO_READY`，也只记为"不通过"。但这种结果说明路径基本是通的。MADT 只会发布通过的核。

## 8. 构建这份镜像之前还要离线完成的事

1. **【已做，离线】区分只发布 CPU0 的原因。** `mach_cpu_init()` 把读到的 `SCTLR/ACTLR/NSACR` 记进 `.data` 里的 `mocha_ap_early[3]`，初值全为 `~0`。重定位时它随镜像一起复制，U-Boot 自己的 `from_spl`（`arch/arm/mach-tegra/board.c:48`）也是这样在重定位前写的。发布器读回 SMP 为 0 时，先打印 `WINPROBE board_init_f SCTLR=… ACTLR=… NSACR=…`，再打印 "is clear" 那一行。观察器暂不重复打印。回放、变异、回执已同步，见 `../cpu-ap-board`。
2. **【已查，离线静态】副核上的通用计时器频率 `CNTFRQ`。** 这一项不影响本次判据，但影响下一次让 Windows 继续的测试。
   - 原厂监视器 `tos.img`（`100c3377…`）里，ARM 和 Thumb 编码都**没有任何**写 `CNTFRQ` 的指令。`CNTFRQ` 只有安全态最高特权级能写，非安全的 U-Boot 和 Windows 都改不了。
   - 原厂 DTB（`build/windows-avwifi-15035/wifi-board/miui-cn-board.dtb`）里的 `/timer` 节点只有 `compatible` 和 `interrupts`，没有 `clock-frequency`。所以原厂 Linux 用的是启动核读到的 `CNTFRQ`，CPU0 上的值是监视器之前的引导阶段设的【推断】。
   - 由此推断：副核出复位后经监视器进入非安全态时，没有任何一级给它设置 `CNTFRQ`，值是复位值【推断，A15 手册未核对】。Linux 只在启动核上读一次频率，不受影响。Windows 在副核上是否读、是否检查 `CNTFRQ`，目前不知道。
   - 这是阶段 ③ 的主要风险之一。本次测试不测它。要测，需要让常驻代码在见证里多记一个 `CNTFRQ`。常驻代码 `resident.bin` 由 `../cpu-handoff` 固定，改动会牵动 `cpu-ap-launch`、`cpu-witness-gate`、`cpu-ap-retain`、`cpu-ap-board` 四个模块的回执，所以留作下一步单独做。
3. **【已做，离线，2026-12-13】** 按 §3 构建镜像、写回放和 `fieldboot.py`，见 [README.md](README.md)。镜像 SHA-256 `32dd1f18c18aeb20b3748853a42298c2ed5bd053d4552cae63ed07147f1a8061`。上板仍需机主安排时间并当次同意。

## 9. 风险与恢复

- 只走 RAM 启动，不写 eMMC，原 TF 卡不在机内。长按电源键关机后，所有副核和 U-Boot 状态都会消失。
- 副核只在停车页里运行。入口检查不符时，副核停在 `cpsid if; dsb; wfi` 循环里，不写内存。
- 发布器发出 SMC 之后，同一次启动里停车页一直保留，不会还给分配器。
- 不启动 Windows，所以不会出现副核执行 Windows 代码的情况。
- 剩余风险：某一步硬件访问卡住，导致 U-Boot 停住。处理办法就是关机，不会留下持久状态。
