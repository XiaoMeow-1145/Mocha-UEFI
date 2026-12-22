# cpu-ap-launch：CPU1–3 启动链（主机回放）

**状态：【离线】仅主机回放。** 这些代码没有链接进任何板级构建，没有连接或操作平板，也没有使用 VM 或 Windows。`triad-r7/cpu-handoff/board-publisher.c` 没有改动，仍然拒绝 `CONFIG_MOCHA_AP_OWNER`。

本模块补齐 `../cpu-witness-gate` 之前缺少的一段：启动核怎样把 CPU1–3 送到各自的常驻代码。完整链路是：

```
mal_launch()（启动核）
  → SMC 0x82000001 登记入口
  → 读 PWRGATE_STATUS，必要时写一次 PWRGATE_TOGGLE
  → TLK 把副核以 NS SVC 送到 ap-entry.S
  → ap-entry.S 按 MPIDR 选页，进入 resident_enter（页 +0xb00）
  → 常驻代码写 ARM1，进入 WFI
mwg_qualify()（启动核）→ 每核发一个 SGI → 常驻写 RDY1 → 见证位
winacpi_fill_witnessed() → MADT/DSDT 只列出见证到的核
```

## 文件

| 文件 | SHA-256 | 说明 |
|---|---|---|
| `ap-entry.S` | `24fba6fc8f4e8f89231145e4fc286bf9d54d7d258c700c11f239c9556864762e` | 副核 NS 入口，与位置无关，280 字节 |
| `ap-entry.ld` | `c6d7aabf471d86cd40735d17e122b40d3fcfa0e8496ecdaaeb19d31f2c4c2b09` | 链接到 0；断言镜像不超过 0x800，页表位于镜像末尾 |
| `ap-launch.c` | `2def80f1a606029d78d7ea27b19244753a1df3942971dcffcf7333c05addab19` | 启动核侧代码片段，放在 `witness-gate.c` 之后包含 |
| `check.py` | `6303019b368c9800d8da0b4b96804072cddf7d10ee6c52fd2781cec06133bc49` | 端到端回放、变异对照、ARM 编译检查 |
| `receipt.json` | `6807959508c78085b689b5babebe88f91e520279d4339276f0121ec8600d8814` | 回执 |

链接后的入口镜像：280 字节，SHA-256 `70360e42b11ea7670a4eb9215f879bfa9395d7fbb426d1644a54818b125897fe`。`mocha_ap_pages` 在 +0x10c，没有重定位。

固定的输入（任何一项变化都会让 `check.py` 拒绝运行）：

- `cpu-witness-gate/witness-gate.c` `80d3c47e…`
- `cpu-witness-gate/witness-fill.c` `ee539faa…`
- `cpu-mp-madt/passive-acpi-4cpu.c` `d63b28bd…`
- `build/windows-triad-r7/cpu-handoff/resident.bin` `5baedc5e…`
- `resident.nm` `a64664cf…`

## 启动核侧：`ap-launch.c`

`mal_launch()`（`ap-launch.c:107`）按以下顺序执行。

1. **配置检查。** CPU0 页、入口镜像和常驻代码长度必须合法。每个副核要通过 `mwg_core_ok()`，页的物理地址还要落在 `[0x80000000, 0xf1f00000)`，也就是常驻 `mocha_late` 检查的同一窗口。不合格的核标为 `BAD_CONFIG`，既不准备页，也不上电。
2. **准备页面。** 对每个可用副核：
   - 邮箱：+0 = 0xffffffff，+4/+8/+12 = 0；
   - 常驻代码放在 +0x800，余下补零到 +0xf00；
   - 描述符 8 个字放在 +0xf00；
   - +0xf20 到页尾清零；
   - 清理 (页, 16) 和 (页+0x800, 0x800) 两段缓存。

   OS 半页 +16..+0x800 不碰。
3. **准备入口。** 入口镜像复制到 CPU0 页 +0x800。页表填入 CPU1..3 的页地址，不可用的核填 0，入口看到 0 会停住该核。清理缓存后执行 DSB。
4. **安全状态。** 只有在 NS 状态才继续，否则全部记为 `SECURE_STATE`，不发 SMC，也不上电。
5. **登记入口。** 调用 `SMC 0x82000001`，r1 = CPU0 页 + 0x800，r2 = 0。返回值非 0 记为 `SMC_REFUSED`，不上电。
6. **逐核上电。**
   - `PWRGATE_STATUS` 的 n+8 位已经置位 → `ALREADY_ON`，不碰这个分区。
   - 否则等 `PWRGATE_TOGGLE.START` 清零，最多 2 ms，超时记为 `PMC_BUSY`。
   - 执行 DSB，写一次 `PWRGATE_TOGGLE = 0x100 | (n+8)`。
   - 在 25 ms 内轮询状态位，结果为 `POWERED` 或 `POWER_TIMEOUT`。

做法依据：

- 写入值与 `../cpu-stock-release` 回放出的原厂冷启动写入一致（0x109/0x10a/0x10b）。
- 先查状态再翻转，取自本地 U-Boot 和 3.10 内核的 `tegra_powergate_set()`。

代码不写 EVP、CAR、flow controller 或 clamp 寄存器，也不含任何绝对寄存器地址，只用 PMC 偏移和平台回调。

返回的位图只说明"这些分区由本次调用上电"。**哪些核能发布，只由 `mwg_qualify()` 决定。**

## 副核侧：`ap-entry.S`

入口时的状态取自 `../cpu-stock-monitor` 对 TLK 复位路径的静态读取：

- NS SVC，A/I/F 屏蔽；
- ACTLR 在 `0x48000544` 被清零；
- NSACR 在 `0x480006b4` 置 NS_SMP；
- GIC 所有中断设为 Group 1，CPU 接口已使能；
- r0–r14 内容不确定。

入口按以下顺序检查，任何一项不符就停在 `cpsid if; dsb; wfi` 循环里（`ap-entry.S:89`），并且不写任何东西：

| 行 | 检查 |
|---|---|
| 23–27 | CPSR 低 10 位 == 0x1d3 |
| 28–34 | MIDR 是 ARM Cortex-A15 |
| 35–38 | SCTLR 的 M/C/I 都为 0 |
| 39–43 | MPIDR = 0x80000001..3（簇 0，Aff0 1..3）；CPU0 和簇 1 都会停住 |
| 45–55 | 按 Aff0−1 查表取页：页必须 4K 对齐，并落在 `[0x80000000, 0xf1f00000)` |
| 56–63 | 该页 +0xf00 是 MPA1，且 +0xf04 的 Aff0 等于本核，确保不会进入别的核的页 |
| 65–71 | 置 ACTLR.SMP 后回读；写入被忽略就停住 |

全部通过后才做下面这些写入，然后 `bx 页+0xb00`（`resident_enter`，r0 = 本核页）：

- GICD ICENABLER0 = 0xffff0000（关掉 PPI）；
- ISENABLER0 = 0xffff（打开 SGI）；
- GICC PMR = 0xf0；
- GICC CTLR = 1。

常驻代码本身没有改动。

## 回放结果（`check.py`）

### 模型

- **启动核侧：** `mal_launch`、`mwg_qualify` 和 `winacpi_fill_witnessed` 以本机代码运行，与生产 ACPI 代码一起编译。SMC、PMC、缓存清理、时钟和 GIC 都是带记录的回调。
- **副核：** PMC 模型看到 9..11 号分区由关变开、且已经登记过入口时，就在 Unicorn（A15）里启动该核，起点是登记的入口。
  - 物理内存只通过 `clean` 更新；
  - 取指只允许在入口镜像和本核页内的常驻代码中；
  - 普通内存的写入只允许在本核的回执区和邮箱 +8/+12；
  - 遇到 WFI 就停：在 `resident_wait` 记为 `wait`，在别处记为 `hold`。

### 14 个用例

| 用例 | 启动结果 (CPU1/2/3) | 门控结果 | 位图 | TOGGLE 写入 |
|---|---|---|---|---|
| 三核都正常 | POWERED ×3 | OK ×3 | 0xe | 0x109 0x10a 0x10b |
| CPU2 分区已上电 | P / ALREADY_ON / P | OK / NO_ARM / OK | 0xa | 0x109 0x10b |
| 启动核在安全状态 | SECURE_STATE ×3 | NO_ARM ×3 | 0 | 无，也没有 SMC |
| 监视器拒绝入口 | SMC_REFUSED ×3 | NO_ARM ×3 | 0 | 无 |
| CPU1 前 PMC 忙 | PMC_BUSY / P / P | NO_ARM / OK / OK | 0xc | 0x10a 0x10b |
| CPU3 分区一直不上电 | P / P / POWER_TIMEOUT | OK / OK / NO_ARM | 0x6 | 三次 |
| CPU3 页低于窗口 | P / P / BAD_CONFIG | OK / OK / NO_ARM | 0x6 | 0x109 0x10a |
| CPU2 报告簇 1 | POWERED ×3 | OK / NO_ARM / OK | 0xa | 三次；CPU2 停在入口，零写入 |
| CPU1 出监视器时 D-cache 已开 | POWERED ×3 | NO_ARM / OK / OK | 0xc | CPU1 停在入口，零写入 |
| CPU3 出监视器时为 IRQ 模式 | POWERED ×3 | OK / OK / NO_ARM | 0x6 | CPU3 停在入口，零写入 |
| CPU2 的 ACTLR 写入被忽略 | POWERED ×3 | OK / NO_ARM / OK | 0xa | CPU2 只写了 ACTLR，没有 GIC 写入 |
| 清理后 CPU1 表项被改成 CPU2 的页 | POWERED ×3 | NO_ARM / OK / OK | 0xc | CPU1 停在入口，没有进入 CPU2 的页 |
| 给 CPU3 的 SGI 丢失 | POWERED ×3 | OK / OK / NO_READY | 0x6 | CPU3 仍是 ARM1 |
| CPU0 也走到入口 | POWERED ×3 | OK ×3 | 0xe | CPU0 停在入口，零写入 |

### 每个用例都检查的内容

- SMC 只发一次，参数为 `(0x82000001, 0x8ff00800, 0)`；不该发时一次都不发。
- 所有缓存清理都在第一次 NS 查询、SMC 或 PMC 访问之前完成，并以 DSB 结束；之后没有再清理。
- 每次 TOGGLE 写入之前，都读到过该分区的状态位为 0，读到过 `START` 为 0，并且紧接着一次 DSB。
- 四个页的 OS 半页（+16..+0x800）没有被改动。
- 正常进入的副核，入口写入严格等于 `[ACTLR 0x40, ICENABLER0, ISENABLER0, PMR 0xf0, CTLR 1]`。
- 被发布的核，回执状态都是 RDY1。
- MADT 的 GICC 行与位图一致。

另外，"三核都正常"用例换一组寄存器垃圾值再跑一遍：启动核事件和副核写入完全相同。说明入口不依赖监视器留下的寄存器内容。

### 15 个变异全部被拒

启动核侧：

| 变异 | 被哪个用例拒绝 |
|---|---|
| 不读状态位就翻转 | CPU2 分区已上电：CPU2 被翻成关，结果 POWER_TIMEOUT |
| 去掉翻转前的 DSB | 三核都正常：顺序检查失败 |
| 忽略 SMC 返回值 | 监视器拒绝入口：仍然上电 |
| 登记页基址而不是 +0x800 | 三核都正常：副核在页首执行到非法指令 |
| 分区号 n+7 | 三核都正常：CPU3 没有被启动 |
| 不清理副核的固件半页 | 三核都正常：三核都是 NO_ARM |
| 不等 TOGGLE.START | PMC 忙：仍然上电 |
| 安全状态下也启动 | 启动核在安全状态：仍然上电 |
| 去掉页窗口检查 | CPU3 页低于窗口：仍然上电 |

入口侧：

| 变异 | 被哪个用例拒绝 |
|---|---|
| 不查模式 | IRQ 模式：进入常驻后才停住，已经写了 ACTLR/GIC |
| 不查 SCTLR | D-cache 已开：同上 |
| 用 Aff0 而不是 Aff0−1 查表 | 三核都正常：全部 NO_ARM |
| 不比对描述符的 Aff0 | 表项被改：CPU1 跳进 CPU2 的页 |
| 不回读 ACTLR | ACTLR 写入被忽略：照常写 GIC |
| 不关 PPI | 三核都正常：入口写入序列不同 |

### ARM 编译检查

`gcc 13.3 -O2 -Wall -Wextra -Werror -march=armv7-a -marm -mfloat-abi=soft -ffreestanding` 编译门控和启动代码：

- `.text` 2456 字节；
- 只引用 `memcmp`/`memcpy`/`memset`；
- 不含 smc/hvc/svc/mcr/mrc/msr/mrs/cps/wfi/wfe/sev/dsb/dmb/isb；
- 字面量和 MOVT 都构不出 IRAM、GIC、CAR/flow/EVP/SB、APB misc、PMC 这些区间的地址。

所有屏障、SMC 和寄存器访问都必须由集成方通过回调提供。

## 局限

- **监视器没有执行。** NS 出口状态是根据静态读取写出的固定假设，见 `receipt.json` 的 `fixture.monitor_exit`。
- **硬件部分都是模型。** PMC、上电、复位、缓存一致性、SGI 投递和时序均为模型。真实硬件上，没有 NS_SMP 时写 ACTLR 会陷入；模型只是忽略这次写入。
- **安全状态只有间接证据。** 12 月 7 日的现场照片上，U-Boot 打印了 `CPU is in NS mode`。这是 U-Boot 用 `MC_SECURITY_CFG0` 第 0 位做的判断（见 [../cpu-mp-field/ns-mode.json](../cpu-mp-field/ns-mode.json)），不是读 CP15 得到的。
- **12 月 12 日已在板上读到**（[现场记录](../2026-12-12-board-facts-1-field.json)，读取点是 CPU0 在 Windows 分派之前）：
  - CPU1–3 分区断电；
  - `ITARGETSR0` = `0x01010101`；
  - `NSACR` = `0x00060c00`，与监视器静态读取的 `NSACR |= 0x60c00` 完全一致；
  - CPU0 的 `ACTLR` = 0；
  - 当前是 G 集群。

  这些值在 `winprobe_install_acpi` 处也一样，这一点是按调用顺序推断的。
- **已上电但没被发布的核，会停在保留页里。** 停在入口的核位于 CPU0 页，停在常驻等待的核位于自己的页。这两种页以及登记的入口都必须一直保留。

## 集成前还必须解决

1. `board-publisher.c` 仍然只允许 CPU0。接入需要新的、明确的板级配置；在那之前，本模块不进入任何板级链接。
2. `passive-acpi-4cpu.c:549` 的 `winprobe_uninstall` 会释放停车页，而启动过的副核仍在这些页里执行。这一处必须先改。保留版的安装/移除函数和主机回放见 [../cpu-ap-retain](../cpu-ap-retain/README.md)。
3. 最坏阻塞时间：启动约 3×(2+25) ms，门控约 2 s（见 `../cpu-witness-gate/README.md`）。
4. 做首次真机 RAM 实验之前，要先通知机主，并等对方明确同意。本模块不构成任何上板授权。

## 复验

```bash
cd "<workspace>/mocha-uefi" && /usr/bin/python3 -B triad-r7/cpu-ap-launch/check.py --verify
```

上次输出：`OK: 14 launch cases, 15 mutations rejected; entry 280 bytes 70360e42b11ea767`，耗时约 20 s。临时目录在 `/var/tmp/mocha-ap-launch-*`，运行结束后自动删除。
