# cpu-ap-retain：副核启动后停车页的生命周期（主机回放）

**状态：【离线】主机回放。** 本模块自己的检查是本机编译回放。2026-12-12 起，它已经被 [../cpu-ap-board](../cpu-ap-board/README.md) 链接进一份离线固件并在 Unicorn 里回放（没有打包可启动镜像）。没有连接或操作平板，也没有使用 VM 或 Windows。生产文件 `cpu-mp-madt/passive-acpi-4cpu.c` 和 `cpu-handoff/board-publisher.c` 都没有改动。

## 要解决的问题

`passive-acpi-4cpu.c` 在两个地方会把四个停车页还给 EFI 分配器：

- `winprobe_remove_acpi()`（第 549 行）；
- `winprobe_install_acpi()` 的错误路径 `free_parking`。

原来没有副核在跑，这样做没有问题。接上 `../cpu-ap-launch` 以后情况变了：

- SMC 一发出，监视器就会把每个离开复位的 CPU1–3 送到 CPU0 页 +0x800。
- 已经上电的副核，无论最后发不发布，都一直停在这些页里的 WFI 上，直到复位。
- 引导映像返回（`bootmgfw` 失败退回 U-Boot）时，`do_winprobe` 会调用 remove。页一旦被还回去，下一次分配（例如 RAM 盘）会写进这些页。副核此后只要被唤醒一次，执行的就是垃圾。

## 规则

`ap-retain.c` 是一个代码片段，用来替换生产文件末尾的同名两个函数：

1. **只看 SMC 发没发出。** 只要 `mal_launch()` 发出了 SMC，不管返回值是什么、有没有核上电，四个停车页都记进 `mocha_ap_kept`。此后 remove 和安装错误路径都不再释放它们，直到复位（`ap-retain.c:101`、`mar_free_parking()` `:114`）。
   - 判据见 `mar_smc_issued()`（`:52`）：只有 `BAD_CONFIG` 和 `SECURE_STATE` 表示 SMC 没发出。其他任何结果码，包括以后新增的，都按"已发出"处理。
2. **SMC 没发出，照原样释放。** 安全状态、DT 只报 1 个核、`ITARGETSR0` 不对、分配或事件失败等情况下，副核不可能在这些页上运行，所以释放行为与原来完全相同。
3. **同一会话只启动一次。** `mocha_ap_kept` 非零时，后续安装只发布 CPU0，不发 SMC，不访问 PMC 和 GIC（`mar_start()`，`:78`）。要重新拿到四核，需要复位。
4. **只检查本次上电的核。** 本次没有上电的核（`ALREADY_ON`、`PMC_BUSY`、`POWER_TIMEOUT` 等）把代数清零，门控对它们直接给出 `BAD_CONFIG`：不发 SGI，也不等待。
5. **启动前先确认启动核接口。** 启动前要求启动核读到的 `ITARGETSR0` 为 `0x01010101`（接口 0）。CPU n 使用停车页 n 和 GIC 接口 n。这样，常驻代码拿来与 OS 邮箱 ID 比较的接口号，正好等于 MADT 里的处理器 UID。
6. **发 SMC 之前确认 CPU0 的 `ACTLR.SMP` 已置位。** 12 月 12 日在板上读到 CPU0 的 `ACTLR` = 0。按 Cortex-A15 技术参考手册对该位的描述【推断，手册原文尚未核对】，SMP 位为 0 时收不到其他核广播的 TLB、指令缓存和 BTB 维护，而 CPU1–3 跑 Windows 之后会依赖这些广播。置位由板级在 U-Boot 早期、MMU 打开之前完成（`../cpu-ap-board/ap-early.c` 的 `mach_cpu_init()`）。`mar_start()` 在接口检查之后、`mal_launch()` 之前调用板级的 `boot_smp()`（`:98`），读回置位才继续；否则打印 `WINPROBE boot CPU ACTLR.SMP is clear, CPU0 only`，只发布 CPU0，不发 SMC。置位到此时还没有任何副核运行过，CPU0 不可能漏掉广播。

与生产代码的差异：删 7 行，增 11 行，完整 diff 记在 `receipt.json` 的 `production_diff` 里：

```diff
+	struct mwg_core cores[MWG_CORES];
+	u32 mask;
+	_Static_assert(MWG_CORES == WINACPI_CPU_COUNT, "one witnessed core per GICC");
-	winacpi_fill(tables, &resources, nomap_to_sysmem(parking));
+	mar_cores(cores, (u8 *)parking, nomap_to_sysmem(parking));
+	mask = mar_start(cores, parking_address, &resources);
+	winacpi_fill_witnessed(tables, &resources, cores, mask);
 	（打印：只打印已发布核的 GICC 行）
-	efi_free_pages(parking_address, WINACPI_CPU_COUNT);      /* free_parking */
+	mar_free_parking(parking_address);
-	parking_status = efi_free_pages(acpi->parking, WINACPI_CPU_COUNT);
+	parking_status = mar_free_parking(acpi->parking);
```

## 文件

| 文件 | SHA-256 |
|---|---|
| `ap-retain.c` | `6ffdf6f7e213d919fc03336e06e572466237e276c7616762fe7efb06f58a9d1d` |
| `check.py` | `97edf845a5983c7e58b50e6514ac91bbdf7e6227c29e443c71ff12b2a36eca11` |
| `receipt.json` | `5e9b78ea017ab1fc657deba12fea6cde75a4a147a9aec4866a908bfb318501a7` |

本版只改了注释、`boot_smp` 成员说明和提示语（"stays clear" → "is clear"），因为置位挪到了板级早期代码，这里只读回。逻辑与上一版相同。之前的版本：
- 板级在发 SMC 前置位：`ap-retain.c` `aae7402b…`、`receipt.json` `11f5fe68…`；
- 没有 SMP 步骤：`ap-retain.c` `0218a2a5…`、`receipt.json` `a708820b…`。

固定的输入如下，任何一个变化都会让 `check.py` 拒绝运行：

- `cpu-ap-launch` 的 `ap-entry.S`、`ap-entry.ld`、`ap-launch.c`；
- `cpu-witness-gate` 的 `witness-gate.c`、`witness-fill.c`；
- `passive-acpi-4cpu.c`、`resident.bin/.nm`；
- `mocha_winacpi.h`（`ecc42db5…`）。

## 回放模型（`check.py`）

- **本机编译。** `ap-retain.c` 和启动、门控、填表片段，以及从生产文件中提取的 ACPI 代码，一起编译成本机代码运行。
- **EFI 服务都是带记录的模型：**
  - 分配器管理 64 页的区域，总是给出最高的空闲段，所以刚释放的页会最先被再次分出去；
  - 配置表、ExitBootServices 前的事件、`flush_dcache_range` 也是模型；
  - `winacpi_read_resources()` 用它的输出代替。
- **副核模型**沿用 `../cpu-ap-launch` 的 Unicorn 模型：PMC 上电后从 SMC 登记的入口开始运行，副核只能看到经过缓存清理写进"内存"的内容。
- **每个场景是一次 U-Boot 会话**，按以下顺序进行：
  1. 依次执行若干次安装和移除。
  2. **复用**：把所有空闲页分配出去，并全部填成 0xde，相当于之后的 RAM 盘写入。
  3. **假唤醒**：每个已启动的副核从 WFI 之后继续执行，此时 HPPIR = IAR = 1023。它必须回到原来那个 WFI，并且不能离开自己的页。
  4. 检查：保留页逐字节不变，分配账本与预期一致。

### 14 个场景

| 场景 | 发布 | SMC / 上电 | 结束时仍保留 | 假唤醒 |
|---|---|---|---|---|
| 启动 → 映像返回 → 同一会话再运行一次 | 第一次 CPU0–3；第二次只有 CPU0 | 1 / 3；第二次 0 / 0 | 第一次的停车页 | 三核都回到 wait |
| 启动核在安全状态 | CPU0 | 0 / 0 | 无（四页全部释放） | — |
| DT 先报 1 核，再运行一次报 4 核 | CPU0；然后 CPU0–3 | 0；然后 1 / 3 | 第二次的停车页 | 三核 wait |
| 监视器拒绝入口 | CPU0 | 1 / 0 | 保留（保守做法） | — |
| 启动后配置表安装失败 | 安装失败 | 1 / 3 | 保留；只释放表页 | 三核 wait |
| 事件创建失败 | 安装失败 | 0 / 0 | 无 | — |
| 停车页分配失败 | 安装失败 | 0 / 0 | 无 | — |
| ACPI 表已经存在 | `ALREADY_STARTED` | 0 / 0 | 无（没有分配） | — |
| `ITARGETSR0` = 0x02020202 | CPU0 | 0 / 0 | 无 | — |
| 启动核 `ACTLR.SMP` 读回为 0 | CPU0 | 0 / 0 | 无 | — |
| CPU2 分区已上电 | CPU0、1、3 | 1 / 2；CPU2 `BAD_CONFIG`，没有 SGI | 保留 | CPU1、3 wait |
| CPU3 实际在跑，但状态位一直不亮 | CPU0–2 | 1 / 3；CPU3 `POWER_TIMEOUT` → `BAD_CONFIG` | 保留 | CPU3 仍是 ARM1，wait |
| 给 CPU3 的 SGI 丢失 | CPU0–2 | 1 / 3 | 保留 | 三核 wait |
| CPU2 报告簇 1，停在入口 | CPU0、1、3 | 1 / 3 | 保留（入口在 CPU0 页） | CPU2 回到入口里的 hold |

### 对照组：照生产代码原样释放

把 remove 和错误路径改回 `efi_free_pages()`，重跑第一个场景：

1. 第一次 remove 释放了 `parking#1`。
2. 第二次安装分到了**同一组页**，GICC0 邮箱同样是 `0x8403b000`。
3. 复用一步把所有页填成 0xde。
4. 三个副核各被假唤醒一次，全部执行到非法指令（`UC_ERR_INSN_INVALID`）。

这就是本模块要防止的情形。

### 11 个变异全部被拒

| 变异 | 被哪个场景拒绝 |
|---|---|
| remove 照原样释放 | 启动 → 返回：remove 释放了 `parking#1` |
| 错误路径照原样释放 | 配置表失败：释放了 `parking#1` |
| 只有上电成功才保留 | 监视器拒绝入口：没有保留 |
| SMC 没发出也保留 | 安全状态：多保留了 16 KiB |
| remove 保留后清掉记录 | 第二次运行：又发了 SMC |
| 后续安装再次启动 | 第二次运行：又发了 SMC |
| 不查启动核接口 | `ITARGETSR0` 不对：仍发了 SMC |
| 不查启动核 SMP 位 | 每个场景：SMC 之前没有 SMP 步骤 |
| SMP 位在启动之后才读回 | 每个场景：SMC 之前没有 SMP 步骤 |
| 门控也检查本次未上电的核 | CPU2 已上电：结果从 `BAD_CONFIG` 变成等满 500 ms 后 `NO_ARM` |
| 页 n 用接口 n+1 | 启动 → 返回：三核都是 `NO_ARM` |

### ARM 编译检查

编译选项：`gcc 13.3 -O2 -Wall -Wextra -Werror -march=armv7-a -marm -mfloat-abi=soft -ffreestanding -fno-pic`。`-fno-pic` 与 U-Boot 的 `arch/arm/config.mk` 一致。

- `.text` 7488 字节，包括提取出来的生产 ACPI 代码。
- 对外只导出 `winprobe_install_acpi`、`winprobe_remove_acpi`。另外两个导出 `production_fill`、`table_compute_checksum` 来自测试桩和提取的 U-Boot 库代码。
- 外部引用只有生产文件和 U-Boot 本来就有的符号（EFI 服务、`flush_dcache_range`、`printf/puts`、`mem*` 等），再加上集成方要提供的 `mocha_ap_board`。
- 没有特权指令，也构不出 IRAM、GIC、CAR/flow/EVP/SB、APB misc、PMC 区间的地址。

## 局限

- EFI 分配器和事件都是模型，`winacpi_read_resources()` 用它的输出代替了。副核一侧的局限与 `../cpu-ap-launch` 相同：监视器出口状态是固定的假设，PMC、SGI、缓存一致性和时序都是模型。
- 一次会话启动过副核之后，如果再走别的路径，这里都没有覆盖。例如引导另一个 OS，或者某个预期 CPU1–3 处于断电状态的程序：那些核会一直留在保留页里，直到复位。
- 保守保留的代价是每次会话最多 16 KiB 的 `EfiReservedMemoryType`。

## 接入状态

1. **板级配置**：已由 [../cpu-ap-board](../cpu-ap-board/README.md) 提供。它是单独的入口 `ap-publisher.c`，必须带 `-DCONFIG_MOCHA_AP_OWNER=1` 编译；`cpu-handoff/board-publisher.c` 保持 CPU0 专用，仍然拒绝这个选项。
2. **`mar_board()`**：由 `../cpu-ap-board/ap-board.c` 实现，包括 SMC、PMC、GIC、缓存维护、时钟和 `boot_smp()`（只读回）。
3. **CPU0 的 `ACTLR.SMP`**：在 `board_init_f()` 的 `mach_cpu_init()` 里、MMU 打开之前置位（`../cpu-ap-board/ap-early.c`）。那时 MMU、D 缓存是关着的，这一点是推断，没在板上读过；置位是否真的生效也没有真机依据。见上面规则 6 和 `../cpu-ap-board` 的说明。
4. **首次真机 RAM 实验之前要先通知机主，并等待明确同意。** 本模块不构成任何上板授权。

## 复验

```bash
cd "<workspace>/mocha-uefi" && /usr/bin/python3 -B triad-r7/cpu-ap-retain/check.py --verify
```

上次输出：`OK: 14 scenarios, 11 mutations rejected; retain 6ffdf6f7e213d919`。
