# 入口登记：对照公开可用的调用方（方案）

**状态：** 【离线】2026-12-13 写成的方案；同日已按方案实现并完成离线检查（见 [README.md](README.md)，与方案的差别在其 §1），经机主授权已打包（README §9，镜像 `b776910c…`），未上板。本方案只比较**我们自己这一侧（普通世界）调用方**的写法，照搬一个公开、已在同型号实机上验证四核的调用方；不分析安全侧内部，返回值只记录、不解释含义。实现、打包、上板各需机主分别同意。

## 0. 为什么换方向

- 【真机】13:37、14:33 两次探测：我们从 U-Boot 发出的入口登记调用，地址用 `dc8bb800`、`dc8bb000`、`40000000` 都返回同一个值 `ffffffe8`（`../cpu-ap-smcarg/README.md` §11，`../2026-12-13-ap-smcarg-probe-1-field.json` `8739b821…`）。
- 【公开源码】机主给出的公开项目 [Pisces-Moze/mocha-moze-debian](https://github.com/Pisces-Moze/mocha-moze-debian)（核对时 `main` = `e9924dcc3973f9e65dca4396278f2e8293ed22b3`）在同型号 Mocha 上跑 Linux 6.12，启动链与我们几乎相同：原厂 bootloader → boot.img → 32 位 U-Boot（text base `0x80a00000`）→ Linux。它的 README 第 168 行写"四核：CPU 0–3 上线、逐核负载及冷启动通过；使用原厂 TLK SMC"，`docs/ISSUES.md` 第 5–6 行写明做法：调用 `0x82000001` 登记，再走 Tegra PMC/流控的标准多核操作。
- 【公开源码】它锁定的内核仓库 [Pisces-Moze/mocha-moze-linux](https://github.com/Pisces-Moze/mocha-moze-linux) `c6b38f692b6c7ebf23b6ee66a7feef8627e82fde`，`arch/arm/mach-tegra/reset.c`（blob `9e7988bf…`，SHA-256 `6b56303b…`）第 58–97 行：
  1. `memcpy_toio()` 把复位处理代码拷到 IRAM `0x40000000`（`irammap.h` blob `a945a1c3…`：偏移 0，最多 1 KiB）；
  2. `arm_smccc_smc(0x82000001, reset_address, 0, 0, 0, 0, 0, 0, &res)`：r0–r7 依次是调用号、IRAM 地址、其余全 0；
  3. 返回值不是 0（也不是 `-ENOSYS`）就 `pr_crit` 后 `BUG()`。
- 它在 `tegra_init_early()`（`tegra.c` blob `9ef1dfa7…` 第 64–69 行）里调用，此时内核还没开中断：和我们一样是 SVC、IRQ/FIQ 屏蔽。
- 【推断】返回值非 0 就会在启动早期停机，而该项目报告四核冷启动通过，所以在它的启动链里这个调用返回 0。这是从公开源码和公开报告推出的，我们没有在它的系统上读过这个值。
- 上电部分（`platsmp.c` blob `1f57e7c0…`）是主线 Tegra 的标准路径：先查分区电源状态，未上电才翻转 PMC，再清流控 CSR。没有 Mocha 专用改动。

## 1. 我们与这个调用方的差别（只看普通世界）

| 项目 | 公开调用方（Linux 6.12） | 我们（14:33 第 3 次） |
|---|---|---|
| 调用号、r1、r2 | `0x82000001`、`0x40000000`、`0` | 相同 |
| 模式、中断屏蔽 | SVC，IRQ/FIQ 屏蔽（`init_early`） | SVC，IRQ/FIQ 屏蔽（`cpsr=200000d3`） |
| 调用前 IRAM `0x40000000` | 已拷入复位处理代码 | **没写**（保持原样） |
| r3–r7 | **全 0**（`arm_smccc_smc`） | **未定义**（r3 是编译器的临时值，r4–r7 是 U-Boot 调用方留下的值） |
| 前一级 | 32 位 U-Boot 之后 | 同一类 U-Boot 内部 |

只剩两处差别是我们这一侧能控制的：**IRAM 里有没有代码**、**r3–r7 是否为 0**。

## 2. 探测设计（一次启动，不上电）

在 14:33 那份镜像的基础上，只改 `mab_smc()` 和观察器：

1. **调用 A：** `(0x82000001, 0x40000000, 0)`，r3–r7 明确置 0，IRAM 不动。只改了"r3–r7"这一项。
2. 保存 IRAM `0x40000000` 起 256 字节的原值，写入我们自己的 256 字节停驻桩：`wfe; b 回到 wfe`，其余字节为 0；读回核对，`dsb`。
3. **调用 B：** 与 A 相同，但 IRAM 已有代码。这时的条件与公开调用方完全一致，只是 IRAM 里是我们自己的桩代码，不是 Linux 的复位处理代码。
4. **把 IRAM 恢复成原值**，读回核对。
5. 两次调用都记录：计数、fn、a1、a2、调用前 CPSR、返回的 r0–r2。`mab_smc()` **总是返回 1**，启动流程记 `SMC_REFUSED`，**不给任何副核上电、不发 SGI**。

IRAM 写入的依据：
- U-Boot 把 4 GiB 全部按 1 MiB 段恒等映射，DRAM 以外（包括 IRAM）一律不缓存（`build/u-boot-src/arch/arm/lib/cache-cp15.c` `mmu_setup()`），所以直接写、加屏障即可。
- IRAM 开头是 BootROM 留下的启动信息表。U-Boot 只在早期 `get_odmdata()` 里读过它（`arch/arm/mach-tegra/ap.c` 第 143–158 行）。原厂内核和公开内核都会直接覆盖这一段；我们覆盖后还会恢复原值。
- 没有 EVP、PMC、流控、GIC 写。

## 3. 屏幕

```
Mocha R7 | SMC public-caller probe, then board facts (read only)
iram before sum=… w0=… w1=… stub=256
smc calls=00000001 fn=82000001 a1=40000000 a2=00000000 cpsr=…
smc out r0=… r1=… r2=… sum=…
smc calls=00000002 fn=82000001 a1=40000000 a2=00000000 cpsr=…
smc out r0=… r1=… r2=… sum=…
iram stub=… restore=… after sum=…
reading 21 registers and 6 CPU values
…（27 个值，同 12/12）
Mocha R7 | pub probe done | Windows will not start | hold power to turn off
```

每对调用行各带校验和，IRAM 两行也各带校验和，最后是 27 值的校验和。

## 4. 结论表（事先定好，看到结果后不改）

| 调用 A 的 r0 | 调用 B 的 r0 | 记为 |
|---|---|---|
| `0` | 任意 | P1：差别在 r3–r7。B 在已接受之后发出，只记录 |
| `ffffffe8` | `0` | P2：差别在"目标地址处已有代码"（与 r3–r7 置 0 同时成立） |
| `ffffffe8` | `ffffffe8` | P3：照搬公开调用方的普通世界条件后，返回值仍相同。只记录，下一步另做方案 |
| 其他组合 | | 只记录 |

另需：IRAM 写入读回无差、恢复读回无差，否则判 INVALID。

不论哪一行，这次都只得到"在什么条件下返回 0"，不给副核上电，也不证明副核能起来。

## 5. 风险与恢复

- 只走 `fastboot boot`（RAM 启动），不刷写、不改原 TF 卡。长按电源关机即可恢复全部易失状态。
- 停止条件：屏幕停在观察器之前、尾行不出现、异常重启——只拍照、关机、不重试。
- 某次登记被接受后，对方记下的地址会保持到断电；本镜像不上电，用不到。被接受的调用还有没有别的作用，不知道，也不建模。

## 6. 到四核的路线（每一步单独设计、单独同意）

1. **本探测：** 找到让我们的调用返回 0 的条件（P1/P2）。
2. **单核上电见证（只拉起 CPU1，不启动 Windows）：** 用公开调用方的上电顺序——先读 `PWRGATE_STATUS`，未上电才翻转 PMC，再清流控 CSR。CPU1 从 IRAM 进入我们的桩，写见证后停驻；CPU0 看到见证就打印，然后整机停在 WFI，长按电源恢复。这一步要单独写安全与恢复说明。
3. **三个副核逐一见证：** 只把亲眼见证过的核交给 `../cpu-witness-gate` 的发布器写进 MADT；接入 `../cpu-ap-launch`、`../cpu-ap-retain` 的停车代码。
4. **Windows 四核：** MADT 一致，四个核上分别跑并核对不同的负载。单核退出码为 0 不算通过（`../EXPERIMENT-HOLDS.md` 的要求）。

封存的两份镜像（`d99bde1c…`、`443166a3…`）和"无见证门控的四 GICC"镜像始终不启动。

## 7. 实现要点

- 新目录 `triad-r7/cpu-ap-smcpub/`，结构照 `../cpu-ap-smcarg`：`observe.h`、`replay.py`、`build.py`、`receipt.json`、README；对 14:33 的链接做身份复现和对象级最小差异。
- `mab_smc()` 用寄存器变量把 r0–r7 全部绑定（r3–r7 = 0，全部标为输入输出），只有一条 `smc`；构建检查要从反汇编确认 `smc` 前 r3–r7 都被置 0。
- 记录仍是 24 个字：IRAM 8 个字（原值校验和、前两个字、写入读回差异数、恢复读回差异数、恢复后校验和、桩长度、保留），加两次调用各 8 个字。
- 回放：发布器回放的模型要映射 IRAM 并给出原值夹具，逐次应答；检查写入、恢复和"不上电"。新增变异：不恢复 IRAM、调用 B 在写桩之前、r3 非 0、写超过 256 字节、恢复了错误的值、返回某次调用的 r0 等。

## 8. 顺序

1. 机主看方案；（已完成，机主说"开始实现"）
2. 实现并离线检查（回执、`--verify`、README）；（已完成，见 README §8）
3. 停下等打包授权；（已完成，机主说"授权打包"，见 README §9）
4. 停下等机主说"可以开始本次测试"。（当前）
