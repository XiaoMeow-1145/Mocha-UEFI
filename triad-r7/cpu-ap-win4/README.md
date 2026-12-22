# cpu-ap-win4：四核 Windows 候选（阶段 B，离线链接）

**状态：【真机】2026-12-21 16:45 上板一次，通过：Windows 15035 PE 启用并调度了四个逻辑核。**

方案在 `PLAN-HALEXT.md`。离线实现和打包已做（机主 2026-12-21 先后说了"开始实现"和"授权打包"）；上板需要机主另外单独同意。
这类镜像在 `../EXPERIMENT-HOLDS.md` 的范围内：它会启动副核，并且把通过见证的副核交给 Windows。

## 0. 是什么

以 `../cpu-ap-psci03g` 为底。那份镜像（`976cf5e6…`）2026-12-20 20:07 上过板：CPU1–3 都是 `launch=1 gate=0`，但不启动 Windows。
这里取它的 AP 链接，做四处改动：

| # | 改动 | 位置 | 依据 |
|---|---|---|---|
| 1 | ACPI 根表第 3 项由 `GTDT` 换成 `CSRT`（`NVDA` / `0x000A`，5 个计时器描述符） | `witness-fill.c` | 【真机】单核 12/21 00:15 通过（`../timer-halext-board`），字节相同 |
| 2 | MADT 头部的 Local Interrupt Controller Address 填 GICC 基址 `0x50042000` | `witness-fill.c` | 【QEMU + 离线】不填时 HAL 15035 在第二个副核处停（`../qemu-halext-timer/README.md` 7.3 节） |
| 3 | 表结构末尾加一个成员放 `CSRT`，加 `csrt_body` 常量 | `acpi-4cpu-defs.inc` | 配合第 1 项；已有的表在页内的位置不变 |
| 4 | 启动器用对照链接自己的 `diagnostic.o`（会调用 `do_bootefi_exec`），不链接 psci03g 的观察器和读数器 | 链接输入 | 和以前每一份启动过 Windows 的镜像相同 |

不改：调用（一次，`r0=0x84000003 r1=0 r2=0x40000000`）、跳板、上电顺序、常驻代码 v1、见证门控 v1、`ap-board.c`、`ap-retain.c`。
没有通过见证的核不进 MADT，也不进 DSDT；不比较 `CNTFRQ`。

介质打算用 `../timer-halext-board` 的盘（`40946db4…`，带 `HalExtTegra2.dll`），本目录没有读也没有改它。

## 1. 离线检查（`build.py --verify`，全部通过）

| 检查 | 结果 |
|---|---|
| `../cpu-ap-psci03g` 的 `build()`（不含变异）重跑 | 与它的 `receipt.json` 完全相等 |
| 链接输入（393 个） | 只有发布器对象不同；`ap-early` 对象逐字节相同 |
| 发布器对象的差异 | 只有 `.text.winprobe_install_acpi` 变了，新增 `.rodata.csrt_body` 和符号 `csrt_body` |
| 整个镜像的符号 | 只多 `csrt_body` |
| `../cpu-ap-board` 的整镜像检查（调用指令的位置、CP15 写的位置、胶水函数的调用者等） | 与 psci03g 的 AP 链接相同 |
| `do_bootefi_exec` 的调用者 | 与对照链接相同（`__wrap_main_loop`、`efi_binary_run_dp`、`efi_bootmgr_run`） |
| 启动提示文字 / 观察器文字 | 前者出现 1 次；后者不存在 |
| 物理块写入、擦除桩 | 都是"返回 0" |
| 发布器回放，27 个场景（Unicorn） | 两份链接的结果完全相等：调用、PMC 写入、SGI、每核的 `launch`/`gate`、发布的核、记录 |
| 回放里发布的 28 组 ACPI 表（1 核 16 组、2 核 1 组、3 核 7 组、4 核 4 组） | 根表 `FACP, APIC, CSRT, SSDT`；`FADT`、`SSDT`、`DSDT` 逐字节相同；MADT 只差第 36–39 字节和校验和；GICC 行相同 |
| 停车页 | 沿用 psci03g 的场景检查：启动过副核的场景里，移除路径只释放表页，停车页保留到结束且内容不变 |
| 5 个变异（各自重新链接） | 全部被拒绝，见 `receipt.json` 的 `mutations` |

回放的最后一步（用观察器显示记录并判读）借用了 psci03g 自己的观察器链接，因为本镜像没有观察器。它表示的是"psci03g 的屏幕会怎样显示这份发布器留下的记录"。

## 2. 没有验证的

- 回放不运行 Windows。回放里的调用是模型（见 psci03g 的限制）。
- 真机上 CPU1–3 只被见证过一次（12/20 20:07），之后留在停车页。**Windows 按停车协议唤醒它们（写信箱、发 SGI）在真机上从未发生过。**
- "15035 用 `CSRT` + 扩展能带起四个核、副核 `CNTFRQ` 为 0 也行"和"MADT 头部字段必须填"都是 QEMU 的结果。QEMU 里副核处于安全态，并且是 QEMU 把它们放进停车页的，不是这里的代码。
- 中断送达、时钟中断只到一个核而其它核靠核间中断、四核运行时的供电和发热，都没有模型。
- Windows 自己的存储驱动能不能写 eMMC：介质和 12/21 00:15 那次上板是同一份，这方面的暴露面没有增加；本目录没有另外核对。

## 3. 屏幕上会看到什么（打包上板之后）

U-Boot 阶段发布器打印 `WINPROBE CPUn launch=… gate=…` 三行和 GICC 行，随后是 `Starting signed Windows diagnostics…`，然后 Windows 启动。
判据和判读在 `PLAN-HALEXT.md` 4.2–4.4 节。

## 4. 文件

| 文件 | SHA-256 前 16 位 | 说明 |
|---|---|---|
| `build.py` | `24e3a5f8d7e16bda` | 离线链接和全部检查；`--write` 只能写一次，`--verify` 重跑比较 |
| `receipt.json` | `9061bb03793c335e` | 结果 |
| `pack.py` | `00e3b4fec35c6534` | 打包并逐字节读回；`--publish` 只能一次，`--verify` 在临时目录重做一遍再比较 |
| `fieldboot.py` | `c50af78b19ad84d1` | 上板脚本。`--check` 只在主机上核对；`--boot` 只有机主为这一次测试说了"可以开始本次测试"之后才能运行 |
| `PLAN-HALEXT.md` | — | 方案（含阶段 A 的结果） |
| `PLAN.md` | — | 更早的方案，已被上一份取代 |

输出在 `build/windows-triad-r7/ap-win4-halext-1/`（不是可启动镜像，只是 RAM 盘前后的固件部分和源码副本）：

| 文件 | SHA-256 前 16 位 |
|---|---|
| `firmware-prefix.bin`（976,896 字节） | `a2ee0cb79dd89602` |
| `firmware-suffix.bin`（112,640 字节） | `8b4939fd6b536d23` |
| `firmware.nm` | `a8a66d3211d16b64` |
| `witness-fill.c`（改动后的副本） | `cad406c4007e3672` |
| `acpi-4cpu-defs.inc`（改动后的副本） | `7884a2bd478099e8` |

链接出的原始固件：`c9f17523a2148c39…`。

复现：`python3 -B build.py --verify`（约 5 分钟，不联网，不碰设备）。

## 5. 镜像（2026-12-21 打包）

`build/windows-triad-r7/ram-ap-win4-halext-1/`：

| 文件 | 字节 | SHA-256 |
|---|---|---|
| `mocha-triad-ap-win4-halext-1.img` | 269,524,992 | `d449f7109f570d54d76557357c2a8b518cdde951a507281a2eb0faf19fbccc3e` |
| `verification.json` | — | `bf691425b4fde18e…` |
| `firmware.nm` | — | `a8a66d3211d16b64…` |

组成：`firmware-prefix.bin` + 盘 `40946db4…`（`../timer-halext-board` 的，256 MiB，未改）+ `firmware-suffix.bin`。

打包时的检查（`pack.py`，`--publish` 和 `--verify` 各通过一次）：
- 打包前重跑 `build.py`（不含变异），与 `receipt.json` 相等；输出目录里的部件与新构建逐字节相同。
- 镜像逐字节读回，与三个部件相同；Android 头、RAM 盘位置、设备树正确；不超过板上的下载上限。
- 镜像内：调用记录在它的地址上且是初始值；跳板常量在它的地址上；`CSRT` 字节在；物理块写入、擦除桩是"返回 0"；启动提示文字出现 1 次，没有观察器文字。
- 哈希不是 `../EXPERIMENT-HOLDS.md` 里的任何一个，也不是以前跑过的 6 个镜像之一。

`fieldboot.py --check` 通过（只核对主机上的文件，没有查询任何设备）。`--boot` 没有运行过。

## 6. 真机结果（2026-12-21 16:45）

机主为这一次测试说了"可以开始本次测试"，并确认原 TF 卡已取出、冷启动进 fastboot。执行了一次 `fastboot boot`（`Sending OKAY`、`Booting OKAY`），没有重试，没有刷写。

| 项 | 内容 |
|---|---|
| 回执 | `../2026-12-21T164520+0800-ap-win4-halext-1-boot.json`（`96beebaf11d99cff…`） |
| 转录 | `../2026-12-21-ap-win4-halext-1-field.json`（照片只记哈希，没有复制进项目） |
| 机主报告 | "进到菜单了"，两张照片 |

【真机】照片上菜单 1 "CPU cores" 的内容：

- `active_logical=4 groups=1 native_count=4`，`process_mask=0x0000000f system_mask=0x0000000f`
- `cpu.core[0]`–`[3]`，掩码 `0x1`、`0x2`、`0x4`、`0x8`
- `madt.gicc_count=4 enabled=4`，四条 GICC 都是 `park_version=1`，信箱 `0xdc8bb000`、`0xdc8bc000`、`0xdc8bd000`、`0xdc8be000`
- `cpu.schedule.request=0`…`3`：四行都是 `before` 与 `after` 核号一致、`ok=1`
- `cpu.scheduled_logical=4 all_windows_active=yes`，`probe.exit=0`

**判定：通过**（`PLAN-HALEXT.md` 4.2 节的标准）。

能说的：Windows 启用并调度了四个逻辑核，各自完成绑定运算；Windows 读到的 MADT 里有四条停车协议 v1 的 GICC。

不能说的：
- 这个程序不读物理 MPIDR，也不证明四个核同时执行。
- U-Boot 阶段的 `WINPROBE CPUn launch/gate` 行没有拍到；菜单 4 → 1 没有拍。
- 没有读计时器寄存器；时钟来自 Tegra 计时器仍是推断（依据同 `../timer-halext-board`）。
- 供电、温度没有测量。只有这一次启动。
- 第二张照片有角度、略糊，信箱地址和校验值的个别字符可能读错；各个计数和 `ok=1` 是清楚的。

恢复确认：机主报告"能进桌面"（`../2026-12-21-ap-win4-halext-1-recovery.json`）。主机没有另外核对，上板之后没有再运行任何 adb 或 fastboot 命令。
