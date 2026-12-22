# cpu-ap-desk4：让 TF 卡上已安装的 Windows 用上四个核

**状态：固件【离线】已链接、已打包（17:29，机主"授权打包"），**【真机】2026-12-21 17:36 上板一次：已安装的 Windows 进到桌面，`echo %NUMBER_OF_PROCESSORS%` 报 4（第二张照片拍到了这一行）。见第 6 节。** TF 卡已于 2026-12-21 17:19 写入扩展文件和注册表键并读回通过（第 2.1 节）；改过的卡还没有在平板上启动过。**

目标：把 2026-12-21 16:45 在 RAM PE 里通过的四核做法（`../cpu-ap-win4`，镜像 `d449f710…`）用到 TF 卡上已安装的 Windows 10 Enterprise ARM32 15035。

需要两处改动，缺一不可：

| 哪一侧 | 改动 | 现状 |
|---|---|---|
| 固件（`fastboot boot` 的临时镜像，不刷写） | 四核链接 + 从 TF 卡启动的启动器 | 【离线】已链接，见第 1 节 |
| TF 卡上的系统 | 加文件 `\Windows\System32\HalExtTegra2.dll` 和一个注册表键 | **已写入并读回**（17:19），见第 2.1 节 |

机主 2026-12-21 的决定：改卡方式选"拔卡在电脑上改"；备份先选了"先做新备份"，随后改为"先不备份""我说不备份，但不代表不写"。所以卡是在**没有新备份**的情况下改的。"不改原 TF 卡"在本任务范围内由机主解除，其它约束不变。

## 1. 固件【离线】

`build.py`：先重做 `../cpu-ap-win4` 的构建（不含变异），必须与它的回执一致；再在同一份链接清单上只换启动器一侧。

| 链接输入 | 变化 |
|---|---|
| `diagnostic.o`、`blkmap.o`、`blkmap_helper.o`、`media.o` | 去掉（RAM 盘启动器和 256 MiB 的盘） |
| `windows.o` | 加入。R6 桌面固件的启动器源码，未改：启动卡上第 1 分区的 `/EFI/BOOT/BOOTARM.EFI` |
| `boot_logo.o` | 加入。R6 的启动徽标，未改 |
| `sd-windows.o` | PE 链接里它的主循环被改名弃用；这里用固定的原件（`d4274957…`），和 R6 一样由它检查卡并调用启动器 |

其余 388 个输入与 `../cpu-ap-win4` 相同：一次调用、跳板、CPU1–3 上电、常驻代码 v1、见证门控 v1、发布器（`CSRT` 代替 `GTDT`，MADT 头部字段 = GICC 基址）、停车页保留、设备树。

检查结果：

- 原始链接 1,295,624 字节，SHA-256 `9e398264eb986ba1d66b15cb12aa9f882d7d2bae32318fb6b3ac23e48c34af03`。
- 发布器回放 28 组：结果与 `../cpu-ap-win4` 相同，每一张发布的表（`RSDT`/`XSDT`、`FACP`、`APIC`、`CSRT`、`SSDT`、`DSDT`）逐字节相同。根表 `FACP APIC CSRT SSDT`，没有 `GTDT`。
- 启动链：`board_init_r → __wrap_main_loop → start_windows → __wrap_do_bootefi_exec → do_bootefi_exec`；`start_windows` 和徽标包装的调用序列与 R6 回执（`86d5e606…`）记录的一致。
- `../cpu-ap-board` 的整体检查（调用指令只有一处、协处理器写入只在胶水代码里等）与 `../cpu-ap-win4` 相同。
- 丢失的符号全部来自被去掉的四个目标文件；AP 一侧定义的符号一个没少。
- 设备树 `319a5698…`，与 R6 相同。固件自身的块写入/擦除桩仍返回 0。
- 若打包，镜像为 1,327,104 字节（R6 是 1,320,960）。

回放工具假定镜像里有 RAM 盘那一段；这里只在回放时补了两个长度为零的占位符号，它们不在固件里。

**与 R6 桌面固件的差别（除四核外）：** ACPI 发布器是 PE 那一份，所以

- 没有 `SDC1`/`WFN1`/`WFN2`（板载 Wi-Fi 的 SDIO 节点），也没有 R6 的 WLAN 上电步骤；
- 多一个 GK20A 资源节点 `MOCH0016`（R6 不发布）。

Windows 会看到这些设备消失/出现。要把 Wi-Fi 节点带回来，需要另做一版发布器。

## 2. TF 卡一侧

`card.py`（不碰平板）：

| 子命令 | 作用 | 写卡 |
|---|---|---|
| `find` | 列出大小为 62,534,975,488 字节的盘 | 否 |
| `backup --device /dev/sdX` | 整卡只读读出，压缩成 `.zst`，解压比对，写回执 | 否（需要 sudo 才能读整盘） |
| `inspect --device /dev/sdX` | 只读挂载 Windows 分区，报告注册表状态和关键文件哈希 | 否 |
| `apply --device /dev/sdX --backup 回执 --owner-said-change-the-card` | 加扩展文件和注册表键 | **是** |
| `revert --device /dev/sdX --owner-said-change-the-card` | 删掉这两样 | **是** |
| `rehearse HIVE` | 在一份注册表文件的副本上演练 | 否 |

`apply` 做的事和不做的事：

- 加 `\Windows\System32\HalExtTegra2.dll`（Windows RT 8.0 原件，`9235e4b3…cc7331`，一个字节不改，微软签名）。
- 在 `Select` 指到的每个控制集里加 `Control\OSExtensionDatabase\VEN_NVDA&DEV_000A`，值 `HALExtension = "HalExtTegra2.dll"`。
- 不改启动管理器、BCD、策略、证书、驱动和其它任何文件或键。
- 先决条件：有这张卡的完整备份回执；系统不是休眠状态；`SYSTEM` 配置单元是干净的（两个序号相等）；否则拒绝，并提示先正常开关一次 Windows。
- 原 `SYSTEM` 文件留一份在 `build/windows-triad-r7/card-desk4/`（仅本机，权限 600）。
- 写完后真正卸载，再只读挂载读回比对；写一份只创建不覆盖的回执到 `triad-r7/`。

演练【离线】：在一份 15035 的 `SYSTEM`（`216fce8f…`，13,813 个键）上，加键后只多 1 个键，其余键和值全部相同；再跑一次不再改动；撤销后所有键和值恢复原样；文件头校验和正确，序号由 7364/7364 变为 7365/7365。

回退路径【QEMU】：`../qemu-halext-timer/runs/ctl-ext/result.json`（`d79552ee…`）——带 `GTDT` 的固件启动"已加入扩展和键"的系统，照常进入用户态，Tegra 计时器没有被使用。所以卡改过之后，旧的 R6 固件预计仍能单核启动。这是 QEMU 里 PE 的结果，不是这张卡上的结果。

现状【主机只读查询】：2026-12-21 17 时许，`find` 看到 `/dev/sdc`（USB，62,534,975,488 字节；ESP 200 MiB、MSR 128 MiB、NTFS 16,833,839,104 字节），未挂载。没有读它的内容。

### 2.1 这张卡上实际做的事（2026-12-21，主机）

| 时间 | 操作 | 结果 |
|---|---|---|
| 17:1x | `inspect`（只读挂载） | `SYSTEM` 干净（序号 7597/7597），未休眠，只有 `ControlSet001`；扩展文件和键都不存在 |
| 同上 | 与 PE 的 `boot.wim`（`51d4b423…`）比较 | `hal.dll` `0fc1a42f…`、`ntoskrnl.exe` `4d543dcd…`、`winload.efi` `0fc4f922…`、`ci.dll` `39108830…` 四个文件逐字节相同 |
| 17:19 | `apply --owner-said-no-backup` | `ControlSet001` 多一个键；`SYSTEM` `1d7d9efe…` → `fef895ea…`（序号 7598/7598，校验和正确）；扩展文件 16,264 字节 `9235e4b3…`；卸载后只读读回一致；`hal.dll` 等四个文件和两个日志文件未变 |

回执：`triad-r7/2026-12-21T171904+0800-card-halext-apply.json`。原 `SYSTEM` 副本：`build/windows-triad-r7/card-desk4/SYSTEM.before-2026-12-21T171904+0800`（`1d7d9efe…`）。

没有新备份时的退路：`card.py revert`；上面这份原 `SYSTEM` 副本；11 月 29 日的整盘镜像 `build/desktop-card-15035-0.2.1.0/…img.xz`（会丢掉之后卡上的所有变化）。

卡上的加载器与 PE 的相同，所以"15035 接受这份扩展"在 PE 上的【真机】结果预计适用于已安装系统；这仍是【推断】，改过的卡没有启动过。

## 3. 风险

1. **已安装的系统从没在多核下跑过。** 卡上我们自己的驱动（读卡的 `mochasd3.sys`、触控、音频、Wi-Fi SDIO）只在单核下用过。桌面系统会真的往卡里写数据；读卡驱动若在多核下出错，可能损坏系统卷。这是要先备份的原因。
2. 只改固件、不改卡：没有 `GTDT` 也没有扩展，Windows 没有时钟，预计停在徽标。
3. 扩展的证书 2012-12-19 到期。15035 PE 加载了它；已安装系统的启动加载器是否同一版本，要在 `inspect` 之后拿卡上的 `winload.efi`、`hal.dll` 与 PE 里的比较。
4. `../cpu-ap-win4` 没有证明的仍然没有证明：物理核号、同时执行、四核下的供电和发热、多次启动的稳定性。
5. 本机磁盘：`/var/tmp` 所在分区约 15 GiB 可用。备份脚本在可用空间低于 3 GiB 时停止并删除未完成的文件。

## 4. 顺序（每一步各自需要机主的话）

1. ~~备份~~：机主决定不做。
2. ~~`inspect`、比较加载器版本~~：已做，相同。
3. ~~`apply`~~：已做（17:19）。
4. ~~打包~~：已做。镜像 `build/windows-triad-r7/tf-ap-desk4-halext-1/mocha-tf-ap-desk4-halext-1.img`，1,327,104 字节，SHA-256 `3e8f5c7e5bdd7aeb92811a9d36a62da40ec067dc05a8a84d179368ee38183fd2`；`pack.py --verify` 和 `fieldboot.py --check` 通过（没有查询设备）。不在封存清单里。
5. "可以开始本次测试" → 卡插回平板，关机后按组合键进 fastboot，`fastboot boot` 一次。这次**卡要在卡槽里**，与以往相反。
6. 判据：进到桌面，任务管理器或 `echo %NUMBER_OF_PROCESSORS%` 显示 4。停止条件：徽标超过 5 分钟、蓝屏、重启、黑屏、机身明显发热——拍一张照片，长按电源。之后用 R6 固件启动一次确认系统还在，再正常开安卓。

## 5. 文件

| 文件 | 说明 |
|---|---|
| `build.py` | 离线链接和检查；`--write` 一次，`--verify` 复核 |
| `receipt.json` | 链接回执 `4b75059abb8eea0c…`；`build.py` `1f7326c68154e3de…`；`--verify` 于 2026-12-21 通过 |
| `card.py` | 卡一侧的工具 |
| `pack.py` | 打包脚本 `2d4977a8…`；`--publish` 运行一次，`--verify` 通过 |
| `fieldboot.py` | 上板脚本 `17ff6949…`，由 `../cpu-ap-win4/fieldboot.py` 生成，启动函数只差文字和文件名；`--check` 通过，`--boot` **没有运行过**（要 `--tf-inserted --cold-start`，并且只在机主同意本次测试之后运行一次） |
| `build/windows-triad-r7/ap-desk4-halext-1/` | `firmware.bin`、`firmware.nm`、`board-touch.dtb` |

## 6. 上板结果【真机】（2026-12-21 17:36）

- 机主同意本次测试，并确认卡在卡槽里、fastboot 是关机后按组合键进入的。`fieldboot.py --boot --tf-inserted --cold-start` 运行一次：`Sending OKAY`、`Booting OKAY`。回执 `triad-r7/2026-12-21T173614+0800-ap-desk4-halext-1-boot.json`。
- 照片（未复制进项目，哈希见 `triad-r7/2026-12-21-ap-desk4-halext-1-field.json`）：已安装系统的桌面，水印 `Build 15035.rs2_release.170209-1535`、`Test Mode`；一个 `taskmgr.exe` 的错误框 "The parameter is incorrect."。
- 机主报告：`cmd` 能打开，`echo %NUMBER_OF_PROCESSORS%` 显示 **4**。
- 任务管理器打不开是原有问题：机主说 R6 单核下也一样，系统里有好几个自带程序打不开。不算这次的失败。

判定：按第 4 节的判据通过。

第二张照片（`triad-r7/2026-12-21-ap-desk4-halext-1-field-photo2.json`）：`cmd` 里 `echo %NUMBER_OF_PROCESSORS%` 的下一行是 `4`。

没有显示的：物理核号；同时执行；时钟来源（没有 `GTDT`，推断是计时器扩展）；长时间稳定性、四核下卡的读写是否完好、供电和发热；板载 Wi-Fi 设备是否如预期消失。只有这一次启动。

### 6.1 关机时蓝屏【真机】

机主从开始菜单正常关机，随后出现蓝屏：`Stop code: KMODE EXCEPTION NOT HANDLED`（照片里没有参数和模块名）。原因未知。机主随后说明：**R6 单核固件下关机也是这样蓝屏**，所以这是原有问题，不是四核带来的。记录：`triad-r7/2026-12-21-ap-desk4-halext-1-field-shutdown.json`。同一份记录里还有：设置页显示 696 MHz、1.77 GB；任务管理器和设备管理器（带盾牌的项目）报 "The parameter is incorrect."；`appinfo` 服务在运行。

### 6.2 恢复检查

机主报告：之后正常开安卓，"能进桌面"。主机没有另外核对；测试后没有运行任何 adb 或 fastboot 命令。记录：`triad-r7/2026-12-21-ap-desk4-halext-1-recovery.json`。测试之后卡还没有读过，异常关机后注册表和文件系统是否干净未知。

### 6.3 原有问题（R6 单核下同样存在，均未解决）

| 问题 | 现状 |
|---|---|
| 关机蓝屏 | 原因在 QEMU 里复现并用反向对照证实：固件的 `ResetSystem` 是不做事的占位实现。修法已离线实现并链接（`../shutdown-reset/`，镜像 `b9475682…`），19:14 上板一次，关机不再蓝屏并进安卓【真机，机主口述】 |
| 带盾牌的程序（任务管理器、设备管理器等）报 "The parameter is incorrect." | 指向提权启动；`appinfo` 在运行；具体环节未知 |
| 设置页显示 696 MHz | 推断：没有调频驱动，主频停在开机档位。未实测 |

## 6.4 带盾牌的程序打不开：离线排查记录（2026-12-21 晚，原因未定位）

【卡，只读】19:30 读卡（`SOFTWARE`、`SAM`、`SYSTEM`、安全日志等复制到本机 `/var/tmp/mocha-uac-look/now/`，仅本机，未入项目）：

- 当前桌面账户是 RID 1002，在管理员组里，已启用；首次开机向导已完成。曾怀疑桌面仍是向导的临时账户 `defaultuser0`（11/29 备份里是这样），**已否定**：它现在是 RID 1001，已禁用。
- UAC 策略为默认值（`EnableLUA=1`、`ConsentPromptBehaviorAdmin=5`、`PromptOnSecureDesktop=1`）。没有映像劫持项、软件限制策略、兼容层设置。
- `consent.exe`、`appinfo.dll`、`Taskmgr.exe`、`mmc.exe`、兼容性数据库都在（11/29 备份）。`Appinfo` 服务配置正常。
- 注册表里没有 `luafv`（UAC 文件虚拟化驱动）的服务项，11/29 备份里也没有，组件库里也没有它的记录：看起来这个版本本来就不带。与故障是否有关未知。
- 系统日志、应用日志、安全日志、代码完整性日志里没有找到对应的失败记录（只做了字符串检索，没有完整解析）。

结论：离线能查的配置都正常，原因仍未知。下一步需要在平板上取一次运行时信息（错误码、令牌状态）。

运行时诊断（19:37 那次启动）和后续见 `../uac-diag/README.md`。
