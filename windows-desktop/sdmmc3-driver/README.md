# Mocha SDMMC3 主机驱动 · Windows 10 ARM32 15035

Mocha 的外置 microSD 槽使用 Tegra124 SDMMC3。这个 SDPORT miniport 的 INF 精确匹配 `ACPI\MOCH0003`。原版 15035 端口在模拟执行中生成的存储子设备 ID 匹配系统自带的 SD 存储驱动。两次独立构建生成了相同的 ARMNT 驱动，大小 11,264 字节，SHA-256 为 `b4c8918ad08acd1f3d0cc09a0b761007dce4ac3f44851d9703c0d0edbe2fb730`。历史 64 KiB 送审版本为 **v2，未签名**；沿用同一份 [ARMNT 驱动](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/driver/mochasd3.sys>)，修订了[安装信息](<cmd-policy-v2/mochasd3.inf#L18-L42>)。[v2 送审 ZIP](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/mochasd3-15035-ARM32-v2-UNSIGNED-review.zip>) · [历史 v1 构建清单](<../../build/mocha15035-storage/wp-native-candidate/sdmmc3-driver/build.json>) · [1 MiB 修订与 WinPE 实测](#1-mib-传输修订)

当前板测的 1 MiB 修复版使用 `--variant guarded` 构建。它在板级时钟、卡检测和控制器校验通过后才开放寄存器操作，在系统线程中向设备发布初始化结果。两次独立链接均生成 11,776 字节的未签名 ARMNT 驱动，SHA-256 为 `e2e72a6aa961dfa772bdb814569b7218481e4ba68c4038b3e5f87fee91c7df2d`。16 组测试通过实际注册的 ARM 回调验证了未就绪、空槽与正常读写。[构建配方](<build_pio_1m_15035.py>) · [双编回执](<../../build/mocha15035-storage/pio-1m/guarded/unsigned/build.json>) · [回调实测](<../../build/mocha15035-storage/pio-1m/guarded/registered-callbacks.json>)

## 主机及固件接口

| 项目 | 驱动行为与板级约束 |
| --- | --- |
| 资源与加载 | 单个可移除槽，MMIO `0x700b0400`，长度 `0x200`，电平高有效 GSI 51。INF 使用 SDHost 类、System Bus Extender 组及 SD 启动提升位 `BootFlags=0x8`。[安装段](mochasd3.inf#L12) · [资源声明](SDC3.asl#L17) |
| 写保护 | 槽无机械 WP 触点，回调返回 FALSE。CMD9 的原始 CSD 响应完整交还 SDPORT，保留永久、临时写保护位。数据命令的 R1 写保护和锁卡状态，以及控制器报告的超时、CRC 和其他错误，随请求完成交还端口。[机械回调](mochasd3.c#L174) · [请求完成](mochasd3.c#L527) |
| 读写 | 1 位或 4 位，3.3 V，普通速度，最高 25 MHz，每次一个请求。历史 v2 的上限为 128 个 512 字节块，1 MiB 修订版的上限为 2,048 个块。单块与多块都走 32 位 PIO FIFO，支持自动 CMD12。命令及传输模式在偏移 `0x0c` 合并为一次 DWORD 写。驱动使用 3.3 V 电源控制单次写，板外供电和引脚复用由固件提供。[初始化与能力](mochasd3.c#L73) · [总线操作](mochasd3.c#L295) · [命令和 FIFO](mochasd3.c#L382) |
| 原始时钟与卡检测 | 固件暴露只读 ACPI 方法。`MCKH` 解码 CAR `0x600061bc` 的 408 MHz PLLP 与 U7.1 分频，`MCDS` 核对 GPIO PV2 配置为输入并读取高有效卡检测。时钟源或探测配置不受支持时，初始化返回错误。卡检测只在 PASSIVE_LEVEL 求值，拔卡使正在处理的旧介质请求失效。[板级方法](SDC3.asl#L31) · [PDO 调用](mocha_clock.c#L6) |
| 固件集成 | 同一 ASL 默认生成含 SDC3 的验证用 SSDT。固件构建可定义 `MOCHA_SD_DSDT`，生成含 CPU0 和同一 SDC3 的 DSDT。运行时命名空间应只有一个 `\_SB.SDC3`。该设备的 UID 为 3，兼容 ID 为 PNP0D40。[ASL 入口](SDC3.asl#L2) |

## 复现

从工作区根目录依次执行下面三条命令。使用已暂存的 858 个 EWDK 17763 文件、原版微软 ARM 导入库和 1607 SDHC 样例。主机工具包括 Python 3、pefile、Capstone、Unicorn、Wine、wimlib 和 ACPICA 的 iASL、acpiexec。脚本从本地 15035 安装 WIM 的映像 1 读取并校验目标二进制。输入已齐备时全程离线。[WDK 暂存说明](../../touch-platform/README.md#L59) · [输入校验及构建脚本](build.py#L46) · [本地 15035 安装 WIM](../../.deps/windows-media/15035-arm32/sources/install.wim)

~~~sh
python3 -B mocha-uefi/windows-desktop/sdmmc3-driver/build.py
python3 -B mocha-uefi/windows-desktop/sdmmc3-driver/verify_target.py
python3 -B mocha-uefi/windows-desktop/sdmmc3-driver/test_driver.py
~~~

构建脚本接受 `--inputs` 指定样例与 ARM 导入库缓存，`--fetch` 可从微软来源补齐这两项。三个脚本均接受 `--output`。构建使用 MSVC ARM 14.15.26726、独立的临时目录和 Wine 前缀，启用栈保护、CFG、ASLR、NX 和完整性检查，逐字节比较驱动及 AML。实际导入的 9 个 SDPORT 函数、9 个 NT 内核函数及 HAL 的 `KeGetCurrentIrql` 均在原版 15035 中找到。链接进板级驱动的通用帮助例程来自微软样例提交 `96eb96dfb613e4c745db6bd1f53a92fe7e2290fc`，适用该版本的 Microsoft Public License。[导入与哈希](../../build/mocha15035-storage/wp-native-candidate/sdmmc3-driver/build.json) · [样例来源](https://github.com/microsoft/Windows-driver-samples/tree/96eb96dfb613e4c745db6bd1f53a92fe7e2290fc/sd/miniport/sdhc) · [许可全文](https://github.com/microsoft/Windows-driver-samples/blob/96eb96dfb613e4c745db6bd1f53a92fe7e2290fc/LICENSE)

## 离线核验结果

- **12 组驱动回调通过。** Unicorn 直接执行交付的 ARM 指令，检查 CMD17/18/24/25、未对齐缓冲区、读写 FIFO、CSD 保护位、R1、CRC、超时和复位。测试在写入命令参数时、读写 FIFO 时及最后一个字之后注入实际拔卡 ISR，并在终结中断前模拟被动检测到换卡。迟到的完成不能让原请求成功。[测试源码](test_driver.py#L224) · [逐项结果](../../build/mocha15035-storage/wp-native-candidate/sdmmc3-driver/functional.json)
- **7 组原版 SDPORT 联合用例通过。** 同一 ARM CPU 上执行原版端口的 `SdPortCompleteRequest`、完成 DPC、Type 3 重提交和终结分支。抢先到达的另一条数据命令或 CMD12 会返回忙，原请求保有续传归属。拔卡重插、阶段间 CRC、无效续传、复位取消、复位超时、最后 TC 前换卡均向原版错误恢复工作项各交付一次。提前到达的 TC 向正常终结函数交付一次。内核队列、计时器、锁、时间源及终结工作项入口使用模型。[双驱动测试源码](test_driver.py#L385) · [联合执行结果](../../build/mocha15035-storage/wp-native-candidate/sdmmc3-driver/functional.json)
- **7 项 AML 检查通过。** ACPICA 执行交付的 AML，使用模拟的 SystemMemory 操作区域检查 PLLP 分频、错误时钟源、PV2 插拔和引脚配置。[板级 AML](../../build/mocha15035-storage/wp-native-candidate/sdmmc3-driver/SDC3.aml) · [测试源码](test_driver.py#L504)
- **原版存储子设备 ID 匹配。** 执行 15035 SDPORT 的存储子类分支至格式化调用边界，实参组合为 `SD\CLASS_STORAGE`。原版 ARM INF 的 `[Generic.NTarm]` 将其交给 `sdstor_Install`。另核验了 0x4c 回调结构、PIO 阈值和标志偏移、三个工作线程卡检测调用点及请求锁和完成路径。[目标报告](../../build/mocha15035-storage/wp-native-candidate/sdmmc3-driver/target-15035.json) · [验证脚本](verify_target.py)

## 实机与签名条件

[v1 复核说明](<SIGNING_REVIEW.md>)留作历史记录；[v2 复核说明](<cmd-policy-v2/SIGNING_REVIEW.md>)随新版归档交付，内部链接以解包目录为准。两版使用同一[打包脚本](<package_review.py>)，但不能交换 INF 或 CAT。未签名 ZIP 仅供签名方复核，不能直接部署，也不是可直接提交的 HLK 或 CAB 包。归档内的 `driver/` 只含 INF、SYS、CAT；原始构建及测试清单、CDF 和许可证单列。OpenSSL 独立确认 CAT 的 SignerInfos 为空，并在目录中找到按 INF 原始字节、SYS 的 PE Authenticode 规则重算的两个 SHA-256。

原厂对照：本地 [Surface RT 安装介质](../../.deps/windows-media/surface-rt-80-cn/sources/Install.wim)和[恢复介质](../../.deps/windows-media/surface-rt-80-cn/sources/boot.wim)分别检查了 347 / 163 项 DriverStore INF；`PNP0D40`、`NVDA0112` 最终都加载微软 `sdbus` 服务。另查 ADK 17763.1 ARM WinPE 的 179 项 INF，`NVDA0212` 同样使用 `sdbus`，不是独立厂商 miniport。[15035 的 T40 路径](../../build/mocha15035-storage/wp-native-candidate/HANDOFF.md#L3)使用 `0x78000000` 地址族，而 Mocha SDMMC3 位于 `0x700b0400`。这些检查没有找到可直接移植的签名包，也没有覆盖所有 OEM 私下分发的包。

签名正对照：[15035 安装介质](../../.deps/windows-media/15035-arm32/sources/install.wim)索引 1 的 `Windows/servicing/Packages/Microsoft-OneCore-SD-Package~31bf3856ad364e35~arm~~10.0.15035.0.cat` 为 8,064 字节，SHA-256 `195bb81793805d9cc6be6d2f765b9dc2b6a0323e284892c4416a0940eb366d40`。其内容签名（Microsoft Windows）及原版 `sdbus` / `sdstor` 的四个 INF/SYS 成员匹配；它是系统组件维护目录，不是此板级驱动的签名，也未验证目标的完整信任链或启动。 对两份 15035 原始 SOFTWARE 注册表做了独立的证书链对照。安装映像索引 1 与 Setup PE 索引 2 各有 9 张普通 ROOT 证书和 1 张 FlightRoot 证书。按 2017-03-01 12:00 UTC，用微软开发根可验证签署者和中间 CA。仅用普通 ROOT 时缺少颁发者，改用 2017-05-16 时叶证书已过期。此次链验证未查询吊销服务。[证书链、目录成员与时间对照](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/original-trust-chain-15035.json>)

从工作区根目录只读复核当前 v2 归档；检查历史 v1 时省略版本参数，并传入 v1 归档。两者均不需要连接设备：

~~~sh
python3 -B mocha-uefi/windows-desktop/sdmmc3-driver/package_review.py --revision v2 --check \
  mocha-uefi/build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/mochasd3-15035-ARM32-v2-UNSIGNED-review.zip
~~~

送审归档中的驱动为 SYS、UTF-16LE INF 和未签名 CAT；用于固件回归的 AML 另存，不属于驱动三件套。正常加载需要覆盖 15035 ARM32 且受其正常 Code Integrity 策略信任的签名包，当前缺少受信任目录和目标加载证据。真实板上的 PV2 插拔中断路由、板外供电在固件交接后的保持、T124 偶发超时／CRC 信号、PnP 接口交换、系统卷读写挂载和桌面启动仍待实测。本次验证只读取工作区内的原始软件和模拟寄存器，设备与物理介质均未参与。[签名证据](../../build/mocha15035-storage/wp-native-candidate/HANDOFF.md#L18) · [微软生产签名政策](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-) · [Tegra 中断信号处理](https://github.com/torvalds/linux/blob/v6.12/drivers/mmc/host/sdhci-tegra.c#L224)

## 签名回件怎么验

拿到签名方返回的 **v2** 后，在 Linux 上把最终的 INF、SYS、CAT 放在同一目录（只含这三件），从工作区根目录运行。历史 v1 默认沿用原检查，工具不会根据文件名或内容自动选版：

~~~sh
python3 -B mocha-uefi/windows-desktop/sdmmc3-driver/return_preflight.py --revision v2 /绝对路径/驱动回件目录
~~~

[回件预检](return_preflight.py)要求 INF 与已测试版本逐字节相同、ARMNT SYS 的 Authenticode SHA-256 相同；还会验 CAT 的主签名，并核对两个成员各自的 SHA-256 和文件类型。`signed_content_matches_reviewed_candidate` 只表示内容通过；`target_policy_trust` 仍为 `not_tested`。它不验证可信根、吊销、时间戳、SYS 内嵌签名或目标启动策略，不安装证书或驱动。不同版本或原厂替代包须单独审核，不能靠改名通过。

[回归测试](test_return_preflight.py)直接从原版 15035 WIM 读取 SD 组件签名目录和四个 INF/SYS 作正对照，另测损坏签名、错配目录、改动文件等。运行 `python3 -B mocha-uefi/windows-desktop/sdmmc3-driver/test_return_preflight.py`。

微软的 [PnP 发布要求](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/pnp-device-installation-signing-requirements--windows-vista-and-later-)明确区分非 x86/amd64 的 WHQL 签名目录与一般第三方发布证书；[attestation](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/driver-signing-offerings) 是测试渠道，不等于 WHQL，也没有明确列出 ARM32 预览版 15035。签名前须先向 OEM 或签名方确认这个具体目标，不把宿主验签或另一平台的校验当成实机证据。

### 17763 Inf2Cat 对本板级包的实测

使用 [EWDK 17763 的 x86 Inf2Cat 3.3.0.0](../../.deps/wdk-rs5-catalog/provider-manifest.json#L86-L90)，在 Wine 11.18 / Wine-Mono 11.3.0 的临时前缀中，对**历史 v1 INF 和 ARMNT SYS** 的逐目标独立副本运行。以下是当时的目标参数实测，不是对新版 INF 的目标资格确认。以 RS2 ARM 参数为例：

~~~bat
Inf2Cat.exe /driver:C:\probe\10_RS2_ARM /os:10_RS2_ARM /nocat /verbose
~~~

| `/os:` 参数 | 退出码 | 实际检查到哪一步 |
| --- | ---: | --- |
| `10_RS2_ARM`、`10_ARM`、`10_RS5_ARM`、`10_RS2_ARM64` | 255 | `Operating systems parameter invalid.`，尚未解析 INF。 |
| `8_ARM`、`6_3_ARM`、`10_RS2_X86` | 0 | 枚举 INF/SYS，报告 `Errors: None`、`Warnings: None`。这些不是 15035 ARM32 目标。 |
| `10_RS5_ARM64` | 254 | 已解析 INF，然后报告 `does not have NTARM64 decorated model sections.`，与无效参数不同。 |

工具帮助在 RS2 下只列出了 `10_RS2_X86`、`10_RS2_X64` 和 `ServerRS2_X64`。本包[硬件模型](mochasd3.inf#L9-L13)是 `NTarm.10.0`，不是 ARM64 或 x86。源候选目录 6 个文件的名称、大小、SHA-256、修改时间均未变化；`/nocat` 未生成目录或签名。[Inf2Cat 官方用途](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/creating-a-catalog-file-for-a-pnp-driver-package)是按指定目标检查、生成未签名目录。本次仅说明**这版工具**不能按上述参数核验目标；并非微软拒签，或所有 OEM 渠道都不支持。

目前没有这版候选的真实签名回件。上面的回件预检只支持限定的 PKCS#7 / Microsoft catalog-v2、SHA-256 主签名格式；格式不在范围内应转交签名方核验，不等同于断言其签名无效。

## v2：补齐主机服务的命令表

15035 原版 SDPORT 从传入的主机服务路径打开相对的 `Parameters`。它不从 `sdbus` 或 `sdstor` 服务继承命令表。v1 在新加载的端口表里留下了零项，即使板级回调正确处理了没有机械触点的写保护引脚，普通单块／多块读写仍会在命令分类时被拒绝。这里描述的是从干净端口状态进入这条路径的结果，并非 v1 已在 Mocha 上启动过。

v2 的功能改动只在[主机的服务安装段](<cmd-policy-v2/mochasd3.inf#L18-L42>)：添加两张 REG_BINARY 表并递增版本。27 对 CMD、16 对 ACMD 的字节和顺序与 15035 自带的 SD 主机 INF 及微软 1607 SDHC 样例一致；板级 SYS、硬件 ID 和 BootFlags 未变。原版存储驱动的普通 READ(10)／可写 LUN 的 WRITE(10) 路径按方向和块数选择 CMD17/18/24/25，经下层主机转交端口分类；不是所有请求都走这条路径。[三份 INF 的逐表核对](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/policy-sources.json>) · [原版端口加载与分类记录](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/sdport-policy-15035.json>)

| 干净端口表上的模拟条件 | CMD17/18（读） | CMD24/25（写） |
| --- | --- | --- |
| v1 服务无 Parameters，或已有空键 | `0xC0000022` | `0xC0000022` |
| v2，缓存写保护为 0 | 进入下一阶段 | 进入下一阶段 |
| v2，缓存写保护为 1 | 进入下一阶段 | `0xC00000A2` |

“进入下一阶段”指停在端口 RVA `0x3184` 的第一条指令之前，未发起数据传输。独立的[写保护重放](<../../build/mocha15035-storage/wp-native-candidate/wp-replay-15035.json>)使用固件实拍值 `0x01F30000`：板级回调不误报机械写保护，卡自身 CSD 临时或永久保护置位时仍然拒写。两个实验均未改 Windows 介质、正常签名策略或实机状态。

**送审件：[v2 未签名 ZIP](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/mochasd3-15035-ARM32-v2-UNSIGNED-review.zip>)**，19,930 字节，SHA-256 `39fb7da879efc90d232d050213ae1ca0afce97a48f90f6a2adb841380b9d8105`。[历史 v1 ZIP](<../../build/mocha15035-storage/wp-native-candidate/mochasd3-15035-ARM32-UNSIGNED-review.zip>)保持原样。归档校验不是验签；回件内容通过也不代表目标 Windows 信任它。需签名方返回覆盖 **Windows 10 ARM32 build 15035** 的最终三件套，或提供合适的签名 OEM 原包，才进入目标策略验证。然后在独立测试卡上确认实际绑定、可写 NTFS 挂载及重启读回，不用原卡试写。

在本工作区已有校验过的输入时，下列命令依次复核两表来源、命令的实际加载、写保护行为和归档与回件的正负对照，不需要运行 Windows 或连接设备：

~~~sh
src=mocha-uefi/windows-desktop/sdmmc3-driver
/usr/bin/python3 -B "$src/policy_sources_15035.py"
/usr/bin/python3 -B "$src/test_sdport_policy_15035.py"
/usr/bin/python3 -B "$src/replay_wp_15035.py"
/usr/bin/python3 -B "$src/test_package_revisions.py"
/usr/bin/python3 -B "$src/test_return_preflight.py"
~~~

从 v2 成品 ZIP 解出驱动后复跑，目标接口、功能用例、写保护重放、命令表来源和端口分类这五份报告都与归档逐字节一致。系统清单工具验过 13 个成员。复用已生成的 WDK CAT，在临时目录重打包得到相同的 ZIP 字节。6 项归档测试和 13 项回件测试通过，其中包括说明文档的 13 个包内链接、两版 CAT 混用、写保护结果被改动，以及将本包作为签名回件时因缺少主签名而被拒绝。[归档测试](<test_package_revisions.py>) · [回件测试](<test_return_preflight.py>)

## 外置 microSD 驱动适配进度

以 Windows 10 ARM32 build 15035 在 Mocha 上可写挂载外置卡并在重启后读回为验收目标。下表按 8 项等权计算，已有实测或离线验收记录的项目计 1 项，待验证项目计 0 项。当前完成 5/8（62.5%）。

| 验收项 | 完成度 | 验收记录 |
| --- | ---: | --- |
| 实机固件访问卡槽 | 100% | 固件从实卡读出 GPT 和 FAT32，在分区外写入一个扇区、读回比对并恢复原数据。[板上读写记录](<../../README.md#L166>) |
| 板级驱动和 ACPI 接口 | 100% | ARMNT 驱动两次构建一致，12 组 miniport 回调和 7 项 AML 检查通过。[功能测试](<../../build/mocha15035-storage/wp-native-candidate/sdmmc3-driver/functional.json>) |
| 对接 15035 存储端口及写保护 | 100% | 7 组原版 SDPORT 联合用例通过。v2 的命令表可由主机服务加载，卡自身临时或永久写保护仍生效。[端口加载](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/sdport-policy-15035.json>) · [写保护重放](<../../build/mocha15035-storage/wp-native-candidate/wp-replay-15035.json>) |
| 普通单块和多块 PIO 读写（内存卡模型） | 100% | 13 项均符合预期，11 次 I/O 成功，2 次写保护拒写。单次 64 KiB 的写入和读回逐字节一致。[逐请求记录](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/pio-path-15035.json>) |
| v2 送审材料 | 100% | 已生成未签名包，6 项归档测试和 13 项回件预检测试通过。[送审包](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/mochasd3-15035-ARM32-v2-UNSIGNED-review.zip>) |
| 目标系统接受签名 | 0% | 默认 BCD 的原版 15035 WinPE 匹配到虚拟 `ACPI\MOCH0003` 后，报告问题 52 和 `0xC0000428`，内核模块数为 0。官方开发测试签名组启动了同一开发包。目标 Client 正常策略仍待取得并验证受信任的包。[Windows 设备安装日志](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/stock-policy/run-20261126T091056646264Z-ntzh3sej/MochaLog/Stock/AFTER/setupapi.dev.log#L231>) · [原版策略的完整重放](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/stock-policy/run-20261126T091056646264Z-ntzh3sej/replay.json>) |
| 平板上 Windows 加载驱动 | 0% | 待取得 Windows 在平板上将 `ACPI\MOCH0003` 绑定到板级驱动并枚举存储子设备的记录。 |
| 平板上 NTFS 持久读写 | 0% | 待独立测试卡在同一平板上的 Windows 中可写挂载、写入并在重启后读回。 |

PIO 回放从 15035 原版 SDSTOR 构造请求开始，执行原版 SDPORT、板级驱动、端口中断处理及 I/O 请求完成路径。SDHCI、192 个扇区、设备对象、内核调度及中断到达时机由模型提供。原版端口通过已注册的板级回调设置了中断使能。1、2、3、128 个扇区的往返均使用独立的未对齐读写缓冲区。128 扇区用例的每个方向均计数到 16,384 次 32 位 FIFO 访问，请求返回 65,536 字节。开启缓存写保护的两个写请求均返回 `0xC00000A2`，FIFO 访问次数为零。此项记录单独保存在送审归档旁。[回放源码](<test_pio_path_15035.py>) · [结果和输入哈希](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/pio-path-15035.json>)

在工作区根目录运行即可复现。

~~~sh
/usr/bin/python3 -B mocha-uefi/windows-desktop/sdmmc3-driver/test_pio_path_15035.py
~~~

## Windows ARM32 15035 原生验签

本次从微软原版 Windows Setup PE（`boot.wim` 索引 2）启动。ARM32 程序在 `X:\Windows` 下运行，记录到系统版本 `10.0.15035`。QEMU 仅接入临时 FAT 工具盘，网络关闭。采用项目已有的 2017-03-01 虚拟时钟，处于原版微软叶证书有效期内。两项验签通过本地缓存执行，没有在线吊销查询。

| 文件及验证范围 | Windows 驱动验签 | 通用 Authenticode 验签 |
| --- | --- | --- |
| 微软原版 SDBUS，SYS 内嵌签名 | `0x00000000` | `0x00000000` |
| 微软原版 SD 组件，CAT 整体 | `0x00000000` | `0x00000000` |
| 板级 v2，CAT 整体 | `0x800B0100` | `0x800B0100` |
| 板级 v2，SYS 文件本身 | `0x800B0100` | `0x800B0100` |

两项动作分别为 `DRIVER_ACTION_VERIFY` 和 `WINTRUST_ACTION_GENERIC_VERIFY_V2`。`0x800B0100` 为 `TRUST_E_NOSIGNATURE`。后续经目录签名的包可能通过 CAT 保护没有内嵌签名的 SYS，回件时须核对 CAT 对最终 SYS 和 INF 的成员摘要，并由完整目标系统确认安装和加载。

同次执行查询 `SystemCodeIntegrityInformation` 成功，输入、结构、返回长度均为 8，运行时标志 `0x00000301` 包含内核代码完整性、Flight Build、Flighting Enabled，测试签名位 `0x2` 为零。启动前后的私有 BCD 文件哈希不同，两个注册表均含 8 个对象，逐一比对 BCD 的元素值未发现变化。唯一显式的预览签名项在 `{bootmgr}`。

在工作区根目录执行下列命令即可重建四文件对照，JSON 输出包含哈希、启动前后的 BCD、客体时钟和每一次验签的原始返回值。

~~~sh
/usr/bin/python3 -B mocha-uefi/windows-desktop/sdmmc3-driver/run_native_trust_15035.py
~~~

[来宾原始输出](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/native-trust-15035.json>) · [离线证书链及成员](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/original-trust-chain-15035.json>) · [原生程序](<native_signing_probe.c>) · [独立启动与日志回收](<run_native_trust_15035.py>)

### 指定 CAT 与实际文件的成员验签

在另一次隔离启动中，使用同版 WinPE 和 2017-03-01 的对照时钟，逐组指定 CAT 和实际打开的文件。程序从文件句柄计算 SHA-256 成员摘要，读取指定 CAT 的成员记录，再用 `WTD_CHOICE_CATALOG` 分别调用驱动验签和通用验签。不搜索其他目录，也不回退到嵌入签名。SYS 的目录成员摘要是 PE Authenticode 摘要，不是整文件哈希。

| 指定目录 | 实际文件（每个文件单独测试） | CAT 中找到成员 | 驱动验签 | 通用验签 |
| --- | --- | --- | --- | --- |
| 微软原版 SD 组件 | 原版 SD 总线 INF、SYS（2 组） | 是 | `0x00000000` | `0x00000000` |
| 微软原版 SD 组件 | 原版磁盘 SYS、板级 v2 INF、SYS（3 组） | 否 | `0x80096002` | `0x800B0100` |
| 未签名板级 v2 | 板级 v2 INF、SYS（2 组） | 是 | `0x800B0100` | `0x800B0100` |

原版磁盘驱动的嵌入签名另经两项单文件验签通过。它仍被 SD 目录的成员验签拒绝：文件有自己的签名，不等于被指定目录签署。板级 v2 则属于另一种情况：**两个文件确实在自己的目录里，但目录没有签名。** 程序退出 0 表示取得完整观测，不表示板级驱动获准加载。运行时 CI 标志仍为 `0x00000301`（测试签名位关闭），没有安装驱动、变更信任策略、访问原卡或做在线吊销检查。

在工作区根目录执行。第一条复现历史对照。第二条仅用于收到的正式 v2 回件：提供仅含最终 INF、SYS、CAT 的目录；输出必须是回件目录之外尚不存在的文件。

~~~sh
/usr/bin/python3 -B mocha-uefi/windows-desktop/sdmmc3-driver/run_native_catalog_members_15035.py
/usr/bin/python3 -B mocha-uefi/windows-desktop/sdmmc3-driver/run_native_catalog_members_15035.py --returned-dir /path/to/signed-v2 --output ./returned-members-15035.json
~~~

回件先按 v2 材料核对签名及最终成员内容，通过后才在隔离 PE 中按**当前 UTC**重新测量，不使用历史时钟。即使两个成员通过，也只是这台 PE 的离线用户态结论；目标 Client 的内核验签、板上 PnP 绑定和独立卡 NTFS 重启读回仍需另行验收。

[七组来宾原始日志](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/native-catalog-members-15035.json#L120-L270>) · [逐组摘要和裁决](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/native-catalog-members-15035.json#L277-L355>) · [原生探针](<native_catalog_member_probe.c#L232-L292>) · [复现与回件入口](<run_native_catalog_members_15035.py>) · [日志回归测试](<test_native_catalog_members_15035.py>)

### 本地开发签名包：签名存在，但原版策略不信任

[下载开发测试包](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/Mocha-SDMMC3-v2-LOCAL-DEV-TEST-ONLY.zip>)（14,543 字节；SHA-256：`ad8f2c93d210ee973b49651f8c2d82e37cf24511591db08b556c6d315b235e1b`）。这是独立的板级 v2 测试包，不是微软或 OEM 回件。包内有公钥证书，没有私钥或可信时间戳。原未签名送审包没有替换。

在 v2 的 SYS 上加了嵌入签名，并对原 CAT 签名。逐字节比对显示：INF 和 CAT 的成员清单未变；SYS 原有字节仅校验和、证书表目录字段有变化，文件末尾追加了 1,960 字节证书区。宿主明确指定本次公钥证书时，两项签名均通过；使用宿主默认根证书时均不通过。[打包与校验程序](<build_local_dev_control_v2.py>)

独立 ARM32 WinPE 15035 在 2026-11-26 UTC、开发证书有效期内验签。Windows 找到 CAT 内的 INF、SYS 两个成员；对两者的驱动和通用验签均返回 `0x800B0109`（`CERT_E_UNTRUSTEDROOT`）。单独验证整份 CAT 和 SYS 嵌入签名也得到同一码。来宾未导入证书、未更改启动策略，代码完整性选项为 `0x00000301`。这是离线用户态验签，不是 PnP、内核加载或真机读写实验。[成员原始返回](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/native-dev-signing-15035.json#L264-L299>) · [来宾判定与时钟](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/native-dev-signing-15035.json#L306-L389>)

### 15035 WinPE 冷启动对照：测试签名已生效，未观察到板级驱动驻留

两次冷启动使用相同的 QEMU 硬件、开发签名包和从同一份未启动磁盘复制的 15035 ARM32 Setup PE。两组都只在各自来宾的内存系统中将同一开发证书加入 Root 和 TrustedPublisher，并按 v2 的配置请求按需启动驱动服务。这里的“原版”指**启动配置原版**，不是未导入证书。第二组唯一不同的启动配置值是默认加载器的测试签名选项；两组的代码完整性均开启。未连接网络、平板或原卡，未更改部署介质和宿主信任。[输入与哈希](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/dev-load-run2-15035.json#L557-L636>) · [启动配置差异](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/dev-load-run2-15035.json#L638-L695>)

| 启动配置 | 内核运行时 CI 标志 | 启动服务返回 | 板级驱动模块数（请求前 → 后） |
| --- | --- | --- | --- |
| 原版 | `0x00000301` | `577`：Windows 无法验证这个映像的数字签名 | 0 → 0（[原始日志](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/dev-load-run2-15035.json#L195-L225>)） |
| 官方测试签名 | `0x00000303` | `1058`：服务已禁用，或没有与之关联的已启用设备 | 0 → 0（[原始日志](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/dev-load-run2-15035.json#L469-L499>)） |

服务配置在两组均为按需启动。`1058` 没有单独指出原因；这个虚拟机没有呈现 `ACPI\MOCH0003`，本次也没有执行 PnP 安装或绑定。前后四次模块快照都找到内核正对照，均未找到板级驱动。测试组模块总数从 111 增至 112 并不能辨认新增模块；快照也无法排除短暂进入后退出。导入开发证书后，两组对整份 CAT 和 SYS 嵌入签名的通用验签均成功，驱动策略验签均为 `0x800B0109`。这些文件级结果不能替代内核模块或 PnP 证据。[原版组判定](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/dev-load-run2-15035.json#L251-L280>) · [测试组判定](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/dev-load-run2-15035.json#L525-L555>)

独立的即插即用实验使用同一开发包和两种启动配置，见下节。最终的可写挂载验收需要在平板上用独立测试卡写入、刷新、重启并比对文件哈希。

### 15035 WinPE 驱动暂存实测

两组都从同一份干净的 Setup PE 冷启动，使用内存中的 Root 和 TrustedPublisher 证书库调用系统自带的 `drvload.exe`。两次调用均返回 0，各自发布了 `oem0.inf`。对新发布的 INF 和 DriverStore 中的 INF、SYS、CAT 逐字节回读，与输入开发包匹配。原版启动配置的运行时 CI 为 `0x301`，官方测试签名配置为 `0x303`。[原版组回执](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/dev-pnp-run2-15035.json#L412-L475>) · [测试组回执](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/dev-pnp-run2-15035.json#L1106-L1169>)

两组在调用前后均枚举到 24 个在场设备，包括 4 个可独立核对的 USB 实例。精确匹配 `ACPI\MOCH0003` 的设备和已加载的 `mochasd3.sys` 均为 0；调用后查询板级服务返回 1060。SetupAPI 记录了安装目录、发布路径及导入成功，也记录了设置目录提示失败的 `0x00000001`。本次结果证实可以暂存开发包，板上绑定、存储子设备和 NTFS 持久读写仍待实测。[SetupAPI 原文](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/dev-pnp-run2-15035.json#L638-L680>) · [原始日志与逐文件副本](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/dev-pnp-run2-15035.zip>) · [从回执重放](<dev_pnp_observations.py#L257>)

### Mocha 15035 板测内存启动

板测镜像把 Windows Setup PE、1 MiB 修订版的开发签名驱动和观测工具装在同一个 256 MiB GPT 内存盘内。镜像长 269,494,272 字节，SHA-256 为 `7c5d63b3ea1fd9095c5c9419c5b51868373c1627b9dee60a013a38897b9d70b9`。板级固件初始化 Tegra SDMMC3，向 LCD 输出插卡、时钟和供电状态，再从内存运行微软启动管理器。首次上板可空槽启动。观察卡枚举时，请在开机前插入可作实验的独立 microSD。内置 eMMC 在设备树中禁用。[板测镜像](<../../build/mocha15035-storage/pio-1m/board-pe-15035/mocha15035-sdport-pe-ramboot.img>) · [固件、ACPI 与内存范围](<../../build/mocha15035-storage/pio-1m/board-pe-15035/mocha15035-sdport-pe-ramboot.json>) · [Tegra 引导入口](<../sd_diagnostic.c#L115>)

在工作区根目录执行第一条命令即可离线校验镜像。当 Mocha 进入 Fastboot 并通过 USB 连接后，第二条命令核对产品、镜像和下载上限，执行临时内存启动并在电脑上保存传输回执。[启动工具](<../../desktop-boot/ramboot.py>)

~~~sh
/usr/bin/python3 -B mocha-uefi/desktop-boot/ramboot.py --board-pe --check
/usr/bin/python3 -B mocha-uefi/desktop-boot/ramboot.py --board-pe
~~~

屏幕出现 `BOOT=MOCHA-BOARD-PE/1` 后，脚本运行 `wpeinit`，核对系统版本、代码完整性标志、驱动包和开发证书。它把证书加入本次 PE 的内存证书库，再调用系统的 `drvload`。屏幕会显示加载前后的 Windows UTC。开发证书的有效期为 `2026-11-26 09:37:44 UTC` 至 `2026-12-26 09:37:44 UTC`。首次上板请在同次冷启动中拍下独立设备的 UTC、两次 PE 示值与对应的 `_AVAILABLE` 和 `_RC`，再记录 `drvload` 返回码、模块计数和 `board_summary`。三份已发布固件的 UEFI `GetTime` 都返回 `EFI_UNSUPPORTED`，Windows 示值的准确性需要独立对时。完整记录位于 `X:\MochaLog`，关机后释放。[启动脚本](<board_pe_start.cmd>) · [UTC 取样](<board_pe_clock.c>) · [介质与证书清单](<../../build/mocha15035-storage/pio-1m/board-pe-15035/media.json>) · [实体时钟核验](<../../build/mocha15035-storage/pio-1m/board-clock/README.md#L15>)

判断板级驱动绑定，要在同一次启动看到 `ACPI\MOCH0003` 选择了板级 INF、服务为 `mochasd3`、设备已启动并有一份驻留模块。判断卡枚举，还要在这个控制器的父子链上看到 `SD\CLASS_STORAGE` 磁盘。Windows 在挂载卡时可能自行写入文件系统元数据。[设备树观测](<board_pe_storage.c>)

从新版镜像提取的原样 GPT 在 QEMU 冷启动到 ARM32 15035 命令行。Windows 两次采样为 `09:46:52.643Z` 和 `09:47:34.471Z`（2026-11-26），CI 均为 `0x303`，包校验通过，`drvload` 返回 0。虚机呈现 24 个设备，其中有 4 个 USB 对照设备，板级实例和模块均为 0。[新版冷启动画面](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/board-pe-lab/gpt-pio1m-20261126T094408Z-y4pb0rqx/20261126T094901221728Z-screen.png>) · [新版首次执行前核对](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/board-pe-lab/gpt-pio1m-20261126T094408Z-y4pb0rqx/preboot.json>)

旧的 64 KiB [板测镜像](<../../build/mocha15035-storage/board-pe-15035-utc/mocha15035-sdport-pe-ramboot.img>) 也曾从原样 GPT 冷启动，在 2026-11-26 的 `08:31:04.583Z` 和 `08:31:46.848Z` 采样，CI 为 `0x303`，`drvload` 返回 0。26 个非空文件的来宾 SHA-256 与导出副本一致，3 个空文件按字节数核对。导出后运行 `wpeutil shutdown`，QEMU 来宾显示 `SYSTEM THREAD EXCEPTION NOT HANDLED`，随后由宿主停止。[历史冷启动与文件摘要重放](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/board-pe-lab/gpt-20261126T082828Z-phj0sanv/replay.json>) · [停止画面](<../../build/mocha15035-storage/wp-native-candidate/cmd-policy-v2/local-dev-signing/board-pe-lab/gpt-20261126T082828Z-phj0sanv/20261126T084151167725Z-screen.png>)

### Windows 15035 在虚拟 SD 控制器上的实测

最终 1 MiB 开发包在默认签名策略下也做了独立对照。WinPE 使用原版 BCD，运行时 CI 为 `0x301`，Windows UTC 在开发证书有效期内。把证书导入本次 PE 的 Root 和 TrustedPublisher 后，`drvload` 返回 0，PnP 为 `ACPI\MOCH0003` 选中 `oem0.inf` 和 `mochasd3`。设备启动时报代码 52（`CM_PROB_UNSIGNED_DRIVER`）和 `0xC0000428`。先后两次采样均见 111 个内核模块，其中板级驱动为 0，控制器下没有存储设备。停机后核对了 66 个原生日志，4 GiB SDHC 的整盘摘要与启动前一致。官方开发测试签名组的 CI 为 `0x303`，同一包可启动并枚举 SD 卡。[最终 1 MiB 驱动的 SetupAPI 日志](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/stock-policy-pio-1m/run-20261126T122838036985Z-qui4frce/MochaLog/Stock/AFTER/setupapi.dev.log#L231>) · [原版策略、卡和内核模块回执](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/stock-policy-pio-1m/run-20261126T122838036985Z-qui4frce/replay.json>) · [早期 64 KiB 版本对照](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/stock-policy/run-20261126T091056646264Z-ntzh3sej/replay.json>)

带有 SDHCI 的 QEMU 另用固件呈现 `ACPI\MOCH0003`，启动 U 盘和 SD 卡分别连接 EHCI 与 SD 总线。首轮使用较早的板测内存盘，同一个 v2 开发签名包。加载前，此设备的问题码是 `0x1c`，内核中有 0 份板级驱动。加载后，它选中 `oem0.inf` 和 `mochasd3`，状态为 `0x0180000A`，内核中有 1 份板级模块。Windows 在其下依次启动 `sdstor` 和 `disk`，观测器统计 2 个后代、1 个存储设备、0 项错误。模型使用 GSI 42，平板固件使用 GSI 51。[驱动与父子链画面](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/run-20261126T081114281252Z-0l32hm4f/20261126T081639927483Z-screen.png>) · [模型 ACPI](<../../build/qemu-arm32-storage/mocha-mmio-lab/acpi-fw/firmware.json#L17>)

DiskPart 将磁盘 1 识别为 `Generic QEMU! SD Card`，显示 GPT 标识 `4C06080C-34A5-43D3-92ED-9C2A79BD6EF6`，与本轮 64 MiB 私有卡一致。当前和持久只读属性都为 `No`。首轮 `C:` 分区为 62 MiB，偏移 1 MiB，Windows 将它列为 `RAW`。到宿主超时结束，介质哈希已有变化，应用层写入、显式刷新和冷启动文件比对尚无本轮记录。原生文件导出未完成，设备信息保留在 Windows 屏幕和 QEMU 记录中。[磁盘 GUID 与卷状态](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/run-20261126T081114281252Z-0l32hm4f/20261126T083531621361Z-screen.png>) · [运行回执](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/run-20261126T081114281252Z-0l32hm4f/receipt.json#L207>)

对照实验将同一程序生成的另一张 64 MiB 卡接到该虚拟机的 USB 端口 4。原版 WinPE 从 `C:` 读到了这张卡独有的标记，SHA-256 为 `37f7af15e662ca3ca3fff25e3339cb2b7702e585dc0c564df3032ee9ec5ba732`，与制卡时一致。Windows 的 `fsutil` 报告 NTFS 3.1、卷标 `MSDF59F8062`、每扇区 512 字节、每簇 4096 字节。这个结果确认同版 PE 可以挂载这种新建的 NTFS 卷。[来宾文件及哈希](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/usb-ntfs-control/run-20261126T084435507247Z-i5ib0kb5/native-mark-1.txt>) · [来宾 NTFS 参数](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/usb-ntfs-control/run-20261126T084435507247Z-i5ib0kb5/native-vol-1.txt>) · [磁盘与分区](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/usb-ntfs-control/run-20261126T084435507247Z-i5ib0kb5/native-disk-1.txt#L46>) · [介质身份](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/usb-ntfs-control/run-20261126T084435507247Z-i5ib0kb5/inputs.json>)

随后使用带 UTC 采样的 64 KiB 版本的 WIM 和 BCD 重新冷启动。实验在启动 U 盘的克隆上增加了采集脚本和工具。屏幕上的 Windows UTC 为 `08:52:18.373Z` 和 `08:53:05.795Z`（2026-11-26），均在开发证书有效期内。`drvload` 返回 0，CI 标志为 `0x303`，模块计数从 0 变为 1。控制器及两层卡设备已启动，存储后代数为 1。[实验输入与组件摘要](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/run-20261126T084924453371Z-write-se_psffh/inputs.json>) · [同次 Windows 画面](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/run-20261126T084924453371Z-write-se_psffh/20261126T090028774317Z-screen.png>)

本轮取回了 Windows 的原始记录。加载前后，内核中的板级模块从 0 份增至 1 份。DiskPart 确认磁盘 1 是 SD，GPT 标识为 `5F506EB8-B6DE-4D2E-8C70-AA0DCCE122E9`，两项只读标志均为 `No`。原生探针把 `C:` 追溯到该盘的 1 MiB 偏移，成功读取 GPT、NTFS 主备引导扇区与 MFT 样本。Windows 同时把该卷列为 `RAW`，打开文件时报告 I/O 设备错误。只在这张独立虚拟卡上进行的快速格式化停在 0%，返回 `0x80070057`，脚本以 8 退出，文件写入、显式刷新及冷启动读回三个步骤均未执行。[原生加载结果](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/run-20261126T084924453371Z-write-se_psffh/MochaLog/RESULT.TXT>) · [DiskPart 的 SD 身份](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/run-20261126T084924453371Z-write-se_psffh/MochaLog/QDISKS.TXT#L31>) · [扇区与卷范围](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/run-20261126T084924453371Z-write-se_psffh/MochaLog/QSECTOR.TXT>) · [卷访问错误](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/run-20261126T084924453371Z-write-se_psffh/MochaLog/QSDPRE.TXT>) · [格式化结果](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/run-20261126T084924453371Z-write-se_psffh/MochaLog/QFORMAT.TXT#L13>) · [脚本回执](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/run-20261126T084924453371Z-write-se_psffh/MochaLog/QRC.TXT>)

## 1 MiB 传输修订

Windows 15035 的 SDPORT 向磁盘类驱动报告每笔最多 1,048,576 字节、257 个物理页。旧版 miniport 自身只接收 65,536 字节。用 4 GiB 的 SDHC 卡冷启动官方测试签名 WinPE，在同一 LBA 发起不经缓冲的读取，65,536 字节成功，66,048 和 131,072 字节均返回 Win32 错误 1117、0 字节。另一张 64 MiB 卡的相同初始镜像经 USB 挂载为 NTFS，在旧版 SD 路径上则显示 RAW。Windows 在三种不超过 64 KiB 的读取大小下取回的 384 个扇区 CRC 均与初始镜像一致。[SDHC 适配器与原生读取](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/sdhc-control/run-20261126T092656074412Z-write-b9sxgo28/MochaLog/QCAPS.TXT#L18>) · [同盘 USB / SD 对照](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/sd-same-input/run-20261126T092231884574Z-zg_zxcw1/REPORT.md>)

新版将单次 PIO 从 128 个 512 字节块提高到 2,048 个块，使 miniport 的上限与 SDPORT 一致。对原版 SDSTOR 和 SDPORT 的 ARM 指令回放中，新版完成了 128、129、256、2,048 块的读和写，每笔 1 MiB 的请求实际搬运 262,144 个 32 位 FIFO 字。两版均在 2,049 块时返回 `0xC000000D`，未向 FIFO 传输数据。每笔主请求之后的同槽单扇区读取均成功。[两次独立 WDK 构建](<build_pio_1m_15035.py>) · [逐笔回放结果](<../../build/mocha15035-storage/pio-1m/contract/result.json>)

原版 15035 在新驱动和同一份 64 MiB 初始卡镜像上识别出 NTFS 3.1，卷序列号为 `57f25d7872ed7303`。DiskPart 将 GPT `F59F8062-5792-4563-B205-A680C2C480AD` 标为 SD。从同一 LBA 18504 发起的无缓冲读取分别完整返回 65,536、66,048 和 131,072 字节。Windows 随后创建了 65,536 字节的文件，同一文件句柄的 `FlushFileBuffers` 成功，来宾 SHA-256 为 `281f0876674e6ec9292d5c56812457748a2496ff90cf1b449449a78e14ba4b72`。[Windows 卷信息](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/transfer-control/run-20261126T094258716026Z-write-ssbcf0xa/MochaLog/QSDPRE.TXT>) · [传输大小](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/transfer-control/run-20261126T094258716026Z-write-ssbcf0xa/MochaLog/QCAPS.TXT#L151>) · [刷新结果](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/transfer-control/run-20261126T094258716026Z-write-ssbcf0xa/MochaLog/QPROOF.TXT>) · [文件哈希](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/transfer-control/run-20261126T094258716026Z-write-ssbcf0xa/MochaLog/QFILE.TXT>)

写入进程停止后，新 QEMU 进程从卡的逐字节副本冷启动。副本的完整 SHA-256 与写入停机时一致，Windows 重新挂载相同卷，逐字节读回整个文件并核对文件尾。两次来宾哈希和两份停机镜像内的文件哈希均为 `281f0876674e6ec9292d5c56812457748a2496ff90cf1b449449a78e14ba4b72`。[两次冷启动的卡与文件哈希](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/transfer-control/run-20261126T095647805373Z-read-we6ukltg/roundtrip.json>) · [Windows 冷读](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/transfer-control/run-20261126T095647805373Z-read-we6ukltg/MochaLog/QPROOF.TXT>)

### 从备用卡直接启动完整 Windows

板测 PE 从内存运行。完整系统的入口 `--sd-client` 则从外置卡的第一个 GPT 分区读取 `\EFI\BOOT\BOOTARM.EFI`。该分区须为 FAT32 ESP，卡上还须有指向其 Windows 分区的 BCD，以及已安装相应存储驱动的 Windows 15035。板级启动固件在 EFI 阶段只读卡，向 Windows 公布 `ACPI\MOCH0003` 和中断 51，并禁用内置 eMMC。当前竖屏固件长 1,298,432 字节，SHA-256 为 `cd9bef014eee65238b9d9f52ed67d0b3cc2d578974e93052262aefb390af7bbe`。固件将原版蓝色徽标通过 ACPI BGRT 交给 Windows。[板级固件](<../../build/mocha15035-storage/pio-1m/boot-logo/mocha15035-sd-windows-logo-portrait-ramboot.img>) · [构建与存储配置](<../../build/mocha15035-storage/pio-1m/boot-logo/mocha15035-sd-windows-logo-portrait-ramboot.json>)

在工作区根目录执行第一条命令可离线核验固件。第二条适用于插好已准备的独立系统卡并通过 USB 连接 Fastboot 的 Mocha。

~~~sh
/usr/bin/python3 -B mocha-uefi/desktop-boot/ramboot.py --sd-client --check
/usr/bin/python3 -B mocha-uefi/desktop-boot/ramboot.py --sd-client
~~~

虚拟板另用中断 42 的固件验证了同一类 ACPI / SD / GPT 设备路径。一个独立 EFI 程序从卷和指定扇区读到同一标记，追踪记录 4,730 个 SD 块读事件。实体控制器的中断、供电和上板运行结果仍待现场验证。[EFI 冷启动与卡标记](<../../build/mocha15035-storage/pio-1m/mmio-sd-firmware/cold-boot.json>)

独立的 4 GiB SDHC 模型也完成了两次冷启动。首次 Windows 在卷序列号 `0x217470b1` 上写入 65,536 字节并成功调用 `FlushFileBuffers`。停机后用另一实例读回全部字节，两个来宾用 CertUtil 算得的 SHA-256 均为 `703a6374fa78110d06cb2876134e5b6e402311ea5df7d8406c205dbefc841a46`。[首次写入与刷新](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/sdhc-pio-1m/run-20261126T095937756758Z-write-xim6ww8f/MochaLog/QPROOF.TXT>) · [第二次冷启动读回](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/sdhc-pio-1m/run-20261126T101840550398Z-read-7yydhhrw/MochaLog/QPROOF.TXT>) · [冷读文件哈希](<../../build/qemu-arm32-storage/mocha-mmio-lab/windows-pnp/sdhc-pio-1m/run-20261126T101840550398Z-read-7yydhhrw/MochaLog/QFILE.TXT>)

在独立的 16 GiB Enterprise 副本上，15035 自带的 DISM 将 `mochasd3` 安装为启动关键驱动。默认开发启动项指向同一张卡的 Windows 分区，原始启动项仍可选择。一次无 USB 存储设备的冷启动直接从虚拟 SD 卡的 ESP 加载微软启动管理器，随后在 131.59 秒观测到 `smss.exe`，622.77 秒观测到 `winlogon.exe`、`services.exe` 和 `lsass.exe`。第 1,025 秒出现 `dwm.exe`。35 分钟时屏幕仍显示启动动画，由宿主结束本轮观察。独立差分层保存了 Windows 安装程序写入的 118,784 字节 Panther 日志，其中可解析出 149 条事件。再次启动同一差分层时，239.77 秒采到 `winlogon.exe`，699.23 秒采到 `dwm.exe`。观察在 2,611.78 秒后中断，479 次采样均未读到非零的停止码。停机读回的 Panther 日志增至 225,280 字节，其中解析出 168 条事件，注册表仍为 `SetupPhase=4`、`OOBEInProgress=1`。两轮均未观测到可交互桌面。下面的封存回执对应首次开机前的状态。[第二轮采样与停机读回](<../../build/mocha15035-storage/pio-1m/client-lab/client-_2u_0luj/interrupted-readback.json>) · [原生驱动信息](<../../build/mocha15035-storage/pio-1m/client-lab/service-z8qgh6bm/DRVINFO.TXT>) · [系统盘封存回执](<../../build/mocha15035-storage/pio-1m/client-lab/serviced-client.json>) · [SD 启动设备路径](<../../build/mocha15035-storage/pio-1m/client-lab/client-ppmggrf_/serial.log#L30>) · [内核进程采样](<../../build/mocha15035-storage/pio-1m/client-lab/client-ppmggrf_/sd-stop.jsonl#L106>) · [首次启动的进程和停机读回](<../../build/mocha15035-storage/pio-1m/client-lab/client-ppmggrf_/boot-readback.json#L26>) · [Windows 安装事件](<../../build/mocha15035-storage/pio-1m/client-lab/client-ppmggrf_/first-boot-setup.json>)

封存盘已导出为独立的 16 GiB 稀疏 RAW，并与原封存链逐扇区比较。默认尺寸的预期 SHA-256 为 `00b26a1f8e75b33f39257033516148e1e36222e726c287ee6da9103f1b7039ef`，实占约 3.6 GiB。使用已核对的基盘和差分层可重新导出到有足够空间的位置。若需要按备用卡容量移动备份 GPT，导出器可直接生成相同字节数的普通文件，保持各分区的位置、GUID 和内容。按 62,534,975,488 字节实测容量导出的整盘摘要为 `b6c70fd7441491902e04b95d7f1db16e03f9da406a9cfb3895a4c1f4e0fc5f70`，备份 GPT 位于 LBA 122,138,623。该系统盘沿用基盘的 GPT 标识。做文件级断电读回时，请使用另有独立 GPT 标识、已格式化为 NTFS 的备用卡。[原始封存盘导出](<../../build/mocha15035-storage/pio-1m/client-export/USAGE.md>) · [当前备用卡的原生 BCDBoot 导出](<../../build/mocha15035-storage/pio-1m/client-exact-capacity/native-bcdboot/README.md#L14>) · [16 GiB 整盘比较回执](<../../build/mocha15035-storage/pio-1m/client-export/native-export.json>) · [按卡容量复核 GPT、EFI 和 NTFS](<../../build/mocha15035-storage/pio-1m/client-export/native-export-62534975488.json>)

另一轮将虚拟 SD 控制器状态寄存器的写保护引脚固定为板上观测到的低电平。完整 Enterprise 从封存系统盘重新冷启动，49.88 秒完成 EFI 交接，117.25 秒出现 `smss.exe`，534.59 秒出现 `winlogon.exe`、`services.exe` 和 `lsass.exe`，达到观测目标后由宿主结束。94 次采样的第 19 位均为 0。同一引脚条件的 WinPE 运行结束后，宿主从 NTFS 读到了 65,536 字节的文件，SHA-256 为 `281f0876674e6ec9292d5c56812457748a2496ff90cf1b449449a78e14ba4b72`。该次 PE 最后出现 `SYSTEM THREAD EXCEPTION NOT HANDLED`，未取得它的来宾刷新返回码。[低电平 Client 记录](<../../build/mocha15035-storage/pio-1m/mmio-wp-low/enterprise-4kzopt8b/result.json>) · [低电平 PE 停机后读回](<../../build/mocha15035-storage/pio-1m/mmio-wp-low/run-20261126T102930868211Z-75nj9o5t/stopped-ntfs.json>) · [PE 停止画面](<../../build/mocha15035-storage/pio-1m/mmio-wp-low/run-20261126T102930868211Z-75nj9o5t/pe-stop.png>)

### 备用卡的无人值守断电验证

先为一张已格式化为 NTFS 的独立备用卡记录 GPT 磁盘 GUID，由准备工具生成本次运行号，再构建与两者绑定的 WinPE。用 `--board-proof` 两次从 Fastboot 启动同一镜像，中间完全断电。平板会在两次启动中分别显示 `phase=WRITE` 和 `phase=READ`，请留存画面上的卡身份、刷新结果和文件 SHA-256。[备用卡准备和上板步骤](<../../build/mocha15035-storage/pio-1m/board-files/README.md>)

实验室使用同一份最终镜像和两个独立启动的 Windows 15035。第一次自动沿着 `ACPI\MOCH0003` 的设备链认出介质，刷新 65,536 字节文件。第二次从停机后的卡副本读回全部字节。两次 SHA-256 均为 `2f35fa2f290fd58129f85ea4b8cdc5df7350d2f19c52c1782b2a9aa2a12b4621`。该示例镜像绑定实验卡的 GUID 和运行号，实体备用卡使用自己的构建目录。[写入和刷新](<../../build/mocha15035-storage/pio-1m/board-proof-lab/run-20261126T110150202897Z-final-ywh8cczm/write/native/PROOF.TXT>) · [独立冷启动读回](<../../build/mocha15035-storage/pio-1m/board-proof-lab/run-20261126T110150202897Z-final-ywh8cczm/read/native/PROOF.TXT>) · [已测镜像清单](<../../build/mocha15035-storage/pio-1m/board-proof-lab/verified-release/proof.json>)

第三次冷启动把第一次写入前的整张实验卡改接 USB。WinPE 识别了正确标记，在检查 SD 总线时返回 3。停机后从 NTFS 独立提取，确认标记完好、挑战文件不存在。[SD 和 USB 三次启动对照](<../../build/mocha15035-storage/pio-1m/board-proof-lab/REPORT.md>)
